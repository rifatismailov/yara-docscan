/* DocScan: інспектор OLE (.doc/.xls/.ppt). Відтворює Inspect-Ole з doc-scan.ps1.
   Старий файл Office САМ Є контейнером CFB ([MS-CFB]), тож VBA розпаковується прямо з нього.
   Також тут інспектор розділу OneNote (.one): файли, вбудовані в нього.

   Що перевіряється в OLE:
     - шифрування паролем (r->encrypted): Word (FIB), Excel (FILEPASS), PowerPoint, зашифрований OOXML;
     - зашифрований OOXML зі стандартним паролем Excel "VelvetSweatshop" розшифровується й перевіряється як
       звичайний docx/xlsx/pptx (r->decrypted = 1; лише з OpenSSL, DOCSCAN_CRYPTO);
     - макроси VBA (vba.c), вбудовані об'єкти Package / Equation / ActiveX і аркуші XLM (oleobj.c).

   Хто викликає: docscan.c (файл верхнього рівня) та inspect_ooxml.c (документи з архівів і вкладень).
   Безпека: усе читання потоків — через cfb.c з перевіркою меж; потоки беруться не більше 64 MB,
   EncryptionInfo — не більше 1 MB, розшифрований пакет — не більше 512 MB заявленого розміру. */

#include "inspect.h"
#include "magic.h"
#include "cfb.h"
#include "crypt.h"
#include "search.h"
#include "vba.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Little-endian u64 з p[0..7] (викликач сам перевіряє, що 8 байт є).
static uint64_t le64(const uint8_t* p)
{
  uint64_t v = 0;
  for (int b = 7; b >= 0; b--)
    v = v << 8 | p[b];
  return v;
}

// Шифрування файлу Office паролем. Зашифрований вміст неможливо перевірити, а Excel відкриває файли,
// зашифровані його стандартним паролем ("VelvetSweatshop"), БЕЗ запиту — відомий спосіб сховати макроси.
// Повертає 1, якщо файл зашифрований, інакше 0.
static int ole_encrypted(const uint8_t* data, size_t size)
{
  // OOXML (docx/xlsx/pptx...) з паролем — це CFB з EncryptionInfo + EncryptedPackage;
  // PowerPoint 97-2003 тримає потік EncryptedSummary
  if (
    docscan_cfb_has_stream(data, size, "EncryptedPackage")
    || docscan_cfb_has_stream(data, size, "EncryptedSummary")
  )
    return 1;

  size_t n = 0;
  int enc = 0;
  // Word 97-2003: FIB на початку WordDocument, wIdent 0xA5EC (байти EC A5), прапорці u16 у 0x0A:
  // fEncrypted = 0x0100, тобто біт 0x01 старшого байта 0x0B
  uint8_t* w = docscan_cfb_get_stream(data, size, "WordDocument", 64u * 1024 * 1024, &n);
  if (w != NULL)
  {
    enc = n >= 12 && w[0] == 0xEC && w[1] == 0xA5 && (w[0x0B] & 0x01);
    free(w);
    if (enc)
      return 1;
  }

  // Excel 97-2003: запис FILEPASS (0x002F) у глобальних даних книги, до їхнього EOF (0x000A).
  // Запис BIFF: u16 тип, u16 довжина, дані; переглядаємо лише перший 1 MB.
  uint8_t* b = docscan_cfb_get_stream(data, size, "Workbook", 64u * 1024 * 1024, &n);
  if (b == NULL)
    b = docscan_cfb_get_stream(data, size, "Book", 64u * 1024 * 1024, &n);  // Excel 5/95
  if (b != NULL)
  {
    for (size_t p = 0; p + 4 <= n && p < 1024u * 1024;)
    {
      uint16_t type = (uint16_t) (b[p] | (b[p + 1] << 8));
      uint16_t len = (uint16_t) (b[p + 2] | (b[p + 3] << 8));
      if (type == 0x002F)
      {
        enc = 1;
        break;
      }
      if (type == 0x000A)
        break;
      p += 4 + (size_t) len;
    }
    free(b);
  }
  return enc;
}

// ---- OOXML, зашифрований стандартним паролем Excel "VelvetSweatshop" ----
// Захищений паролем docx / xlsx / pptx — це CFB з EncryptionInfo + EncryptedPackage (ECMA-376, [MS-OFFCRYPTO]).
// Excel відкриває книгу, зашифровану "VelvetSweatshop", без запиту — цим користується шкідливе ПЗ. Ключ для
// цього пароля виводиться й перевіряється за verifier: Agile (версія 4.4, XML: SHA-512 / SHA-1... зі
// spinCount раундів, AES-CBC на кожен сегмент 4096 байт) або Standard (3.2 / 4.2: SHA-1 x 50000, AES-ECB).
// У разі успіху пакет перевіряється як звичайний файл Office, і r->decrypted = 1.

#if DOCSCAN_CRYPTO
static const char ooxml_pw[] = "VelvetSweatshop";

// Пароль як UTF-16LE без завершального нуля: (sizeof(ooxml_pw) - 1) * 2 байт у pw16
// (pw16 має бути щонайменше sizeof(ooxml_pw) * 2 байт; останні 2 байти не заповнюються).
static void pw_utf16le(uint8_t* pw16)
{
  for (size_t i = 0; i + 1 < sizeof(ooxml_pw); i++)
    pw16[i * 2] = (uint8_t) ooxml_pw[i], pw16[i * 2 + 1] = 0;
}

// Little-endian u32 з p[0..3] (межі перевіряє викликач).
static uint32_t le32(const uint8_t* p)
{
  return (uint32_t) p[0] | (uint32_t) p[1] << 8 | (uint32_t) p[2] << 16 | (uint32_t) p[3] << 24;
}

// Значення символу Base64 (0..63) або -1 для будь-якого іншого символу.
static int b64val(char c)
{
  if (
    c >= 'A'
    && c <= 'Z'
  )
    return c - 'A';
  if (
    c >= 'a'
    && c <= 'z'
  )
    return c - 'a' + 26;
  if (
    c >= '0'
    && c <= '9'
  )
    return c - '0' + 52;
  if (c == '+')
    return 62;
  if (c == '/')
    return 63;
  return -1;
}

// Декодувати Base64 з s[0..n) в out (не більше sz байт). Сторонні символи (пробіли, переноси) пропускаються,
// '=' кінчає дані. Повертає кількість отриманих байтів.
static size_t b64dec(const char* s, size_t n, uint8_t* out, size_t sz)
{
  uint32_t acc = 0;
  int bits = 0;
  size_t k = 0;
  for (size_t i = 0; i < n && s[i] != '='; i++)
  {
    int v = b64val(s[i]);
    if (v < 0)
      continue;
    acc = acc << 6 | (uint32_t) v;
    bits += 6;
    if (
      bits >= 8
      && k < sz
    )
    {
      bits -= 8;
      out[k++] = (uint8_t) (acc >> bits);
    }
  }
  return k;
}

// Пробільний символ XML між іменем тегу й атрибутами: пробіл, табуляція, LF.
static int xml_ws(char c)
{
  return c == ' ' || c == '\t' || c == '\n';
}

// Значення атрибута name першого елемента <...tag ...> у x[0..n) (префікс простору імен, напр. "p:", дозволений);
// "" — якщо такого елемента немає або в першому знайденому елементі немає цього атрибута.
// out обрізається до sz - 1 символів і завжди закінчується NUL.
static void xml_attr(const char* x, size_t n, const char* tag, const char* name, char* out, size_t sz)
{
  out[0] = '\0';
  size_t tl = strlen(tag), nl = strlen(name);
  for (size_t i = 0; i + tl + 1 < n; i++)
  {
    if (x[i] != '<')
      continue;
    // необов'язковий префікс "ns:" (до 16 символів, без пробілів) — пропускаємо його
    size_t j = i + 1;
    const char* colon = memchr(x + j, ':', n - j < 16 ? n - j : 16);
    if (
      colon != NULL
      && (size_t) (colon - x) < i + 16
      && memchr(x + j, ' ', (size_t) (colon - x) - j) == NULL
    )
      j = (size_t) (colon - x) + 1;
    // ім'я тегу має збігатися повністю й закінчуватися пробільним символом
    if (
      j + tl >= n
      || memcmp(x + j, tag, tl) != 0
      || !xml_ws(x[j + tl])
    )
      continue;
    const char* end = memchr(x + j, '>', n - j);
    size_t e = end ? (size_t) (end - x) : n;
    // шукаємо ' name="' або " name='" до кінця тегу; значення — до такої самої лапки
    for (size_t k = j + tl; k + nl + 2 < e; k++)
      if (
        xml_ws(x[k - 1])
        && memcmp(x + k, name, nl) == 0
        && x[k + nl] == '='
        && (
          x[k + nl + 1] == '"'
          || x[k + nl + 1] == '\''
        )
      )
      {
        size_t a = k + nl + 2, b = a;
        while (
          b < e
          && x[b] != x[k + nl + 1]
        )
          b++;
        size_t l = b - a < sz - 1 ? b - a : sz - 1;
        memcpy(out, x + a, l);
        out[l] = '\0';
        return;
      }
    return;  // розглядається лише перший елемент з таким тегом
  }
}

// Алгоритм хешування за назвою з EncryptionInfo (SHA512 / SHA384 / SHA256 / SHA1) і його довжина в *hl;
// NULL для інших (тоді *hl не змінюється).
static const EVP_MD* md_by_name(const char* n, size_t* hl)
{
  if (strcmp(n, "SHA512") == 0) return *hl = 64, EVP_sha512();
  if (strcmp(n, "SHA384") == 0) return *hl = 48, EVP_sha384();
  if (strcmp(n, "SHA256") == 0) return *hl = 32, EVP_sha256();
  if (strcmp(n, "SHA1") == 0) return *hl = 20, EVP_sha1();
  return NULL;
}

// Agile Encryption ([MS-OFFCRYPTO] 2.3.4.10-2.3.4.15): info — EncryptionInfo (in байт, версія 4.4 + XML),
// pkg — EncryptedPackage (pn байт: u64 розмір + сегменти по 4096 байт). Повертає розшифрований пакет (malloc,
// *out_n байт), або NULL, якщо параметри не підтримуються чи пароль не "VelvetSweatshop".
// Кроки: H0 = hash(salt + пароль), spinCount раз H = hash(i + H); ключі для verifier-input, verifier-hash і
// ключа пакета — hash(H + blockKey), обрізаний / доповнений 0x36; verifier: hash(розшифрований input) має
// збігтися з розшифрованим hash; далі секретний ключ розшифровує сегменти з IV = hash(keyData salt + номер).
static uint8_t* agile_decrypt(const uint8_t* info, size_t in, const uint8_t* pkg, size_t pn, size_t* out_n)
{
  const char* x = (const char*) info + 8;  // версія 4.4 + зарезервований u32, далі XML
  size_t xn = in - 8;
  char a[2048];
  uint8_t kd_salt[64], ke_salt[64], evhi[64], evhv[128], ekv[128];
  size_t kd_sl, ke_sl, evhi_l, evhv_l, ekv_l, hl, khl;
  // <keyData>: параметри шифрування самого пакета
  xml_attr(x, xn, "keyData", "saltValue", a, sizeof(a));
  kd_sl = b64dec(a, strlen(a), kd_salt, sizeof(kd_salt));
  xml_attr(x, xn, "keyData", "hashAlgorithm", a, sizeof(a));
  const EVP_MD* kmd = md_by_name(a, &khl);
  xml_attr(x, xn, "keyData", "keyBits", a, sizeof(a));
  size_t kbits = (size_t) atoi(a);
  xml_attr(x, xn, "keyData", "blockSize", a, sizeof(a));
  size_t bsz = (size_t) atoi(a);
  // <p:encryptedKey>: виведення ключа з пароля та verifier
  xml_attr(x, xn, "encryptedKey", "saltValue", a, sizeof(a));
  ke_sl = b64dec(a, strlen(a), ke_salt, sizeof(ke_salt));
  xml_attr(x, xn, "encryptedKey", "hashAlgorithm", a, sizeof(a));
  const EVP_MD* md = md_by_name(a, &hl);
  xml_attr(x, xn, "encryptedKey", "spinCount", a, sizeof(a));
  long spin = atol(a);
  xml_attr(x, xn, "encryptedKey", "keyBits", a, sizeof(a));
  size_t ebits = (size_t) atoi(a);
  xml_attr(x, xn, "encryptedKey", "encryptedVerifierHashInput", a, sizeof(a));
  evhi_l = b64dec(a, strlen(a), evhi, sizeof(evhi));
  xml_attr(x, xn, "encryptedKey", "encryptedVerifierHashValue", a, sizeof(a));
  evhv_l = b64dec(a, strlen(a), evhv, sizeof(evhv));
  xml_attr(x, xn, "encryptedKey", "encryptedKeyValue", a, sizeof(a));
  ekv_l = b64dec(a, strlen(a), ekv, sizeof(ekv));
  // Підтримується лише AES (блок 16 байт, ключ 128/192/256 біт) з відомим хешем; spinCount до 10 млн —
  // запобіжник від файлу, що змушує рахувати хеш мільярди разів. Зашифровані значення — кратні 16.
  if (
    md == NULL
    || kmd == NULL
    || spin <= 0
    || spin > 10000000
    || bsz != 16
    || ke_sl < 16
    || kd_sl < 16
    || (
      ebits != 128
      && ebits != 192
      && ebits != 256
    )
    || (
      kbits != 128
      && kbits != 192
      && kbits != 256
    )
    || evhi_l % 16
    || evhv_l % 16
    || ekv_l % 16
    || evhi_l == 0
    || evhv_l == 0
    || ekv_l == 0
  )
    return NULL;

  // H0 = hash(salt + пароль UTF-16LE), далі spinCount раундів H = hash(u32 LE i + H)
  uint8_t pw16[sizeof(ooxml_pw) * 2], h[64], it[4];
  pw_utf16le(pw16);
  ds_digest(md, h, ke_salt, ke_sl, pw16, (sizeof(ooxml_pw) - 1) * 2, NULL, 0, NULL, 0);
  for (long i = 0; i < spin; i++)
  {
    it[0] = (uint8_t) i, it[1] = (uint8_t) (i >> 8), it[2] = (uint8_t) (i >> 16), it[3] = (uint8_t) (i >> 24);
    ds_digest(md, h, it, 4, h, hl, NULL, 0, NULL, 0);
  }
  // blockKey зі специфікації ([MS-OFFCRYPTO] 2.3.4.13): для encryptedVerifierHashInput,
  // encryptedVerifierHashValue та encryptedKeyValue відповідно
  static const uint8_t bk[3][8] = {{0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79},
                                   {0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e},
                                   {0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6}};
  uint8_t keys[3][32], fin[64];
  size_t kl = ebits / 8;
  for (int k = 0; k < 3; k++)
  {
    // ключ = перші kl байт hash(H + blockKey); якщо хеш коротший — доповнення байтами 0x36
    ds_digest(md, fin, h, hl, bk[k], 8, NULL, 0, NULL, 0);
    memset(keys[k], 0x36, 32);
    memcpy(keys[k], fin, kl < hl ? kl : hl);
  }
  uint8_t vin[64], vhash[128], secret[128], chk[64];
  if (
    !ds_aes_cbc(keys[0], kl, ke_salt, evhi, evhi_l, vin, 0)
    || !ds_aes_cbc(keys[1], kl, ke_salt, evhv, evhv_l, vhash, 0)
  )
    return NULL;
  ds_digest(md, chk, vin, ke_sl, NULL, 0, NULL, 0, NULL, 0);
  if (
    evhv_l < hl
    || memcmp(chk, vhash, hl) != 0
  )
    return NULL;  // не стандартний пароль
  if (!ds_aes_cbc(keys[2], kl, ke_salt, ekv, ekv_l, secret, 0))
    return NULL;

  // EncryptedPackage: u64 StreamSize (справжній розмір пакета), далі шифротекст сегментами по 4096 байт.
  // Розмір обмежується наявними даними й 512 MB.
  if (pn < 8)
    return NULL;
  uint64_t size = le64(pkg);
  if (
    size > pn - 8
    || size > 512u * 1024 * 1024
  )
    size = pn - 8;
  uint8_t* out = (uint8_t*) malloc((size_t) size + 16);
  if (out == NULL)
    return NULL;
  size_t done = 0;
  for (uint32_t seg = 0; done < size; seg++)
  {
    // останній сегмент може бути коротшим: береться ціла кількість блоків AES по 16 байт
    size_t off = 8 + (size_t) seg * 4096;
    size_t cl = pn - off < 4096 ? (pn - off) / 16 * 16 : 4096;
    if (
      off >= pn
      || cl == 0
    )
      break;
    // IV сегмента = перші 16 байт hash(keyData salt + u32 LE номер сегмента)
    uint8_t s4[4] = {(uint8_t) seg, (uint8_t) (seg >> 8), (uint8_t) (seg >> 16), (uint8_t) (seg >> 24)}, iv[64];
    ds_digest(kmd, iv, kd_salt, kd_sl, s4, 4, NULL, 0, NULL, 0);
    uint8_t blk[4096];
    if (!ds_aes_cbc(secret, kbits / 8, iv, pkg + off, cl, blk, 0))
      break;
    size_t take = size - done < cl ? (size_t) (size - done) : cl;
    memcpy(out + done, blk, take);
    done += take;
  }
  *out_n = done;
  return out;
}

// Standard Encryption ([MS-OFFCRYPTO] 2.3.4.5-2.3.4.9; EncryptionInfo версії 3.2 / 4.2): SHA-1, 50000 раундів,
// AES-ECB. Повертає розшифрований пакет (malloc, *out_n байт) або NULL (не той пароль / пошкоджені дані).
// EncryptionInfo: версія (4) + Flags (4) + u32 HeaderSize (у +8) + EncryptionHeader (з +12, KeySize у +16) +
// EncryptionVerifier (одразу після заголовка).
static uint8_t* standard_decrypt(const uint8_t* info, size_t in, const uint8_t* pkg, size_t pn, size_t* out_n)
{
  if (in < 12)
    return NULL;
  uint32_t hs = le32(info + 8);  // EncryptionHeaderSize
  size_t hp = 12;                // початок EncryptionHeader
  // заголовок (щонайменше 32 байти) + verifier: SaltSize 4, Salt 16, EncryptedVerifier 16,
  // VerifierHashSize 4, EncryptedVerifierHash 32
  if (
    hs < 32
    || hp + hs + 4 + 16 + 16 + 4 + 32 > in
  )
    return NULL;
  uint32_t ksize = le32(info + hp + 16);  // KeySize у бітах
  size_t kl = ksize / 8;
  if (
    kl != 16
    && kl != 24
    && kl != 32
  )
    return NULL;
  const uint8_t* v = info + hp + hs;  // розмір солі, сіль 16, зашифрований verifier 16, розмір хешу, зашифрований хеш 32
  const uint8_t* salt = v + 4;
  // H0 = SHA1(salt + пароль), далі 50000 раундів H = SHA1(u32 LE i + H)
  uint8_t pw16[sizeof(ooxml_pw) * 2], h[20], it[4];
  pw_utf16le(pw16);
  ds_digest(EVP_sha1(), h, salt, 16, pw16, (sizeof(ooxml_pw) - 1) * 2, NULL, 0, NULL, 0);
  for (uint32_t i = 0; i < 50000; i++)
  {
    it[0] = (uint8_t) i, it[1] = (uint8_t) (i >> 8), it[2] = (uint8_t) (i >> 16), it[3] = (uint8_t) (i >> 24);
    ds_digest(EVP_sha1(), h, it, 4, h, 20, NULL, 0, NULL, 0);
  }
  // Виведення ключа ([MS-OFFCRYPTO] 2.3.4.7): fin = SHA1(H + блок 0), X1 = SHA1(fin XOR 0x36...),
  // X2 = SHA1(fin XOR 0x5C...); ключ — перші kl байт X1 || X2
  static const uint8_t zero4[4] = {0, 0, 0, 0};
  uint8_t fin[20], b1[64], b2[64], x[40];
  ds_digest(EVP_sha1(), fin, h, 20, zero4, 4, NULL, 0, NULL, 0);
  memset(b1, 0x36, 64);
  memset(b2, 0x5c, 64);
  for (int i = 0; i < 20; i++)
    b1[i] ^= fin[i], b2[i] ^= fin[i];
  ds_digest(EVP_sha1(), x, b1, 64, NULL, 0, NULL, 0, NULL, 0);
  ds_digest(EVP_sha1(), x + 20, b2, 64, NULL, 0, NULL, 0, NULL, 0);
  // Перевірка пароля: SHA1(розшифрований verifier) == перші 20 байт розшифрованого хешу verifier
  uint8_t ver[16], vh[32], chk[20];
  if (
    !ds_aes_ecb_dec(x, kl, v + 20, 16, ver)
    || !ds_aes_ecb_dec(x, kl, v + 40, 32, vh)
  )
    return NULL;
  ds_digest(EVP_sha1(), chk, ver, 16, NULL, 0, NULL, 0, NULL, 0);
  if (
    memcmp(chk, vh, 20) != 0
    || pn < 8
  )
    return NULL;
  // EncryptedPackage: u64 розмір + весь шифротекст одним AES-ECB (ціла кількість блоків по 16 байт)
  uint64_t size = le64(pkg);
  size_t cl = (pn - 8) / 16 * 16;
  uint8_t* out = (uint8_t*) malloc(cl ? cl : 1);
  if (
    out == NULL
    || !ds_aes_ecb_dec(x, kl, pkg + 8, cl, out)
  )
  {
    free(out);
    return NULL;
  }
  *out_n = size <= cl ? (size_t) size : cl;
  return out;
}
#endif

// EncryptionInfo + EncryptedPackage, відкриті стандартним паролем: розшифрований пакет (malloc, *out_n байт)
// або NULL (інша схема, інший пароль, збірка без OpenSSL). Версія EncryptionInfo: 4.4 — Agile, 3.2 / 4.2 — Standard.
static uint8_t* ooxml_decrypt(const uint8_t* data, size_t size, size_t* out_n)
{
#if DOCSCAN_CRYPTO
  size_t in = 0, pn = 0;
  uint8_t* info = docscan_cfb_get_stream(data, size, "EncryptionInfo", 1u << 20, &in);
  uint8_t* pkg = info ? docscan_cfb_get_stream(data, size, "EncryptedPackage", 64u * 1024 * 1024, &pn) : NULL;
  uint8_t* out = NULL;
  if (
    info != NULL
    && pkg != NULL
    && in >= 8
  )
  {
    uint16_t major = (uint16_t) (info[0] | info[1] << 8), minor = (uint16_t) (info[2] | info[3] << 8);
    if (
      major == 4
      && minor == 4
    )
      out = agile_decrypt(info, in, pkg, pn, out_n);
    else if (
      (
        major == 3
        || major == 4
      )
      && minor == 2
    )
      out = standard_decrypt(info, in, pkg, pn, out_n);
  }
  free(info);
  free(pkg);
  return out;
#else
  (void) data, (void) size, (void) out_n;
  return NULL;
#endif
}

void docscan_inspect_ole(const uint8_t* data, size_t size, docscan_result_t* r)
{
  r->encrypted = ole_encrypted(data, size);

  // зашифрований пакет OOXML, відкритий стандартним паролем, перевіряється як файл Office, яким він і є
  // (лише на верхньому рівні, не всередині архівів)
  if (
    r->encrypted
    && r->archive_depth == 0
  )
  {
    size_t pn = 0;
    uint8_t* pkg = ooxml_decrypt(data, size, &pn);
    if (pkg != NULL)
    {
      r->decrypted = 1;
      if (docscan_detect_magic(pkg, pn) == DOCSCAN_TYPE_OOXML)
        docscan_inspect_ooxml(pkg, pn, r);
      free(pkg);
    }
  }

  // Дешевий маркер (ASCII). Сканування VBA нижче однаково головне.
  if (docscan_contains(data, size, "_VBA_PROJECT"))
    r->macro_present = 1;

  // Увесь файл — CFB: розпакувати VBA й перевірити на підозрілі конструкції.
  docscan_scan_vba_container(data, size, r);

  // Об'єкти Package / Equation / ActiveX і аркуші макросів XLM у самому файлі.
  docscan_scan_ole_objects(data, size, "ole", r);
}


// ---- Розділ OneNote (.one) ----
// Вбудовані файли — структури FileDataStoreObject: guidHeader {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC},
// cbLength u64, unused u32, reserved u64, далі дані файлу (так їх знаходять onedump / pyOneNote). Кожен іде на
// другий прохід як частина "one:file[N]!<kind>"; вид (kind) визначається за вмістом. Імена вкладених
// файлів — рядки UTF-16 розділу: збираються ті, що схожі на ім'я файлу.

#define ONE_MAX_FILES 64

// Вид вбудованого файлу за вмістом (перші байти; текстові ознаки — у перших 4 KB).
// *exec = 1 для того, що може виконатися при подвійному кліку (program, shortcut, html, script), інакше 0.
static const char* one_kind(const uint8_t* d, size_t n, int* exec)
{
  size_t h = n < 4096 ? n : 4096;
  *exec = 1;
  if (
    n >= 2
    && d[0] == 'M'
    && d[1] == 'Z'
  )  // PE (exe / dll)
    return "program";
  if (
    n >= 4
    && d[0] == 0x4C
    && d[1] == 0
    && d[2] == 0
    && d[3] == 0
  )  // LNK: HeaderSize 0x4C
    return "shortcut";
  if (
    docscan_contains_ci(d, h, "<script")
    || docscan_contains_ci(d, h, "<hta:")
  )
    return "html";
  static const char* script[] = {"@echo", "powershell", "wscript", "createobject", "cmd /c", "cmd.exe",
                                 "start-process", "invoke-", "mshta", NULL};
  for (int i = 0; script[i] != NULL; i++)
    if (docscan_contains_ci(d, h, script[i]))
      return "script";
  *exec = 0;
  if (
    n >= 2
    && d[0] == 'P'
    && d[1] == 'K'
  )
    return "zip";
  if (
    n >= 4
    && memcmp(d, "%PDF", 4) == 0
  )
    return "pdf";
  if (
    n >= 4
    && d[0] == 0xD0
    && d[1] == 0xCF
    && d[2] == 0x11
    && d[3] == 0xE0
  )  // CFB: старий Office
    return "office";
  // PNG (89 'P'), JPEG (FF D8), GIF
  if (
    n >= 4
    && (
      (
        d[0] == 0x89
        && d[1] == 'P'
      )
      || (
        d[0] == 0xFF
        && d[1] == 0xD8
      )
      || memcmp(d, "GIF8", 4) == 0
    )
  )
    return "image";
  return "data";
}

// Рядки UTF-16LE на зразок "name.ext" (розширення — 2-4 латинські літери / цифри) -> r->onenote_names
// (лише базове ім'я, через "; ", без повторів, обрізається за розміром поля).
// Рядок — послідовність друкованих ASCII-символів з нульовим старшим байтом, до 129 символів.
static void one_names(const uint8_t* d, size_t n, docscan_result_t* r)
{
  char s[130];
  size_t k = 0;
  for (size_t i = 0; i + 1 < n; i += 2)
  {
    uint8_t c = d[i];
    int ok = d[i + 1] == 0 && c >= 0x20 && c < 0x7F && c != '"' && c != '<' && c != '>' && c != '|';
    if (
      ok
      && k + 1 < sizeof(s)
    )
    {
      s[k++] = (char) c;
      continue;
    }
    // кінець рядка (або переповнення s): перевірити зібране
    s[k] = '\0';
    char* dot = k >= 4 ? strrchr(s, '.') : NULL;
    size_t el = dot ? strlen(dot + 1) : 0;
    int ext_ok = el >= 2 && el <= 4 && dot > s;
    for (size_t e = 1; ext_ok && e <= el; e++)
    {
      char x = dot[e];
      ext_ok = (x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') || (x >= '0' && x <= '9');
    }
    if (
      ext_ok
      && strchr(s, ' ') == NULL
      && strstr(r->onenote_names, s) == NULL
    )
    {
      // лише базове ім'я (перед ним може бути шлях)
      const char* b = s;
      for (const char* p = s; *p; p++)
        if (
          *p == '\\'
          || *p == '/'
        )
          b = p + 1;
      size_t l = strlen(r->onenote_names);
      if (l + strlen(b) + 3 < sizeof(r->onenote_names))
        snprintf(r->onenote_names + l, sizeof(r->onenote_names) - l, "%s%s", l ? "; " : "", b);
    }
    k = 0;
  }
}

void docscan_inspect_onenote(const uint8_t* data, size_t size, docscan_result_t* r)
{
  // guidHeader FileDataStoreObject {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC} у байтовому поданні GUID
  static const uint8_t hdr[16] = {0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45,
                                  0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC};
  size_t i = 0;
  // заголовок структури: guid 16 + cbLength 8 + unused 4 + reserved 8 = 36 байт, далі дані
  while (
    i + 36 <= size
    && r->onenote_files < ONE_MAX_FILES
  )
  {
    const uint8_t* g = docscan_memmem(data + i, size - i, hdr, 16);
    if (g == NULL)
      break;
    size_t p = (size_t) (g - data);
    if (p + 36 > size)
      break;
    uint64_t len = le64(data + p + 16);  // cbLength
    size_t start = p + 36;
    size_t n = len > size - start ? size - start : (size_t) len;  // не далі кінця файлу
    if (n > 0)
    {
      int exec;
      const char* kind = one_kind(data + start, n, &exec);
      char pn[64];
      snprintf(pn, sizeof(pn), "one:file[%d]!%s", r->onenote_files, kind);
      docscan_add_part(r, pn, data + start, n);
      r->onenote_files++;
      r->onenote_executable += exec;
    }
    // далі — після даних файлу (або хоча б після guid, якщо даних немає)
    i = start + n > p + 16 ? start + n : p + 16;
  }
  one_names(data, size, r);
}
