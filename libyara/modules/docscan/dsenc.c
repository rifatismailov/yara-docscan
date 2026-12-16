/* Зашифроване сховище DocScan (AES-256-GCM, ключ вбудований у DocScan) — опис у yara/docscan_enc.h.

   Навіщо: пакет правил (.yar), скомпільовані правила (rules.yarc), карантин (*.docscan-bak),
   збережений код макросів і звіти про об'єкти містять сигнатури й шкідливий вміст відкритим
   текстом, і антивірус на ПК їх позначає. У зашифрованому вигляді їх читає лише DocScan (у пам'яті).
   Це НЕ секретність (правила вендорів публічні, ключ — у бінарниках) і НЕ цілісність пакета
   правил (за неї відповідає окремий підпис ed25519 пакета).

   Формат файлу (усі довжини в байтах):
     "DSENC\x01\r\n" (8) | nonce (12) | шифротекст (стільки ж, скільки відкритий текст) | тег GCM (16)
   Magic — це ще й додаткові автентифіковані дані (AAD): підміна заголовка ламає тег.
   Той самий формат і ключ — у services/pkg/dsenc (Go): обидві реалізації мають збігатися байт у байт.

   Хто викликає: cli/yara.c, cli/yarac.c, cli/common.c, cli/docscan_sandbox.c, disarm.c.

   Без OpenSSL (збірка для фазингу, без HAVE_LIBCRYPTO) шифрування немає: seal / open завжди
   повертають -1, тобто зашифровані файли відхиляються, а режим сховища писати не зможе. */

#include <stdlib.h>
#include <string.h>

#include <yara/docscan_enc.h>

#if defined(HAVE_LIBCRYPTO)
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

// Розмітка зашифрованого файлу (див. заголовок файлу). Лише назви для чисел 8 / 12 / 20 / 16,
// формат не змінюють.
#define DSENC_NONCE_OFF DOCSCAN_ENC_MAGIC_LEN             // 8: nonce одразу після magic
#define DSENC_NONCE_LEN 12                                // nonce GCM: 96 біт (рекомендований розмір)
#define DSENC_CT_OFF    (DSENC_NONCE_OFF + DSENC_NONCE_LEN)  // 20: початок шифротексту
#define DSENC_TAG_LEN   16                                // тег GCM: 128 біт, у самому кінці

// Перевірка під час компіляції (C99, без _Static_assert): magic + nonce + тег = DOCSCAN_ENC_OVERHEAD.
// Якщо хтось змінить одну з величин, розмір масиву стане -1 і збірка впаде.
typedef char dsenc_layout_check[(DSENC_CT_OFF + DSENC_TAG_LEN == DOCSCAN_ENC_OVERHEAD) ? 1 : -1];

// Ключ AES-256 (32 байти). Ті самі 32 байти — у services/pkg/dsenc/dsenc.go.
// Вбудований навмисно: шифрування лише ховає вміст від антивірусу, це не секрет.
static const uint8_t docscan_enc_key[32] = {
    0xf1, 0x9a, 0x3a, 0x5f, 0x1e, 0xf9, 0xa3, 0xb6, 0x67, 0x37, 0x1d, 0xfb, 0x24, 0x28, 0x98, 0xe8,
    0x38, 0x53, 0x0a, 0x79, 0x30, 0x94, 0xd4, 0x36, 0x84, 0x98, 0xa9, 0x53, 0xab, 0x2d, 0x99, 0xdd};

// Режим сховища цього процесу (yara --docscan-encrypt-store): 1 — DocScan пише свої файли
// зашифрованими. Звичайна (не атомарна) змінна: задавати до запуску потоків сканування.
static int docscan_enc_store_on = 0;

// 1 — буфер починається з magic зашифрованого файлу (перевіряє лише заголовок, не тег).
YR_API int docscan_enc_is(const void* data, size_t len)
{
  return data != NULL && len >= DOCSCAN_ENC_MAGIC_LEN &&
         memcmp(data, DOCSCAN_ENC_MAGIC, DOCSCAN_ENC_MAGIC_LEN) == 0;
}

// Звільняє буфер, виданий docscan_enc_seal / docscan_enc_open / docscan_enc_store_buf
// (окрема функція, щоб звільнення йшло тим самим CRT, що й виділення — важливо для DLL на Windows).
YR_API void docscan_enc_free(void* p)
{
  free(p);
}

// Вмикає (on != 0) або вимикає режим сховища для всього процесу.
YR_API void docscan_enc_set_store(int on)
{
  docscan_enc_store_on = on;
}

// Поточний режим сховища (значення, передане в docscan_enc_set_store).
YR_API int docscan_enc_store(void)
{
  return docscan_enc_store_on;
}

#if defined(HAVE_LIBCRYPTO)

// Шифрує in (len байтів): *out = magic | випадковий nonce | шифротекст | тег, *out_len = len + 36.
// 0 — успіх (звільнити docscan_enc_free); -1 — завеликий вхід, брак пам'яті або помилка OpenSSL
// (тоді *out = NULL, *out_len = 0). Межа 0x7fffffff: EVP_EncryptUpdate приймає довжину як int.
// Кожен виклик бере новий nonce з RAND_bytes: повтор nonce з тим самим ключем у GCM недопустимий.
YR_API int docscan_enc_seal(const void* in, size_t len, uint8_t** out, size_t* out_len)
{
  *out = NULL;
  *out_len = 0;
  if (len > (size_t) 0x7fffffff - DOCSCAN_ENC_OVERHEAD)
    return -1;
  uint8_t* b = (uint8_t*) malloc(len + DOCSCAN_ENC_OVERHEAD);
  if (b == NULL)
    return -1;
  memcpy(b, DOCSCAN_ENC_MAGIC, DOCSCAN_ENC_MAGIC_LEN);
  uint8_t* nonce = b + DSENC_NONCE_OFF;
  uint8_t* ct = b + DSENC_CT_OFF;
  uint8_t* tag = ct + len;
  int ok = RAND_bytes(nonce, DSENC_NONCE_LEN) == 1;
  EVP_CIPHER_CTX* c = ok ? EVP_CIPHER_CTX_new() : NULL;
  int n = 0, fin = 0;
  // Ланцюжок && зупиняється на першій помилці. Порядок як вимагає EVP для GCM: шифр, довжина IV,
  // ключ + IV, AAD (вихід NULL), дані, Final (для GCM 0 байтів), тег.
  // Порожній вхід: EVP_EncryptUpdate для даних пропускаємо, і Final пише з ct, а не з ct + n
  // (n тоді лишився від кроку AAD). Так само в open.
  ok = c != NULL && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
       EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, DSENC_NONCE_LEN, NULL) == 1 &&
       EVP_EncryptInit_ex(c, NULL, NULL, docscan_enc_key, nonce) == 1 &&
       EVP_EncryptUpdate(c, NULL, &n, b, DOCSCAN_ENC_MAGIC_LEN) == 1 &&  // AAD: magic
       (len == 0 || EVP_EncryptUpdate(c, ct, &n, (const uint8_t*) in, (int) len) == 1) &&
       EVP_EncryptFinal_ex(c, ct + (len ? n : 0), &fin) == 1 &&
       EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, DSENC_TAG_LEN, tag) == 1;
  if (c != NULL)
    EVP_CIPHER_CTX_free(c);
  if (!ok)
  {
    free(b);
    return -1;
  }
  *out = b;
  *out_len = len + DOCSCAN_ENC_OVERHEAD;
  return 0;
}

// Розшифровує буфер формату DSENC: *out = відкритий текст (malloc, + один NUL після *out_len байтів,
// щоб текстові файли — правила — можна було одразу читати як рядок C). 0 — успіх; -1 — не DSENC,
// закороткий / задовгий буфер, брак пам'яті, інший ключ або пошкоджені дані (тег не зійшовся).
// Розшифрований текст віддається ЛИШЕ після перевірки тегу в EVP_DecryptFinal_ex; при помилці
// буфер звільняється, тож підроблені дані назовні не потрапляють.
YR_API int docscan_enc_open(const void* in, size_t len, uint8_t** out, size_t* out_len)
{
  *out = NULL;
  *out_len = 0;
  if (
    !docscan_enc_is(in, len)
    || len < DOCSCAN_ENC_OVERHEAD
    || len > 0x7fffffff
  )
    return -1;
  const uint8_t* b = (const uint8_t*) in;
  const uint8_t* nonce = b + DSENC_NONCE_OFF;
  const uint8_t* ct = b + DSENC_CT_OFF;
  size_t ctl = len - DOCSCAN_ENC_OVERHEAD;  // довжина шифротексту = довжина відкритого тексту
  uint8_t tag[DSENC_TAG_LEN];
  memcpy(tag, ct + ctl, DSENC_TAG_LEN);  // тег — останні 16 байтів
  uint8_t* p = (uint8_t*) malloc(ctl + 1);  // + 1 на завершальний NUL
  if (p == NULL)
    return -1;
  EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
  int n = 0, fin = 0;
  // Той самий порядок, що в seal; очікуваний тег задається ДО Final, а Final його перевіряє.
  int ok = c != NULL && EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
           EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, DSENC_NONCE_LEN, NULL) == 1 &&
           EVP_DecryptInit_ex(c, NULL, NULL, docscan_enc_key, nonce) == 1 &&
           EVP_DecryptUpdate(c, NULL, &n, b, DOCSCAN_ENC_MAGIC_LEN) == 1 &&  // AAD: magic
           (ctl == 0 || EVP_DecryptUpdate(c, p, &n, ct, (int) ctl) == 1) &&
           EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, DSENC_TAG_LEN, tag) == 1 &&
           EVP_DecryptFinal_ex(c, p + (ctl ? n : 0), &fin) == 1;
  if (c != NULL)
    EVP_CIPHER_CTX_free(c);
  if (!ok)
  {
    free(p);
    return -1;
  }
  p[ctl] = 0;
  *out = p;
  *out_len = ctl;
  return 0;
}

#else  // у цій збірці немає OpenSSL (фазинг): нічого не шифрується, зашифрований вхід відхиляється

// Заглушка без OpenSSL: шифрувати нічим, завжди -1.
YR_API int docscan_enc_seal(const void* in, size_t len, uint8_t** out, size_t* out_len)
{
  (void) in;
  (void) len;
  *out = NULL;
  *out_len = 0;
  return -1;
}

// Заглушка без OpenSSL: розшифрувати нічим, завжди -1.
YR_API int docscan_enc_open(const void* in, size_t len, uint8_t** out, size_t* out_len)
{
  (void) in;
  (void) len;
  *out = NULL;
  *out_len = 0;
  return -1;
}

#endif

// Для коду, що пише файл: що саме записати. Режим сховища вимкнено — *out = data, *tofree = NULL, 0.
// Увімкнено — *out = зашифрована копія (звільнити *tofree через docscan_enc_free), 0; якщо
// шифрування не вдалося — -1, а *out лишається data (вирішує той, хто викликав: писати чи ні).
YR_API int docscan_enc_store_buf(
    const void* data,
    size_t len,
    const void** out,
    size_t* out_len,
    void** tofree)
{
  *out = data;
  *out_len = len;
  *tofree = NULL;
  if (!docscan_enc_store_on)
    return 0;
  uint8_t* s;
  size_t sl;
  if (docscan_enc_seal(data, len, &s, &sl) != 0)
    return -1;
  *out = s;
  *out_len = sl;
  *tofree = s;
  return 0;
}
