/* DocScan: кілька криптографічних примітивів, потрібних для розшифрування документів (лише заголовок).
   - RC4: реалізовано тут (OpenSSL 3+ тримає його в провайдері legacy, який за замовчуванням вимкнено);
   - MD5 / SHA-1 / SHA-2 і AES-CBC / AES-ECB: OpenSSL EVP, лише ті виклики, що є і в OpenSSL 1.1.1
     (збірка для Windows), і в 3.x / 4.x (macOS, Linux).
   Хто використовує: inspect_ole.c, inspect_pdf.c, oleobj.c (паролі за замовчуванням: "VelvetSweatshop"
   для Excel, порожній пароль користувача для PDF).
   Без OpenSSL (збірка для фазингу: --without-crypto) DOCSCAN_CRYPTO дорівнює 0 і нічого не розшифровується:
   документи позначаються як зашифровані, як і раніше.
   Це не захист даних, а лише відкриття документів зі стандартним паролем, тож RC4 / MD5 тут — вимога
   форматів Office / PDF, а не вибір. */

#ifndef DOCSCAN_CRYPT_H
#define DOCSCAN_CRYPT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// DOCSCAN_CRYPTO: 1 — є OpenSSL і функції ds_digest / ds_aes_* нижче; 0 — лише ds_rc4.
#if defined(HAVE_LIBCRYPTO)
#include <openssl/evp.h>
#define DOCSCAN_CRYPTO 1
#else
#define DOCSCAN_CRYPTO 0
#endif

// RC4 на місці: шифрує / розшифровує (це та сама операція) n байтів d ключем key (klen байтів).
// Порожній ключ (klen == 0) — розклад ключа пропускається, щоб не ділити на нуль у i % klen.
static inline void ds_rc4(const uint8_t* key, size_t klen, uint8_t* d, size_t n)
{
  // KSA (розклад ключа): перестановка s[0..255], перемішана байтами ключа.
  uint8_t s[256];
  for (int i = 0; i < 256; i++)
    s[i] = (uint8_t) i;
  for (int i = 0, j = 0; i < 256 && klen > 0; i++)
  {
    j = (j + s[i] + key[i % klen]) & 255;
    uint8_t t = s[i];
    s[i] = s[j];
    s[j] = t;
  }
  // PRGA: для кожного байта даних — наступний байт ключового потоку, XOR з даними.
  // "& 255" — те саме, що "% 256" для беззнакових.
  for (size_t k = 0, i = 0, j = 0; k < n; k++)
  {
    i = (i + 1) & 255;
    j = (j + s[i]) & 255;
    uint8_t t = s[i];
    s[i] = s[j];
    s[j] = t;
    d[k] ^= s[(s[i] + s[j]) & 255];
  }
}

#if DOCSCAN_CRYPTO

// Хеш конкатенації до 4 шматків (a, b, c, d; шматок NULL пропускається) у out (розмір — за
// алгоритмом: 16 для MD5, 20 для SHA-1, 32 для SHA-256 ...). md: EVP_md5(), EVP_sha1(), EVP_sha256() ...
// Повертає 1 — успіх, 0 — помилка OpenSSL. EVP_MD_CTX_free(NULL) безпечний.
static inline int ds_digest(const EVP_MD* md, uint8_t* out, const void* a, size_t an, const void* b, size_t bn,
                            const void* c, size_t cn, const void* d, size_t dn)
{
  EVP_MD_CTX* x = EVP_MD_CTX_new();
  unsigned int ol = 0;
  int ok = x != NULL && EVP_DigestInit_ex(x, md, NULL) == 1 &&
           (a == NULL || EVP_DigestUpdate(x, a, an) == 1) && (b == NULL || EVP_DigestUpdate(x, b, bn) == 1) &&
           (c == NULL || EVP_DigestUpdate(x, c, cn) == 1) && (d == NULL || EVP_DigestUpdate(x, d, dn) == 1) &&
           EVP_DigestFinal_ex(x, out, &ol) == 1;
  EVP_MD_CTX_free(x);
  return ok;
}

// AES-CBC (ключ 16 / 24 / 32 байти) без доповнення (padding), n кратне 16 (розмір блока AES);
// enc 1 — шифрувати, 0 — розшифрувати. Повертає 1 — успіх (записано рівно n байтів), 0 — помилка.
// Розмір ключа, відмінний від 32 і 24, трактується як AES-128 (читаються 16 байтів key).
static inline int ds_aes_cbc(const uint8_t* key, size_t klen, const uint8_t* iv, const uint8_t* in, size_t n,
                             uint8_t* out, int enc)
{
  const EVP_CIPHER* c = klen == 32 ? EVP_aes_256_cbc() : klen == 24 ? EVP_aes_192_cbc() : EVP_aes_128_cbc();
  EVP_CIPHER_CTX* x = EVP_CIPHER_CTX_new();
  int l1 = 0, l2 = 0;
  int ok = x != NULL && n % 16 == 0 && EVP_CipherInit_ex(x, c, NULL, key, iv, enc) == 1 &&
           EVP_CIPHER_CTX_set_padding(x, 0) == 1 && EVP_CipherUpdate(x, out, &l1, in, (int) n) == 1 &&
           EVP_CipherFinal_ex(x, out + l1, &l2) == 1;
  EVP_CIPHER_CTX_free(x);
  return ok && (size_t) (l1 + l2) == n;
}

// Розшифрування AES-ECB (ключ 16 / 24 / 32 байти) без доповнення, n кратне 16. Повертає 1 — успіх
// (рівно n байтів), 0 — помилка. Як і в ds_aes_cbc, інший розмір ключа означає AES-128.
static inline int ds_aes_ecb_dec(const uint8_t* key, size_t klen, const uint8_t* in, size_t n, uint8_t* out)
{
  const EVP_CIPHER* c = klen == 32 ? EVP_aes_256_ecb() : klen == 24 ? EVP_aes_192_ecb() : EVP_aes_128_ecb();
  EVP_CIPHER_CTX* x = EVP_CIPHER_CTX_new();
  int l1 = 0, l2 = 0;
  int ok = x != NULL && n % 16 == 0 && EVP_DecryptInit_ex(x, c, NULL, key, NULL) == 1 &&
           EVP_CIPHER_CTX_set_padding(x, 0) == 1 && EVP_DecryptUpdate(x, out, &l1, in, (int) n) == 1 &&
           EVP_DecryptFinal_ex(x, out + l1, &l2) == 1;
  EVP_CIPHER_CTX_free(x);
  return ok && (size_t) (l1 + l2) == n;
}

#endif  // DOCSCAN_CRYPTO
#endif  // DOCSCAN_CRYPT_H
