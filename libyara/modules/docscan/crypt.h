/* DocScan: the few crypto primitives the decryption of documents needs (header-only).
   - RC4: here (OpenSSL 3+ keeps it in the legacy provider, off by default);
   - MD5 / SHA-1 / SHA-2 and AES-CBC: OpenSSL EVP, the calls that exist in OpenSSL 1.1.1 (the Windows build)
     and in 3.x / 4.x (macOS, Linux).
   Without OpenSSL (the fuzz build: --without-crypto) DOCSCAN_CRYPTO is 0 and nothing is decrypted: the
   documents are reported as encrypted, as before. */

#ifndef DOCSCAN_CRYPT_H
#define DOCSCAN_CRYPT_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if defined(HAVE_LIBCRYPTO)
#include <openssl/evp.h>
#define DOCSCAN_CRYPTO 1
#else
#define DOCSCAN_CRYPTO 0
#endif

// RC4 in place
static inline void ds_rc4(const uint8_t* key, size_t klen, uint8_t* d, size_t n)
{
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

// digest of up to 4 pieces (NULL pieces skipped); md: EVP_md5(), EVP_sha1(), EVP_sha256() ...; 1 = ok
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

// AES-CBC (key 16 / 24 / 32 bytes) without padding, n a multiple of 16; enc 1 = encrypt; 1 = ok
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

// AES-ECB decrypt (key 16 / 24 / 32 bytes), n a multiple of 16; 1 = ok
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

#endif
#endif
