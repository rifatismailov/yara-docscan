/* DocScan encrypted storage - see yara/docscan_enc.h. */

#include <stdlib.h>
#include <string.h>

#include <yara/docscan_enc.h>

#if defined(HAVE_LIBCRYPTO)
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif

// The same 32 bytes: services/pkg/dsenc/dsenc.go
static const uint8_t docscan_enc_key[32] = {
    0xf1, 0x9a, 0x3a, 0x5f, 0x1e, 0xf9, 0xa3, 0xb6, 0x67, 0x37, 0x1d, 0xfb, 0x24, 0x28, 0x98, 0xe8,
    0x38, 0x53, 0x0a, 0x79, 0x30, 0x94, 0xd4, 0x36, 0x84, 0x98, 0xa9, 0x53, 0xab, 0x2d, 0x99, 0xdd};

static int docscan_enc_store_on = 0;

YR_API int docscan_enc_is(const void* data, size_t len)
{
  return data != NULL && len >= DOCSCAN_ENC_MAGIC_LEN &&
         memcmp(data, DOCSCAN_ENC_MAGIC, DOCSCAN_ENC_MAGIC_LEN) == 0;
}

YR_API void docscan_enc_free(void* p)
{
  free(p);
}

YR_API void docscan_enc_set_store(int on)
{
  docscan_enc_store_on = on;
}

YR_API int docscan_enc_store(void)
{
  return docscan_enc_store_on;
}

#if defined(HAVE_LIBCRYPTO)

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
  uint8_t* nonce = b + 8;
  uint8_t* ct = b + 20;
  uint8_t* tag = ct + len;
  int ok = RAND_bytes(nonce, 12) == 1;
  EVP_CIPHER_CTX* c = ok ? EVP_CIPHER_CTX_new() : NULL;
  int n = 0, fin = 0;
  ok = c != NULL && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
       EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
       EVP_EncryptInit_ex(c, NULL, NULL, docscan_enc_key, nonce) == 1 &&
       EVP_EncryptUpdate(c, NULL, &n, b, DOCSCAN_ENC_MAGIC_LEN) == 1 &&  // AAD
       (len == 0 || EVP_EncryptUpdate(c, ct, &n, (const uint8_t*) in, (int) len) == 1) &&
       EVP_EncryptFinal_ex(c, ct + (len ? n : 0), &fin) == 1 &&
       EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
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

YR_API int docscan_enc_open(const void* in, size_t len, uint8_t** out, size_t* out_len)
{
  *out = NULL;
  *out_len = 0;
  if (!docscan_enc_is(in, len) || len < DOCSCAN_ENC_OVERHEAD || len > 0x7fffffff)
    return -1;
  const uint8_t* b = (const uint8_t*) in;
  const uint8_t* nonce = b + 8;
  const uint8_t* ct = b + 20;
  size_t ctl = len - DOCSCAN_ENC_OVERHEAD;
  uint8_t tag[16];
  memcpy(tag, ct + ctl, 16);
  uint8_t* p = (uint8_t*) malloc(ctl + 1);
  if (p == NULL)
    return -1;
  EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
  int n = 0, fin = 0;
  int ok = c != NULL && EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
           EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
           EVP_DecryptInit_ex(c, NULL, NULL, docscan_enc_key, nonce) == 1 &&
           EVP_DecryptUpdate(c, NULL, &n, b, DOCSCAN_ENC_MAGIC_LEN) == 1 &&
           (ctl == 0 || EVP_DecryptUpdate(c, p, &n, ct, (int) ctl) == 1) &&
           EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1 &&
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

#else  // no OpenSSL in this build (fuzzing): nothing is encrypted, encrypted input is refused

YR_API int docscan_enc_seal(const void* in, size_t len, uint8_t** out, size_t* out_len)
{
  (void) in;
  (void) len;
  *out = NULL;
  *out_len = 0;
  return -1;
}

YR_API int docscan_enc_open(const void* in, size_t len, uint8_t** out, size_t* out_len)
{
  (void) in;
  (void) len;
  *out = NULL;
  *out_len = 0;
  return -1;
}

#endif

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
