/* DocScan: encrypted storage (AES-256-GCM, a key built into DocScan).

   What it is for: the rules package (the .yar files), the compiled rules (rules.yarc), the quarantine
   (*.docscan-bak) and the stored macro code / objects reports hold signatures and malicious content in clear
   text, and an antivirus on the PC flags them. Stored encrypted, only DocScan reads them (in memory). It is NOT
   secrecy (the vendor rules are public, the key is in the binaries) and NOT integrity of the rules package
   (that is the ed25519 signature of the package).

   Format of an encrypted file: "DSENC\x01\r\n" (8 bytes) | nonce (12) | ciphertext | GCM tag (16); the magic is
   the additional authenticated data. The same format and key: services/pkg/dsenc (Go). */

#ifndef YR_DOCSCAN_ENC_H
#define YR_DOCSCAN_ENC_H

#include <stddef.h>
#include <stdint.h>

#include <yara/utils.h>

#define DOCSCAN_ENC_MAGIC     "DSENC\x01\r\n"
#define DOCSCAN_ENC_MAGIC_LEN 8
#define DOCSCAN_ENC_OVERHEAD  (8 + 12 + 16)

// 1 - the buffer starts with the magic of an encrypted file
YR_API int docscan_enc_is(const void* data, size_t len);

// Encrypt: *out (malloc, free with docscan_enc_free) = magic | nonce | ciphertext | tag. 0 - ok.
YR_API int docscan_enc_seal(const void* in, size_t len, uint8_t** out, size_t* out_len);

// Decrypt an encrypted buffer: *out (malloc, one extra NUL byte after *out_len, free with docscan_enc_free).
// 0 - ok; -1 - not encrypted, damaged, another key, or no crypto in this build.
YR_API int docscan_enc_open(const void* in, size_t len, uint8_t** out, size_t* out_len);

YR_API void docscan_enc_free(void* p);

// The store mode of this process (yara --docscan-encrypt-store): what DocScan writes for itself (backups,
// quarantine, extracted macro code, objects reports) is written encrypted.
YR_API void docscan_enc_set_store(int on);
YR_API int docscan_enc_store(void);

// For a writer: with the store mode on - the sealed copy of data (*tofree to free with docscan_enc_free);
// off (or sealing failed: -1) - data itself, *tofree = NULL.
YR_API int docscan_enc_store_buf(
    const void* data,
    size_t len,
    const void** out,
    size_t* out_len,
    void** tofree);

#endif
