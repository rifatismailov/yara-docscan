/* DocScan: зашифроване сховище (AES-256-GCM, ключ вбудований у DocScan).

   Навіщо: пакет правил (файли .yar), скомпільовані правила (rules.yarc), карантин
   (*.docscan-bak), збережений код макросів і звіти про об'єкти містять сигнатури й шкідливий вміст
   відкритим текстом, і антивірус на ПК їх позначає. У зашифрованому вигляді їх читає лише DocScan
   (у пам'яті). Це НЕ секретність (правила вендорів публічні, ключ — у бінарниках) і НЕ цілісність
   пакета правил (за неї відповідає підпис ed25519 пакета).

   Формат зашифрованого файлу: "DSENC\x01\r\n" (8 байтів) | nonce (12) | шифротекст | тег GCM (16);
   magic — це додаткові автентифіковані дані (AAD). Той самий формат і ключ: services/pkg/dsenc (Go).

   Реалізація: libyara/modules/docscan/dsenc.c. Без OpenSSL (збірка без HAVE_LIBCRYPTO)
   seal / open завжди повертають -1. */

#ifndef YR_DOCSCAN_ENC_H
#define YR_DOCSCAN_ENC_H

#include <stddef.h>
#include <stdint.h>

#include <yara/utils.h>

#define DOCSCAN_ENC_MAGIC     "DSENC\x01\r\n"  // підпис формату на початку файлу
#define DOCSCAN_ENC_MAGIC_LEN 8                 // довжина magic без завершального NUL
#define DOCSCAN_ENC_OVERHEAD  (8 + 12 + 16)     // magic + nonce + тег: на скільки зашифрований файл більший

// 1 — буфер починається з magic зашифрованого файлу (решта не перевіряється)
YR_API int docscan_enc_is(const void* data, size_t len);

// Шифрування: *out (malloc, звільнити docscan_enc_free) = magic | nonce | шифротекст | тег,
// *out_len = len + DOCSCAN_ENC_OVERHEAD. 0 — успіх; -1 — помилка (*out = NULL).
YR_API int docscan_enc_seal(const void* in, size_t len, uint8_t** out, size_t* out_len);

// Розшифрування буфера: *out (malloc, один додатковий байт NUL після *out_len, звільнити docscan_enc_free).
// 0 — успіх; -1 — не зашифрований, пошкоджений, інший ключ або в цій збірці немає криптографії.
YR_API int docscan_enc_open(const void* in, size_t len, uint8_t** out, size_t* out_len);

// Звільняє буфер, виданий функціями цього файлу.
YR_API void docscan_enc_free(void* p);

// Режим сховища цього процесу (yara --docscan-encrypt-store): те, що DocScan пише для себе (резервні копії,
// карантин, видобутий код макросів, звіти про об'єкти), пишеться зашифрованим.
// set_store — увімкнути (on != 0) / вимкнути; store — поточне значення.
YR_API void docscan_enc_set_store(int on);
YR_API int docscan_enc_store(void);

// Для коду, що пише файл: при ввімкненому режимі сховища — зашифрована копія data (*tofree звільнити
// docscan_enc_free); при вимкненому (або якщо шифрування не вдалося: -1) — сама data, *tofree = NULL.
YR_API int docscan_enc_store_buf(
    const void* data,
    size_t len,
    const void** out,
    size_t* out_len,
    void** tofree);

#endif  // YR_DOCSCAN_ENC_H
