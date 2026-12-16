/* DocScan: розпакування MS-OVBA ([MS-OVBA] 2.4.1 — стиснення, яким зберігається вихідний текст VBA в потоках
   CFB). Відтворює Expand-MsOvba зі старої реалізації на PowerShell (doc-scan.ps1).
   Викликає vba.c: спершу короткий попередній перегляд кандидата, потім повне розпакування. */

#ifndef DOCSCAN_MSOVBA_H
#define DOCSCAN_MSOVBA_H

#include <stddef.h>
#include <stdint.h>

// Розпакувати MS-OVBA CompressedContainer, що починається з buf[start] (там має бути байт сигнатури 0x01).
// len — довжина всього buf; max_out — бажаний ліміт виходу: щойно результат його перевищить, розпакування
// зупиняється й повертає вже отримане (тож розмір може трохи перевищити max_out).
// Повертає щойно виділений буфер (і *out_size) або NULL (не контейнер, порожній результат, помилка, брак
// пам'яті). Звільняє викликач через free().
uint8_t* docscan_msovba_decompress(
    const uint8_t* buf,
    size_t len,
    size_t start,
    size_t max_out,
    size_t* out_size);

#endif
