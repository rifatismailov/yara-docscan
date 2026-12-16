/* DocScan: переносний пошук байтів (чистий C, без залежності від YARA).
   У MSVC немає memmem(), тож тут власна реалізація — модуль лишається переносним.

   Хто викликає: майже всі інспектори модуля (OOXML, rels, RTF, OLE, PDF ...).
   Усі функції працюють з буфером (вказівник + довжина), а не з рядком: дані документа
   можуть містити NUL і не мають NUL у кінці. Регістр ігнорується лише для ASCII. */

#ifndef DOCSCAN_SEARCH_H
#define DOCSCAN_SEARCH_H

#include <stddef.h>
#include <stdint.h>

// Пошук із урахуванням регістру. Повертає вказівник на перший збіг або NULL.
// Порожній needle (needle_len == 0) "знаходиться" на початку: повертається hay.
const uint8_t* docscan_memmem(
    const uint8_t* hay,
    size_t hay_len,
    const void* needle,
    size_t needle_len);

// З урахуванням регістру: 1, якщо рядок token (з NUL у кінці) трапляється в [hay, hay+hay_len).
int docscan_contains(const uint8_t* hay, size_t hay_len, const char* token);

// Без урахування регістру (лише ASCII): 1, якщо рядок token (з NUL у кінці) трапляється.
// Порожній token — завжди 1.
int docscan_contains_ci(const uint8_t* hay, size_t hay_len, const char* token);

// RTF: 1, якщо в позиції i стоїть керівне слово \<word> (ASCII, будь-який регістр) — справжнє:
// перед зворотною скісною рискою ПАРНА кількість таких самих рисок ("\\" — це екранована риска,
// тож текст на кшталт "\\objupdate" у документі про RTF — не керівне слово), і слово не є
// початком довшого керівного слова (наступний байт — не літера).
int docscan_rtf_control_word_at(const uint8_t* b, size_t n, size_t i, const char* word);

// RTF: 1, якщо справжнє керівне слово \<word> трапляється будь-де (див. docscan_rtf_control_word_at).
int docscan_rtf_has_control_word(const uint8_t* b, size_t n, const char* word);

#endif
