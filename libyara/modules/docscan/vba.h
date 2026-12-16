/* DocScan: пошук і перевірка вихідного тексту макросів VBA всередині контейнера CFB
   (vbaProject.bin або старий .doc/.xls, який сам є CFB).
   Відтворює Expand-VbaSource + Inspect-VbaSource зі старої реалізації на PowerShell (doc-scan.ps1).
   Викликають inspect_ole.c (сам файл) та inspect_ooxml.c (vbaProject.bin з OOXML); docscan.c рахує процедури. */

#ifndef DOCSCAN_VBA_H
#define DOCSCAN_VBA_H

#include <stddef.h>
#include <stdint.h>

#include "inspect.h"

// Обходить потоки CFB, розпаковує вихідний текст модулів VBA (MS-OVBA) і виставляє в *r
// macro_present / macro_suspicious (+ vba_evidence), vba_pcode_nosrc, а також накопичує текст у vba_code.
// Окремо виставляє vba_autoexec_names, якщо сирий контейнер містить ім'я процедури автозапуску.
void docscan_scan_vba_container(const uint8_t* cfb, size_t size, docscan_result_t* r);

// Кількість визначень процедур (Sub / Function / Property, з необов'язковими
// Public/Private/Friend/Static) на початку рядків тексту. "End Sub", "Exit Sub",
// коментарі та "Declare Function ... Lib" не рахуються: модуль лише з рядками Attribute,
// оголошеннями чи коментарями не має коду, який можна виконати. code == NULL -> 0.
int docscan_vba_count_procedures(const char* code, size_t len);

#endif
