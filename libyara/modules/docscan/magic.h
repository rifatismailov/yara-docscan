/* DocScan: визначення типу файлу за магічними байтами (чистий C, без залежності від YARA).
   Повторює Get-Magic зі старої реалізації на PowerShell (doc-scan.ps1).

   Хто викликає: docscan.c (вибір інспектора для файлу), інспектори архівів і OLE (вміст усередині),
   text.c. Тип визначається лише за вмістом, ім'я/розширення файлу не враховується. */

#ifndef DOCSCAN_MAGIC_H
#define DOCSCAN_MAGIC_H

#include <stddef.h>
#include <stdint.h>

// Тип — це один ФОРМАТ файлу (за внутрішньою структурою), а не одне розширення.
// Один формат охоплює багато розширень — групуємо за магією, а не за іменем,
// бо нападник може перейменувати озброєний .docx на "invoice.pdf".
typedef enum
{
  DOCSCAN_TYPE_UNKNOWN = 0,

  // "PK" (ZIP-контейнер) — увесь сучасний Office:
  //   .docx .docm .dotx .dotm   (Word)
  //   .xlsx .xlsm .xlsb .xltx .xltm .xlam  (Excel)
  //   .pptx .pptm .potx .potm .ppsx .ppsm .ppam  (PowerPoint)
  //   .odt .ods .odp  (OpenDocument — теж ZIP)
  // а також будь-який звичайний ZIP: чи це документ, вирішує inspect_ooxml.c.
  DOCSCAN_TYPE_OOXML,

  // D0 CF 11 E0 (OLE Compound File) — старий Office 97-2003:
  //   .doc .dot  (Word)   .xls .xlt .xla  (Excel)   .ppt .pot .pps  (PowerPoint)
  //   сам потік vbaProject.bin — теж файл OLE/CFB.
  DOCSCAN_TYPE_OLE,

  // "{\rt" — Rich Text Format:  .rtf
  DOCSCAN_TYPE_RTF,

  // 4C 00 00 00 (розмір ShellLinkHeader = 0x4C) — ярлик Windows:  .lnk
  DOCSCAN_TYPE_LNK,

  // "%PDF" — Portable Document Format:  .pdf
  DOCSCAN_TYPE_PDF,

  // GUID {7B5C52E4-D88C-4DA7-AEB1-5378D02996D3} — розділ OneNote:  .one
  DOCSCAN_TYPE_ONENOTE,

  // "CD001" за зміщенням 0x8001 (дескриптор тому в секторі 16) — образ диска ISO 9660:  .iso (часто .img)
  DOCSCAN_TYPE_ISO,

  // "Rar!" 1A 07 00 (RAR 1.5-4.x) / "Rar!" 1A 07 01 00 (RAR 5):  .rar
  DOCSCAN_TYPE_RAR,

  // "7z" BC AF 27 1C — 7-Zip:  .7z
  DOCSCAN_TYPE_7Z,
} docscan_type_t;

// Повертає визначений тип або DOCSCAN_TYPE_UNKNOWN. Безпечна для коротких буферів і NULL.
docscan_type_t docscan_detect_magic(const uint8_t* data, size_t size);

#endif
