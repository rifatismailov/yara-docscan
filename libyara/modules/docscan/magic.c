/* DocScan: визначення типу файлу за магічними байтами. Див. magic.h.

   Перевірки йдуть від найчастіших форматів до рідших; перший збіг перемагає. Кожна перевірка
   спершу переконується, що буфер достатньо довгий (size), тож читання за межі неможливе. */

#include "magic.h"

#include <string.h>

// Тип файлу за першими байтами (а для ISO — за байтами зі зміщення 0x8001). Див. magic.h.
docscan_type_t docscan_detect_magic(const uint8_t* data, size_t size)
{
  if (
    data == NULL
    || size < 4
  )
    return DOCSCAN_TYPE_UNKNOWN;

  // "PK" — ZIP-контейнер, тобто OOXML (docx/xlsx/pptx) або звичайний ZIP
  if (
    data[0] == 0x50
    && data[1] == 0x4B
  )
    return DOCSCAN_TYPE_OOXML;

  // D0 CF 11 E0 — OLE Compound File (старі .doc/.xls, а також vbaProject.bin)
  if (
    data[0] == 0xD0
    && data[1] == 0xCF
    && data[2] == 0x11
    && data[3] == 0xE0
  )
    return DOCSCAN_TYPE_OLE;

  // "{\rt" — RTF
  if (
    data[0] == 0x7B
    && data[1] == 0x5C
    && data[2] == 0x72
    && data[3] == 0x74
  )
    return DOCSCAN_TYPE_RTF;

  // 4C 00 00 00 — ShellLinkHeader ярлика LNK (HeaderSize = 0x4C)
  if (
    data[0] == 0x4C
    && data[1] == 0x00
    && data[2] == 0x00
    && data[3] == 0x00
  )
    return DOCSCAN_TYPE_LNK;

  // "%PDF"
  if (
    data[0] == 0x25
    && data[1] == 0x50
    && data[2] == 0x44
    && data[3] == 0x46
  )
    return DOCSCAN_TYPE_PDF;

  // OneNote: файл починається з GUID {7B5C52E4-D88C-4DA7-AEB1-5378D02996D3} у двійковому вигляді
  // (перші три поля GUID — little-endian, тому байти "переставлені")
  static const uint8_t one[16] = {0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D,
                                  0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3};
  if (
    size >= 16
    && memcmp(data, one, 16) == 0
  )
    return DOCSCAN_TYPE_ONENOTE;

  // ISO 9660: сектор 16 (16 * 2048 = 0x8000) — перший дескриптор тому; байт 0 — його тип,
  // байти 1..5 — "CD001". Потрібно щонайменше 0x8001 + 5 = 0x8006 байтів.
  if (
    size >= 0x8006
    && memcmp(data + 0x8001, "CD001", 5) == 0
  )
    return DOCSCAN_TYPE_ISO;

  // RAR: "Rar!" 1A 07, далі 00 (RAR 1.5-4.x, 7 байтів підпису) або 01 00 (RAR 5, 8 байтів)
  if (
    size >= 7
    && memcmp(data, "Rar!\x1a\x07", 6) == 0
    && (
      data[6] == 0
      || (
        data[6] == 1
        && size >= 8
        && data[7] == 0
      )
    )
  )
    return DOCSCAN_TYPE_RAR;

  // 7-Zip: "7z" BC AF 27 1C
  if (
    size >= 6
    && memcmp(data, "7z\xbc\xaf\x27\x1c", 6) == 0
  )
    return DOCSCAN_TYPE_7Z;

  return DOCSCAN_TYPE_UNKNOWN;
}
