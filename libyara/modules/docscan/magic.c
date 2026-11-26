/* DocScan: file-type detection by magic bytes. See magic.h. */

#include "magic.h"

#include <string.h>

docscan_type_t docscan_detect_magic(const uint8_t* data, size_t size)
{
  if (data == NULL || size < 4)
    return DOCSCAN_TYPE_UNKNOWN;

  // "PK" — ZIP container, i.e. OOXML (docx/xlsx/pptx)
  if (data[0] == 0x50 && data[1] == 0x4B)
    return DOCSCAN_TYPE_OOXML;

  // D0 CF 11 E0 — OLE Compound File (legacy .doc/.xls, and vbaProject.bin)
  if (data[0] == 0xD0 && data[1] == 0xCF && data[2] == 0x11 && data[3] == 0xE0)
    return DOCSCAN_TYPE_OLE;

  // "{\rt" — RTF
  if (data[0] == 0x7B && data[1] == 0x5C && data[2] == 0x72 && data[3] == 0x74)
    return DOCSCAN_TYPE_RTF;

  // 4C 00 00 00 — LNK ShellLinkHeader (HeaderSize = 0x4C)
  if (data[0] == 0x4C && data[1] == 0x00 && data[2] == 0x00 && data[3] == 0x00)
    return DOCSCAN_TYPE_LNK;

  // "%PDF"
  if (data[0] == 0x25 && data[1] == 0x50 && data[2] == 0x44 && data[3] == 0x46)
    return DOCSCAN_TYPE_PDF;

  static const uint8_t one[16] = {0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D,
                                  0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3};
  if (size >= 16 && memcmp(data, one, 16) == 0)
    return DOCSCAN_TYPE_ONENOTE;

  if (size >= 0x8006 && memcmp(data + 0x8001, "CD001", 5) == 0)
    return DOCSCAN_TYPE_ISO;

  if (size >= 7 && memcmp(data, "Rar!\x1a\x07", 6) == 0 && (data[6] == 0 || (data[6] == 1 && size >= 8 && data[7] == 0)))
    return DOCSCAN_TYPE_RAR;

  if (size >= 6 && memcmp(data, "7z\xbc\xaf\x27\x1c", 6) == 0)
    return DOCSCAN_TYPE_7Z;

  return DOCSCAN_TYPE_UNKNOWN;
}
