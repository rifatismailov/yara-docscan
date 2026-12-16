/* DocScan: розпакування MS-OVBA. Опис API — у msovba.h.

   Формат ([MS-OVBA] 2.4.1): CompressedContainer = байт сигнатури 0x01 + послідовність CompressedChunk.
   Кожен chunk має 2-байтовий заголовок (little-endian):
     біти 0-11  — розмір chunk-а мінус 3 (тобто разом із заголовком 3..4098 байт);
     біти 12-14 — сигнатура, завжди 0b011 (= 3);
     біт 15     — 1: chunk стиснений, 0: 4096 байт даних як є.
   Стиснений chunk — групи: байт прапорців (FlagByte) і до 8 токенів; біт b = 0 — літерал (1 байт), 1 — CopyToken
   (2 байти: зміщення назад + довжина копії; поділ бітів між ними залежить від того, скільки вже розпаковано в
   цьому chunk-у, [MS-OVBA] 2.4.1.3.19.1).

   Безпека: вхід недовірений — кожне читання перевіряє межі chunk-а й буфера, зміщення CopyToken не може вказати
   перед початком виходу, а вихід обмежено max_out (з невеликим перевищенням на останньому токені). */

#include "msovba.h"
#include "dynbuf.h"

// Поля 2-байтового заголовка CompressedChunk ([MS-OVBA] 2.4.1.1.5).
#define OVBA_CHUNK_SIZE_MASK  0x0FFF  // CompressedChunkSize - 3
#define OVBA_CHUNK_SIG_MASK   0x7000  // CompressedChunkSignature (біти 12-14)
#define OVBA_CHUNK_SIG_SHIFT  12
#define OVBA_CHUNK_SIG        3       // обов'язкове значення сигнатури (0b011)
#define OVBA_CHUNK_COMPRESSED 0x8000  // CompressedChunkFlag

uint8_t* docscan_msovba_decompress(
    const uint8_t* buf,
    size_t len,
    size_t start,
    size_t max_out,
    size_t* out_size)
{
  if (out_size)
    *out_size = 0;
  if (
    start >= len
    || buf[start] != 0x01
  )  // SignatureByte контейнера
    return NULL;

  docscan_buf out = {0};
  size_t pos = start + 1;

  while (pos + 1 < len)
  {
    uint16_t header = (uint16_t) (buf[pos] | (buf[pos + 1] << 8));
    pos += 2;

    uint32_t chunkSz = (header & OVBA_CHUNK_SIZE_MASK) + 3;  // разом із 2 байтами заголовка
    uint32_t sig = (header & OVBA_CHUNK_SIG_MASK) >> OVBA_CHUNK_SIG_SHIFT;
    int compressed = (header & OVBA_CHUNK_COMPRESSED) != 0;

    // Невірна сигнатура — кінець контейнера (або це був не контейнер): віддаємо те, що вже є.
    if (sig != OVBA_CHUNK_SIG)
      break;

    // Кінець даних chunk-а (без заголовка); обрізаний файл — до кінця буфера.
    size_t chunkEnd = pos + (chunkSz - 2);
    if (chunkEnd > len)
      chunkEnd = len;

    if (!compressed)
    {
      // Нестиснений chunk: дані як є. Не більше max_out + 1: попередній перегляд по 64 байти для кожного з
      // тисяч кандидатів не повинен щоразу копіювати 4 KB. (out.len <= max_out тут завжди: інакше цикл уже
      // вийшов би, тож віднімання не переповнюється.)
      size_t take = chunkEnd > pos ? chunkEnd - pos : 0;
      if (take > max_out + 1 - out.len)
        take = max_out + 1 - out.len;
      if (
        take > 0
        && docscan_buf_push(&out, buf + pos, take)
      )
        goto fail;
      pos = chunkEnd;
    }
    else
    {
      size_t chunkStartOut = out.len;  // DecompressedChunkStart: від нього рахується розрядність CopyToken

      while (pos < chunkEnd)
      {
        // FlagByte: по одному біту на кожен з наступних (до) 8 токенів, від молодшого.
        uint8_t flags = buf[pos];
        pos++;

        for (int b = 0; b < 8 && pos < chunkEnd; b++)
        {
          if (((flags >> b) & 1) == 0)
          {
            // літерал: один байт як є
            if (docscan_buf_push(&out, &buf[pos], 1))
              goto fail;
            pos++;
          }
          else
          {
            // CopyToken: копія з уже розпакованого виходу. Неповний токен у кінці chunk-а — кінець chunk-а.
            if (pos + 1 >= chunkEnd)
            {
              pos = chunkEnd;
              break;
            }
            uint16_t token = (uint16_t) (buf[pos] | (buf[pos + 1] << 8));
            pos += 2;

            // CopyTokenHelp ([MS-OVBA] 2.4.1.3.19.1): bitCount = max(ceil(log2(diff)), 4), але не більше 12,
            // де diff — скільки вже розпаковано в цьому chunk-у. Старші bitCount біт токена — зміщення - 1,
            // молодші (16 - bitCount) — довжина - 3.
            size_t diff = out.len - chunkStartOut;
            int bitCount = 4;
            while ((size_t) (1u << bitCount) < diff)
              bitCount++;
            if (bitCount > 12)
              bitCount = 12;

            uint16_t lenMask = (uint16_t) (0xFFFF >> bitCount);
            uint32_t copyLen = (token & lenMask) + 3;
            uint32_t copyOff = (token >> (16 - bitCount)) + 1;

            // Зміщення перед початком виходу — пошкоджені / підроблені дані.
            if (copyOff > out.len)
              goto fail;
            size_t src = out.len - copyOff;

            // Побайтово: джерело й призначення можуть перекриватися (copyLen > copyOff повторює шаблон).
            for (uint32_t k = 0; k < copyLen; k++)
            {
              uint8_t byte = out.p[src + k];  // прочитати до push (push може перевиділити out.p)
              if (docscan_buf_push(&out, &byte, 1))
                goto fail;
            }
          }

          // Досягнуто ліміту — повертаємо вже отримане (успіх, а не помилка).
          if (out.len > max_out)
          {
            if (out_size)
              *out_size = out.len;
            return out.p;
          }
        }
      }
    }

    if (out.len > max_out)
      break;
  }

  if (out.len == 0)
  {
    docscan_buf_free(&out);
    return NULL;
  }

  if (out_size)
    *out_size = out.len;
  return out.p;

fail:
  docscan_buf_free(&out);
  return NULL;
}
