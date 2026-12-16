/* DocScan: тонка обгортка над miniz. Див. zip.h.

   Більшість функцій — прямий виклик miniz (mz_zip_reader_*) над архівом у пам'яті.
   Окремо — docscan_zip_central_names: власний мінімальний читач центрального каталогу ZIP
   для архівів, які miniz відкидає (лише імена, розміри й прапорець шифрування; вміст не читається).
   Усі поля читаються з перевіркою меж буфера: дані — недовірені. */

#include "zip.h"

#include <stdlib.h>
#include <string.h>

#include "miniz.h"

struct docscan_zip
{
  mz_zip_archive ar;
};

// Структури ZIP (APPNOTE.TXT), зміщення полів у байтах від початку запису; усі числа — little-endian.
enum
{
  // End of central directory record (EOCD), підпис "PK\5\6"
  EOCD_SIZE = 22,               // розмір запису без коментаря
  EOCD_MAX_COMMENT = 65535,     // коментар архіву (довжина — 16 біт) іде після EOCD
  EOCD_TOTAL_ENTRIES = 10,      // 2 байти: загальна кількість записів у центральному каталозі
  EOCD_CD_SIZE = 12,            // 4 байти: розмір центрального каталогу
  EOCD_CD_OFFSET = 16,          // 4 байти: зміщення центрального каталогу від початку файлу

  // Central directory file header (CDH), підпис "PK\1\2"
  CDH_SIZE = 46,                // фіксована частина; за нею ім'я, extra field, коментар
  CDH_FLAGS = 8,                // 2 байти: general purpose bit flag (біт 0 — зашифровано)
  CDH_UNCOMP_SIZE = 24,         // 4 байти: нестиснений розмір
  CDH_NAME_LEN = 28,            // 2 байти: довжина імені
  CDH_EXTRA_LEN = 30,           // 2 байти: довжина extra field
  CDH_COMMENT_LEN = 32,         // 2 байти: довжина коментаря запису
};

// Відкрити ZIP у пам'яті через miniz (буфер не копіюється). NULL — не ZIP або немає пам'яті.
docscan_zip* docscan_zip_open(const uint8_t* data, size_t size)
{
  docscan_zip* z = (docscan_zip*) calloc(1, sizeof(docscan_zip));

  if (z == NULL)
    return NULL;

  if (!mz_zip_reader_init_mem(&z->ar, data, size, 0))
  {
    free(z);
    return NULL;
  }

  return z;
}

// Закрити архів і звільнити дескриптор; NULL допустимий.
void docscan_zip_close(docscan_zip* z)
{
  if (z == NULL)
    return;

  mz_zip_reader_end(&z->ar);
  free(z);
}

// Кількість записів в архіві.
int docscan_zip_count(docscan_zip* z)
{
  return (int) mz_zip_reader_get_num_files(&z->ar);
}

// Ім'я запису i -> buf (обрізається до buf_size - 1, завжди з NUL). 0 — успіх, -1 — помилка.
int docscan_zip_entry_name(docscan_zip* z, int i, char* buf, size_t buf_size)
{
  mz_zip_archive_file_stat st;

  if (
    buf == NULL
    || buf_size == 0
  )
    return -1;

  if (!mz_zip_reader_file_stat(&z->ar, (mz_uint) i, &st))
    return -1;

  size_t n = strlen(st.m_filename);

  if (n >= buf_size)
    n = buf_size - 1;

  memcpy(buf, st.m_filename, n);
  buf[n] = '\0';

  return 0;
}

// Заявлений нестиснений розмір запису i (0 при помилці).
uint64_t docscan_zip_entry_size(docscan_zip* z, int i)
{
  mz_zip_archive_file_stat st;

  if (!mz_zip_reader_file_stat(&z->ar, (mz_uint) i, &st))
    return 0;

  return (uint64_t) st.m_uncomp_size;
}

// Розпакувати запис i в купу. Заявлений розмір перевіряється ДО розпаковки: запис, що претендує
// на більше ніж DOCSCAN_ZIP_MAX_ENTRY (ZIP-бомба), не розпаковується зовсім.
uint8_t* docscan_zip_extract(docscan_zip* z, int i, size_t* out_size)
{
  mz_zip_archive_file_stat st;

  if (
    !mz_zip_reader_file_stat(&z->ar, (mz_uint) i, &st)
    || st.m_uncomp_size > DOCSCAN_ZIP_MAX_ENTRY
  )
    return NULL;

  return (uint8_t*) mz_zip_reader_extract_to_heap(
      &z->ar, (mz_uint) i, out_size, 0);
}

// Звільнити буфер від docscan_zip_extract (через mz_free — той самий алокатор, що й у miniz).
void docscan_zip_free(void* p)
{
  mz_free(p);
}

// 1, якщо запис i зашифрований; 0 — ні або некоректні аргументи.
int docscan_zip_entry_encrypted(docscan_zip* z, int i)
{
  if (
    z == NULL
    || i < 0
  )
    return 0;
  return mz_zip_reader_is_file_encrypted(&z->ar, (mz_uint) i) ? 1 : 0;
}

// Читання 16- і 32-бітних little-endian чисел (без вимог до вирівнювання й порядку байтів процесора).
static uint32_t rd16(const uint8_t* p) { return (uint32_t) p[0] | ((uint32_t) p[1] << 8); }
static uint32_t rd32(const uint8_t* p) { return rd16(p) | (rd16(p + 2) << 16); }

// Імена записів прямо з центрального каталогу (для ZIP, який відкинув miniz). Див. zip.h.
int docscan_zip_central_names(const uint8_t* data, size_t size, docscan_zip_name_cb cb, void* ud)
{
  if (
    data == NULL
    || size < EOCD_SIZE
  )
    return 0;
  // запис end-of-central-directory: десь в останніх 22 + 65535 (найдовший коментар) байтах;
  // шукаємо підпис "PK\5\6" з кінця назад (останній збіг — найімовірніше справжній EOCD)
  size_t lo = size > EOCD_SIZE + EOCD_MAX_COMMENT ? size - EOCD_SIZE - EOCD_MAX_COMMENT : 0;
  size_t e = size - EOCD_SIZE;
  for (;; e--)
  {
    if (
      data[e] == 'P'
      && data[e + 1] == 'K'
      && data[e + 2] == 5
      && data[e + 3] == 6
    )
      break;
    if (e == lo)
      return 0;
  }
  uint32_t total = rd16(data + e + EOCD_TOTAL_ENTRIES), cd_size = rd32(data + e + EOCD_CD_SIZE),
           cd_off = rd32(data + e + EOCD_CD_OFFSET);
  // центральний каталог закінчується там, де починається EOCD: цьому віримо більше, ніж
  // (можливо, хибному) записаному зміщенню; якщо там не "PK\1" — все ж беремо записане зміщення
  size_t start = cd_size <= e ? e - cd_size : cd_off;
  if (
    start + 4 > e
    || data[start] != 'P'
    || data[start + 1] != 'K'
    || data[start + 2] != 1
  )
    start = cd_off;
  int n = 0;
  size_t p = start;
  // ідемо записами "PK\1\2", доки: не прочитано total (і не більше 65535 — стеля 16-бітного лічильника),
  // фіксована частина запису вміщається до EOCD і підпис правильний
  while (
    n < (int) total
    && n < 65535
    && p + CDH_SIZE <= e
    && data[p] == 'P'
    && data[p + 1] == 'K'
    && data[p + 2] == 1
    && data[p + 3] == 2
  )
  {
    uint32_t flags = rd16(data + p + CDH_FLAGS);
    uint32_t usize = rd32(data + p + CDH_UNCOMP_SIZE);
    uint32_t nl = rd16(data + p + CDH_NAME_LEN), xl = rd16(data + p + CDH_EXTRA_LEN),
             cl = rd16(data + p + CDH_COMMENT_LEN);
    if (p + CDH_SIZE + nl > e)  // ім'я виходить за межі каталогу
      break;
    char name[256];
    size_t l = nl < sizeof(name) - 1 ? nl : sizeof(name) - 1;  // довге ім'я обрізається
    memcpy(name, data + p + CDH_SIZE, l);
    name[l] = '\0';
    for (size_t k = 0; k < l; k++)
      if (name[k] == '\0')
        name[k] = '?';  // NUL усередині імені обрізав би його
    cb(name, (int) (flags & 1), usize, ud);
    n++;
    p += CDH_SIZE + (size_t) nl + xl + cl;  // наступний запис: фіксована частина + ім'я + extra + коментар
  }
  return n;
}
