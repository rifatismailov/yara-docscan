/* DocScan: мінімальний читач CFB (OLE Compound File, [MS-CFB]). Опис API — у cfb.h. Перенесено з Read-CfbStreams.

   Що робить: знаходить усі потоки (streams) контейнера й віддає їх callback-у — для .doc/.xls/.ppt
   (вони самі є CFB), vbaProject.bin, вбудованих OLE-об'єктів і зашифрованих OOXML (EncryptionInfo +
   EncryptedPackage).

   Розкладка файлу: заголовок 512 байт, далі сектори. Сектор n починається з (n + 1) * sectorSize — однаково
   для v3 (сектори по 512 байт) і v4 (сектори по 4096 байт, заголовок доповнений до цілого сектора).
   Порядок розбору ([MS-CFB] 2.2-2.6): DIFAT (список секторів FAT) -> FAT (ланцюжки секторів) -> каталог ->
   mini stream (вміст кореневого запису) -> miniFAT -> потоки.

   Безпека: вхідні дані недовірені, тому кожне читання перевіряє межі (u16/i32/u32 повертають 0 / -1 за межами
   буфера), кожен ланцюжок не довший за кількість секторів у файлі (зациклений FAT не зависне), а сумарний обсяг
   потоків, відданих callback-у, обмежено CFB_MAX_BUILD. */

#include "cfb.h"
#include "dynbuf.h"

#include <stdlib.h>
#include <string.h>

#define CFB_MAX_ITER   1000000             // запобіжник: найбільша кількість кроків ланцюжка
#define CFB_MAX_STREAM (4u * 1024 * 1024)  // найбільший потік для docscan_cfb_foreach_*: більші пропускаються
#define CFB_MAX_BUILD  (64u * 1024 * 1024) // ліміт на каталог, mini stream і сумарний обсяг виданих потоків

// Зміщення полів у заголовку CFB ([MS-CFB] 2.2 Compound File Header).
enum
{
  CFB_HDR_SIZE = 512,             // мінімальний розмір файлу: сам заголовок v3
  CFB_HDR_SECTOR_SHIFT = 30,      // u16 Sector Shift: розмір сектора = 1 << shift (9 у v3, 12 у v4)
  CFB_HDR_MINI_SHIFT = 32,        // u16 Mini Sector Shift: розмір міні-сектора (зазвичай 6 -> 64 байти)
  CFB_HDR_FIRST_DIR = 48,         // i32 First Directory Sector Location
  CFB_HDR_MINI_CUTOFF = 56,       // u32 Mini Stream Cutoff Size: менші потоки лежать у mini stream (4096)
  CFB_HDR_FIRST_MINIFAT = 60,     // i32 First Mini FAT Sector Location
  CFB_HDR_FIRST_DIFAT = 68,       // i32 First DIFAT Sector Location
  CFB_HDR_DIFAT = 76,             // перші 109 номерів секторів FAT (DIFAT у самому заголовку)
  CFB_HDR_DIFAT_COUNT = 109
};

// Поля запису каталогу ([MS-CFB] 2.6 Compound File Directory Entry), кожен запис — 128 байт.
enum
{
  CFB_DIRENT_SIZE = 128,
  CFB_DIRENT_NAME_LEN = 64,  // u16: довжина імені в байтах разом із завершальним NUL (ім'я UTF-16LE з 0)
  CFB_DIRENT_TYPE = 66,      // u8 Object Type: 1 = storage, 2 = stream, 5 = root storage
  CFB_DIRENT_START = 116,    // i32 Starting Sector Location (для кореня — початок mini stream)
  CFB_DIRENT_SIZE_LO = 120,  // молодші 32 біти Stream Size (старші, у v4, не читаємо: >2 GB не беремо)
  CFB_DIRENT_NAME_MAX = 32,  // найбільше 32 символи UTF-16 (64 байти) разом із NUL
  CFB_TYPE_STREAM = 2
};

// Little-endian u16 зі зміщення o; 0, якщо виходить за межі буфера.
static uint16_t u16(const uint8_t* d, size_t n, size_t o)
{
  return (o + 2 <= n) ? (uint16_t) (d[o] | ((uint16_t) d[o + 1] << 8)) : 0;
}

// Little-endian i32 зі зміщення o; -1 за межами буфера. -1 (ENDOFCHAIN/FREESECT тощо — від'ємні значення)
// кінчає будь-який ланцюжок, тож вихід за межі природно обриває обхід.
static int32_t i32(const uint8_t* d, size_t n, size_t o)
{
  if (o + 4 > n)
    return -1;
  return (int32_t) ((uint32_t) d[o] | ((uint32_t) d[o + 1] << 8) |
                    ((uint32_t) d[o + 2] << 16) | ((uint32_t) d[o + 3] << 24));
}

// Little-endian u32 зі зміщення o; 0 за межами буфера.
static uint32_t u32(const uint8_t* d, size_t n, size_t o)
{
  if (o + 4 > n)
    return 0;
  return (uint32_t) d[o] | ((uint32_t) d[o + 1] << 8) |
         ((uint32_t) d[o + 2] << 16) | ((uint32_t) d[o + 3] << 24);
}

// Масив int32, що росте (для FAT / miniFAT / списку секторів FAT).
typedef struct
{
  int32_t* p;
  size_t len;
  size_t cap;
} i32buf;

// Додати v у кінець (місткість подвоюється, починаючи з 256). 0 — успіх, -1 — бракує пам'яті
// (тоді значення просто не додано; викликачі це ігнорують, і таблиця виходить коротшою).
static int i32_push(i32buf* b, int32_t v)
{
  if (b->len >= b->cap)
  {
    size_t nc = b->cap ? b->cap * 2 : 256;
    int32_t* np = (int32_t*) realloc(b->p, nc * sizeof(int32_t));
    if (np == NULL)
      return -1;
    b->p = np;
    b->cap = nc;
  }
  b->p[b->len++] = v;
  return 0;
}

// Пройти ланцюжок FAT в основному файлі, дописуючи сектори в out, доки не набереться want байт (заявлений
// розмір потоку): тисячі записів каталогу, що вказують на один довгий ланцюжок, не повинні кожен копіювати його
// весь. Останній сектор може бути неповним (обрізаний файл) — береться те, що є.
static void read_chain(
    const uint8_t* data,
    size_t size,
    uint32_t sectorSize,
    const i32buf* fat,
    int32_t start,
    size_t want,
    docscan_buf* out)
{
  // Ланцюжок не може бути довшим за кількість секторів у файлі; довший — це цикл
  // (підроблений FAT), тож там і зупиняємось.
  size_t nSec = size / sectorSize;  // сектори після заголовка (+1 із запасом)
  int32_t sid = start;
  size_t g = 0;
  while (
    sid >= 0
    && (size_t) sid < fat->len
    && g < nSec
    && g < CFB_MAX_ITER
  )
  {
    size_t o = ((size_t) sid + 1) * sectorSize;  // сектор sid іде одразу після заголовка
    if (o >= size)
      break;
    size_t end = o + sectorSize;
    if (end > size)
      end = size;
    if (docscan_buf_push(out, data + o, end - o))
      break;
    if (out->len >= want)
      break;
    sid = fat->p[sid];  // наступний сектор ланцюжка
    g++;
  }
}

// Те саме для малого потоку: ланцюжок miniFAT по mini stream (міні-сектор sid лежить з sid * miniSize).
// Кроків не більше, ніж міні-секторів у mini stream (+1), — так само захист від циклу.
static void read_mini_chain(
    const docscan_buf* mini,
    uint32_t miniSize,
    const i32buf* mfat,
    int32_t start,
    size_t want,
    docscan_buf* out)
{
  int32_t sid = start;
  size_t g = 0, nMini = mini->len / miniSize + 1;
  while (
    sid >= 0
    && (size_t) sid < mfat->len
    && g < nMini
  )
  {
    size_t o = (size_t) sid * miniSize;
    if (o >= mini->len)
      break;
    size_t end = o + miniSize;
    if (end > mini->len)
      end = mini->len;
    if (docscan_buf_push(out, mini->p + o, end - o))
      break;
    if (out->len >= want)
      break;
    sid = mfat->p[sid];
    g++;
  }
}

// Ім'я запису каталогу, що починається з dir[base], у name (щонайменше 33 байти): UTF-16LE зведене до ASCII,
// символи >= 0x80 стають '?', читання зупиняється на NUL або на заявленій довжині (не більше 32 символів).
static void dirent_name(const docscan_buf* dir, size_t base, char* name)
{
  size_t nl = u16(dir->p, dir->len, base + CFB_DIRENT_NAME_LEN) / 2;
  if (nl > CFB_DIRENT_NAME_MAX)
    nl = CFB_DIRENT_NAME_MAX;
  size_t k = 0;
  for (; k < nl; k++)
  {
    uint16_t ch = u16(dir->p, dir->len, base + k * 2);
    if (ch == 0)
      break;
    name[k] = ch < 0x80 ? (char) ch : '?';
  }
  name[k] = '\0';
}

// Спільний обхід для всіх публічних функцій. Режими:
//   cb != NULL   — кожен потік віддається cb (docscan_cfb_foreach_stream);
//   ncb != NULL  — те саме, разом з іменем (foreach_named_stream, get_stream);
//   обидва NULL  — лише перевірка наявності: знайдено потік `want` -> *(int*) ud = 1.
// max_stream: найбільший потік, що віддається (більші пропускаються).
// want: якщо не NULL, читається лише потік з таким (зведеним) ім'ям.
// Повертає -1, якщо це не CFB, інакше 0.
static int cfb_walk(
    const uint8_t* data,
    size_t size,
    docscan_cfb_stream_cb cb,
    docscan_cfb_named_cb ncb,
    void* ud,
    size_t max_stream,
    const char* want)
{
  // Сигнатура D0 CF 11 E0 (A1 B1 1A E1) — перевіряємо перші 4 байти.
  if (
    size < CFB_HDR_SIZE
    || data[0] != 0xD0
    || data[1] != 0xCF
    || data[2] != 0x11
    || data[3] != 0xE0
  )
    return -1;

  // Перевірити показники зсуву ДО самого зсуву: вони беруться з файлу,
  // а зсув на >= 32 — невизначена поведінка. Сектор: від 128 байт до 64 KB; міні-сектор не більший за сектор.
  uint16_t sectorShift = u16(data, size, CFB_HDR_SECTOR_SHIFT);
  uint16_t miniShift = u16(data, size, CFB_HDR_MINI_SHIFT);

  if (
    sectorShift < 7
    || sectorShift > 16
    || miniShift < 2
    || miniShift > sectorShift
  )
    return -1;

  uint32_t sectorSize = 1u << sectorShift;
  uint32_t miniSize = 1u << miniShift;

  int32_t firstDir = i32(data, size, CFB_HDR_FIRST_DIR);
  uint32_t miniCutoff = u32(data, size, CFB_HDR_MINI_CUTOFF);
  int32_t firstMiniFat = i32(data, size, CFB_HDR_FIRST_MINIFAT);
  int32_t firstDifat = i32(data, size, CFB_HDR_FIRST_DIFAT);

  // Кожна кількість нижче обмежена секторами, які фізично є у файлі: підроблені
  // DIFAT/FAT/miniFAT можуть зациклюватись, і без цих меж файл на 1 KB змушував
  // FAT рости до мільярдів записів (знайдено libFuzzer).
  size_t nSec = size / sectorSize;  // сектори після заголовка (+1 із запасом)
  size_t budget = CFB_MAX_BUILD;  // скільки ще байтів потоків можна віддати cb

  int rc = 0;
  i32buf fatSecs = {0}, fat = {0}, mfat = {0};
  docscan_buf dir = {0}, mini = {0};

  // 1) Номери секторів FAT: 109 записів DIFAT у заголовку, далі ланцюжок секторів DIFAT.
  //    Від'ємні значення (FREESECT = -1 тощо) — порожні місця, пропускаються.
  for (int i = 0; i < CFB_HDR_DIFAT_COUNT; i++)
  {
    int32_t s = i32(data, size, CFB_HDR_DIFAT + (size_t) i * 4);
    if (s >= 0)
      i32_push(&fatSecs, s);
  }
  {
    // Сектор DIFAT: (sectorSize / 4 - 1) номерів секторів FAT, а останні 4 байти — номер наступного сектора DIFAT.
    int32_t d = firstDifat;
    size_t g = 0;
    while (
      d >= 0
      && g < nSec
      && fatSecs.len < nSec
    )
    {
      size_t o = ((size_t) d + 1) * sectorSize;
      if (o + sectorSize > size)
        break;
      for (uint32_t i = 0; i + 1 < sectorSize / 4; i++)
      {
        int32_t s = i32(data, size, o + (size_t) i * 4);
        if (s >= 0)
          i32_push(&fatSecs, s);
      }
      d = i32(data, size, o + sectorSize - 4);
      g++;
    }
  }

  // 2) Зібрати масив FAT із цих секторів (кожен сектор — sectorSize / 4 записів int32).
  // Записи FAT після останнього справжнього сектора нічого не адресують, тож зупиняємось на nSec.
  // Сектори FAT, що виходять за кінець файлу, пропускаються.
  for (size_t k = 0; k < fatSecs.len && fat.len < nSec; k++)
  {
    size_t o = ((size_t) fatSecs.p[k] + 1) * sectorSize;
    if (o + sectorSize > size)
      continue;
    for (uint32_t i = 0; i < sectorSize / 4; i++)
      i32_push(&fat, i32(data, size, o + (size_t) i * 4));
  }

  // 3) Потік каталогу (звичайний ланцюжок FAT від firstDir). Без жодного запису розбирати нічого.
  read_chain(data, size, sectorSize, &fat, firstDir, CFB_MAX_BUILD, &dir);
  if (dir.len < CFB_DIRENT_SIZE)
    goto done;
  size_t nEnt = dir.len / CFB_DIRENT_SIZE;

  // 4) Mini stream: вміст кореневого запису (запис 0), його початковий сектор — у dir+116.
  {
    int32_t rootStart = i32(dir.p, dir.len, CFB_DIRENT_START);
    read_chain(data, size, sectorSize, &fat, rootStart, CFB_MAX_BUILD, &mini);
  }

  // 5) Mini FAT: ланцюжок FAT від firstMiniFat, кожен сектор — sectorSize / 4 записів int32.
  {
    int32_t mf = firstMiniFat;
    size_t g = 0;
    while (
      mf >= 0
      && (size_t) mf < fat.len
      && g < nSec
    )
    {
      size_t o = ((size_t) mf + 1) * sectorSize;
      if (o + sectorSize > size)
        break;
      for (uint32_t i = 0; i < sectorSize / 4; i++)
        i32_push(&mfat, i32(data, size, o + (size_t) i * 4));
      mf = fat.p[mf];
      g++;
    }
  }

  // 6) Кожен запис-потік (Object Type = 2 = stream); storage і root пропускаються.
  for (size_t e = 0; e < nEnt; e++)
  {
    size_t base = e * CFB_DIRENT_SIZE;
    if (dir.p[base + CFB_DIRENT_TYPE] != CFB_TYPE_STREAM)
      continue;

    int32_t start = i32(dir.p, dir.len, base + CFB_DIRENT_START);
    int32_t ssize = i32(dir.p, dir.len, base + CFB_DIRENT_SIZE_LO);
    if (
      ssize < 0
      || (uint32_t) ssize > max_stream
    )
      continue;
    // порожній потік нічого не дає callback-у; для перевірки наявності (cb і ncb NULL) він теж рахується
    if (
      ssize == 0
      && (
        cb != NULL
        || ncb != NULL
      )
    )
      continue;

    // ім'я з каталогу: UTF-16LE, довжина в байтах (разом із NUL) — у +64
    char name[CFB_DIRENT_NAME_MAX + 1];
    dirent_name(&dir, base, name);
    if (
      want != NULL
      && strcmp(name, want) != 0
    )
      continue;
    if (
      cb == NULL
      && ncb == NULL
    )
    {
      // лише перевірка (docscan_cfb_has_stream): знайдено, читати нічого
      *(int*) ud = 1;
      break;
    }

    docscan_buf sb = {0};

    if ((uint32_t) ssize < miniCutoff)
    {
      // малий потік: через mini FAT по mini stream
      read_mini_chain(&mini, miniSize, &mfat, start, (size_t) ssize, &sb);
    }
    else
    {
      read_chain(data, size, sectorSize, &fat, start, (size_t) ssize, &sb);
    }

    // Віддати не більше заявленого розміру (ланцюжок читається цілими секторами) і не більше залишку budget.
    size_t used = (sb.len < (size_t) ssize) ? sb.len : (size_t) ssize;
    int stop = 0;
    if (used > budget)
      used = budget;
    if (
      sb.p != NULL
      && used > 0
    )
    {
      if (ncb != NULL)
      {
        stop = ncb(name, sb.p, used, ud);
      }
      else
      {
        stop = cb(sb.p, used, ud);
      }
      budget -= used;
    }
    docscan_buf_free(&sb);
    if (
      stop
      || budget == 0
    )
      break;
  }

done:
  free(fatSecs.p);
  free(fat.p);
  free(mfat.p);
  docscan_buf_free(&dir);
  docscan_buf_free(&mini);
  return rc;
}

// Усі потоки (до 4 MB кожен) -> cb. Див. cfb.h.
int docscan_cfb_foreach_stream(
    const uint8_t* data,
    size_t size,
    docscan_cfb_stream_cb cb,
    void* ud)
{
  return cfb_walk(data, size, cb, NULL, ud, CFB_MAX_STREAM, NULL);
}

// Усі потоки (до 4 MB кожен) разом з іменами -> cb. Див. cfb.h.
int docscan_cfb_foreach_named_stream(
    const uint8_t* data,
    size_t size,
    docscan_cfb_named_cb cb,
    void* ud)
{
  return cfb_walk(data, size, NULL, cb, ud, CFB_MAX_STREAM, NULL);
}

// Результат docscan_cfb_get_stream: копія потоку (p, виділена malloc) і її розмір.
typedef struct
{
  uint8_t* p;
  size_t n;
} cfb_copy;

// Callback для docscan_cfb_get_stream: скопіювати потік і зупинити обхід (malloc(1) для n == 0,
// щоб не отримати NULL від malloc(0)). Якщо пам'яті немає, c->p лишається NULL.
static int copy_cb(const char* name, const uint8_t* d, size_t n, void* ud)
{
  cfb_copy* c = (cfb_copy*) ud;
  (void) name;
  c->p = (uint8_t*) malloc(n ? n : 1);
  if (c->p != NULL)
  {
    memcpy(c->p, d, n);
    c->n = n;
  }
  return 1;  // досить першого потоку з цим ім'ям
}

// Перевірка наявності потоку: обхід без callback-ів і без обмеження розміру ((size_t) -1).
int docscan_cfb_has_stream(const uint8_t* data, size_t size, const char* name)
{
  int found = 0;
  cfb_walk(data, size, NULL, NULL, &found, (size_t) -1, name);
  return found;
}

// Копія першого потоку з ім'ям name (max_size обрізається до CFB_MAX_BUILD). Див. cfb.h.
uint8_t* docscan_cfb_get_stream(
    const uint8_t* data,
    size_t size,
    const char* name,
    size_t max_size,
    size_t* out_size)
{
  cfb_copy c = {NULL, 0};
  if (max_size > CFB_MAX_BUILD)
    max_size = CFB_MAX_BUILD;
  cfb_walk(data, size, NULL, copy_cb, &c, max_size, name);
  if (out_size != NULL)
    *out_size = c.n;
  return c.p;
}
