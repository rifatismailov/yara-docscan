/* DocScan: архіви RAR (1.5-4.x і 5) та 7z — через вбудовану libarchive (vendor/libarchive, лише читання,
   з пам'яті; 7z LZMA / LZMA2 / BCJ через vendor/xz, Deflate через miniz).

   Так само, як для звичайного ZIP (inspect_ooxml.c): кожен файл потрапляє в список (archive_entries,
   "outer.rar/inner/a.lnk"), спершу перевіряються документи, потім інші файли йдуть на другий прохід
   ("archive:<path>"), ZIP / RAR / 7z усередині відкривається до глибини DOCSCAN_ARCHIVE_LEVELS — у межах того
   самого бюджету (DOCSCAN_ARCHIVE_BUDGET байт, DOCSCAN_ZIP_MAX_ENTRY на файл).

   libarchive читає архів лише по порядку, тож щоб узяти спершу документи, а потім решту, робимо два проходи
   по пам'яті. Окрім узятих байтів обмежено й роботу з розпакування (DOCSCAN_ARCHIVE_WORK, спільну для всього,
   що відкрито з одного файлу): у суцільному (solid) архіві до файлу можна дістатися, лише розпакувавши все,
   що перед ним, — у суцільному RAR навіть просто для переліку. Маленька бомба (гігабайти нулів у кількох
   кілобайтах) зупиняє читання, а не сканування.

   Не читається: зашифровані файли (імена в списку, лічильник archive_encrypted; зашифровані заголовки: імен
   немає взагалі, archive_encrypted = 1), 7z BZip2 / Deflate64 / ZSTD, томи багатотомного RAR після першого.

   Хто викликає: docscan.c (файл .rar / .7z — docscan_inspect_rar7z) та inspect_ooxml.c (архів у архіві —
   docscan_rar7z_open). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <locale.h>
#if defined(__APPLE__)
#include <xlocale.h>
#endif
#endif

#include "inspect.h"
#include "zip.h"

#define LIBARCHIVE_STATIC 1
#include "vendor/libarchive/archive.h"
#include "vendor/libarchive/archive_entry.h"

// Заголовки RAR, потрібні лише для визначення "суцільний чи ні".
#define RAR4_HEAD_MAIN     0x73  // HEAD_TYPE головного заголовка архіву (MAIN_HEAD)
#define RAR4_MAIN_SOLID    0x08  // MHD_SOLID у HEAD_FLAGS головного заголовка
#define RAR5_HEAD_MAIN     1     // тип заголовка "main archive header"
#define RAR5_HFL_EXTRA     1     // у заголовку є поле розміру extra area
#define RAR5_HFL_DATA      2     // у заголовку є поле розміру data area
#define RAR5_ARC_SOLID     4     // прапорець "solid" в archive flags головного заголовка

// Суцільний (solid) архів: до файлу можна дістатися лише через усе, що перед ним. Прапорці головного заголовка
// RAR (RAR 4: 0x0008 у прапорцях MAIN_HEAD; RAR 5: 0x0004 в archive flags головного заголовка архіву). 7z:
// перелік безкоштовний (заголовки в кінці); читання після пропущених файлів коштує їхнього розпакування —
// рахується так само.

// vint RAR 5: по 7 біт у байті, від молодших; старший біт 1 — є ще байт. Читає з d[*p] і зсуває *p.
// Обрізане число (кінець буфера або більше 10 байт) -> 0.
static uint64_t rar5_vint(const uint8_t* d, size_t n, size_t* p)
{
  uint64_t v = 0;
  for (int sh = 0; *p < n && sh < 64; sh += 7)
  {
    uint8_t b = d[(*p)++];
    v |= (uint64_t) (b & 0x7f) << sh;
    if (!(b & 0x80))
      return v;
  }
  return 0;
}

// 1, якщо RAR суцільний (або це не вдалося визначити — тоді гірший випадок), 0 — якщо ні.
// d[6] — останній байт сигнатури: 0x00 у RAR 4 ("Rar!\x1A\x07\x00"), 0x01 у RAR 5 ("Rar!\x1A\x07\x01\x00").
static int rar_solid(const uint8_t* d, size_t n)
{
  if (
    n >= 12
    && d[6] == 0
  )  // RAR 4: sig(7) HEAD_CRC(2) HEAD_TYPE(1) = 0x73 HEAD_FLAGS(2)
    return d[9] != RAR4_HEAD_MAIN || (d[10] & RAR4_MAIN_SOLID) != 0;
  if (
    n >= 16
    && d[6] == 1
  )  // RAR 5: sig(8) CRC32(4) size type flags [extra] [data] archive-flags
  {
    size_t p = 12;
    rar5_vint(d, n, &p);  // розмір заголовка — не потрібен
    uint64_t type = rar5_vint(d, n, &p), flags = rar5_vint(d, n, &p);
    if (type != RAR5_HEAD_MAIN)
      return 1;
    if (flags & RAR5_HFL_EXTRA)
      rar5_vint(d, n, &p);
    if (flags & RAR5_HFL_DATA)
      rar5_vint(d, n, &p);
    return p >= n || (rar5_vint(d, n, &p) & RAR5_ARC_SOLID) != 0;
  }
  return 1;  // невідомо: припускаємо гірше
}

// Новий читач libarchive (RAR, RAR 5, 7z) над буфером d[0..n); NULL — не вдалося відкрити.
// Звільняє викликач через archive_read_free.
static struct archive* ar_open(const uint8_t* d, size_t n)
{
  struct archive* a = archive_read_new();
  if (a == NULL)
    return NULL;
  archive_read_support_format_rar(a);
  archive_read_support_format_rar5(a);
  archive_read_support_format_7zip(a);
  if (archive_read_open_memory(a, d, n) != ARCHIVE_OK)
  {
    archive_read_free(a);
    return NULL;
  }
  return a;
}

// до `want` байт поточного файлу (malloc, *got — скільки прочитано); NULL у разі помилки читання (пошкоджено,
// метод не підтримується) або браку пам'яті
static uint8_t* ar_read(struct archive* a, size_t want, size_t* got)
{
  uint8_t* b = (uint8_t*) malloc(want);
  size_t k = 0;
  if (b == NULL)
    return NULL;
  while (k < want)
  {
    la_ssize_t r = archive_read_data(a, b + k, want - k);
    if (r < 0)
    {
      free(b);
      return NULL;
    }
    if (r == 0)
      break;
    k += (size_t) r;
  }
  *got = k;
  return b;
}

// Один прохід. pass 0: кожен файл у список + перевірка документів; pass 1: інші файли. Повертає 1, коли прохід 0
// бачив інші файли (другий прохід має сенс).
// prefix — шлях архіву для імен ("outer.rar/"), level — глибина вкладення, *budget — спільний залишок байтів,
// solid — архів суцільний (розпаковка пропущених файлів теж рахується в r->archive_work).
static int ar_pass(docscan_result_t* r, const uint8_t* d, size_t n, const char* prefix, int level, size_t* budget,
                   int pass, int solid)
{
  struct archive* a = ar_open(d, n);
  if (a == NULL)
    return 0;
  struct archive_entry* e;
  int rc, others = 0, entries = 0;
  uint64_t pending = 0;  // розміри файлів, пропущених з останнього читання (у суцільному архіві розпаковуються однаково)
  while (
    (rc = archive_read_next_header(a, &e)) == ARCHIVE_OK
    || rc == ARCHIVE_WARN
  )
  {
    entries++;
    const char* nm = archive_entry_pathname_utf8(e);
    if (nm == NULL)
      nm = archive_entry_pathname(e);
    if (
      nm == NULL
      || nm[0] == '\0'
    )
      nm = "?";
    char path[300];
    snprintf(path, sizeof(path), "%s%s", prefix, nm);
    int dir = archive_entry_filetype(e) == AE_IFDIR;
    int enc = archive_entry_is_data_encrypted(e) != 0;
    int64_t sz = archive_entry_size_is_set(e) ? archive_entry_size(e) : -1;
    if (
      pass == 0
      && !dir
    )
      docscan_archive_list(r, path, sz > 0 ? (uint64_t) sz : 0, enc);
    if (
      dir
      || enc
      || sz <= 0
    )
      continue;

    int is_doc = docscan_archive_doc_name(nm);
    if (
      pass == 0
      && !is_doc
    )
      others = 1;
    // Брати файл, якщо: він належить цьому проходу (документ — у проході 0, решта — у проході 1); є бюджет і
    // файл у нього вміщається; файл не більший за DOCSCAN_ZIP_MAX_ENTRY; робота з розпакування (разом із
    // пропущеним перед ним) не перевищить DOCSCAN_ARCHIVE_WORK; і не вичерпано ліміт проходу — обсяг частин
    // для другого проходу (pass 1) або кількість документів з архівів (pass 0).
    int take = is_doc == (pass == 0) && *budget > 0 && (uint64_t) sz <= DOCSCAN_ZIP_MAX_ENTRY &&
               (uint64_t) sz <= *budget && r->archive_work + pending + (uint64_t) sz <= DOCSCAN_ARCHIVE_WORK &&
               (pass == 1 ? r->parts_bytes < DOCSCAN_PARTS_BUDGET : r->n_archive_docs < DOCSCAN_MAX_ARCHIVE_DOCS);
    if (take)
    {
      size_t got = 0;
      uint8_t* b = ar_read(a, (size_t) sz, &got);
      r->archive_work += pending + (uint64_t) sz;
      pending = 0;
      if (b != NULL)
      {
        *budget -= got < *budget ? got : *budget;
        if (
          got > 0
          && pass == 0
        )
          docscan_archive_document(r, path, b, got);
        else if (got > 0)
          docscan_archive_other(r, path, b, got, level, budget);
        free(b);
      }
    }
    else
    {
      pending += (uint64_t) sz;
      if (is_doc == (pass == 0))  // файл цього проходу, не взятий через ліміт
        r->archive_skipped++;
    }
    // перелік суцільного RAR розпаковує все пропущене: зупинитися раніше, ніж це зробить бомба
    if (
      solid
      && r->archive_work + pending > DOCSCAN_ARCHIVE_WORK
    )
    {
      r->archive_truncated = 1;
      break;
    }
  }
  if (solid)  // сам перелік розпакував усе пропущене
    r->archive_work += pending;
  // зашифровані заголовки (rar -hp, 7z -mhe): не прочитати навіть імен
  if (
    pass == 0
    && entries == 0
    && rc != ARCHIVE_EOF
    && archive_read_has_encrypted_entries(a) > 0
  )
    r->archive_encrypted++;
  archive_read_free(a);
  return others;
}

// Відкрити RAR / 7z з d[0..n) як частину результату r (також для вкладених архівів): prefix — шлях для імен,
// level — глибина вкладення, *budget — спільний залишок байтів. Другий прохід — лише якщо в першому були
// не-документи й ще лишилися бюджет, робота та місце для частин.
void docscan_rar7z_open(docscan_result_t* r, const char* prefix, const uint8_t* d, size_t n, int level,
                        size_t* budget)
{
  r->is_archive = 1;
  // імена: libarchive перетворює їх у поточну локаль; робочий потік працює в локалі "C", де ім'я UTF-16
  // (7z) чи UTF-8 (RAR 5) з не-ASCII літерами втрачається. Тож локаль UTF-8 — лише для цього потоку. (Windows:
  // імена зберігаються в UTF-16 і перетворюються в UTF-8 напряму.)
#if !defined(_WIN32)
  locale_t u = newlocale(LC_CTYPE_MASK, "C.UTF-8", (locale_t) 0);
  if (u == (locale_t) 0)
    u = newlocale(LC_CTYPE_MASK, "en_US.UTF-8", (locale_t) 0);
  locale_t old = u != (locale_t) 0 ? uselocale(u) : (locale_t) 0;
#endif
  int solid = docscan_detect_magic(d, n) == DOCSCAN_TYPE_RAR ? rar_solid(d, n) : 0;
  if (
    ar_pass(r, d, n, prefix, level, budget, 0, solid)
    && *budget > 0
    && r->archive_work < DOCSCAN_ARCHIVE_WORK
    && r->parts_bytes < DOCSCAN_PARTS_BUDGET
  )
    ar_pass(r, d, n, prefix, level, budget, 1, solid);
#if !defined(_WIN32)
  if (u != (locale_t) 0)
  {
    uselocale(old);
    freelocale(u);
  }
#endif
}

// Точка входу для файлу RAR / 7z верхнього рівня: свіжий бюджет і лічильник роботи, глибина 0.
void docscan_inspect_rar7z(const uint8_t* data, size_t size, docscan_result_t* r)
{
  size_t budget = DOCSCAN_ARCHIVE_BUDGET;
  r->archive_work = 0;
  docscan_rar7z_open(r, "", data, size, 0, &budget);
}
