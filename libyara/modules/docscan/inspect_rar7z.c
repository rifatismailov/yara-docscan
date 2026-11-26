/* DocScan: RAR (1.5-4.x and 5) and 7z archives - through the vendored libarchive (vendor/libarchive, read-only,
   from memory; 7z LZMA / LZMA2 / BCJ through vendor/xz, Deflate through miniz).

   The same as a plain ZIP (inspect_ooxml.c): every file is listed (archive_entries, "outer.rar/inner/a.lnk"),
   documents are inspected first, then the other files go to the second scan ("archive:<path>"), a ZIP / RAR /
   7z inside is opened down to DOCSCAN_ARCHIVE_LEVELS - within the same budget (DOCSCAN_ARCHIVE_BUDGET bytes,
   DOCSCAN_ZIP_MAX_ENTRY per file).

   libarchive reads an archive only in order, so a pass that wants the documents first and the rest after is
   two passes over the memory. Decompression work is bounded on top of the bytes taken (DOCSCAN_ARCHIVE_WORK,
   shared by everything opened from one file): in a solid archive a file can be reached only by decompressing
   all that comes before it - a solid RAR even when it is just listed. A small bomb (gigabytes of zeros in a
   few kilobytes) stops the reading, not the scan.

   Not read: encrypted files (names listed, archive_encrypted counted; encrypted headers: no names at all,
   archive_encrypted = 1), 7z BZip2 / Deflate64 / ZSTD, RAR multi-volume sets after the first volume. */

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

// A solid archive: a file is reached only through all that is before it. RAR main header flags (RAR 4: 0x0008
// in the MAIN_HEAD flags; RAR 5: 0x0004 in the archive flags of the main archive header). 7z: listing is free
// (the headers are at the end); reading after skipped files costs them - counted the same way.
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

static int rar_solid(const uint8_t* d, size_t n)
{
  if (n >= 12 && d[6] == 0)  // RAR 4: sig(7) HEAD_CRC(2) HEAD_TYPE(1) = 0x73 HEAD_FLAGS(2)
    return d[9] != 0x73 || (d[10] & 0x08) != 0;
  if (n >= 16 && d[6] == 1)  // RAR 5: sig(8) CRC32(4) size type flags [extra] [data] archive-flags
  {
    size_t p = 12;
    rar5_vint(d, n, &p);
    uint64_t type = rar5_vint(d, n, &p), flags = rar5_vint(d, n, &p);
    if (type != 1)
      return 1;
    if (flags & 1)
      rar5_vint(d, n, &p);
    if (flags & 2)
      rar5_vint(d, n, &p);
    return p >= n || (rar5_vint(d, n, &p) & 4) != 0;
  }
  return 1;  // unknown: assume the worst
}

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

// up to `want` bytes of the current file; NULL on a read error (damaged, unsupported method)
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

// One pass. pass 0: every file listed + the documents inspected; pass 1: the other files. Returns 1 when pass 0
// saw other files (a second pass is worth it).
static int ar_pass(docscan_result_t* r, const uint8_t* d, size_t n, const char* prefix, int level, size_t* budget,
                   int pass, int solid)
{
  struct archive* a = ar_open(d, n);
  if (a == NULL)
    return 0;
  struct archive_entry* e;
  int rc, others = 0, entries = 0;
  uint64_t pending = 0;  // sizes of the files passed by since the last read (decompressed anyway when solid)
  while ((rc = archive_read_next_header(a, &e)) == ARCHIVE_OK || rc == ARCHIVE_WARN)
  {
    entries++;
    const char* nm = archive_entry_pathname_utf8(e);
    if (nm == NULL)
      nm = archive_entry_pathname(e);
    if (nm == NULL || nm[0] == '\0')
      nm = "?";
    char path[300];
    snprintf(path, sizeof(path), "%s%s", prefix, nm);
    int dir = archive_entry_filetype(e) == AE_IFDIR;
    int enc = archive_entry_is_data_encrypted(e) != 0;
    int64_t sz = archive_entry_size_is_set(e) ? archive_entry_size(e) : -1;
    if (pass == 0 && !dir)
      docscan_archive_list(r, path, sz > 0 ? (uint64_t) sz : 0, enc);
    if (dir || enc || sz <= 0)
      continue;

    int is_doc = docscan_archive_doc_name(nm);
    if (pass == 0 && !is_doc)
      others = 1;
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
        if (got > 0 && pass == 0)
          docscan_archive_document(r, path, b, got);
        else if (got > 0)
          docscan_archive_other(r, path, b, got, level, budget);
        free(b);
      }
    }
    else
      pending += (uint64_t) sz;
    // listing a solid RAR decompresses everything passed by: stop before a bomb does it
    if (solid && r->archive_work + pending > DOCSCAN_ARCHIVE_WORK)
    {
      r->archive_truncated = 1;
      break;
    }
  }
  if (solid)  // the listing itself decompressed what was passed by
    r->archive_work += pending;
  // encrypted headers (rar -hp, 7z -mhe): not even the names can be read
  if (pass == 0 && entries == 0 && rc != ARCHIVE_EOF && archive_read_has_encrypted_entries(a) > 0)
    r->archive_encrypted++;
  archive_read_free(a);
  return others;
}

void docscan_rar7z_open(docscan_result_t* r, const char* prefix, const uint8_t* d, size_t n, int level,
                        size_t* budget)
{
  r->is_archive = 1;
  // names: libarchive converts them to the current locale; a worker runs in the "C" locale, where a UTF-16
  // (7z) or UTF-8 (RAR 5) name with non-ASCII letters is lost. A UTF-8 locale for this thread only. (Windows:
  // the names are kept in UTF-16 and converted to UTF-8 directly.)
#if !defined(_WIN32)
  locale_t u = newlocale(LC_CTYPE_MASK, "C.UTF-8", (locale_t) 0);
  if (u == (locale_t) 0)
    u = newlocale(LC_CTYPE_MASK, "en_US.UTF-8", (locale_t) 0);
  locale_t old = u != (locale_t) 0 ? uselocale(u) : (locale_t) 0;
#endif
  int solid = docscan_detect_magic(d, n) == DOCSCAN_TYPE_RAR ? rar_solid(d, n) : 0;
  if (ar_pass(r, d, n, prefix, level, budget, 0, solid) && *budget > 0 && r->archive_work < DOCSCAN_ARCHIVE_WORK &&
      r->parts_bytes < DOCSCAN_PARTS_BUDGET)
    ar_pass(r, d, n, prefix, level, budget, 1, solid);
#if !defined(_WIN32)
  if (u != (locale_t) 0)
  {
    uselocale(old);
    freelocale(u);
  }
#endif
}

void docscan_inspect_rar7z(const uint8_t* data, size_t size, docscan_result_t* r)
{
  size_t budget = DOCSCAN_ARCHIVE_BUDGET;
  r->archive_work = 0;
  docscan_rar7z_open(r, "", data, size, 0, &budget);
}
