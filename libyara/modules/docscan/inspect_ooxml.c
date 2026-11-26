/* DocScan: OOXML inspector. Mirrors Inspect-Ooxml from the retired PowerShell implementation (doc-scan.ps1).

   OOXML (docx/xlsx/pptx) is a ZIP. We iterate its entries and, by path:
     *.rels                         -> external relationships (rels.c)
     word/vbaProject.bin            -> macro present
     word/document.xml, headers...  -> DDEAUTO
     word/embeddings/oleObject*.bin -> embedded LNK / PE, OLE Package, Equation (oleobj.c)
     <part>/activeX/activeXN.xml    -> ActiveX control CLSID
     *.rels aFChunk relationship     -> altChunk (embedded RTF/HTML/MHT document)
     xl/macrosheets/<sheet>          -> Excel 4.0 (XLM) macro sheets
*/

#include "inspect.h"
#include "magic.h"
#include "zip.h"
#include "rels.h"
#include "vba.h"
#include "search.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int strncasecmp_portable(const char* a, const char* b, size_t n)
{
  for (size_t i = 0; i < n; i++)
  {
    int ca = tolower((unsigned char) a[i]), cb = tolower((unsigned char) b[i]);
    if (ca != cb || ca == 0)
      return ca - cb;
  }
  return 0;
}

static int ends_with(const char* s, const char* suffix)
{
  size_t ls = strlen(s), lx = strlen(suffix);
  return ls >= lx && strcmp(s + ls - lx, suffix) == 0;
}

// word/document.xml, word/headerN.xml, word/footerN.xml, xl/worksheets/sheetN.xml, xl/workbook.xml
static int is_body_xml(const char* name)
{
  if (strstr(name, "word/document.xml"))
    return 1;
  if ((strstr(name, "word/header") || strstr(name, "word/footer")) &&
      ends_with(name, ".xml"))
    return 1;
  if (strstr(name, "xl/worksheets/sheet") && ends_with(name, ".xml"))
    return 1;
  if (ends_with(name, "xl/workbook.xml"))
    return 1;
  return 0;
}

// Parts an altChunk usually points to (word/afchunk.mht, word/afchunk1.rtf ...).
static int is_altchunk_part(const char* name)
{
  if (strncmp(name, "word/", 5) != 0 || strchr(name + 5, '/') != NULL)
    return 0;
  return strstr(name, "afchunk") != NULL || strstr(name, "aFChunk") != NULL ||
         ends_with(name, ".rtf") || ends_with(name, ".mht") ||
         ends_with(name, ".mhtml") || ends_with(name, ".htm") ||
         ends_with(name, ".html");
}

static int is_embedded_ole(const char* name)
{
  return strstr(name, "embeddings/oleObject") != NULL && ends_with(name, ".bin");
}

static int lower(uint8_t c)
{
  return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

// Raw fact: every "DDE..." field instruction (DDEAUTO or "DDE "), so rules can
// decide which commands are dangerous. The end depends on where it sits:
//   <w:fldSimple w:instr=" DDE ... "/>   attribute -> ends at '"'
//   <w:instrText> DDE "a" "b" </w:instrText>  text -> ends at '<' (quotes allowed)
static void record_dde(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  for (size_t i = 0; i + 4 <= n && r->n_dde < DOCSCAN_MAX_DDE; i++)
  {
    if (lower(xml[i]) != 'd' || lower(xml[i + 1]) != 'd' ||
        lower(xml[i + 2]) != 'e' ||
        (lower(xml[i + 3]) != 'a' && xml[i + 3] != ' '))
      continue;

    size_t p = i;
    while (p > 0 && xml[p - 1] == ' ')
      p--;
    int in_attr = (p > 0 && xml[p - 1] == '"');

    char* out = r->dde[r->n_dde++];
    size_t k = 0;
    while (i < n && xml[i] != '<' && !(in_attr && xml[i] == '"') && k + 1 < 512)
      out[k++] = (char) xml[i++];
    out[k] = '\0';

    // evidence: the first DDE instruction of any kind (DDEAUTO or plain DDE)
    if (r->dde_command[0] == '\0')
      snprintf(r->dde_command, sizeof(r->dde_command), "%s", out);
  }
}

// Add an instruction to dde[] (trimmed, deduplicated); also used by the RTF and OLE inspectors.
void docscan_add_dde(docscan_result_t* r, const char* s)
{
  while (*s == ' ')
    s++;
  if (*s == '\0' || r->n_dde >= DOCSCAN_MAX_DDE)
    return;
  for (int i = 0; i < r->n_dde; i++)
    if (strcmp(r->dde[i], s) == 0)
      return;
  snprintf(r->dde[r->n_dde++], sizeof(r->dde[0]), "%s", s);
  if (r->dde_command[0] == '\0')
    snprintf(r->dde_command, sizeof(r->dde_command), "%s", s);
}

// length of the tag starting at x (up to its '>'), looked for within 4 KB: a tag is short, and thousands of
// tags without '>' must not each scan the rest of the part
static size_t tag_len(const uint8_t* x, size_t n)
{
  size_t lim = n < 4096 ? n : 4096;
  const uint8_t* gt = (const uint8_t*) memchr(x, '>', lim);
  return gt ? (size_t) (gt - x) : lim;
}

// A field instruction from a legacy document (RTF \fldinst, .doc field codes, .xls SUPBOOK): white space
// collapsed and trimmed; one that starts with DDEAUTO / "DDE " goes to dde[] and sets dde_auto, or dde_link
// when it runs a known command interpreter.
void docscan_dde_instruction(docscan_result_t* r, const char* raw)
{
  char ins[512];
  size_t k = 0;
  for (const char* s = raw; *s && k + 1 < sizeof(ins); s++)
  {
    char c = (*s == '\t' || *s == '\r' || *s == '\n') ? ' ' : *s;
    if (c != ' ' || (k > 0 && ins[k - 1] != ' '))
      ins[k++] = c;
  }
  while (k > 0 && ins[k - 1] == ' ') k--;
  ins[k] = '\0';
  if (k < 4 || lower((uint8_t) ins[0]) != 'd' || lower((uint8_t) ins[1]) != 'd' || lower((uint8_t) ins[2]) != 'e' ||
      (lower((uint8_t) ins[3]) != 'a' && ins[3] != ' '))
    return;
  docscan_add_dde(r, ins);
  if (lower((uint8_t) ins[3]) == 'a')
    r->dde_auto = 1;
  else if (docscan_contains_ci((const uint8_t*) ins, k, "cmd") ||
           docscan_contains_ci((const uint8_t*) ins, k, "powershell") ||
           docscan_contains_ci((const uint8_t*) ins, k, "mshta") ||
           docscan_contains_ci((const uint8_t*) ins, k, "rundll32"))
    r->dde_link = 1;
}

// Word complex fields: the instruction may be split over several
// <w:instrText> runs ("DDE" + "AUTO c:\..."), a known way to dodge a plain
// string search. Join the runs of each field (fldChar begin .. separate/end).
static void record_complex_fields(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  char instr[512];
  size_t il = 0;
  int open = 0;

  for (size_t i = 0; i < n; i++)
  {
    if (xml[i] != '<')
      continue;

    if (n - i > 10 && memcmp(xml + i, "<w:fldChar", 10) == 0)
    {
      size_t tag = tag_len(xml + i, n - i);
      int begin = docscan_contains(xml + i, tag, "\"begin\"");
      if (begin)
      {
        open = 1;
        il = 0;
      }
      else if (open && (docscan_contains(xml + i, tag, "\"separate\"") ||
                        docscan_contains(xml + i, tag, "\"end\"")))
      {
        instr[il] = '\0';
        const char* t = instr;
        while (*t == ' ')
          t++;
        if (lower((uint8_t) t[0]) == 'd' && lower((uint8_t) t[1]) == 'd' &&
            lower((uint8_t) t[2]) == 'e')
          docscan_add_dde(r, t);
        open = 0;
      }
    }
    else if (open && n - i > 12 && memcmp(xml + i, "<w:instrText", 12) == 0)
    {
      size_t c = i + tag_len(xml + i, n - i) + 1;
      while (c < n && xml[c] != '<' && il + 1 < sizeof(instr))
        instr[il++] = (char) xml[c++];
      i = c - 1;
    }
  }
}

// Excel DDE formula: service|'topic'!item  e.g.  cmd|' /c calc'!A0
static int is_dde_formula(const uint8_t* f, size_t len)
{
  size_t bang = len;  // the last '!': a '|' before it has an item after it
  while (bang > 0 && f[bang - 1] != '!')
    bang--;
  for (size_t p = 1; p + 1 < bang; p++)
    if (f[p] == '|' && (isalnum(f[p - 1]) || f[p - 1] == '_' || f[p - 1] == '.'))
      return 1;
  return 0;
}

// xl/worksheets/sheetN.xml: every <f>..</f> holding a DDE formula -> dde[].
static void record_excel_formulas(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  for (size_t i = 0; i + 3 < n && r->n_dde < DOCSCAN_MAX_DDE; i++)
  {
    if (xml[i] != '<' || xml[i + 1] != 'f' || (xml[i + 2] != '>' && xml[i + 2] != ' '))
      continue;
    const uint8_t* gt = docscan_memmem(xml + i, n - i, ">", 1);
    if (gt == NULL || gt[-1] == '/')
      continue;
    size_t c0 = (size_t) (gt - xml) + 1;
    const uint8_t* end = docscan_memmem(xml + c0, n - c0, "</f>", 4);
    if (end == NULL)
      break;
    size_t flen = (size_t) (end - (xml + c0));
    if (is_dde_formula(xml + c0, flen))
    {
      char buf[512];
      size_t k = (size_t) snprintf(buf, sizeof(buf), "DDE ");
      for (size_t j = 0; j < flen && k + 1 < sizeof(buf); j++)
        buf[k++] = (char) xml[c0 + j];
      buf[k] = '\0';
      docscan_add_dde(r, buf);
    }
    i = (size_t) (end - xml);
  }
}

// xl/externalLinks/externalLinkN.xml: <ddeLink ddeService=".." ddeTopic="..">
static void record_excel_ddelink(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  const uint8_t* at = docscan_memmem(xml, n, "<ddeLink", 8);
  if (at == NULL)
    return;
  const uint8_t* gt = docscan_memmem(at, n - (size_t) (at - xml), ">", 1);
  size_t tl = gt ? (size_t) (gt - at) : n - (size_t) (at - xml);
  char svc[200] = "", topic[300] = "";
  const char* names[2] = {"ddeService=\"", "ddeTopic=\""};
  char* outs[2] = {svc, topic};
  size_t szs[2] = {sizeof(svc), sizeof(topic)};
  for (int a = 0; a < 2; a++)
  {
    const uint8_t* v = docscan_memmem(at, tl, names[a], strlen(names[a]));
    if (v == NULL)
      continue;
    v += strlen(names[a]);
    size_t k = 0;
    while (v < at + tl && *v != '"' && k + 1 < szs[a])
      outs[a][k++] = (char) *v++;
    outs[a][k] = '\0';
  }
  char buf[512];
  snprintf(buf, sizeof(buf), "DDE %s %s", svc, topic);
  docscan_add_dde(r, buf);
}

// DDE detection inside a decompressed body xml part.
static void scan_dde(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  record_dde(xml, n, r);
  record_complex_fields(xml, n, r);

  if (docscan_contains_ci(xml, n, "DDEAUTO"))
  {
    r->dde_auto = 1;

    // Capture a short evidence snippet starting at DDEAUTO (stop at '<').
    if (r->dde_command[0] == '\0')
    {
      const uint8_t* at = docscan_memmem(xml, n, "DDEAUTO", 7);
      if (at != NULL)
      {
        size_t avail = n - (size_t) (at - xml);
        size_t i = 0;
        while (i < avail && at[i] != '<' && i + 1 < sizeof(r->dde_command))
        {
          r->dde_command[i] = (char) at[i];
          i++;
        }
        r->dde_command[i] = '\0';
      }
    }
  }
  else if (
      docscan_contains_ci(xml, n, "DDE ") &&   // "DDE " command, not "hi(dde)n"
      (docscan_contains_ci(xml, n, "cmd") ||
       docscan_contains_ci(xml, n, "powershell") ||
       docscan_contains_ci(xml, n, "mshta") ||
       docscan_contains_ci(xml, n, "rundll32")))
  {
    r->dde_link = 1;
  }
}

// <Relationship ... Type=".../aFChunk" Target="afchunk.rtf"/> -> altchunks[]
static void record_altchunks(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  size_t i = 0;
  while (i < n && r->n_altchunks < DOCSCAN_MAX_ALTCHUNK)
  {
    const uint8_t* at = docscan_memmem(xml + i, n - i, "<Relationship ", 14);
    if (at == NULL)
      break;
    size_t s0 = (size_t) (at - xml);
    const uint8_t* gt = docscan_memmem(at, n - s0, ">", 1);
    size_t tl = gt ? (size_t) (gt - at) : n - s0;
    if (docscan_contains(at, tl, "/aFChunk\""))
    {
      char tgt[256] = "";
      const uint8_t* v = docscan_memmem(at, tl, "Target=\"", 8);
      if (v != NULL)
      {
        v += 8;
        size_t k = 0;
        while (v < at + tl && *v != '"' && k + 1 < sizeof(tgt))
          tgt[k++] = (char) *v++;
        tgt[k] = '\0';
      }
      snprintf(r->altchunks[r->n_altchunks++], sizeof(r->altchunks[0]), "%s", tgt);
    }
    i = s0 + tl + 1;
  }
}

// word/activeX/activeX1.xml: <ax:ocx ax:classid="{8856F961-...}" ...> -> activex[]
static void record_activex_xml(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  const uint8_t* v = docscan_memmem(xml, n, "classid=\"", 9);
  char id[64] = "ocx";
  if (v != NULL)
  {
    v += 9;
    size_t k = 0;
    while (v < xml + n && *v != '"' && k + 1 < sizeof(id))
      id[k++] = (char) *v++;
    id[k] = '\0';
  }
  docscan_add_activex(r, id);
}

// Look for an embedded LNK signature or an embedded PE (MZ..PE).
// Sets the per-object facts in *e and the legacy flags in *r.
static void scan_embedded_ole(
    const uint8_t* d,
    size_t n,
    docscan_embedded_t* e,
    docscan_result_t* r)
{
  static const uint8_t lnk_sig[20] = {
      0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00,
      0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46};

  const uint8_t* lp = docscan_memmem(d, n, lnk_sig, sizeof(lnk_sig));
  if (lp != NULL)
  {
    r->embedded_lnk = 1;
    e->is_lnk = 1;
    docscan_inspect_lnk(lp, (size_t) (d + n - lp), r);  // parse for target/args
  }

  // MZ ... e_lfanew -> "PE\0\0"
  for (size_t i = 0; i + 0x40 < n; i++)
  {
    if (d[i] == 0x4D && d[i + 1] == 0x5A)  // "MZ"
    {
      uint32_t off = (uint32_t) d[i + 0x3C] | ((uint32_t) d[i + 0x3D] << 8) |
                     ((uint32_t) d[i + 0x3E] << 16) |
                     ((uint32_t) d[i + 0x3F] << 24);
      size_t p = i + off;
      if (off > 0 && off < 0x1000 && p + 4 < n && d[p] == 'P' &&
          d[p + 1] == 'E' && d[p + 2] == 0 && d[p + 3] == 0)
      {
        r->embedded_pe = 1;
        e->is_pe = 1;
        break;
      }
    }
  }
}

// Extensions of files inside an archive that are inspected as documents (by their magic bytes, not only
// the name: a renamed file is still inspected by what it really is).
int docscan_archive_doc_name(const char* name)
{
  static const char* ext[] = {".doc", ".dot", ".docx", ".docm", ".dotx", ".dotm", ".xls", ".xlt", ".xlsx",
                              ".xlsm", ".xltx", ".xltm", ".xlsb", ".xla", ".xlam", ".ppt", ".pps", ".pot",
                              ".pptx", ".pptm", ".potx", ".potm", ".ppsx", ".ppsm", ".ppa", ".ppam", ".rtf",
                              ".pdf", ".lnk", ".one", NULL};
  size_t ln = strlen(name);
  for (int k = 0; ext[k] != NULL; k++)
  {
    size_t le = strlen(ext[k]);
    if (ln > le && strncasecmp_portable(name + ln - le, ext[k], le) == 0)
      return 1;
  }
  return 0;
}

// ---- archives: a plain ZIP (not Office / OpenDocument) and an ISO 9660 disk image (RAR / 7z: inspect_rar7z.c) ----
// Every entry is listed as a fact (archive_entries, with its path inside: "inner.zip/a.lnk"); the documents
// are inspected with the same inspectors as a file of their own; every other file goes to the second scan as
// part "archive:<path>" (the vendor rules see its real bytes - an exe or a miner packed into it); a plain ZIP
// inside is opened too, down to DOCSCAN_ARCHIVE_LEVELS. Bounded: DOCSCAN_MAX_ARCHIVE_DOCS documents, each
// entry <= DOCSCAN_ZIP_MAX_ENTRY, all <= DOCSCAN_ARCHIVE_BUDGET bytes - a zip bomb cannot make it expensive.

void docscan_archive_list(docscan_result_t* r, const char* name, uint64_t size, int enc)
{
  r->archive_encrypted += enc;
  if (r->n_archive_entries < DOCSCAN_MAX_ARCHIVE)
  {
    docscan_archive_entry_t* e = &r->archive_entries[r->n_archive_entries++];
    snprintf(e->name, sizeof(e->name), "%s", name);
    e->size = size;
    e->encrypted = enc;
  }
  else
    r->archive_truncated = 1;
}

// a document inside: inspected by its magic bytes (a renamed file is still inspected by what it is)
void docscan_archive_document(docscan_result_t* r, const char* name, const uint8_t* d, size_t n)
{
  int saved = r->archive_depth;
  r->archive_depth = 1;  // an OOXML inside is inspected as Office, not as an archive
  int inspected = 1;
  switch (docscan_detect_magic(d, n))
  {
  case DOCSCAN_TYPE_OOXML: docscan_inspect_ooxml(d, n, r); break;
  case DOCSCAN_TYPE_OLE: docscan_inspect_ole(d, n, r); break;
  case DOCSCAN_TYPE_RTF: docscan_inspect_rtf(d, n, r); break;
  case DOCSCAN_TYPE_PDF: docscan_inspect_pdf(d, n, r); break;
  case DOCSCAN_TYPE_LNK: docscan_inspect_lnk(d, n, r); break;
  case DOCSCAN_TYPE_ONENOTE: docscan_inspect_onenote(d, n, r); break;
  default: inspected = 0;
  }
  r->archive_depth = saved;
  if (inspected && r->n_archive_docs < DOCSCAN_MAX_ARCHIVE_DOCS)
    snprintf(r->archive_docs[r->n_archive_docs++], sizeof(r->archive_docs[0]), "%s", name);
}

static int zip_is_office(docscan_zip* z, int count)
{
  for (int i = 0; i < count; i++)
  {
    char name[256];
    if (docscan_zip_entry_name(z, i, name, sizeof(name)) == 0 &&
        (strcmp(name, "[Content_Types].xml") == 0 || strcmp(name, "mimetype") == 0))
      return 1;
  }
  return 0;
}

static void inspect_archive(docscan_zip* z, int count, docscan_result_t* r, const char* prefix, int level,
                            size_t* budget);

// a file that is not a document: a plain ZIP, RAR or 7z inside is opened (levels permitting), anything
// else -> part
void docscan_archive_other(docscan_result_t* r, const char* path, const uint8_t* d, size_t n, int level,
                           size_t* budget)
{
  docscan_type_t t = docscan_detect_magic(d, n);
  if (level + 1 < DOCSCAN_ARCHIVE_LEVELS && (t == DOCSCAN_TYPE_RAR || t == DOCSCAN_TYPE_7Z))
  {
    char pre[300];
    snprintf(pre, sizeof(pre), "%s/", path);
    docscan_rar7z_open(r, pre, d, n, level + 1, budget);
    return;
  }
  if (level + 1 < DOCSCAN_ARCHIVE_LEVELS && t == DOCSCAN_TYPE_OOXML)
  {
    docscan_zip* z = docscan_zip_open(d, n);
    if (z != NULL)
    {
      int count = docscan_zip_count(z);
      if (!zip_is_office(z, count))
      {
        char pre[300];
        snprintf(pre, sizeof(pre), "%s/", path);
        inspect_archive(z, count, r, pre, level + 1, budget);
        docscan_zip_close(z);
        return;
      }
      docscan_zip_close(z);
    }
  }
  char part[300];
  snprintf(part, sizeof(part), "archive:%s", path);
  docscan_add_part(r, part, d, n);
}

static void inspect_archive(docscan_zip* z, int count, docscan_result_t* r, const char* prefix, int level,
                            size_t* budget)
{
  r->is_archive = 1;
  for (int i = 0; i < count; i++)
  {
    char name[256], path[300];
    if (docscan_zip_entry_name(z, i, name, sizeof(name)) != 0)
      continue;
    snprintf(path, sizeof(path), "%s%s", prefix, name);
    docscan_archive_list(r, path, docscan_zip_entry_size(z, i), docscan_zip_entry_encrypted(z, i));
  }
  // documents first (they matter most within the budget), then every other file
  for (int pass = 0; pass < 2; pass++)
  {
    for (int i = 0; i < count && *budget > 0; i++)
    {
      char name[256], path[300];
      if (docscan_zip_entry_name(z, i, name, sizeof(name)) != 0 || docscan_zip_entry_encrypted(z, i) ||
          name[0] == '\0' || name[strlen(name) - 1] == '/' || docscan_archive_doc_name(name) != (pass == 0))
        continue;
      if (pass == 0 && r->n_archive_docs >= DOCSCAN_MAX_ARCHIVE_DOCS)
        continue;
      if (pass == 1 && r->parts_bytes >= DOCSCAN_PARTS_BUDGET)
        break;
      uint64_t sz = docscan_zip_entry_size(z, i);
      if (sz == 0 || sz > DOCSCAN_ZIP_MAX_ENTRY || sz > *budget)
        continue;
      size_t n = 0;
      uint8_t* d = docscan_zip_extract(z, i, &n);
      if (d == NULL)
        continue;
      *budget -= n < *budget ? n : *budget;
      snprintf(path, sizeof(path), "%s%s", prefix, name);
      if (pass == 0)
        docscan_archive_document(r, path, d, n);
      else
        docscan_archive_other(r, path, d, n, level, budget);
      docscan_zip_free(d);
    }
  }
}

// ---- ISO 9660 image (.iso, often .img): primary volume descriptor at sector 16, Joliet (UTF-16 names) when
// present; directories walked (bounded), files handled like archive entries. Data is stored as it is.

#define ISO_MAX_FILES 4096
#define ISO_MAX_DIRS  1024

static uint32_t iso_le32(const uint8_t* d)
{
  return (uint32_t) d[0] | (uint32_t) d[1] << 8 | (uint32_t) d[2] << 16 | (uint32_t) d[3] << 24;
}

// a directory record name -> UTF-8 (Joliet: UTF-16BE), the ";1" version cut off
static void iso_name(const uint8_t* s, size_t n, int joliet, char* out, size_t sz)
{
  size_t k = 0;
  if (joliet)
  {
    for (size_t i = 0; i + 1 < n && k + 4 < sz; i += 2)
    {
      uint32_t c = (uint32_t) (s[i] << 8 | s[i + 1]);
      if (c < 0x80)
        out[k++] = (char) c;
      else if (c < 0x800)
      {
        out[k++] = (char) (0xC0 | c >> 6);
        out[k++] = (char) (0x80 | (c & 63));
      }
      else
      {
        out[k++] = (char) (0xE0 | c >> 12);
        out[k++] = (char) (0x80 | (c >> 6 & 63));
        out[k++] = (char) (0x80 | (c & 63));
      }
    }
  }
  else
    for (size_t i = 0; i < n && k + 1 < sz; i++)
      out[k++] = (char) s[i];
  out[k] = '\0';
  char* semi = strrchr(out, ';');
  if (semi != NULL)
    *semi = '\0';
  if (k > 0 && out[strlen(out) - 1] == '.' && !joliet)
    out[strlen(out) - 1] = '\0';  // "NAME." of a file without an extension
}

typedef struct
{
  char path[300];
  uint32_t lba, len;
} iso_file;

void docscan_inspect_iso(const uint8_t* data, size_t size, docscan_result_t* r)
{
  const size_t bs = 2048;
  uint32_t root_lba = 0, root_len = 0;
  int joliet = 0;
  // volume descriptors from sector 16: 1 primary, 2 supplementary (Joliet: escape %/@ %/C %/E), 255 end
  for (size_t sec = 16; sec < 64 && (sec + 1) * bs <= size; sec++)
  {
    const uint8_t* v = data + sec * bs;
    if (memcmp(v + 1, "CD001", 5) != 0 || v[0] == 255)
      break;
    int is_joliet = v[0] == 2 && v[88] == '%' && v[89] == '/' && (v[90] == '@' || v[90] == 'C' || v[90] == 'E');
    if ((v[0] == 1 && !joliet) || is_joliet)
    {
      root_lba = iso_le32(v + 156 + 2);
      root_len = iso_le32(v + 156 + 10);
      joliet = is_joliet;
    }
  }
  if (root_len == 0)
    return;
  r->is_archive = 1;

  iso_file* files = (iso_file*) calloc(ISO_MAX_FILES, sizeof(iso_file));
  iso_file* dirs = (iso_file*) calloc(ISO_MAX_DIRS, sizeof(iso_file));
  int nf = 0, nd = 0;
  if (files == NULL || dirs == NULL)
  {
    free(files);
    free(dirs);
    return;
  }
  dirs[nd].lba = root_lba;
  dirs[nd++].len = root_len;
  for (int di = 0; di < nd && nf < ISO_MAX_FILES; di++)
  {
    iso_file dir = dirs[di];
    uint64_t off = (uint64_t) dir.lba * bs;
    if (off >= size)
      continue;
    size_t end = off + dir.len <= size ? (size_t) (off + dir.len) : size;
    size_t p = (size_t) off;
    while (p < end && nf < ISO_MAX_FILES)
    {
      uint8_t rl = data[p];
      if (rl == 0)  // records do not cross sectors: the rest of this sector is padding
      {
        p = (p / bs + 1) * bs;
        continue;
      }
      if (rl < 34 || p + rl > end)
        break;
      const uint8_t* rec = data + p;
      uint8_t nl = rec[32];
      if (33 + (size_t) nl <= rl && !(nl == 1 && (rec[33] == 0 || rec[33] == 1)))  // not "." / ".."
      {
        char nm[256];
        iso_name(rec + 33, nl, joliet, nm, sizeof(nm));
        iso_file f;
        snprintf(f.path, sizeof(f.path), "%s%s%s", dir.path, dir.path[0] ? "/" : "", nm);
        f.lba = iso_le32(rec + 2);
        f.len = iso_le32(rec + 10);
        if (rec[25] & 2)
        {
          int seen = 0;  // a directory that points back to an earlier one is not walked twice
          for (int k = 0; k < nd && !seen; k++)
            seen = dirs[k].lba == f.lba;
          if (!seen && nd < ISO_MAX_DIRS && strlen(dir.path) < 200)
            dirs[nd++] = f;
        }
        else
        {
          files[nf++] = f;
          docscan_archive_list(r, f.path, f.len, 0);
        }
      }
      p += rl;
    }
  }

  size_t budget = DOCSCAN_ARCHIVE_BUDGET;
  for (int pass = 0; pass < 2; pass++)
  {
    for (int i = 0; i < nf && budget > 0; i++)
    {
      iso_file* f = &files[i];
      uint64_t off = (uint64_t) f->lba * bs;
      if (docscan_archive_doc_name(f->path) != (pass == 0) || f->len == 0 || off >= size ||
          f->len > DOCSCAN_ZIP_MAX_ENTRY || f->len > budget)
        continue;
      if (pass == 0 && r->n_archive_docs >= DOCSCAN_MAX_ARCHIVE_DOCS)
        continue;
      if (pass == 1 && r->parts_bytes >= DOCSCAN_PARTS_BUDGET)
        break;
      size_t n = off + f->len <= size ? f->len : (size_t) (size - off);
      budget -= n < budget ? n : budget;
      if (pass == 0)
        docscan_archive_document(r, f->path, data + off, n);
      else
        docscan_archive_other(r, f->path, data + off, n, 0, &budget);
    }
  }
  free(files);
  free(dirs);
}

// docscan_zip_central_names callback: names of an unreadable ZIP go to archive_entries.
static void central_name(const char* name, int encrypted, uint64_t size, void* ud)
{
  docscan_result_t* r = (docscan_result_t*) ud;
  r->archive_encrypted += encrypted;
  if (strcmp(name, "[Content_Types].xml") == 0 || strcmp(name, "mimetype") == 0)
    r->archive_truncated |= 2;  // marks an Office / OpenDocument package (see below)
  if (r->n_archive_entries < DOCSCAN_MAX_ARCHIVE)
  {
    docscan_archive_entry_t* e = &r->archive_entries[r->n_archive_entries++];
    snprintf(e->name, sizeof(e->name), "%s", name);
    e->size = size;
    e->encrypted = encrypted;
  }
  else
  {
    r->archive_truncated |= 1;
  }
}

void docscan_inspect_ooxml(const uint8_t* data, size_t size, docscan_result_t* r)
{
  docscan_zip* z = docscan_zip_open(data, size);

  if (z == NULL)
  {
    // A "PK" file that miniz refuses (malformed — sometimes on purpose, to get past scanners while
    // Windows still lists it). The content is not inspected; the names are read straight from the
    // central directory, so the name rules (shortcut / script inside) still work.
    if (r->archive_depth == 0)
    {
      r->zip_unreadable = 1;
      if (docscan_zip_central_names(data, size, central_name, r) > 0)
      {
        int office = (r->archive_truncated & 2) != 0;
        r->archive_truncated &= 1;
        if (office)  // a damaged Office / OpenDocument file, not an archive: keep the names out
          r->n_archive_entries = 0, r->archive_encrypted = 0;
        else
          r->is_archive = 1;
      }
    }
    return;
  }

  int count = docscan_zip_count(z);

  // Office ([Content_Types].xml) or OpenDocument (mimetype) — a document; anything else at the top
  // level — a plain archive
  if (r->archive_depth == 0)
  {
    int office = 0;
    for (int i = 0; i < count && !office; i++)
    {
      char name[256];
      if (docscan_zip_entry_name(z, i, name, sizeof(name)) == 0 &&
          (strcmp(name, "[Content_Types].xml") == 0 || strcmp(name, "mimetype") == 0))
        office = 1;
    }
    if (!office)
    {
      size_t budget = DOCSCAN_ARCHIVE_BUDGET;
      inspect_archive(z, count, r, "", 0, &budget);
      docscan_zip_close(z);
      return;
    }
  }

  for (int i = 0; i < count; i++)
  {
    char name[512];

    if (docscan_zip_entry_name(z, i, name, sizeof(name)) != 0)
      continue;

    // Raw fact: every part of the package.
    if (r->n_entries < DOCSCAN_MAX_ENTRIES)
    {
      docscan_entry_t* en = &r->entries[r->n_entries++];
      snprintf(en->name, sizeof(en->name), "%s", name);
      en->size = docscan_zip_entry_size(z, i);
    }
    else
    {
      r->entries_truncated = 1;
    }

    if (ends_with(name, ".rels"))
    {
      size_t sz;
      uint8_t* c = docscan_zip_extract(z, i, &sz);
      if (c != NULL)
      {
        docscan_scan_rels(c, sz, name, r);
        record_altchunks(c, sz, r);
        docscan_add_part(r, name, c, sz);
        docscan_zip_free(c);
      }
    }
    else if (ends_with(name, "vbaProject.bin"))
    {
      r->macro_present = 1;
      size_t sz;
      uint8_t* c = docscan_zip_extract(z, i, &sz);
      if (c != NULL)
      {
        docscan_scan_vba_container(c, sz, r);  // decompress VBA -> suspicious?
        docscan_zip_free(c);
      }
    }
    else if (is_body_xml(name))
    {
      size_t sz;
      uint8_t* c = docscan_zip_extract(z, i, &sz);
      if (c != NULL)
      {
        scan_dde(c, sz, r);
        if (strstr(name, "xl/worksheets/"))
          record_excel_formulas(c, sz, r);
        // the body text is NOT handed to the second scan: script rules fire on
        // documents that merely describe attacks (DDE in the text is parsed above)
        docscan_zip_free(c);
      }
    }
    else if (strstr(name, "xl/externalLinks/externalLink") && ends_with(name, ".xml"))
    {
      size_t sz;
      uint8_t* c = docscan_zip_extract(z, i, &sz);
      if (c != NULL)
      {
        record_excel_ddelink(c, sz, r);
        docscan_add_part(r, name, c, sz);
        docscan_zip_free(c);
      }
    }
    else if (is_embedded_ole(name))
    {
      size_t sz;
      uint8_t* c = docscan_zip_extract(z, i, &sz);
      docscan_embedded_t tmp;
      docscan_embedded_t* e = r->n_embedded < DOCSCAN_MAX_EMBEDDED
                                  ? &r->embedded[r->n_embedded++]
                                  : &tmp;
      memset(e, 0, sizeof(*e));
      snprintf(e->name, sizeof(e->name), "%s", name);
      e->size = docscan_zip_entry_size(z, i);
      if (c != NULL)
      {
        scan_embedded_ole(c, sz, e, r);
        docscan_scan_ole_objects(c, sz, name, r);  // Package / Equation / OCX
        docscan_add_part(r, name, c, sz);
        docscan_zip_free(c);
      }
    }
    else if (strstr(name, "/activeX/activeX"))
    {
      size_t sz;
      uint8_t* c = docscan_zip_extract(z, i, &sz);
      if (c != NULL)
      {
        if (ends_with(name, ".xml"))
          record_activex_xml(c, sz, r);
        docscan_add_part(r, name, c, sz);
        docscan_zip_free(c);
      }
    }
    else if (strstr(name, "xl/macrosheets/") && !strstr(name, "/_rels/") &&
             (ends_with(name, ".xml") || ends_with(name, ".bin")))
    {
      r->xlm_macrosheets++;
      size_t sz;
      uint8_t* c = docscan_zip_extract(z, i, &sz);
      if (c != NULL)
      {
        docscan_add_part(r, name, c, sz);
        docscan_zip_free(c);
      }
    }
    else if (strstr(name, "/embeddings/") || is_altchunk_part(name))
    {
      // any other embedded file (docx/xlsx/pdf/bin inside the package) and the
      // documents imported by altChunk (afchunk.rtf / .mht / .htm)
      size_t sz;
      uint8_t* c = docscan_zip_extract(z, i, &sz);
      if (c != NULL)
      {
        docscan_add_part(r, name, c, sz);
        docscan_zip_free(c);
      }
    }
  }

  docscan_zip_close(z);
}
