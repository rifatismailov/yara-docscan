/* DocScan: PDF inspector. Mirrors Inspect-Pdf from the retired PowerShell implementation (doc-scan.ps1).

   The keys (/JS, /JavaScript, /OpenAction, /AA, /Launch, /EmbeddedFile) are looked up as real PDF names,
   not as plain substrings: a plain search finds "/JS" or "/AA" by chance inside compressed stream data
   (images, fonts) and inside longer names (/JSomething), which gave PDF_JS / PDF_OPENACTION false
   positives on ordinary PDFs. The lexer below:
     - reads a name token up to a PDF delimiter and decodes #xx escapes (/J#53 is /JS);
     - skips the data of "stream ... endstream" (only when "stream" follows a dictionary ">>");
     - skips comments (% ... end of line) and literal strings ( ... ), so text that only looks like a
       stream start cannot hide the names after it.
   A stream / string without its end is not skipped (a damaged or crafted file is read on as plain bytes). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypt.h"
#include "dynbuf.h"
#include "inspect.h"
#include "miniz.h"
#include "search.h"

// Dangerous JS = exploit/exec APIs or shellcode markers. Benign viewer / form JS (this.print, app.alert, zoom,
// app.launchURL of a link button, eval of form calculations) is deliberately NOT listed, so ordinary forms
// stay MEDIUM instead of HIGH (quarantine): with streams decoded, the JS of every form is seen.
static int pdf_has_dangerous_js(const uint8_t* d, size_t n)
{
  static const char* sus[] = {
      "exportDataObject", "importDataObject", "getAnnots",
      "submitForm",    "Collab.",          "util.printf",      "getIcon",
      "media.newPlayer", "unescape(",      "String.fromCharCode",
      ".exe",          "powershell",       "cmd.exe",          "rundll32",
      "mshta",         "certutil",         "Net.HTTP",         "SOAP.",
      "heapLib",       "shellcode",        NULL};

  for (int i = 0; sus[i] != NULL; i++)
  {
    if (docscan_contains(d, n, sus[i]))
      return 1;
  }
  return 0;
}

#define PDF_N_JS         0x01
#define PDF_N_JAVASCRIPT 0x02
#define PDF_N_OPENACTION 0x04
#define PDF_N_AA         0x08
#define PDF_N_LAUNCH     0x10
#define PDF_N_EMBEDDED   0x20

#define PDF_MAX_STRING (1u << 20)  // a literal string longer than this is not skipped

static int pdf_is_space(uint8_t c)
{
  return c == 0 || c == 9 || c == 10 || c == 12 || c == 13 || c == 32;
}

static int pdf_is_delim(uint8_t c)
{
  return pdf_is_space(c) || c == '(' || c == ')' || c == '<' || c == '>' || c == '[' ||
         c == ']' || c == '{' || c == '}' || c == '/' || c == '%';
}

static int hexval(uint8_t c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

// "stream" at i is a stream start whose data can be skipped: preceded by ">>" (spaces allowed), followed
// by CR / LF, and not an object stream: /Type /ObjStm holds ordinary objects (dictionaries with /JS ...),
// and an uncompressed one must be read like the rest of the file. obj: index after the last "obj" keyword the
// lexer passed (the start of this stream's dictionary; looked at only within 4 KB)
static int pdf_stream_at(const uint8_t* d, size_t n, size_t i, size_t obj)
{
  if (i + 7 > n || memcmp(d + i, "stream", 6) != 0 || (d[i + 6] != '\r' && d[i + 6] != '\n'))
    return 0;
  size_t k = i;
  while (k > 0 && pdf_is_space(d[k - 1]))
    k--;
  if (k < 2 || d[k - 1] != '>' || d[k - 2] != '>')
    return 0;
  size_t s = obj <= k && k - obj <= 4096 ? obj : (k > 4096 ? k - 4096 : 0);
  // a compressed object stream (/Filter) is binary like any other: skipped
  return docscan_memmem(d + s, k - s, "/ObjStm", 7) == NULL ||
         docscan_memmem(d + s, k - s, "/Filter", 7) != NULL;
}

// end of a literal string starting at d[i] == '(' (index after ')'), or 0 when it does not end soon or
// holds control bytes: then the '(' is a byte of binary data (a stream not recognised), not a string.
// *horizon: a string that ran to its limit without closing sets it there; a caller does not try again before
// it (thousands of unclosed '(' would otherwise rescan the same megabyte each - minutes on a crafted file)
static size_t pdf_string_end(const uint8_t* d, size_t n, size_t i, size_t* horizon)
{
  if (i < *horizon)
    return 0;
  size_t lim = (n - i > PDF_MAX_STRING) ? i + PDF_MAX_STRING : n;
  int depth = 0;
  for (size_t j = i; j < lim; j++)
  {
    if (d[j] < 0x20 && d[j] != '\t' && d[j] != '\n' && d[j] != '\r' && d[j] != '\f' && d[j] != 0)
      return 0;
    if (d[j] == '\\')
      j++;
    else if (d[j] == '(')
      depth++;
    else if (d[j] == ')' && --depth == 0)
      return j + 1;
  }
  *horizon = lim;
  return 0;
}

// the name token at d[i] == '/' (#xx decoded) into out; returns the index after it
static size_t pdf_read_name(const uint8_t* d, size_t n, size_t i, char* out, size_t sz, int* too_long)
{
  size_t k = 0;
  size_t j = i + 1;
  *too_long = 0;
  while (j < n && !pdf_is_delim(d[j]))
  {
    int ch = d[j];
    if (ch == '#' && j + 2 < n && hexval(d[j + 1]) >= 0 && hexval(d[j + 2]) >= 0)
    {
      ch = hexval(d[j + 1]) * 16 + hexval(d[j + 2]);
      j += 3;
    }
    else
      j++;
    if (k < sz - 1)
      out[k++] = (char) ch;
    else
      *too_long = 1;
  }
  out[k] = '\0';
  return j > i + 1 ? j : i + 1;
}

static int pdf_names(const uint8_t* d, size_t n)
{
  static const struct
  {
    const char* name;
    int flag;
  } keys[] = {
      {"JS", PDF_N_JS},
      {"JavaScript", PDF_N_JAVASCRIPT},
      {"OpenAction", PDF_N_OPENACTION},
      {"AA", PDF_N_AA},
      {"Launch", PDF_N_LAUNCH},
      {"EmbeddedFile", PDF_N_EMBEDDED},
      {"EmbeddedFiles", PDF_N_EMBEDDED},
      {NULL, 0}};

  int found = 0;
  size_t i = 0, obj = 0, horizon = 0;
  int no_endstream = 0;  // once there is no "endstream" ahead, there is none for any later stream either
  while (i < n)
  {
    uint8_t c = d[i];

    if (c == 'o' && i + 3 <= n && memcmp(d + i, "obj", 3) == 0)
      obj = i + 3;
    else if (c == 's' && !no_endstream && pdf_stream_at(d, n, i, obj))
    {
      const uint8_t* e = docscan_memmem(d + i + 6, n - i - 6, "endstream", 9);
      if (e != NULL)
      {
        i = (size_t) (e - d) + 9;
        continue;
      }
      no_endstream = 1;
    }
    else if (c == '%')
    {
      while (i < n && d[i] != '\r' && d[i] != '\n') i++;
      continue;
    }
    else if (c == '(')
    {
      size_t e = pdf_string_end(d, n, i, &horizon);
      if (e != 0)
      {
        i = e;
        continue;
      }
    }
    else if (c == '/')
    {
      char name[16];
      int too_long;
      size_t j = pdf_read_name(d, n, i, name, sizeof(name), &too_long);
      for (int t = 0; !too_long && keys[t].name != NULL; t++)
        if (strcmp(name, keys[t].name) == 0)
          found |= keys[t].flag;
      i = j;
      continue;
    }
    i++;
  }
  return found;
}


// ---------------------------------------------------------------------------------------------------------
// Objects: JavaScript, /Launch, embedded files.
//
// The name lexer above reads only what is not compressed. Here the objects are indexed ("N G obj ... endobj"
// and the objects packed in object streams /Type /ObjStm), streams are decoded (FlateDecode, ASCIIHexDecode,
// ASCII85Decode, LZWDecode, RunLengthDecode - another filter: the stream is not read) within a byte budget, and:
//   - every /JS value (a string, a hex string, or a reference to a string / stream) -> part "pdf:js[N]";
//     the dangerous-API check also reads the decoded scripts;
//   - /Launch: the program (/F or /Win /F) and its parameters (/P) -> r->pdf_launch_target;
//   - streams /Type /EmbeddedFile -> part "pdf:embedded[N]!name" (name from the file specification /UF or /F);
//   - XFA forms: <script> elements of the XML -> part "pdf:xfa[N]"; /URI links -> r->pdf_uris (report only).
// Object streams also go through the name lexer: /JS, /OpenAction ... packed there were not seen before.

#define PDF_NONE          ((size_t) -1)
#define PDF_MAX_OBJECTS   200000
#define PDF_MAX_OBJSTM    512
#define PDF_STREAM_MAX    (16u * 1024 * 1024)  // one decoded stream / string
#define PDF_DECODE_BUDGET (96u * 1024 * 1024)  // all decoded streams of one file
#define PDF_MAX_JS        32
#define PDF_MAX_EMB       32
#define PDF_MAX_FILESPEC  64

typedef struct
{
  uint32_t num, gen;
  const uint8_t* p;  // object body: after "obj" up to "endobj" (packed: the object's bytes)
  size_t n;
  int packed;        // from an object stream (never has a stream of its own; its strings are not encrypted)
} pdf_obj;

typedef struct
{
  pdf_obj* obj;
  int n_obj, cap_obj;
  int* map;                        // object number -> index of its last definition (open addressing), map_n slots
  size_t map_n;
  uint8_t* owned[PDF_MAX_OBJSTM];  // decoded object streams (packed objects point into them)
  size_t owned_n[PDF_MAX_OBJSTM];
  int n_owned;
  size_t budget;                   // decoded bytes still allowed
  struct
  {
    uint32_t num;                  // the embedded file stream object
    char name[192];
  } spec[PDF_MAX_FILESPEC];
  int n_spec;
  uint32_t js_done[PDF_MAX_JS];    // referenced script objects already taken
  int n_js_done;
  // encryption (standard security handler, empty user password): 0 none, 1 RC4, 2 AES-128, 3 AES-256
  int crypt;
  uint8_t key[32];
  size_t klen;
  int crypt_meta;                  // /EncryptMetadata (default true)
  uint32_t enc_num;                // the /Encrypt dictionary object: never encrypted
  pdf_obj cur;                     // the object whose strings are being read (their key)
  int cur_set;
} pdf_doc;

static size_t pdf_skip_ws(const uint8_t* d, size_t n, size_t i)
{
  for (;;)
  {
    while (i < n && pdf_is_space(d[i])) i++;
    if (i < n && d[i] == '%')
    {
      while (i < n && d[i] != '\r' && d[i] != '\n') i++;
      continue;
    }
    return i;
  }
}

// the index after the next name /key from i (strings and comments skipped), or PDF_NONE
static size_t pdf_find_name(const uint8_t* d, size_t n, size_t i, const char* key)
{
  size_t horizon = 0;
  while (i < n)
  {
    uint8_t c = d[i];
    if (c == '%')
    {
      while (i < n && d[i] != '\r' && d[i] != '\n') i++;
      continue;
    }
    if (c == '(')
    {
      size_t e = pdf_string_end(d, n, i, &horizon);
      i = e ? e : i + 1;
      continue;
    }
    if (c == '/')
    {
      char nm[64];
      int tl;
      size_t j = pdf_read_name(d, n, i, nm, sizeof(nm), &tl);
      if (!tl && strcmp(nm, key) == 0)
        return j;
      i = j;
      continue;
    }
    i++;
  }
  return PDF_NONE;
}

static int pdf_uint(const uint8_t* d, size_t n, size_t* i, uint32_t* v)
{
  size_t k = *i;
  uint64_t x = 0;
  while (k < n && d[k] >= '0' && d[k] <= '9')
  {
    x = x * 10 + (uint64_t) (d[k] - '0');
    if (x > 0xFFFFFFFFu)
      return 0;
    k++;
  }
  if (k == *i)
    return 0;
  *v = (uint32_t) x;
  *i = k;
  return 1;
}

static int pdf_dict_uint(const uint8_t* d, size_t n, const char* key, uint32_t* v)
{
  size_t i = pdf_find_name(d, n, 0, key);
  if (i == PDF_NONE)
    return 0;
  i = pdf_skip_ws(d, n, i);
  return pdf_uint(d, n, &i, v);
}

// 1 if the value of /Type is the name want
static int pdf_type_is(const uint8_t* d, size_t n, const char* want)
{
  size_t i = pdf_find_name(d, n, 0, "Type");
  if (i == PDF_NONE)
    return 0;
  i = pdf_skip_ws(d, n, i);
  if (i >= n || d[i] != '/')
    return 0;
  char nm[32];
  int tl;
  pdf_read_name(d, n, i, nm, sizeof(nm), &tl);
  return !tl && strcmp(nm, want) == 0;
}

// a reference "N G R" at d[i] (spaces before it allowed)
static int pdf_ref(const uint8_t* d, size_t n, size_t i, uint32_t* num)
{
  uint32_t a, g;
  size_t k = pdf_skip_ws(d, n, i);
  if (!pdf_uint(d, n, &k, &a))
    return 0;
  size_t k2 = k;
  k = pdf_skip_ws(d, n, k);
  if (k == k2 || !pdf_uint(d, n, &k, &g))
    return 0;
  k2 = k;
  k = pdf_skip_ws(d, n, k);
  if (k == k2 || k >= n || d[k] != 'R' || (k + 1 < n && !pdf_is_delim(d[k + 1])))
    return 0;
  *num = a;
  return 1;
}

// literal string at d[i] == '(' decoded into out (escapes, octal, line continuations)
static void pdf_lit_string(const uint8_t* d, size_t n, size_t i, docscan_buf* out)
{
  int depth = 0;
  for (size_t j = i; j < n && out->len < PDF_STREAM_MAX; j++)
  {
    uint8_t c = d[j];
    if (c == '\\' && j + 1 < n)
    {
      uint8_t e = d[++j];
      uint8_t o;
      switch (e)
      {
      case 'n': o = '\n'; break;
      case 'r': o = '\r'; break;
      case 't': o = '\t'; break;
      case 'b': o = '\b'; break;
      case 'f': o = '\f'; break;
      case '\r':
        if (j + 1 < n && d[j + 1] == '\n')
          j++;
        continue;
      case '\n':
        continue;
      default:
        if (e >= '0' && e <= '7')
        {
          int v = e - '0';
          for (int k = 0; k < 2 && j + 1 < n && d[j + 1] >= '0' && d[j + 1] <= '7'; k++)
            v = v * 8 + (d[++j] - '0');
          o = (uint8_t) v;
        }
        else
          o = e;
      }
      docscan_buf_push(out, &o, 1);
      continue;
    }
    if (c == '(')
    {
      if (depth++ == 0)
        continue;
    }
    else if (c == ')')
    {
      if (--depth == 0)
        return;
    }
    docscan_buf_push(out, &c, 1);
  }
}

// hex digits up to '>' (anything else skipped; an odd last digit is followed by 0) into out, at most cap bytes:
// a hex string and the ASCIIHexDecode filter
static void pdf_hex_decode(const uint8_t* s, size_t n, size_t cap, docscan_buf* out)
{
  int hi = -1;
  for (size_t j = 0; j < n && s[j] != '>' && out->len < cap; j++)
  {
    int v = hexval(s[j]);
    if (v < 0)
      continue;
    if (hi < 0)
      hi = v;
    else
    {
      uint8_t b = (uint8_t) (hi << 4 | v);
      docscan_buf_push(out, &b, 1);
      hi = -1;
    }
  }
  if (hi >= 0 && out->len < cap)
  {
    uint8_t b = (uint8_t) (hi << 4);
    docscan_buf_push(out, &b, 1);
  }
}

// hex string at d[i] == '<' decoded into out
static void pdf_hex_string(const uint8_t* d, size_t n, size_t i, docscan_buf* out)
{
  pdf_hex_decode(d + i + 1, n - i - 1, PDF_STREAM_MAX, out);
}

// a text string with a UTF-16 byte order mark -> UTF-8 (anything else is left as it is)
static void pdf_utf16(docscan_buf* b)
{
  if (b->len < 2)
    return;
  int be;
  if (b->p[0] == 0xFE && b->p[1] == 0xFF)
    be = 1;
  else if (b->p[0] == 0xFF && b->p[1] == 0xFE)
    be = 0;
  else
    return;
  docscan_buf o = {0};
  for (size_t i = 2; i + 1 < b->len; i += 2)
  {
    uint32_t c = be ? (uint32_t) (b->p[i] << 8 | b->p[i + 1]) : (uint32_t) (b->p[i + 1] << 8 | b->p[i]);
    if (c >= 0xD800 && c < 0xDC00 && i + 3 < b->len)
    {
      uint32_t c2 = be ? (uint32_t) (b->p[i + 2] << 8 | b->p[i + 3]) : (uint32_t) (b->p[i + 3] << 8 | b->p[i + 2]);
      if (c2 >= 0xDC00 && c2 < 0xE000)
      {
        c = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
        i += 2;
      }
    }
    uint8_t u[4];
    size_t k;
    if (c < 0x80)
    {
      u[0] = (uint8_t) c;
      k = 1;
    }
    else if (c < 0x800)
    {
      u[0] = (uint8_t) (0xC0 | c >> 6);
      u[1] = (uint8_t) (0x80 | (c & 63));
      k = 2;
    }
    else if (c < 0x10000)
    {
      u[0] = (uint8_t) (0xE0 | c >> 12);
      u[1] = (uint8_t) (0x80 | (c >> 6 & 63));
      u[2] = (uint8_t) (0x80 | (c & 63));
      k = 3;
    }
    else
    {
      u[0] = (uint8_t) (0xF0 | c >> 18);
      u[1] = (uint8_t) (0x80 | (c >> 12 & 63));
      u[2] = (uint8_t) (0x80 | (c >> 6 & 63));
      u[3] = (uint8_t) (0x80 | (c & 63));
      k = 4;
    }
    docscan_buf_push(&o, u, k);
  }
  docscan_buf_free(b);
  *b = o;
}

// the dictionary length of an object body and its raw stream data; 0 when there is no stream
static int pdf_stream(const uint8_t* b, size_t n, size_t* dict_n, const uint8_t** sp, size_t* sn)
{
  size_t i = 0;
  *dict_n = n;
  while (i + 6 <= n)
  {
    const uint8_t* s = docscan_memmem(b + i, n - i, "stream", 6);
    if (s == NULL)
      return 0;
    size_t k = (size_t) (s - b);
    size_t e = k + 6;
    size_t q = k;
    while (q > 0 && pdf_is_space(b[q - 1])) q--;
    if (q >= 2 && b[q - 1] == '>' && b[q - 2] == '>' && e < n && (b[e] == '\r' || b[e] == '\n'))
    {
      if (b[e] == '\r')
        e++;
      if (e < n && b[e] == '\n')
        e++;
      const uint8_t* end = docscan_memmem(b + e, n - e, "endstream", 9);
      size_t en = end ? (size_t) (end - b) : n;
      // the end-of-line before "endstream" is not data
      if (en >= e + 2 && b[en - 2] == '\r' && b[en - 1] == '\n')
        en -= 2;
      else if (en > e && (b[en - 1] == '\n' || b[en - 1] == '\r'))
        en--;
      *dict_n = k;
      *sp = b + e;
      *sn = en - e;
      return 1;
    }
    i = k + 6;
  }
  return 0;
}

// FlateDecode with an output cap (zlib header; without it - raw deflate). Damaged / cut data: what was
// decoded before the damage is kept.
static uint8_t* pdf_inflate(const uint8_t* s, size_t n, size_t cap, size_t* on)
{
  for (int pass = 0; pass < 2; pass++)
  {
    tinfl_decompressor dc;
    tinfl_init(&dc);
    int flags = (pass == 0 ? TINFL_FLAG_PARSE_ZLIB_HEADER : 0) | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    size_t oc = n < 1024 ? 4096 : (n > cap / 4 ? cap : n * 4);
    uint8_t* o = (uint8_t*) malloc(oc);
    if (o == NULL)
      return NULL;
    size_t in_ofs = 0, out_len = 0;
    for (;;)
    {
      size_t in_sz = n - in_ofs, out_sz = oc - out_len;
      tinfl_status st = tinfl_decompress(&dc, s + in_ofs, &in_sz, o, o + out_len, &out_sz, flags);
      in_ofs += in_sz;
      out_len += out_sz;
      if (st != TINFL_STATUS_HAS_MORE_OUTPUT || oc >= cap)
        break;
      size_t nc = oc * 2 > cap ? cap : oc * 2;
      uint8_t* no = (uint8_t*) realloc(o, nc);
      if (no == NULL)
        break;
      o = no;
      oc = nc;
    }
    if (out_len > 0)
    {
      *on = out_len;
      return o;
    }
    free(o);
  }
  return NULL;
}

static uint8_t* pdf_ahx(const uint8_t* s, size_t n, size_t cap, size_t* on)
{
  docscan_buf b = {0};
  pdf_hex_decode(s, n, cap, &b);
  *on = b.len;
  return b.p;
}

static uint8_t* pdf_a85(const uint8_t* s, size_t n, size_t cap, size_t* on)
{
  docscan_buf b = {0};
  uint32_t t = 0;
  int k = 0;
  size_t i = (n >= 2 && s[0] == '<' && s[1] == '~') ? 2 : 0;
  for (; i < n && b.len < cap; i++)
  {
    uint8_t c = s[i];
    if (c == '~')
      break;
    if (pdf_is_space(c))
      continue;
    if (c == 'z' && k == 0)
    {
      static const uint8_t z[4] = {0, 0, 0, 0};
      docscan_buf_push(&b, z, 4);
      continue;
    }
    if (c < '!' || c > 'u')
      break;
    t = t * 85 + (uint32_t) (c - '!');
    if (++k == 5)
    {
      uint8_t o[4] = {(uint8_t) (t >> 24), (uint8_t) (t >> 16), (uint8_t) (t >> 8), (uint8_t) t};
      docscan_buf_push(&b, o, 4);
      t = 0;
      k = 0;
    }
  }
  if (k > 1)
  {
    for (int j = k; j < 5; j++)
      t = t * 85 + 84;
    uint8_t o[4] = {(uint8_t) (t >> 24), (uint8_t) (t >> 16), (uint8_t) (t >> 8), (uint8_t) t};
    docscan_buf_push(&b, o, (size_t) (k - 1));
  }
  *on = b.len;
  return b.p;
}

// LZWDecode (EarlyChange 1, the PDF default): 9-12 bit codes, 256 clear, 257 end
static uint8_t* pdf_lzw(const uint8_t* s, size_t n, size_t cap, size_t* on)
{
  docscan_buf b = {0};
  uint16_t prefix[4096];
  uint8_t suffix[4096], first[4096];
  uint8_t stack[4096];
  int next = 258, width = 9, prev = -1;
  uint32_t acc = 0;
  int bits = 0;
  for (int i = 0; i < 256; i++)
  {
    prefix[i] = 0xFFFF;
    suffix[i] = first[i] = (uint8_t) i;
  }
  for (size_t i = 0; i < n && b.len < cap;)
  {
    while (bits < width && i < n)
    {
      acc = acc << 8 | s[i++];
      bits += 8;
    }
    if (bits < width)
      break;
    int code = (int) ((acc >> (bits - width)) & ((1u << width) - 1));
    bits -= width;
    if (code == 256)
    {
      next = 258;
      width = 9;
      prev = -1;
      continue;
    }
    if (code == 257)
      break;
    int cur = code;
    size_t sp = 0;
    if (code >= next)  // the KwKwK case: previous string + its first byte
    {
      if (prev < 0 || code != next)
        break;
      stack[sp++] = first[prev];
      cur = prev;
    }
    while (cur >= 0 && cur != 0xFFFF && sp < sizeof(stack))
    {
      stack[sp++] = suffix[cur];
      cur = cur < 256 ? 0xFFFF : prefix[cur];
    }
    for (size_t k = sp; k > 0; k--)
      docscan_buf_push(&b, &stack[k - 1], 1);
    if (prev >= 0 && next < 4096)
    {
      prefix[next] = (uint16_t) prev;
      suffix[next] = stack[sp - 1];
      first[next] = first[prev];
      next++;
    }
    prev = code;
    if (next + 1 >= (1 << width) && width < 12)  // EarlyChange 1
      width++;
  }
  *on = b.len;
  return b.p;
}

// RunLengthDecode: length byte 0-127 -> copy len+1 bytes, 129-255 -> repeat the next byte 257-len times, 128 end
static uint8_t* pdf_rle(const uint8_t* s, size_t n, size_t cap, size_t* on)
{
  docscan_buf b = {0};
  for (size_t i = 0; i < n && b.len < cap;)
  {
    uint8_t l = s[i++];
    if (l == 128)
      break;
    if (l < 128)
    {
      size_t c = (size_t) l + 1 < n - i ? (size_t) l + 1 : n - i;
      docscan_buf_push(&b, s + i, c);
      i += c;
    }
    else if (i < n)
    {
      for (int k = 0; k < 257 - l; k++)
        docscan_buf_push(&b, s + i, 1);
      i++;
    }
  }
  *on = b.len;
  return b.p;
}

// the filter names of a stream dictionary: count, 0 - none, -1 - not readable (indirect, too many)
static int pdf_filters(const uint8_t* d, size_t n, char f[4][24])
{
  size_t i = pdf_find_name(d, n, 0, "Filter");
  if (i == PDF_NONE)
    return 0;
  i = pdf_skip_ws(d, n, i);
  int tl;
  if (i < n && d[i] == '/')
  {
    pdf_read_name(d, n, i, f[0], 24, &tl);
    return tl ? -1 : 1;
  }
  if (i >= n || d[i] != '[')
    return -1;
  int k = 0;
  for (i++;;)
  {
    i = pdf_skip_ws(d, n, i);
    if (i >= n || d[i] == ']')
      return k;
    if (d[i] != '/' || k >= 4)
      return -1;
    i = pdf_read_name(d, n, i, f[k], 24, &tl);
    if (tl)
      return -1;
    k++;
  }
}

// decrypt the string / stream bytes of object num gen in place; the new length (AES: IV and padding removed)
static size_t pdf_crypt(const pdf_doc* doc, uint32_t num, uint32_t gen, uint8_t* d, size_t n)
{
#if DOCSCAN_CRYPTO
  uint8_t ok[32];
  size_t okl = 32;
  if (doc->crypt == 3)
    memcpy(ok, doc->key, 32);  // AES-256: the file key itself
  else
  {
    uint8_t b[16 + 5 + 4], h[16];
    memcpy(b, doc->key, doc->klen);
    b[doc->klen] = (uint8_t) num;
    b[doc->klen + 1] = (uint8_t) (num >> 8);
    b[doc->klen + 2] = (uint8_t) (num >> 16);
    b[doc->klen + 3] = (uint8_t) gen;
    b[doc->klen + 4] = (uint8_t) (gen >> 8);
    size_t bl = doc->klen + 5;
    if (doc->crypt == 2)
    {
      memcpy(b + bl, "sAlT", 4);
      bl += 4;
    }
    if (!ds_digest(EVP_md5(), h, b, bl, NULL, 0, NULL, 0, NULL, 0))
      return 0;
    okl = doc->klen + 5 < 16 ? doc->klen + 5 : 16;
    memcpy(ok, h, okl);
  }
  if (doc->crypt == 1)
  {
    ds_rc4(ok, okl, d, n);
    return n;
  }
  // AES-CBC: 16-byte IV, then the data, PKCS#7 padding
  if (n < 32)
    return 0;
  size_t cl = (n - 16) / 16 * 16;
  uint8_t* t = (uint8_t*) malloc(cl);
  if (t == NULL || !ds_aes_cbc(ok, doc->crypt == 3 ? 32 : 16, d, d + 16, cl, t, 0))
  {
    free(t);
    return 0;
  }
  size_t pad = t[cl - 1];
  if (pad >= 1 && pad <= 16 && pad <= cl)
    cl -= pad;
  memcpy(d, t, cl);
  free(t);
  return cl;
#else
  (void) doc, (void) num, (void) gen, (void) d;
  return n;
#endif
}

// 1 if the stream of object o is encrypted (not the /Encrypt dictionary, not a cross-reference stream, not
// metadata left in clear by /EncryptMetadata false)
static int pdf_stream_encrypted(const pdf_doc* doc, const pdf_obj* o, const uint8_t* dict, size_t dn);

// decoded stream data (malloc'd, *on bytes) or NULL (unknown filter, budget used up, damaged); o: the object
// the stream belongs to (its key when the file is encrypted), NULL - not encrypted
static uint8_t* pdf_decode(pdf_doc* doc, const pdf_obj* o, const uint8_t* dict, size_t dn, const uint8_t* sp,
                           size_t sn, size_t* on)
{
  uint8_t* plain = NULL;  // the decrypted copy of the raw stream
  if (o != NULL && pdf_stream_encrypted(doc, o, dict, dn))
  {
    plain = (uint8_t*) malloc(sn ? sn : 1);
    if (plain == NULL)
      return NULL;
    memcpy(plain, sp, sn);
    sn = pdf_crypt(doc, o->num, o->gen, plain, sn);
    sp = plain;
  }
  uint8_t* res = NULL;
  size_t rn = 0;
  {
  char f[4][24];
  int nf = pdf_filters(dict, dn, f);
  if (nf < 0 || doc->budget == 0)
    { free(plain); return NULL; }
  size_t cap = doc->budget < PDF_STREAM_MAX ? doc->budget : PDF_STREAM_MAX;
  uint8_t* cur;
  size_t cn;
  if (nf == 0)
  {
    cn = sn > cap ? cap : sn;
    cur = (uint8_t*) malloc(cn ? cn : 1);
    if (cur == NULL)
      { free(plain); return NULL; }
    memcpy(cur, sp, cn);
  }
  else
  {
    cur = NULL;
    cn = sn;
    const uint8_t* in = sp;
    for (int k = 0; k < nf; k++)
    {
      uint8_t* o = NULL;
      size_t olen = 0;
      if (strcmp(f[k], "FlateDecode") == 0 || strcmp(f[k], "Fl") == 0)
        o = pdf_inflate(in, cn, cap, &olen);
      else if (strcmp(f[k], "ASCIIHexDecode") == 0 || strcmp(f[k], "AHx") == 0)
        o = pdf_ahx(in, cn, cap, &olen);
      else if (strcmp(f[k], "ASCII85Decode") == 0 || strcmp(f[k], "A85") == 0)
        o = pdf_a85(in, cn, cap, &olen);
      else if (strcmp(f[k], "LZWDecode") == 0 || strcmp(f[k], "LZW") == 0)
        o = pdf_lzw(in, cn, cap, &olen);
      else if (strcmp(f[k], "RunLengthDecode") == 0 || strcmp(f[k], "RL") == 0)
        o = pdf_rle(in, cn, cap, &olen);
      free(cur);
      if (o == NULL)
        { free(plain); return NULL; }
      cur = o;
      cn = olen > cap ? cap : olen;
      in = cur;
    }
  }
  doc->budget -= cn < doc->budget ? cn : doc->budget;
  res = cur;
  rn = cn;
  }
  free(plain);
  *on = rn;
  return res;
}

static void pdf_add_obj(pdf_doc* doc, uint32_t num, uint32_t gen, const uint8_t* p, size_t n, int packed)
{
  if (doc->n_obj >= PDF_MAX_OBJECTS)
    return;
  if (doc->n_obj == doc->cap_obj)
  {
    int nc = doc->cap_obj ? doc->cap_obj * 2 : 256;
    pdf_obj* no = (pdf_obj*) realloc(doc->obj, (size_t) nc * sizeof(pdf_obj));
    if (no == NULL)
      return;
    doc->obj = no;
    doc->cap_obj = nc;
  }
  pdf_obj* o = &doc->obj[doc->n_obj++];
  o->num = num;
  o->gen = gen;
  o->p = p;
  o->n = n;
  o->packed = packed;
}

// "N G obj" ... "endobj" of the file. "endobj" is searched once per stretch: a file of "obj" keywords without
// it must not rescan the rest of the file for each. An object without "endobj" ends where the next one starts
// (otherwise each of them spans the whole rest of the file and every later look at an object reads it again).
static void pdf_index_file(pdf_doc* doc, const uint8_t* d, size_t n)
{
  size_t i = 0;
  const uint8_t* ahead = NULL;  // the next "endobj" found, or NULL when there is none further on
  int searched = 0;
  int open = -1;                // the last object, when it has no "endobj"
  while (i + 3 <= n)
  {
    const uint8_t* o = docscan_memmem(d + i, n - i, "obj", 3);
    if (o == NULL)
      break;
    size_t k = (size_t) (o - d);
    size_t next = k + 3;
    i = next;
    if (k == 0 || !pdf_is_space(d[k - 1]) || (next < n && !pdf_is_delim(d[next])))
      continue;
    size_t q = k;
    while (q > 0 && pdf_is_space(d[q - 1])) q--;
    size_t g = q;
    while (g > 0 && d[g - 1] >= '0' && d[g - 1] <= '9') g--;
    if (g == q || g == 0 || !pdf_is_space(d[g - 1]))
      continue;
    size_t r = g;
    while (r > 0 && pdf_is_space(d[r - 1])) r--;
    size_t s = r;
    while (s > 0 && d[s - 1] >= '0' && d[s - 1] <= '9') s--;
    uint32_t num;
    size_t t = s;
    if (s == r || (s > 0 && !pdf_is_delim(d[s - 1])) || !pdf_uint(d, r, &t, &num))
      continue;
    if (!searched || (ahead != NULL && ahead < d + next))
    {
      ahead = docscan_memmem(d + next, n - next, "endobj", 6);
      searched = 1;
    }
    const uint8_t* e = ahead;
    size_t end = e ? (size_t) (e - d) : n;
    uint32_t gen = 0;
    size_t gp = g;
    pdf_uint(d, q, &gp, &gen);
    if (open >= 0 && doc->obj[open].p + doc->obj[open].n > d + s)
      doc->obj[open].n = (size_t) (d + s - doc->obj[open].p);
    int before = doc->n_obj;
    pdf_add_obj(doc, num, gen, d + next, end - next, 0);
    open = e == NULL && doc->n_obj > before ? doc->n_obj - 1 : -1;
    if (e != NULL)
      i = end + 6;
  }
}

// an object stream: decoded, its objects added to the index
static void pdf_open_objstm(pdf_doc* doc, pdf_obj o)
{
  size_t dn, sn;
  const uint8_t* sp;
  uint32_t cnt, first;
  if (doc->n_owned >= PDF_MAX_OBJSTM || o.packed || !pdf_stream(o.p, o.n, &dn, &sp, &sn) ||
      !pdf_type_is(o.p, dn, "ObjStm") || !pdf_dict_uint(o.p, dn, "N", &cnt) ||
      !pdf_dict_uint(o.p, dn, "First", &first))
    return;
  size_t un;
  uint8_t* u = pdf_decode(doc, &o, o.p, dn, sp, sn, &un);
  if (u == NULL)
    return;
  if (un == 0 || first > un)
  {
    free(u);
    return;
  }
  doc->owned[doc->n_owned] = u;
  doc->owned_n[doc->n_owned++] = un;
  size_t h = 0;
  uint32_t prev_num = 0, prev_off = 0;
  int have = 0;
  for (uint32_t k = 0; k < cnt && k < PDF_MAX_OBJECTS; k++)
  {
    uint32_t num, off;
    h = pdf_skip_ws(u, first, h);
    if (!pdf_uint(u, first, &h, &num))
      break;
    h = pdf_skip_ws(u, first, h);
    if (!pdf_uint(u, first, &h, &off))
      break;
    if (have && off >= prev_off && (size_t) first + off <= un)
      pdf_add_obj(doc, prev_num, 0, u + first + prev_off, off - prev_off, 1);
    prev_num = num;
    prev_off = off;
    have = 1;
  }
  if (have && (size_t) first + prev_off <= un)
    pdf_add_obj(doc, prev_num, 0, u + first + prev_off, un - first - prev_off, 1);
}

static size_t pdf_slot(const pdf_doc* doc, uint32_t num)
{
  return (size_t) (num * 2654435761u) & (doc->map_n - 1);
}

// the index (num -> last definition) once all objects are known; without memory for it pdf_get scans
static void pdf_build_map(pdf_doc* doc)
{
  size_t m = 64;
  while (m < (size_t) doc->n_obj * 2)
    m <<= 1;
  free(doc->map);
  doc->map = (int*) malloc(m * sizeof(int));
  doc->map_n = doc->map ? m : 0;
  if (doc->map == NULL)
    return;
  memset(doc->map, 0xFF, m * sizeof(int));  // -1: empty
  for (int i = 0; i < doc->n_obj; i++)
  {
    size_t h = pdf_slot(doc, doc->obj[i].num);
    while (doc->map[h] >= 0 && doc->obj[doc->map[h]].num != doc->obj[i].num)
      h = (h + 1) & (m - 1);
    doc->map[h] = i;  // a later definition replaces an earlier one (incremental updates)
  }
}

static const pdf_obj* pdf_get(const pdf_doc* doc, uint32_t num)
{
  if (doc->map != NULL)
  {
    for (size_t h = pdf_slot(doc, num); doc->map[h] >= 0; h = (h + 1) & (doc->map_n - 1))
      if (doc->obj[doc->map[h]].num == num)
        return &doc->obj[doc->map[h]];
    return NULL;
  }
  for (int i = doc->n_obj - 1; i >= 0; i--)  // the last definition wins (incremental updates)
    if (doc->obj[i].num == num)
      return &doc->obj[i];
  return NULL;
}

// a direct string value at d[i] into out (nothing for anything else); decrypted with the key of doc->cur
// when the file is encrypted (doc NULL: raw, e.g. the /O /U values of the /Encrypt dictionary)
static int pdf_direct_text(pdf_doc* doc, const uint8_t* d, size_t n, size_t i, docscan_buf* out)
{
  size_t start = out->len;
  i = pdf_skip_ws(d, n, i);
  if (i < n && d[i] == '(')
    pdf_lit_string(d, n, i, out);
  else if (i + 1 < n && d[i] == '<' && d[i + 1] != '<')
    pdf_hex_string(d, n, i, out);
  else
    return 0;
  if (doc != NULL && doc->crypt && doc->cur_set && !doc->cur.packed && doc->cur.num != doc->enc_num &&
      out->len > start)
    out->len = start + pdf_crypt(doc, doc->cur.num, doc->cur.gen, out->p + start, out->len - start);
  if (doc != NULL)
    pdf_utf16(out);
  return 1;
}

// the value at d[i] as text: a string, or a reference to a string, a stream (decoded) or a file
// specification (its /UF or /F)
static void pdf_value_text(pdf_doc* doc, const uint8_t* d, size_t n, size_t i, docscan_buf* out, int depth)
{
  if (pdf_direct_text(doc, d, n, i, out))
    return;
  uint32_t num;
  if (depth >= 3 || doc->budget == 0 || !pdf_ref(d, n, i, &num))
    return;
  const pdf_obj* o = pdf_get(doc, num);
  if (o == NULL)
    return;
  size_t had = out->len;
  // the strings of the referenced object are read with its key
  pdf_obj saved = doc->cur;
  int saved_set = doc->cur_set;
  doc->cur = *o;
  doc->cur_set = 1;
  size_t dn, sn;
  const uint8_t* sp;
  if (!o->packed && pdf_stream(o->p, o->n, &dn, &sp, &sn))
  {
    size_t un;
    uint8_t* u = pdf_decode(doc, o, o->p, dn, sp, sn, &un);
    if (u != NULL)
    {
      docscan_buf_push(out, u, un);
      free(u);
      pdf_utf16(out);
    }
  }
  else
  {
    size_t k = pdf_skip_ws(o->p, o->n, 0);
    if (k + 1 < o->n && o->p[k] == '<' && o->p[k + 1] == '<')
    {
      size_t f = pdf_find_name(o->p, o->n, k, "UF");
      if (f == PDF_NONE)
        f = pdf_find_name(o->p, o->n, k, "F");
      if (f != PDF_NONE)
        pdf_value_text(doc, o->p, o->n, f, out, depth + 1);
    }
    else
      pdf_value_text(doc, o->p, o->n, k, out, depth + 1);
    // a string read through a reference costs the budget like a decoded stream: thousands of references to
    // one big string must not read it thousands of times
    size_t got = out->len - had;
    doc->budget -= got < doc->budget ? got : doc->budget;
  }
  doc->cur = saved;
  doc->cur_set = saved_set;
}

// printable one-line copy (control characters -> space), appended to dst
static void pdf_append_line(char* dst, size_t sz, const uint8_t* s, size_t n)
{
  size_t l = strlen(dst);
  for (size_t i = 0; i < n && l + 1 < sz; i++)
    dst[l++] = s[i] < 0x20 ? ' ' : (char) s[i];
  dst[l] = '\0';
}

static void pdf_take_js(pdf_doc* doc, const uint8_t* d, size_t n, docscan_result_t* r, int* dangerous)
{
  size_t i = 0;
  while (r->pdf_js_scripts < PDF_MAX_JS && (i = pdf_find_name(d, n, i, "JS")) != PDF_NONE)
  {
    uint32_t num;
    if (pdf_ref(d, n, i, &num))  // a script object referenced twice is taken once
    {
      int seen = 0;
      for (int k = 0; k < doc->n_js_done; k++)
        seen |= doc->js_done[k] == num;
      if (seen)
        continue;
      if (doc->n_js_done < PDF_MAX_JS)
        doc->js_done[doc->n_js_done++] = num;
    }
    docscan_buf js = {0};
    pdf_value_text(doc, d, n, i, &js, 0);
    if (js.len > 0)
    {
      char pn[32];
      snprintf(pn, sizeof(pn), "pdf:js[%d]", r->pdf_js_scripts++);
      docscan_add_part(r, pn, js.p, js.len);
      if (pdf_has_dangerous_js(js.p, js.len))
        *dangerous = 1;
    }
    docscan_buf_free(&js);
  }
}

static void pdf_take_launch(pdf_doc* doc, const uint8_t* d, size_t n, docscan_result_t* r)
{
  if (r->pdf_launch_target[0] || pdf_find_name(d, n, 0, "Launch") == PDF_NONE)
    return;
  size_t w = pdf_find_name(d, n, 0, "Win");  // /Win << /F (cmd.exe) /P (params) >>
  const uint8_t* s = w != PDF_NONE ? d + w : d;
  size_t sn = w != PDF_NONE ? n - w : n;
  docscan_buf f = {0}, p = {0};
  size_t i = pdf_find_name(s, sn, 0, "F");
  if (i != PDF_NONE)
  {
    size_t v = pdf_skip_ws(s, sn, i);
    if (v + 1 < sn && s[v] == '<' && s[v + 1] == '<')  // an inline file specification
    {
      size_t u = pdf_find_name(s, sn, v + 2, "UF");
      if (u == PDF_NONE)
        u = pdf_find_name(s, sn, v + 2, "F");
      if (u != PDF_NONE)
        pdf_value_text(doc, s, sn, u, &f, 0);
    }
    else
      pdf_value_text(doc, s, sn, i, &f, 0);
  }
  if ((i = pdf_find_name(s, sn, 0, "P")) != PDF_NONE)
    pdf_direct_text(doc, s, sn, i, &p);
  pdf_append_line(r->pdf_launch_target, sizeof(r->pdf_launch_target), f.p, f.len);
  if (p.len > 0)
  {
    pdf_append_line(r->pdf_launch_target, sizeof(r->pdf_launch_target), (const uint8_t*) " ", 1);
    pdf_append_line(r->pdf_launch_target, sizeof(r->pdf_launch_target), p.p, p.len);
  }
  if (!r->pdf_launch_target[0])
    snprintf(r->pdf_launch_target, sizeof(r->pdf_launch_target), "?");  // a /Launch without a readable target
  docscan_buf_free(&f);
  docscan_buf_free(&p);
}

// a file specification: /EF << /F N 0 R >> plus its name (/UF, else /F as a string)
static void pdf_take_filespec(pdf_doc* doc, const uint8_t* d, size_t n)
{
  size_t e = pdf_find_name(d, n, 0, "EF");
  if (e == PDF_NONE || doc->n_spec >= PDF_MAX_FILESPEC)
    return;
  size_t v = pdf_skip_ws(d, n, e);
  if (v + 1 >= n || d[v] != '<' || d[v + 1] != '<')
    return;
  size_t f = pdf_find_name(d, n, v + 2, "F");
  if (f == PDF_NONE)
    f = pdf_find_name(d, n, v + 2, "UF");
  uint32_t num;
  if (f == PDF_NONE || !pdf_ref(d, n, f, &num))
    return;
  docscan_buf nm = {0};
  size_t u = pdf_find_name(d, n, 0, "UF");
  if (u == PDF_NONE || !pdf_direct_text(doc, d, n, u, &nm) || nm.len == 0)
  {
    docscan_buf_free(&nm);
    u = pdf_find_name(d, n, 0, "F");
    if (u != PDF_NONE && u < e)
      pdf_direct_text(doc, d, n, u, &nm);
  }
  doc->spec[doc->n_spec].num = num;
  doc->spec[doc->n_spec].name[0] = '\0';
  // only the base name: no path separators in a part name
  size_t b = 0;
  for (size_t k = 0; k < nm.len; k++)
    if (nm.p[k] == '/' || nm.p[k] == '\\' || nm.p[k] == ':')
      b = k + 1;
  if (nm.len > b)
    pdf_append_line(doc->spec[doc->n_spec].name, sizeof(doc->spec[0].name), nm.p + b, nm.len - b);
  doc->n_spec++;
  docscan_buf_free(&nm);
}

static void pdf_take_embedded(pdf_doc* doc, const pdf_obj* o, docscan_result_t* r)
{
  size_t dn, sn;
  const uint8_t* sp;
  if (o->packed || r->pdf_embedded_files >= PDF_MAX_EMB || !pdf_stream(o->p, o->n, &dn, &sp, &sn))
    return;
  const char* name = NULL;
  for (int k = 0; k < doc->n_spec; k++)
    if (doc->spec[k].num == o->num)
      name = doc->spec[k].name;
  if (name == NULL && !pdf_type_is(o->p, dn, "EmbeddedFile"))
    return;
  size_t un;
  uint8_t* u = pdf_decode(doc, o, o->p, dn, sp, sn, &un);
  if (u == NULL)
    return;
  if (un > 0)
  {
    char pn[256];
    snprintf(pn, sizeof(pn), "pdf:embedded[%d]!%s", r->pdf_embedded_files++, name && name[0] ? name : "file");
    docscan_add_part(r, pn, u, un);
    r->pdf_embedded = 1;
  }
  free(u);
}

// ---- encryption: the standard security handler with an empty user password ----
// Most encrypted PDFs open without asking (only the owner password is set) - malware uses that to hide its
// JavaScript from scanners. The file key is computed for the empty password (R2-R4: MD5 + RC4, Algorithm 2;
// R5 / R6: SHA-256 / Algorithm 2.B with SHA-384 / SHA-512 rounds) and checked against /U; strings and streams
// are then decrypted with the key of their object (RC4, AES-128) or the file key (AES-256). A file that needs
// a user password stays unread: r->pdf_encrypted = 2.

static int pdf_stream_encrypted(const pdf_doc* doc, const pdf_obj* o, const uint8_t* dict, size_t dn)
{
  if (!doc->crypt || o->packed || o->num == doc->enc_num || pdf_type_is(dict, dn, "XRef"))
    return 0;
  return doc->crypt_meta || !pdf_type_is(dict, dn, "Metadata");
}

#if DOCSCAN_CRYPTO
static const uint8_t pdf_pad[32] = {0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E,
                                    0x56, 0xFF, 0xFA, 0x01, 0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68,
                                    0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A};

// Algorithm 2.B (R6) for the empty password; R5: one SHA-256. out: 32 bytes
static int pdf_hash6(int rev, const uint8_t* salt, uint8_t* out)
{
  uint8_t k[64];
  if (!ds_digest(EVP_sha256(), k, salt, 8, NULL, 0, NULL, 0, NULL, 0))
    return 0;
  if (rev == 5)
  {
    memcpy(out, k, 32);
    return 1;
  }
  size_t kl = 32;
  uint8_t k1[64 * 64], e[64 * 64];
  for (int round = 0;; round++)
  {
    for (int j = 0; j < 64; j++)  // (password "" + K + no user data) x 64
      memcpy(k1 + j * kl, k, kl);
    size_t l = 64 * kl;
    if (!ds_aes_cbc(k, 16, k + 16, k1, l, e, 1))
      return 0;
    int sum = 0;
    for (int j = 0; j < 16; j++)
      sum += e[j];
    const EVP_MD* md = sum % 3 == 0 ? EVP_sha256() : sum % 3 == 1 ? EVP_sha384() : EVP_sha512();
    kl = sum % 3 == 0 ? 32 : sum % 3 == 1 ? 48 : 64;
    if (!ds_digest(md, k, e, l, NULL, 0, NULL, 0, NULL, 0))
      return 0;
    if (round >= 63 && e[l - 1] <= round + 1 - 32)
      break;
    if (round > 1000)
      return 0;
  }
  memcpy(out, k, 32);
  return 1;
}
#endif

// a string value of the /Encrypt dictionary (raw bytes, not decrypted)
static size_t pdf_enc_str(const uint8_t* d, size_t n, const char* key, uint8_t* out, size_t sz)
{
  size_t i = pdf_find_name(d, n, 0, key);
  docscan_buf b = {0};
  size_t l = 0;
  if (i != PDF_NONE && pdf_direct_text(NULL, d, n, i, &b))
  {
    l = b.len < sz ? b.len : sz;
    if (l > 0)  // an empty string has no buffer (memcpy from NULL is UB)
      memcpy(out, b.p, l);
  }
  docscan_buf_free(&b);
  return l;
}

static void pdf_setup_crypt(pdf_doc* doc, const uint8_t* data, size_t size, docscan_result_t* r)
{
  // the last /Encrypt and /ID of the file (trailer or cross-reference stream; the latest update wins)
  uint32_t enc = 0;
  int have = 0;
  const uint8_t* ed = NULL;
  size_t en = 0;
  uint8_t id[64];
  size_t idl = 0;
  for (size_t i = 0; (i = pdf_find_name(data, size, i, "Encrypt")) != PDF_NONE;)
  {
    size_t v = pdf_skip_ws(data, size, i);
    if (pdf_ref(data, size, i, &enc))
      have = 1, ed = NULL;
    else if (v + 1 < size && data[v] == '<' && data[v + 1] == '<')
      have = 1, ed = data + v, en = size - v < 4096 ? size - v : 4096;
  }
  for (size_t i = 0; (i = pdf_find_name(data, size, i, "ID")) != PDF_NONE;)
  {
    size_t v = pdf_skip_ws(data, size, i);
    if (v < size && data[v] == '[')
    {
      docscan_buf b = {0};
      if (pdf_direct_text(NULL, data, size, v + 1, &b))
      {
        idl = b.len < sizeof(id) ? b.len : sizeof(id);
        if (idl > 0)  // an empty string (e.g. "<>" or bad hex) has no buffer: memcpy(id, NULL, 0) is UB
          memcpy(id, b.p, idl);
      }
      docscan_buf_free(&b);
    }
  }
  if (!have)
    return;
  r->pdf_encrypted = 2;  // until the empty password is proven to open it
  if (ed == NULL)
  {
    const pdf_obj* o = pdf_get(doc, enc);
    if (o == NULL)
      return;
    ed = o->p;
    en = o->n;
    doc->enc_num = enc;
  }
  size_t f = pdf_find_name(ed, en, 0, "Filter");
  char nm[32];
  int tl;
  f = f == PDF_NONE ? PDF_NONE : pdf_skip_ws(ed, en, f);
  if (f == PDF_NONE || f >= en || ed[f] != '/')
    return;
  pdf_read_name(ed, en, f, nm, sizeof(nm), &tl);
  if (strcmp(nm, "Standard") != 0)
    return;
  uint32_t v = 0, rev = 0, len = 40;
  pdf_dict_uint(ed, en, "V", &v);
  pdf_dict_uint(ed, en, "R", &rev);
  pdf_dict_uint(ed, en, "Length", &len);
  int32_t perm = 0;
  size_t pi = pdf_find_name(ed, en, 0, "P");
  if (pi != PDF_NONE)
  {
    pi = pdf_skip_ws(ed, en, pi);
    int neg = pi < en && ed[pi] == '-';
    uint32_t pv = 0;
    pi += neg;
    pdf_uint(ed, en, &pi, &pv);
    perm = neg ? -(int32_t) pv : (int32_t) pv;
  }
  size_t mi = pdf_find_name(ed, en, 0, "EncryptMetadata");
  doc->crypt_meta = !(mi != PDF_NONE && pdf_skip_ws(ed, en, mi) + 5 <= en &&
                      memcmp(ed + pdf_skip_ws(ed, en, mi), "false", 5) == 0);
  int aes = 0;
  size_t ci = pdf_find_name(ed, en, 0, "CFM");
  if (ci != PDF_NONE && (ci = pdf_skip_ws(ed, en, ci)) < en && ed[ci] == '/')
  {
    pdf_read_name(ed, en, ci, nm, sizeof(nm), &tl);
    aes = strcmp(nm, "AESV2") == 0 ? 2 : strcmp(nm, "AESV3") == 0 ? 3 : 0;
  }
  uint8_t o_[48], u_[48], ue[32];
  size_t ol = pdf_enc_str(ed, en, "O", o_, sizeof(o_));
  size_t ul = pdf_enc_str(ed, en, "U", u_, sizeof(u_));
#if DOCSCAN_CRYPTO
  if (rev >= 2 && rev <= 4 && ol >= 32 && ul >= 16)
  {
    size_t n = rev == 2 ? 5 : len / 8;
    if (n < 5 || n > 16)
      n = rev == 2 ? 5 : 16;
    uint8_t p4[4] = {(uint8_t) perm, (uint8_t) (perm >> 8), (uint8_t) (perm >> 16), (uint8_t) (perm >> 24)};
    static const uint8_t ff[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    uint8_t k[16];
    uint8_t buf[32 + 32 + 4];
    memcpy(buf, pdf_pad, 32);
    memcpy(buf + 32, o_, 32);
    memcpy(buf + 64, p4, 4);
    if (!ds_digest(EVP_md5(), k, buf, sizeof(buf), id, idl, rev >= 4 && !doc->crypt_meta ? ff : NULL, 4, NULL, 0))
      return;
    for (int j = 0; rev >= 3 && j < 50; j++)
      if (!ds_digest(EVP_md5(), k, k, n, NULL, 0, NULL, 0, NULL, 0))
        return;
    // check: R2 - RC4(key, padding) == U; R3/R4 - MD5(padding + ID) through RC4 with key ^ 0..19 == U[0:16]
    uint8_t x[32];
    int good;
    if (rev == 2)
    {
      memcpy(x, pdf_pad, 32);
      ds_rc4(k, n, x, 32);
      good = memcmp(x, u_, 32 < ul ? 32 : ul) == 0;
    }
    else
    {
      if (!ds_digest(EVP_md5(), x, pdf_pad, 32, id, idl, NULL, 0, NULL, 0))
        return;
      for (int j = 0; j < 20; j++)
      {
        uint8_t kj[16];
        for (size_t b = 0; b < n; b++)
          kj[b] = (uint8_t) (k[b] ^ j);
        ds_rc4(kj, n, x, 16);
      }
      good = memcmp(x, u_, 16) == 0;
    }
    if (!good)
      return;
    memcpy(doc->key, k, n);
    doc->klen = n;
    doc->crypt = (v >= 4 && aes == 2) ? 2 : 1;
    r->pdf_encrypted = 1;
  }
  else if ((rev == 5 || rev == 6) && ul >= 48 && pdf_enc_str(ed, en, "UE", ue, sizeof(ue)) == 32)
  {
    uint8_t h[32], ik[32], zero[16] = {0};
    if (!pdf_hash6((int) rev, u_ + 32, h) || memcmp(h, u_, 32) != 0)  // validation salt
      return;
    if (!pdf_hash6((int) rev, u_ + 40, ik) || !ds_aes_cbc(ik, 32, zero, ue, 32, doc->key, 0))  // key salt
      return;
    doc->klen = 32;
    doc->crypt = 3;
    r->pdf_encrypted = 1;
  }
#else
  (void) v, (void) rev, (void) len, (void) perm, (void) aes, (void) ol, (void) ul, (void) ue, (void) idl;
#endif
}

// XML text with entities decoded (&lt; &gt; &amp; &quot; &apos; &#N; &#xN;; other characters as they are)
static void pdf_xml_text(const uint8_t* s, size_t n, docscan_buf* out)
{
  for (size_t i = 0; i < n; i++)
  {
    uint8_t c = s[i];
    if (c == '&')
    {
      static const struct { const char* e; uint8_t c; } ents[] = {
          {"&lt;", '<'}, {"&gt;", '>'}, {"&amp;", '&'}, {"&quot;", '"'}, {"&apos;", '\''}};
      int hit = 0;
      for (size_t t = 0; t < sizeof(ents) / sizeof(ents[0]) && !hit; t++)
      {
        size_t el = strlen(ents[t].e);
        if (n - i >= el && memcmp(s + i, ents[t].e, el) == 0)
        {
          docscan_buf_push(out, &ents[t].c, 1);
          i += el - 1;
          hit = 1;
        }
      }
      if (!hit && i + 3 < n && s[i + 1] == '#')
      {
        size_t j = i + 2;
        int hex = j < n && (s[j] == 'x' || s[j] == 'X');
        uint32_t v = 0;
        for (j += hex; j < n && j < i + 12 && s[j] != ';'; j++)
          v = hex ? v * 16 + (uint32_t) (hexval(s[j]) < 0 ? 0 : hexval(s[j])) : v * 10 + (uint32_t) (s[j] - '0');
        if (j < n && s[j] == ';')
        {
          uint8_t o = v < 0x80 ? (uint8_t) v : '?';
          docscan_buf_push(out, &o, 1);
          i = j;
          hit = 1;
        }
      }
      if (hit)
        continue;
    }
    docscan_buf_push(out, &c, 1);
  }
}

// XFA forms: /XFA is a stream or an array of (name) stream pairs; the XML holds <script> elements
// (JavaScript or FormCalc) -> parts "pdf:xfa[N]", checked like /JS
static void pdf_take_xfa(pdf_doc* doc, const uint8_t* d, size_t n, docscan_result_t* r, int* dangerous)
{
  size_t i = pdf_find_name(d, n, 0, "XFA");
  if (i == PDF_NONE)
    return;
  docscan_buf xml = {0};
  size_t v = pdf_skip_ws(d, n, i);
  size_t stop = v + 1;
  if (v < n && d[v] == '[')  // the array ends at ']'; strings inside it are skipped by pdf_ref
    for (stop = v + 1; stop < n && d[stop] != ']'; stop++) {}
  for (size_t k = v; k < stop && k < n && xml.len < PDF_STREAM_MAX; k++)
  {
    uint32_t num;
    if ((k == v || d[k - 1] == ' ' || d[k - 1] == '[' || d[k - 1] == ')' || d[k - 1] == '\n' || d[k - 1] == '\r') &&
        pdf_ref(d, n, k, &num))
    {
      pdf_value_text(doc, d, n, k, &xml, 0);
      while (k < n && d[k] != 'R') k++;  // past this reference
    }
  }
  size_t p = 0;
  while (xml.p != NULL && p < xml.len && r->pdf_js_scripts < PDF_MAX_JS)
  {
    const uint8_t* a = docscan_memmem(xml.p + p, xml.len - p, "<script", 7);
    if (a == NULL)
      break;
    size_t s0 = (size_t) (a - xml.p);
    const uint8_t* gt = (const uint8_t*) memchr(a, '>', xml.len - s0);
    if (gt == NULL)
      break;
    size_t b0 = (size_t) (gt - xml.p) + 1;
    p = b0;
    if (gt[-1] == '/')
      continue;  // <script ... /> - empty
    const uint8_t* e = docscan_memmem(xml.p + b0, xml.len - b0, "</script>", 9);
    size_t e0 = e ? (size_t) (e - xml.p) : xml.len;
    docscan_buf js = {0};
    pdf_xml_text(xml.p + b0, e0 - b0, &js);
    if (js.len > 0)
    {
      char pn[32];
      snprintf(pn, sizeof(pn), "pdf:xfa[%d]", r->pdf_js_scripts++);
      docscan_add_part(r, pn, js.p, js.len);
      if (pdf_has_dangerous_js(js.p, js.len))
        *dangerous = 1;
    }
    docscan_buf_free(&js);
    p = e0;
  }
  docscan_buf_free(&xml);
}

// /URI actions -> r->pdf_uris, one per line (shown in the objects report; a link alone is no finding)
static void pdf_take_uri(pdf_doc* doc, const uint8_t* d, size_t n, docscan_result_t* r)
{
  size_t i = 0;
  while ((i = pdf_find_name(d, n, i, "URI")) != PDF_NONE)
  {
    docscan_buf u = {0};
    if (pdf_direct_text(doc, d, n, i, &u) && u.len > 0)
    {
      char line[300] = "";
      pdf_append_line(line, sizeof(line), u.p, u.len);
      size_t l = strlen(r->pdf_uris);
      if (strstr(r->pdf_uris, line) == NULL && l + strlen(line) + 2 < sizeof(r->pdf_uris))
        snprintf(r->pdf_uris + l, sizeof(r->pdf_uris) - l, "%s\n", line);
    }
    docscan_buf_free(&u);
  }
}

void docscan_inspect_pdf(const uint8_t* data, size_t size, docscan_result_t* r)
{
  int names = pdf_names(data, size);
  int dangerous = 0;

  pdf_doc* doc = (pdf_doc*) calloc(1, sizeof(pdf_doc));
  if (doc != NULL)
  {
    doc->budget = PDF_DECODE_BUDGET;
    pdf_index_file(doc, data, size);
    doc->crypt_meta = 1;
    pdf_setup_crypt(doc, data, size, r);  // before the object streams: they are encrypted streams too
    int n_file = doc->n_obj;
    for (int k = 0; k < n_file; k++)
      pdf_open_objstm(doc, doc->obj[k]);  // a copy: the index grows (realloc) meanwhile
    pdf_build_map(doc);
    for (int k = 0; k < doc->n_owned; k++)
      names |= pdf_names(doc->owned[k], doc->owned_n[k]);

    for (int pass = 0; pass < 2; pass++)  // file specifications first: they name the embedded files
    {
      for (int k = 0; k < doc->n_obj; k++)
      {
        pdf_obj o = doc->obj[k];
        size_t dn = o.n, sn;
        const uint8_t* sp;
        if (!o.packed)
          pdf_stream(o.p, o.n, &dn, &sp, &sn);
        doc->cur = o;
        doc->cur_set = 1;
        if (pass == 0)
          pdf_take_filespec(doc, o.p, dn);
        else
        {
          pdf_take_js(doc, o.p, dn, r, &dangerous);
          pdf_take_launch(doc, o.p, dn, r);
          pdf_take_xfa(doc, o.p, dn, r, &dangerous);
          pdf_take_uri(doc, o.p, dn, r);
          pdf_take_embedded(doc, &doc->obj[k], r);
        }
      }
    }

    for (int k = 0; k < doc->n_owned; k++)
      free(doc->owned[k]);
    free(doc->map);
    free(doc->obj);
    free(doc);
  }

  int js = (names & (PDF_N_JS | PDF_N_JAVASCRIPT)) != 0 || r->pdf_js_scripts > 0;
  int autoact = (names & (PDF_N_OPENACTION | PDF_N_AA)) != 0;
  int launch = (names & PDF_N_LAUNCH) != 0;
  int embed = (names & PDF_N_EMBEDDED) != 0;

  if (launch)
    r->pdf_launch = 1;  // runs an external program — HIGH

  if (js && (dangerous || pdf_has_dangerous_js(data, size)))
    r->pdf_js_auto = 1;  // exploit/exec JS — HIGH
  else if (js)
    r->pdf_js = 1;  // JS present but not obviously malicious — MEDIUM

  if (autoact && !js)
    r->pdf_openaction = 1;  // auto-action without JS — MEDIUM

  if (embed)
    r->pdf_embedded = 1;  // MEDIUM
}
