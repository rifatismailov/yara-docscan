/* DocScan: facts about objects inside a CFB (OLE compound file):
   an OOXML embedding (oleObject*.bin) or a whole legacy Office file.
     "\x01Ole10Native"  -> OLE Package: the carried file name
     "Equation Native"  -> Equation Editor 3.0 object (CVE-2017-11882 family)
     "\x03OCXNAME"      -> ActiveX control
     "Workbook"/"Book"  -> BIFF8 BOUNDSHEET records of type "macro sheet" (XLM)
   Facts only; docscan-policy.yar decides what they mean. Bounds-checked. */

#include "inspect.h"
#include "search.h"
#include "cfb.h"
#include "crypt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
  const char* source;
  docscan_result_t* r;
} ole_ctx;

static void add_activex(docscan_result_t* r, const char* id)
{
  for (int i = 0; i < r->n_activex; i++)
    if (strcmp(r->activex[i], id) == 0)
      return;
  if (r->n_activex < DOCSCAN_MAX_ACTIVEX)
    snprintf(r->activex[r->n_activex++], sizeof(r->activex[0]), "%s", id);
}

// Copy a NUL-terminated ANSI string from d[*p..n) (at most out_sz-1 chars).
static int take_cstr(const uint8_t* d, size_t n, size_t* p, char* out, size_t out_sz)
{
  size_t k = 0;
  while (*p < n && d[*p] != 0)
  {
    if (k + 1 < out_sz)
      out[k++] = (d[*p] >= 0x20 && d[*p] < 0x7F) ? (char) d[*p] : '?';
    (*p)++;
  }
  out[k] = '\0';
  if (*p >= n)
    return -1;
  (*p)++;  // skip NUL
  return 0;
}

void docscan_add_part(docscan_result_t* r, const char* name, const uint8_t* d, size_t n)
{
  if (d == NULL || n == 0)
    return;
  if (r->n_parts >= DOCSCAN_MAX_PARTS || r->parts_bytes >= DOCSCAN_PARTS_BUDGET)
  {
    r->parts_truncated = 1;
    return;
  }
  if (n > DOCSCAN_PART_MAX)
  {
    n = DOCSCAN_PART_MAX;
    r->parts_truncated = 1;
  }
  if (n > DOCSCAN_PARTS_BUDGET - r->parts_bytes)
  {
    n = DOCSCAN_PARTS_BUDGET - r->parts_bytes;
    r->parts_truncated = 1;
  }
  uint8_t* c = (uint8_t*) malloc(n);
  if (c == NULL)
    return;
  memcpy(c, d, n);
  docscan_part_t* p = &r->parts[r->n_parts++];
  snprintf(p->name, sizeof(p->name), "%s", name ? name : "");
  p->data = c;
  p->len = n;
  r->parts_bytes += n;
}

static uint32_t rd32(const uint8_t* d, size_t n, size_t o)
{
  return o + 4 <= n ? (uint32_t) d[o] | ((uint32_t) d[o + 1] << 8) |
                          ((uint32_t) d[o + 2] << 16) | ((uint32_t) d[o + 3] << 24)
                    : 0;
}

// Ole10Native (layout as parsed by oletools' OleNativeStream):
//   [u32 size] u16 flags, label\0, src_path\0, u32 unknown, u32 unknown,
//   temp_path\0, u32 data_size, data
void docscan_record_package(
    const uint8_t* d,
    size_t n,
    int has_size_prefix,
    const char* source,
    docscan_result_t* r)
{
  size_t p = has_size_prefix ? 4 : 0;
  char label[256], path[256];
  if (p + 2 > n)
    return;
  p += 2;  // flags
  if (take_cstr(d, n, &p, label, sizeof(label)) != 0)
    return;
  if (take_cstr(d, n, &p, path, sizeof(path)) != 0)
    path[0] = '\0';
  const char* name = label;
  if (name[0] == '\0')
  {
    // no label: use the base name of the original path
    name = path;
    for (const char* c = path; *c; c++)
      if (*c == '\\' || *c == '/')
        name = c + 1;
  }
  if (r->n_packages < DOCSCAN_MAX_PACKAGES)
  {
    docscan_package_t* pk = &r->packages[r->n_packages++];
    snprintf(pk->name, sizeof(pk->name), "%s", name);
    snprintf(pk->source, sizeof(pk->source), "%s", source ? source : "");
  }

  // the carried file itself -> second scan
  char tmp[256];
  p += 8;  // two u32 of unknown meaning
  if (p < n && take_cstr(d, n, &p, tmp, sizeof(tmp)) == 0)
  {
    uint32_t ds = rd32(d, n, p);
    p += 4;
    if (p < n)
    {
      size_t avail = n - p;
      if (ds == 0 || ds > avail)
        ds = (uint32_t) avail;
      char pn[256];
      snprintf(pn, sizeof(pn), "%s!%s", source ? source : "", name);
      docscan_add_part(r, pn, d + p, ds);
    }
  }
}

// ---- DDE in legacy Office ----
// Word 97-2003: field codes sit in the text of the WordDocument stream between 0x13 (begin) and 0x14
// (separator) / 0x15 (end); a piece of text is 8-bit or UTF-16LE, so both are searched. Excel 97-2003: a
// DDE link (=cmd|'/c ...'!A0) is a SUPBOOK record whose virtual path is "server" 0x03 "topic" (as oletools
// msodde reads it). Each instruction that starts with DDE goes to r->dde[].

static void dde_take(docscan_result_t* r, const char* raw)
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
  if (k < 4 || (ins[0] | 32) != 'd' || (ins[1] | 32) != 'd' || (ins[2] | 32) != 'e' ||
      ((ins[3] | 32) != 'a' && ins[3] != ' '))
    return;
  docscan_add_dde(r, ins);
  if ((ins[3] | 32) == 'a')
    r->dde_auto = 1;
  else if (docscan_contains_ci((const uint8_t*) ins, k, "cmd") ||
           docscan_contains_ci((const uint8_t*) ins, k, "powershell") ||
           docscan_contains_ci((const uint8_t*) ins, k, "mshta") ||
           docscan_contains_ci((const uint8_t*) ins, k, "rundll32"))
    r->dde_link = 1;
}

static void scan_word_fields(const uint8_t* d, size_t n, docscan_result_t* r)
{
  for (int wide = 0; wide < 2; wide++)
  {
    size_t step = wide ? 2 : 1;
    for (size_t i = 0; i + step * 4 < n && r->n_dde < DOCSCAN_MAX_DDE; i++)
    {
      if (d[i] != 0x13 || (wide && d[i + 1] != 0))
        continue;
      char raw[512];
      size_t k = 0;
      size_t j = i + step;
      for (; j + step <= n && k + 1 < sizeof(raw); j += step)
      {
        uint32_t c = wide ? (uint32_t) (d[j] | d[j + 1] << 8) : d[j];
        if (c == 0x13 || c == 0x14 || c == 0x15)
          break;
        raw[k++] = c >= 0x20 && c < 0x7F ? (char) c : (c == '\t' || c == '\r' ? ' ' : '?');
      }
      raw[k] = '\0';
      // the instruction ends with a field mark; then it is a real field, not bytes that look like one
      if (j + step <= n && (d[j] == 0x14 || d[j] == 0x15) && (!wide || d[j + 1] == 0))
        dde_take(r, raw);
    }
  }
}

// XLUnicodeStringNoCch at d[p]: flag byte (bit 0: UTF-16), then cch characters -> ASCII-ish out
static void biff_str(const uint8_t* d, size_t end, size_t p, size_t cch, char* out, size_t sz)
{
  size_t k = 0;
  if (p < end)
  {
    int wide = d[p] & 1;
    p++;
    for (size_t i = 0; i < cch && k + 1 < sz; i++)
    {
      size_t q = p + (wide ? i * 2 : i);
      if (q + (wide ? 2 : 1) > end)
        break;
      uint32_t c = wide ? (uint32_t) (d[q] | d[q + 1] << 8) : d[q];
      out[k++] = c == 0x03 ? ' ' : (c >= 0x20 && c < 0x7F ? (char) c : '?');
    }
  }
  out[k] = '\0';
}

// ---- Excel 97-2003 workbook (BIFF8) ----
// Globals (up to their EOF): BOUNDSHEET (0x0085: u32 stream position of the sheet's BOF, u8 state 0 visible /
// 1 hidden / 2 very hidden, u8 type 1 = Excel 4.0 macro sheet, name), NAME (0x0018: defined names; built-in
// 0x01 = Auto_Open ...), SUPBOOK (DDE links, above). Each macro sheet: its FORMULA records (0x0006) decoded from
// the parsed-expression tokens (RPN) to text "R1C1: =EXEC("calc")" -> r->xlm_text (the objects report, the
// policy). Only for showing: tokens not known end the formula with "…".

#define XLM_MAX_SHEETS 64
#define XLM_MAX_NAMES  512
#define XLM_TEXT_MAX   (1u * 1024 * 1024)
#define XLM_STACK      64
#define XLM_ITEM       1024

typedef struct
{
  uint32_t pos;
  uint8_t state;
  char name[96];
} xlm_sheet;

typedef struct
{
  char (*names)[64];  // defined names, 1-based in tokens (ptgName)
  int n_names;
} xlm_ctx;

static uint16_t rd16(const uint8_t* d, size_t o)
{
  return (uint16_t) (d[o] | d[o + 1] << 8);
}

static void xlm_append(docscan_result_t* r, const char* s)
{
  size_t l = strlen(s);
  if (r->xlm_len + l + 1 > XLM_TEXT_MAX)
    return;
  char* np = (char*) realloc(r->xlm_text, r->xlm_len + l + 1);
  if (np == NULL)
    return;
  memcpy(np + r->xlm_len, s, l + 1);
  r->xlm_text = np;
  r->xlm_len += l;
}

// function names (Ftab) of the ids most used by XLM macros; anything else is shown as FUNC_<id>
static const char* xlm_func(int id)
{
  static const struct { int id; const char* name; int argc; } f[] = {
      {0, "COUNT", -1}, {1, "IF", -1}, {2, "ISNA", 1}, {3, "ISERROR", 1}, {4, "SUM", -1}, {8, "ROW", -1},
      {9, "COLUMN", -1}, {10, "NA", 0}, {24, "ABS", 1}, {25, "INT", 1}, {27, "ROUND", 2}, {29, "INDEX", -1},
      {30, "REPT", 2}, {31, "MID", 3}, {32, "LEN", 1}, {33, "VALUE", 1}, {34, "TRUE", 0}, {35, "FALSE", 0},
      {36, "AND", -1}, {37, "OR", -1}, {38, "NOT", 1}, {39, "MOD", 2}, {53, "GOTO", 1}, {54, "HALT", -1},
      {55, "RETURN", -1}, {63, "RAND", 0}, {65, "DATE", 3}, {74, "NOW", 0}, {78, "OFFSET", -1},
      {81, "ARGUMENT", -1}, {82, "SEARCH", -1}, {86, "TYPE", 1}, {88, "SET.NAME", -1}, {89, "CALLER", 0},
      {90, "DEREF", 1}, {100, "CHOOSE", -1}, {104, "INPUT", -1}, {105, "ISREF", 1}, {106, "GET.FORMULA", 1},
      {107, "GET.NAME", -1}, {108, "SET.VALUE", 2}, {110, "EXEC", -1}, {111, "CHAR", 1}, {112, "LOWER", 1},
      {113, "UPPER", 1}, {115, "LEFT", -1}, {116, "RIGHT", -1}, {117, "EXACT", 2}, {118, "TRIM", 1},
      {119, "REPLACE", 4}, {120, "SUBSTITUTE", -1}, {121, "CODE", 1}, {123, "DIRECTORY", -1}, {124, "FIND", -1},
      {125, "CELL", -1}, {130, "T", 1}, {131, "N", 1}, {132, "FOPEN", -1}, {133, "FCLOSE", 1},
      {135, "FREADLN", 1}, {136, "FREAD", 2}, {137, "FWRITELN", 2}, {138, "FWRITE", 2}, {148, "INDIRECT", -1},
      {149, "REGISTER", -1}, {150, "CALL", -1}, {166, "FILES", -1}, {171, "FOR", -1}, {172, "WHILE", 1},
      {173, "BREAK", 0}, {174, "NEXT", 0}, {175, "INITIATE", 2}, {176, "REQUEST", 2}, {177, "POKE", 3},
      {178, "EXECUTE", 2}, {179, "TERMINATE", 1}, {185, "GET.CELL", -1}, {186, "GET.WORKSPACE", 1},
      {187, "GET.WINDOW", -1}, {188, "GET.DOCUMENT", -1}, {197, "TRUNC", -1}, {201, "UNREGISTER", 1},
      {219, "ADDRESS", -1}, {247, "REGISTER.ID", -1}, {255, "", -1}, {0, NULL, 0}};
  for (int i = 0; f[i].name != NULL; i++)
    if (f[i].id == id)
      return f[i].name;
  return NULL;
}

static int xlm_argc(int id)
{
  static const struct { int id; int argc; } f[] = {
      {2, 1}, {3, 1}, {10, 0}, {24, 1}, {25, 1}, {27, 2}, {30, 2}, {31, 3}, {32, 1}, {33, 1}, {34, 0}, {35, 0},
      {38, 1}, {39, 2}, {53, 1}, {63, 0}, {65, 3}, {74, 0}, {86, 1}, {89, 0}, {90, 1}, {105, 1}, {106, 1},
      {108, 2}, {111, 1}, {112, 1}, {113, 1}, {117, 2}, {118, 1}, {119, 4}, {121, 1}, {130, 1}, {131, 1},
      {133, 1}, {135, 1}, {136, 2}, {137, 2}, {138, 2}, {172, 1}, {173, 0}, {174, 0}, {175, 2}, {176, 2},
      {177, 3}, {178, 2}, {179, 1}, {186, 1}, {201, 1}, {-1, 0}};
  for (int i = 0; f[i].id >= 0; i++)
    if (f[i].id == id)
      return f[i].argc;
  return -1;
}

static void xlm_cell(char* out, size_t sz, uint16_t rw, uint16_t col, int rel_base)
{
  int c = col & 0x3FFF;  // bits 14 / 15: relative column / row - shown in absolute R1C1 all the same
  if (rel_base)  // RefN / AreaN: offsets from the formula's cell
    snprintf(out, sz, "R[%d]C[%d]", (int) (int16_t) rw, (int) (int8_t) (c & 0xFF));
  else
    snprintf(out, sz, "R%uC%d", (unsigned) rw + 1, c + 1);
}

// parsed expression rgce[cce] -> infix text in out
static void xlm_decode(const xlm_ctx* x, const uint8_t* e, size_t n, char* out, size_t osz)
{
  char (*st)[XLM_ITEM] = (char (*)[XLM_ITEM]) calloc(XLM_STACK, XLM_ITEM);
  int sp = 0, bad = 0;
  if (st == NULL)
  {
    snprintf(out, osz, "…");
    return;
  }
#define PUSH(...) do { if (sp < XLM_STACK) snprintf(st[sp++], XLM_ITEM, __VA_ARGS__); else bad = 1; } while (0)
  size_t i = 0;
  while (i < n && !bad)
  {
    uint8_t t = e[i++];
    uint8_t base = t >= 0x20 ? (uint8_t) ((t & 0x1F) | 0x20) : t;
    char a[24], b[24];
    if (t >= 0x03 && t <= 0x11)  // binary operators
    {
      static const char* ops[] = {"+", "-", "*", "/", "^", "&", "<", "<=", "=", ">=", ">", "<>", " ", ",", ":"};
      if (sp < 2) { bad = 1; break; }
      char tmp[XLM_ITEM];
      snprintf(tmp, sizeof(tmp), "%s%s%s", st[sp - 2], ops[t - 3], st[sp - 1]);
      sp -= 2;
      PUSH("%s", tmp);
      continue;
    }
    switch (t)
    {
    case 0x01: case 0x02: i += 4; PUSH("<shared>"); continue;  // ptgExp / ptgTbl
    case 0x12: case 0x13: case 0x14:  // unary +, -, %
      if (sp < 1) { bad = 1; break; }
      {
        char tmp[XLM_ITEM];
        snprintf(tmp, sizeof(tmp), t == 0x14 ? "%s%%" : (t == 0x12 ? "+%s" : "-%s"), st[sp - 1]);
        snprintf(st[sp - 1], XLM_ITEM, "%s", tmp);
      }
      continue;
    case 0x15:  // ()
      if (sp < 1) { bad = 1; break; }
      {
        char tmp[XLM_ITEM];
        snprintf(tmp, sizeof(tmp), "(%s)", st[sp - 1]);
        snprintf(st[sp - 1], XLM_ITEM, "%s", tmp);
      }
      continue;
    case 0x16: PUSH("%s", ""); continue;  // missing argument
    case 0x17:  // string: cch u8, flags u8, chars
    {
      if (i + 2 > n) { bad = 1; break; }
      size_t cch = e[i];
      int wide = e[i + 1] & 1;
      i += 2;
      char sbuf[XLM_ITEM - 4];
      size_t k = 0;
      for (size_t c = 0; c < cch && k + 1 < sizeof(sbuf); c++)
      {
        size_t q = i + (wide ? c * 2 : c);
        if (q + (wide ? 2 : 1) > n) { bad = 1; break; }
        uint32_t ch = wide ? rd16(e, q) : e[q];
        sbuf[k++] = ch >= 0x20 && ch < 0x7F ? (char) ch : '?';
      }
      sbuf[k] = '\0';
      i += wide ? cch * 2 : cch;
      PUSH("\"%s\"", sbuf);
      continue;
    }
    case 0x19:  // attributes: SUM of one argument, CHOOSE jump table, spaces...
    {
      if (i + 3 > n) { bad = 1; break; }
      uint8_t g = e[i];
      uint16_t w = rd16(e, i + 1);
      i += 3;
      if (g & 0x04)
        i += ((size_t) w + 1) * 2;
      if ((g & 0x10) && sp >= 1)
      {
        char tmp[XLM_ITEM];
        snprintf(tmp, sizeof(tmp), "SUM(%s)", st[sp - 1]);
        snprintf(st[sp - 1], XLM_ITEM, "%s", tmp);
      }
      continue;
    }
    case 0x1C: if (i + 1 > n) { bad = 1; break; } PUSH("#ERR%u", e[i]); i += 1; continue;
    case 0x1D: if (i + 1 > n) { bad = 1; break; } PUSH("%s", e[i] ? "TRUE" : "FALSE"); i += 1; continue;
    case 0x1E: if (i + 2 > n) { bad = 1; break; } PUSH("%u", rd16(e, i)); i += 2; continue;
    case 0x1F:
    {
      if (i + 8 > n) { bad = 1; break; }
      double v;
      memcpy(&v, e + i, 8);
      i += 8;
      PUSH("%g", v);
      continue;
    }
    default: break;
    }
    if (bad || t < 0x20)
    {
      bad = 1;
      break;
    }
    switch (base)
    {
    case 0x20: i += 7; PUSH("{array}"); break;
    case 0x21:  // function, fixed argument count
    case 0x22:  // function / command, variable argument count
    {
      int argc;
      uint16_t id;
      if (base == 0x21)
      {
        if (i + 2 > n) { bad = 1; break; }
        id = rd16(e, i);
        i += 2;
        argc = xlm_argc(id);
        if (argc < 0)
          argc = sp > 0 ? 1 : 0;  // not in the table: shown with one argument
      }
      else
      {
        if (i + 3 > n) { bad = 1; break; }
        argc = e[i] & 0x7F;
        id = rd16(e, i + 1);
        i += 3;
      }
      int cmd = (id & 0x8000) != 0;
      id &= 0x7FFF;
      if (argc > sp)
        argc = sp;
      char call[XLM_ITEM];
      const char* nm = cmd ? NULL : xlm_func(id);
      char fn[24];
      if (nm == NULL)
        snprintf(fn, sizeof(fn), cmd ? "CMD_%u" : "FUNC_%u", id);
      size_t l = (size_t) snprintf(call, sizeof(call), "%s(", nm ? nm : fn);
      for (int k = sp - argc; k < sp && l < sizeof(call); k++)
        l += (size_t) snprintf(call + l, sizeof(call) - l, "%s%s", k > sp - argc ? "," : "", st[k]);
      if (l < sizeof(call))
        snprintf(call + l, sizeof(call) - l, ")");
      sp -= argc;
      PUSH("%s", call);
      break;
    }
    case 0x23:  // defined name
    {
      if (i + 4 > n) { bad = 1; break; }
      uint32_t ix = (uint32_t) rd16(e, i) | (uint32_t) rd16(e, i + 2) << 16;
      i += 4;
      if (ix >= 1 && (int) ix <= x->n_names && x->names[ix - 1][0])
        PUSH("%s", x->names[ix - 1]);
      else
        PUSH("NAME_%u", ix);
      break;
    }
    case 0x24: case 0x2C:  // cell reference (absolute / relative to the formula)
      if (i + 4 > n) { bad = 1; break; }
      xlm_cell(a, sizeof(a), rd16(e, i), rd16(e, i + 2), base == 0x2C);
      i += 4;
      PUSH("%s", a);
      break;
    case 0x25: case 0x2D:  // area
      if (i + 8 > n) { bad = 1; break; }
      xlm_cell(a, sizeof(a), rd16(e, i), rd16(e, i + 4), base == 0x2D);
      xlm_cell(b, sizeof(b), rd16(e, i + 2), rd16(e, i + 6), base == 0x2D);
      i += 8;
      PUSH("%s:%s", a, b);
      break;
    case 0x26: case 0x27: case 0x28: i += 6; break;  // memory area markers: the expression follows
    case 0x29: i += 2; break;
    case 0x2A: i += 4; PUSH("#REF!"); break;
    case 0x2B: i += 8; PUSH("#REF!"); break;
    case 0x39:  // external name
      if (i + 6 > n) { bad = 1; break; }
      PUSH("EXTNAME_%u", rd16(e, i + 2));
      i += 6;
      break;
    case 0x3A:  // 3-D reference: ixti u16, rw, col
      if (i + 6 > n) { bad = 1; break; }
      xlm_cell(a, sizeof(a), rd16(e, i + 2), rd16(e, i + 4), 0);
      PUSH("[%u]!%s", rd16(e, i), a);
      i += 6;
      break;
    case 0x3B:
      if (i + 10 > n) { bad = 1; break; }
      xlm_cell(a, sizeof(a), rd16(e, i + 2), rd16(e, i + 6), 0);
      xlm_cell(b, sizeof(b), rd16(e, i + 4), rd16(e, i + 8), 0);
      PUSH("[%u]!%s:%s", rd16(e, i), a, b);
      i += 10;
      break;
    case 0x3C: i += 6; PUSH("#REF!"); break;
    case 0x3D: i += 10; PUSH("#REF!"); break;
    default: bad = 1;
    }
  }
#undef PUSH
  size_t l = 0;
  out[0] = '\0';
  for (int k = 0; k < sp && l < osz; k++)  // normally one item; more = an unusual expression, shown as is
    l += (size_t) snprintf(out + l, osz - l, "%s%s", k ? " " : "", st[k]);
  if (bad && l < osz)
    snprintf(out + l, osz - l, "%s…", l ? " " : "");
  free(st);
}

static void scan_biff(const uint8_t* d, size_t n, docscan_result_t* r)
{
  xlm_sheet sheets[XLM_MAX_SHEETS];
  int ns = 0;
  xlm_ctx x = {NULL, 0};
  x.names = (char (*)[64]) calloc(XLM_MAX_NAMES, 64);
  size_t p = 0;
  int records = 0;
  while (p + 4 <= n && records++ < 100000)
  {
    uint16_t type = rd16(d, p);
    uint16_t len = rd16(d, p + 2);
    size_t body = p + 4;
    if (body + len > n)
      break;
    if (type == 0x000A && records > 1)
      break;
    // BOUNDSHEET: lbPlyPos u32, hsState u8, dt u8, name (ShortXLUnicodeString: cch u8, flag u8, chars)
    if (type == 0x0085 && len >= 6 && d[body + 5] == 0x01)
    {
      r->xlm_macrosheets++;
      if (ns < XLM_MAX_SHEETS)
      {
        sheets[ns].pos = (uint32_t) rd16(d, body) | (uint32_t) rd16(d, body + 2) << 16;
        sheets[ns].state = d[body + 4] & 3;
        sheets[ns].name[0] = '\0';
        if (len >= 8)
          biff_str(d, body + len, body + 7, d[body + 6], sheets[ns].name, sizeof(sheets[0].name));
        ns++;
      }
    }
    // NAME: grbit u16, chKey u8, cch u8, cce u16, 8 more bytes, then the name (flag byte + chars)
    if (type == 0x0018 && len >= 15 && x.names != NULL && x.n_names < XLM_MAX_NAMES)
    {
      uint16_t grbit = rd16(d, body);
      uint8_t cch = d[body + 3];
      char* nm = x.names[x.n_names++];
      if (grbit & 0x20)  // built-in name: one character
      {
        static const char* builtin[] = {"Consolidate_Area", "Auto_Open", "Auto_Close", "Extract", "Database",
                                        "Criteria", "Print_Area", "Print_Titles", "Recorder", "Data_Form",
                                        "Auto_Activate", "Auto_Deactivate", "Sheet_Title", "_FilterDatabase"};
        uint8_t code = d[body + 15];  // after the flag byte
        snprintf(nm, 64, "%s", code < sizeof(builtin) / sizeof(builtin[0]) ? builtin[code] : "?");
      }
      else
        biff_str(d, body + len, body + 14, cch, nm, 64);
    }
    // SUPBOOK: ctab u16, cch u16, virtual path; a DDE source is "server" 0x03 "topic"
    if (type == 0x01AE && len >= 5)
    {
      uint16_t cch = rd16(d, body + 2);
      if (cch != 0x0401 && cch != 0x3A01 && cch > 0 &&
          memchr(d + body + 4, 0x03, len - 4) != NULL)  // 8-bit or UTF-16: the 0x03 byte is there
      {
        char vp[512], ins[520];
        biff_str(d, body + len, body + 4, cch, vp, sizeof(vp));
        snprintf(ins, sizeof(ins), "DDE %s", vp);
        dde_take(r, ins);
      }
    }
    p = body + len;
  }

  // auto-run names first, then each macro sheet's formulas
  for (int k = 0; k < x.n_names; k++)
    if ((x.names[k][0] | 32) == 'a' && (x.names[k][1] | 32) == 'u' && (x.names[k][2] | 32) == 't' &&
        (x.names[k][3] | 32) == 'o' && x.names[k][4] == '_')  // Auto_Open, auTo_oPen ...
    {
      char line[128];
      snprintf(line, sizeof(line), "name: %s\n", x.names[k]);
      xlm_append(r, line);
    }
  char* f = (char*) malloc(8192);
  for (int s = 0; s < ns && f != NULL; s++)
  {
    static const char* states[] = {"", " (hidden)", " (very hidden)", ""};
    char head[200];
    snprintf(head, sizeof(head), "sheet: %s%s\n", sheets[s].name[0] ? sheets[s].name : "?", states[sheets[s].state]);
    xlm_append(r, head);
    size_t q = sheets[s].pos;
    int recs = 0;
    while (q + 4 <= n && recs++ < 200000 && r->xlm_len < XLM_TEXT_MAX)
    {
      uint16_t type = rd16(d, q);
      uint16_t len = rd16(d, q + 2);
      size_t body = q + 4;
      if (body + len > n || (type == 0x000A && recs > 1))
        break;
      // FORMULA: rw u16, col u16, ixfe u16, value 8, grbit u16, chn u32, cce u16, rgce
      if (type == 0x0006 && len >= 22)
      {
        uint16_t cce = rd16(d, body + 20);
        if (22 + (size_t) cce <= len)
        {
          char cell[24], line[8300];
          xlm_cell(cell, sizeof(cell), rd16(d, body), rd16(d, body + 2), 0);
          xlm_decode(&x, d + body + 22, cce, f, 8192);
          snprintf(line, sizeof(line), "%s: =%s\n", cell, f);
          xlm_append(r, line);
        }
      }
      q = body + len;
    }
  }
  free(f);
  free(x.names);
}

// ---- .xls encrypted with Excel's default password "VelvetSweatshop" ----
// Excel opens such a file WITHOUT asking, so for the user it is a normal workbook - and a known way to hide
// DDE / Excel 4.0 macros from scanners. FILEPASS (0x002F) wEncryptionType 1 = RC4: version 1.1 (MD5,
// MS-OFFCRYPTO 2.3.6) or 2-4.2 CryptoAPI (SHA-1, 2.3.5). After FILEPASS every record body is encrypted with
// the keystream at its stream offset (re-keyed every 1024 bytes), except BOF / FILEPASS / UsrExcl / FileLock
// / InterfaceHdr / RRDInfo / RRDHead and the position field of BOUNDSHEET. On success the decrypted Workbook
// is read like a clear one and r->decrypted = 1.

#if DOCSCAN_CRYPTO
typedef struct
{
  int capi;              // 1 CryptoAPI (SHA-1), 0 RC4 1.1 (MD5)
  uint8_t base[20];      // H0 (CryptoAPI) / H1[0:5] (MD5)
  size_t klen;           // CryptoAPI key length (bytes)
  uint8_t s[256];        // RC4 state of the current block
  uint32_t si, sj;
  int64_t block;         // the current block (-1 none)
  uint64_t pos;          // the stream offset the state is at
} xls_rc4;

static void xls_key(const xls_rc4* x, uint32_t block, uint8_t* key, size_t* kl)
{
  uint8_t b4[4] = {(uint8_t) block, (uint8_t) (block >> 8), (uint8_t) (block >> 16), (uint8_t) (block >> 24)};
  uint8_t h[20];
  if (x->capi)
  {
    ds_digest(EVP_sha1(), h, x->base, 20, b4, 4, NULL, 0, NULL, 0);
    memset(key, 0, 16);
    memcpy(key, h, x->klen);
    *kl = x->klen == 5 ? 16 : x->klen;  // 40-bit: 5 bytes of key + 11 zero bytes
  }
  else
  {
    ds_digest(EVP_md5(), h, x->base, 5, b4, 4, NULL, 0, NULL, 0);
    memcpy(key, h, 16);
    *kl = 16;
  }
}

static void xls_rekey(xls_rc4* x, uint32_t block)
{
  uint8_t key[20];
  size_t kl;
  xls_key(x, block, key, &kl);
  for (int i = 0; i < 256; i++)
    x->s[i] = (uint8_t) i;
  for (int i = 0, j = 0; i < 256; i++)
  {
    j = (j + x->s[i] + key[i % kl]) & 255;
    uint8_t t = x->s[i];
    x->s[i] = x->s[j];
    x->s[j] = t;
  }
  x->si = x->sj = 0;
  x->block = block;
  x->pos = (uint64_t) block * 1024;
}

static uint8_t xls_next(xls_rc4* x)
{
  x->si = (x->si + 1) & 255;
  x->sj = (x->sj + x->s[x->si]) & 255;
  uint8_t t = x->s[x->si];
  x->s[x->si] = x->s[x->sj];
  x->s[x->sj] = t;
  x->pos++;
  return x->s[(x->s[x->si] + x->s[x->sj]) & 255];
}

// XOR d[0..n) with the keystream of stream offsets pos..pos+n
static void xls_xor(xls_rc4* x, uint64_t pos, uint8_t* d, size_t n)
{
  for (size_t k = 0; k < n; k++, pos++)
  {
    uint32_t block = (uint32_t) (pos / 1024);
    if ((int64_t) block != x->block || x->pos > pos)
      xls_rekey(x, block);
    while (x->pos < pos)
      xls_next(x);
    d[k] ^= xls_next(x);
  }
}

// the key from FILEPASS for the password "VelvetSweatshop"; 1 = the verifier matches
static int xls_password(const uint8_t* fp, size_t n, xls_rc4* x)
{
  static const char* pw = "VelvetSweatshop";
  uint8_t pw16[30];
  for (int i = 0; i < 15; i++)
    pw16[i * 2] = (uint8_t) pw[i], pw16[i * 2 + 1] = 0;
  if (n < 6 || rd16(fp, 0) != 1)  // wEncryptionType 1 = RC4 (0 = XOR obfuscation: not handled)
    return 0;
  uint16_t major = rd16(fp, 2), minor = rd16(fp, 4);
  memset(x, 0, sizeof(*x));
  x->block = -1;
  uint8_t ver[16], vh[20], h[20];
  if (major == 1 && minor == 1 && n >= 6 + 48)  // RC4 1.1: salt, verifier, verifier hash (MD5)
  {
    const uint8_t* salt = fp + 6;
    uint8_t h0[16], buf[16 * 21];
    ds_digest(EVP_md5(), h0, pw16, 30, NULL, 0, NULL, 0, NULL, 0);
    for (int i = 0; i < 16; i++)
    {
      memcpy(buf + i * 21, h0, 5);
      memcpy(buf + i * 21 + 5, salt, 16);
    }
    ds_digest(EVP_md5(), h, buf, sizeof(buf), NULL, 0, NULL, 0, NULL, 0);
    memcpy(x->base, h, 5);
    memcpy(ver, fp + 22, 16);
    memcpy(vh, fp + 38, 16);
    xls_rekey(x, 0);
    for (int i = 0; i < 16; i++) ver[i] ^= xls_next(x);
    for (int i = 0; i < 16; i++) vh[i] ^= xls_next(x);
    ds_digest(EVP_md5(), h, ver, 16, NULL, 0, NULL, 0, NULL, 0);
    return memcmp(h, vh, 16) == 0;
  }
  if (major >= 2 && major <= 4 && minor == 2 && n >= 14)  // CryptoAPI: flags, header size, header, verifier
  {
    uint32_t hs = (uint32_t) rd16(fp, 10) | (uint32_t) rd16(fp, 12) << 16;
    size_t hp = 14;
    if (hs < 32 || hp + hs + 4 + 16 + 16 + 4 + 20 > n)
      return 0;
    uint32_t ksize = (uint32_t) rd16(fp, hp + 16) | (uint32_t) rd16(fp, hp + 18) << 16;  // bits
    if (ksize == 0)
      ksize = 40;
    x->capi = 1;
    x->klen = ksize / 8 > 16 ? 16 : ksize / 8;
    size_t vp = hp + hs;  // EncryptionVerifier: salt size u32, salt 16, verifier 16, hash size u32, hash 20
    const uint8_t* salt = fp + vp + 4;
    ds_digest(EVP_sha1(), x->base, salt, 16, pw16, 30, NULL, 0, NULL, 0);
    memcpy(ver, fp + vp + 20, 16);
    memcpy(vh, fp + vp + 40, 20);
    xls_rekey(x, 0);
    for (int i = 0; i < 16; i++) ver[i] ^= xls_next(x);
    for (int i = 0; i < 20; i++) vh[i] ^= xls_next(x);
    ds_digest(EVP_sha1(), h, ver, 16, NULL, 0, NULL, 0, NULL, 0);
    return memcmp(h, vh, 20) == 0;
  }
  return 0;
}
#endif

// a copy of the Workbook stream decrypted with the default password, or NULL (not encrypted / other password)
static uint8_t* xls_decrypt(const uint8_t* d, size_t n)
{
#if DOCSCAN_CRYPTO
  xls_rc4 x;
  uint8_t* out = NULL;
  int on = 0;
  for (size_t p = 0; p + 4 <= n;)
  {
    uint16_t type = rd16(d, p), len = rd16(d, p + 2);
    size_t body = p + 4;
    if (body + len > n)
      break;
    if (!on && type == 0x002F)
    {
      if (!xls_password(d + body, len, &x))
        return NULL;
      out = (uint8_t*) malloc(n);
      if (out == NULL)
        return NULL;
      memcpy(out, d, n);
      on = 1;
    }
    else if (on && type != 0x0809 && type != 0x002F && type != 0x0194 && type != 0x0195 && type != 0x00E1 &&
             type != 0x0196 && type != 0x0138)
    {
      size_t skip = type == 0x0085 && len >= 4 ? 4 : 0;  // BOUNDSHEET: the stream position stays in clear
      xls_xor(&x, body + skip, out + body + skip, len - skip);
    }
    p = body + len;
  }
  return out;
#else
  (void) d, (void) n;
  return NULL;
#endif
}

static int on_stream(const char* name, const uint8_t* data, size_t size, void* ud)
{
  ole_ctx* c = (ole_ctx*) ud;
  char pn[256];
  if (strcmp(name, "\x01Ole10Native") == 0)
    docscan_record_package(data, size, 1, c->source, c->r);
  else if (strcmp(name, "Equation Native") == 0)
  {
    c->r->equation_objects++;
    snprintf(pn, sizeof(pn), "%s!Equation Native", c->source);
    docscan_add_part(c->r, pn, data, size);
  }
  else if (strcmp(name, "CONTENTS") == 0 || strcmp(name, "Package") == 0)
  {
    // raw object contents (e.g. an embedded file stored as "Package")
    snprintf(pn, sizeof(pn), "%s!%s", c->source, name);
    docscan_add_part(c->r, pn, data, size);
  }
  else if (strcmp(name, "\x03OCXNAME") == 0)
    add_activex(c->r, "ocx");
  else if (strcmp(name, "Workbook") == 0 || strcmp(name, "Book") == 0)
  {
    uint8_t* plain = xls_decrypt(data, size);
    if (plain != NULL)
      c->r->decrypted = 1;
    scan_biff(plain ? plain : data, size, c->r);
    free(plain);
  }
  else if (strcmp(name, "WordDocument") == 0)
    scan_word_fields(data, size, c->r);
  return 0;
}

void docscan_scan_ole_objects(
    const uint8_t* data,
    size_t size,
    const char* source,
    docscan_result_t* r)
{
  ole_ctx c = {source, r};
  docscan_cfb_foreach_named_stream(data, size, on_stream, &c);
}

void docscan_add_activex(docscan_result_t* r, const char* id)
{
  add_activex(r, id);
}
