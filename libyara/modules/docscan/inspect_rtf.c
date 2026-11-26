/* DocScan: RTF inspector. Mirrors Inspect-Rtf from the retired PowerShell implementation (doc-scan.ps1).
   Facts: \objupdate, embedded objects, Equation Editor objects, OLE Package payloads
   (\objdata is hex: an OLE1 object header + native data). */

#include "inspect.h"
#include "search.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RTF_MAX_OBJ (8u * 1024 * 1024)

static int hexval(uint8_t c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static uint32_t le32(const uint8_t* d, size_t n, size_t o)
{
  return o + 4 <= n ? (uint32_t) d[o] | ((uint32_t) d[o + 1] << 8) |
                          ((uint32_t) d[o + 2] << 16) | ((uint32_t) d[o + 3] << 24)
                    : 0;
}

// OLE1 object (decoded \objdata): OLEVersion u32, FormatID u32, ClassName
// (u32 len + chars), TopicName, ItemName (u32 len + chars), NativeDataSize u32,
// native data. Class "Package" -> native data is the package (flags, label, path).
static void parse_ole1(const uint8_t* b, size_t n, docscan_result_t* r)
{
  size_t p = 8;
  uint32_t cl = le32(b, n, p);
  if (cl == 0 || cl > 256 || p + 4 + cl > n)
    return;
  const uint8_t* cls = b + p + 4;
  p += 4 + cl;
  int is_package = cl >= 7 && memcmp(cls, "Package", 7) == 0;
  if (cl >= 8 && memcmp(cls, "Equation", 8) == 0)
    r->equation_objects++;
  if (!is_package)
    return;
  for (int k = 0; k < 2; k++)  // TopicName, ItemName
  {
    uint32_t l = le32(b, n, p);
    if (l > n || p + 4 + l > n)
      return;
    p += 4 + l;
  }
  uint32_t ns = le32(b, n, p);
  p += 4;
  if (p >= n)
    return;
  if (ns > n - p)
    ns = (uint32_t) (n - p);
  docscan_record_package(b + p, ns, 0, "rtf", r);
}

// Decode the hex run after every \objdata and parse it as an OLE1 object.
static void scan_objdata(const uint8_t* d, size_t n, docscan_result_t* r)
{
  size_t i = 0;
  int objects = 0;
  while (i < n && objects++ < 64)
  {
    const uint8_t* at = docscan_memmem(d + i, n - i, "\\objdata", 8);
    if (at == NULL)
      break;
    size_t p = (size_t) (at - d) + 8;
    uint8_t* buf = (uint8_t*) malloc(RTF_MAX_OBJ);
    if (buf == NULL)
      return;
    size_t bl = 0;
    int hi = -1;
    for (; p < n && bl < RTF_MAX_OBJ; p++)
    {
      uint8_t c = d[p];
      if (c == ' ' || c == '\r' || c == '\n' || c == '\t')
        continue;
      if (c == '}' || c == '{' || c == '\\')
        break;
      int v = hexval(c);
      if (v < 0)
        break;
      if (hi < 0)
        hi = v;
      else
      {
        buf[bl++] = (uint8_t) (hi << 4 | v);
        hi = -1;
      }
    }
    if (bl > 16)
    {
      char pn[64];
      snprintf(pn, sizeof(pn), "rtf:objdata[%d]", objects - 1);
      docscan_add_part(r, pn, buf, bl);  // decoded object -> second scan
      parse_ole1(buf, bl, r);
    }
    free(buf);
    i = p;
  }
}

// ---- DDE fields: {\field{\*\fldinst DDEAUTO c:\\windows\\system32\\cmd.exe "/k ..."}{\fldrslt ...}} ----
// The instruction text is read the way Word reads it, so the usual tricks to dodge a plain string search
// do not hide it: the text split over groups ({DDE}{AUTO}), formatting control words between the letters
// (\insrsid1234), \'xx hex escapes, \uN Unicode, line breaks (ignored by RTF). Nested destinations
// ({\*\datafield ...}) are skipped. Each instruction that starts with DDE goes to r->dde[].

static int rtf_alpha(uint8_t c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

// the end of the group whose content starts at d[i] (index after its '}'), skipping escapes
static size_t rtf_group_end(const uint8_t* d, size_t n, size_t i)
{
  int depth = 1;
  for (; i < n; i++)
  {
    if (d[i] == '\\' && i + 1 < n)
      i++;
    else if (d[i] == '{')
      depth++;
    else if (d[i] == '}' && --depth == 0)
      return i + 1;
  }
  return n;
}

static void rtf_put(char* out, size_t* k, size_t sz, uint32_t c)
{
  if (c == '\r' || c == '\n' || c == 0)
    return;
  if (c < 0x20)
    c = ' ';
  if (c > 0x7F)
    c = '?';  // the instruction keywords and commands of interest are ASCII
  if (*k + 1 < sz)
    out[(*k)++] = (char) c;
}

// the text of the field instruction group whose content starts at d[i]
static void rtf_fldinst_text(const uint8_t* d, size_t n, size_t i, char* out, size_t sz)
{
  size_t k = 0;
  size_t end = rtf_group_end(d, n, i);
  int skip_fallback = 0;  // after \uN: the next character is the ANSI fallback of that character
  while (i < end)
  {
    uint8_t c = d[i];
    if (c == '{')
    {
      size_t j = i + 1;
      while (j < end && (d[j] == ' ' || d[j] == '\r' || d[j] == '\n')) j++;
      if (j + 1 < end && d[j] == '\\' && d[j + 1] == '*')
      {
        i = rtf_group_end(d, end, j);  // {\*\destination ...}: not instruction text
        continue;
      }
      i++;
      continue;
    }
    if (c == '}')
    {
      i++;
      continue;
    }
    if (c != '\\')
    {
      if (skip_fallback && c != '\r' && c != '\n')
        skip_fallback = 0;
      else
        rtf_put(out, &k, sz, c);
      i++;
      continue;
    }
    // control symbol / word
    if (i + 1 >= end)
      break;
    uint8_t e = d[i + 1];
    if (e == '\\' || e == '{' || e == '}')
    {
      if (!skip_fallback)
        rtf_put(out, &k, sz, e);
      skip_fallback = 0;
      i += 2;
      continue;
    }
    if (e == '\'' && i + 3 < end && hexval(d[i + 2]) >= 0 && hexval(d[i + 3]) >= 0)
    {
      if (!skip_fallback)
        rtf_put(out, &k, sz, (uint32_t) (hexval(d[i + 2]) * 16 + hexval(d[i + 3])));
      skip_fallback = 0;
      i += 4;
      continue;
    }
    if (!rtf_alpha(e))
    {
      if (e == '~')
        rtf_put(out, &k, sz, ' ');
      i += 2;  // \* \- \_ ...
      continue;
    }
    size_t w = i + 1;
    while (w < end && rtf_alpha(d[w])) w++;
    size_t wl = w - (i + 1);
    int neg = w < end && d[w] == '-';
    size_t num = neg ? w + 1 : w;
    long v = 0;
    size_t q = num;
    while (q < end && d[q] >= '0' && d[q] <= '9' && q - num < 9) v = v * 10 + (d[q++] - '0');
    int has_num = q > num;
    if (q < end && d[q] == ' ')
      q++;  // the delimiting space belongs to the control word
    if (wl == 1 && d[i + 1] == 'u' && has_num)
    {
      rtf_put(out, &k, sz, (uint32_t) (neg ? 65536 - v : v));
      skip_fallback = 1;
    }
    else if ((wl == 3 && memcmp(d + i + 1, "tab", 3) == 0) || (wl == 3 && memcmp(d + i + 1, "par", 3) == 0) ||
             (wl == 4 && memcmp(d + i + 1, "line", 4) == 0))
      rtf_put(out, &k, sz, ' ');
    else if (wl == 3 && memcmp(d + i + 1, "bin", 3) == 0 && has_num && v > 0)
      q += (size_t) v < end - q ? (size_t) v : end - q;  // \binN: N raw bytes
    i = q;
  }
  out[k] = '\0';
}

static void scan_fields(const uint8_t* d, size_t n, docscan_result_t* r)
{
  for (size_t i = 0; i + 8 < n && r->n_dde < DOCSCAN_MAX_DDE; i++)
  {
    if (d[i] != '\\' || !docscan_rtf_control_word_at(d, n, i, "fldinst"))
      continue;
    size_t p = i + 8;
    if (p < n && d[p] == ' ')
      p++;
    char raw[512], ins[512];
    rtf_fldinst_text(d, n, p, raw, sizeof(raw));
    // spaces collapsed, trimmed
    size_t k = 0;
    for (const char* s = raw; *s && k + 1 < sizeof(ins); s++)
      if (*s != ' ' || (k > 0 && ins[k - 1] != ' '))
        ins[k++] = *s;
    while (k > 0 && ins[k - 1] == ' ') k--;
    ins[k] = '\0';
    if ((ins[0] | 32) != 'd' || (ins[1] | 32) != 'd' || (ins[2] | 32) != 'e' ||
        ((ins[3] | 32) != 'a' && ins[3] != ' '))
      continue;
    docscan_add_dde(r, ins);
    if ((ins[3] | 32) == 'a')
      r->dde_auto = 1;
    else if (docscan_contains_ci((const uint8_t*) ins, k, "cmd") ||
             docscan_contains_ci((const uint8_t*) ins, k, "powershell") ||
             docscan_contains_ci((const uint8_t*) ins, k, "mshta") ||
             docscan_contains_ci((const uint8_t*) ins, k, "rundll32"))
      r->dde_link = 1;
  }
}

void docscan_inspect_rtf(const uint8_t* data, size_t size, docscan_result_t* r)
{
  // \objupdate — forces the embedded OLE object to update (fetch/run) on open.
  // Classic RTF weaponisation (T1203). HIGH. Only the real control word counts: "\\objupdate" is
  // escaped text (e.g. the RTF specification itself describing \objupdate).
  if (docscan_rtf_has_control_word(data, size, "objupdate"))
    r->rtf_objupdate = 1;

  // Presence of an embedded object — context only (common & often benign).
  if (docscan_contains_ci(data, size, "\\objdata") ||
      docscan_contains_ci(data, size, "\\objlink") ||
      docscan_contains_ci(data, size, "\\objhtml"))
    r->rtf_embedded_object = 1;

  // Equation Editor 3.0 object: declared class, or the class name hex-encoded
  // in \objdata ("Equation" = 4571756174696f6e) when \objclass is left out.
  scan_fields(data, size, r);

  int eq_before = r->equation_objects;
  scan_objdata(data, size, r);
  if (r->equation_objects == eq_before &&
      (docscan_contains_ci(data, size, "\\objclass Equation") ||
       docscan_contains_ci(data, size, "4571756174696f6e")))
    r->equation_objects++;
}
