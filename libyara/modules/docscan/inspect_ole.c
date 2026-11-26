/* DocScan: OLE (.doc/.xls) inspector. Mirrors Inspect-Ole from doc-scan.ps1.
   A legacy Office file IS a CFB, so we decompress its VBA directly.
   Also the OneNote section (.one) inspector: the files embedded in it. */

#include "inspect.h"
#include "magic.h"
#include "cfb.h"
#include "crypt.h"
#include "search.h"
#include "vba.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Password encryption of an Office file. Encrypted content cannot be checked, and Excel opens files
// encrypted with its default password ("VelvetSweatshop") WITHOUT asking — a known way to hide macros.
static int ole_encrypted(const uint8_t* data, size_t size)
{
  // OOXML (docx/xlsx/pptx...) with a password is a CFB holding EncryptionInfo + EncryptedPackage;
  // PowerPoint 97-2003 keeps an EncryptedSummary stream
  if (docscan_cfb_has_stream(data, size, "EncryptedPackage") ||
      docscan_cfb_has_stream(data, size, "EncryptedSummary"))
    return 1;

  size_t n = 0;
  int enc = 0;
  // Word 97-2003: FIB at the start of WordDocument, wIdent 0xA5EC, flags at 0x0A: fEncrypted = 0x0100
  uint8_t* w = docscan_cfb_get_stream(data, size, "WordDocument", 64u * 1024 * 1024, &n);
  if (w != NULL)
  {
    enc = n >= 12 && w[0] == 0xEC && w[1] == 0xA5 && (w[0x0B] & 0x01);
    free(w);
    if (enc)
      return 1;
  }

  // Excel 97-2003: a FILEPASS record (0x002F) in the workbook globals, before their EOF (0x000A)
  uint8_t* b = docscan_cfb_get_stream(data, size, "Workbook", 64u * 1024 * 1024, &n);
  if (b == NULL)
    b = docscan_cfb_get_stream(data, size, "Book", 64u * 1024 * 1024, &n);  // Excel 5/95
  if (b != NULL)
  {
    for (size_t p = 0; p + 4 <= n && p < 1024u * 1024;)
    {
      uint16_t type = (uint16_t) (b[p] | (b[p + 1] << 8));
      uint16_t len = (uint16_t) (b[p + 2] | (b[p + 3] << 8));
      if (type == 0x002F)
      {
        enc = 1;
        break;
      }
      if (type == 0x000A)
        break;
      p += 4 + (size_t) len;
    }
    free(b);
  }
  return enc;
}

// ---- OOXML encrypted with Excel's default password "VelvetSweatshop" ----
// A password-protected docx / xlsx / pptx is a CFB with EncryptionInfo + EncryptedPackage (ECMA-376).
// Excel opens a workbook encrypted with "VelvetSweatshop" without asking - malware uses that. The key for that
// password is derived and checked against the verifier: Agile (version 4.4, XML: SHA-512 / SHA-1... with
// spinCount rounds, AES-CBC per 4096-byte segment) or Standard (3.2 / 4.2: SHA-1 x 50000, AES-ECB). On success
// the package is inspected like a clear Office file and r->decrypted = 1.

#if DOCSCAN_CRYPTO
static const char ooxml_pw[] = "VelvetSweatshop";

static size_t b64dec(const char* s, size_t n, uint8_t* out, size_t sz)
{
  uint32_t acc = 0;
  int bits = 0;
  size_t k = 0;
  for (size_t i = 0; i < n && s[i] != '='; i++)
  {
    char c = s[i];
    int v = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 : c >= '0' && c <= '9' ? c - '0' + 52
          : c == '+' ? 62 : c == '/' ? 63 : -1;
    if (v < 0)
      continue;
    acc = acc << 6 | (uint32_t) v;
    bits += 6;
    if (bits >= 8 && k < sz)
    {
      bits -= 8;
      out[k++] = (uint8_t) (acc >> bits);
    }
  }
  return k;
}

// attribute value of the first element <...tag ...> after from (namespace prefix allowed); "" if none
static void xml_attr(const char* x, size_t n, const char* tag, const char* name, char* out, size_t sz)
{
  out[0] = '\0';
  size_t tl = strlen(tag), nl = strlen(name);
  for (size_t i = 0; i + tl + 1 < n; i++)
  {
    if (x[i] != '<')
      continue;
    size_t j = i + 1;
    const char* colon = memchr(x + j, ':', n - j < 16 ? n - j : 16);
    if (colon != NULL && (size_t) (colon - x) < i + 16 && memchr(x + j, ' ', (size_t) (colon - x) - j) == NULL)
      j = (size_t) (colon - x) + 1;
    if (j + tl >= n || memcmp(x + j, tag, tl) != 0 || (x[j + tl] != ' ' && x[j + tl] != '\t' && x[j + tl] != '\n'))
      continue;
    const char* end = memchr(x + j, '>', n - j);
    size_t e = end ? (size_t) (end - x) : n;
    for (size_t k = j + tl; k + nl + 2 < e; k++)
      if ((x[k - 1] == ' ' || x[k - 1] == '\t' || x[k - 1] == '\n') && memcmp(x + k, name, nl) == 0 &&
          x[k + nl] == '=' && (x[k + nl + 1] == '"' || x[k + nl + 1] == '\''))
      {
        size_t a = k + nl + 2, b = a;
        while (b < e && x[b] != x[k + nl + 1]) b++;
        size_t l = b - a < sz - 1 ? b - a : sz - 1;
        memcpy(out, x + a, l);
        out[l] = '\0';
        return;
      }
    return;
  }
}

static const EVP_MD* md_by_name(const char* n, size_t* hl)
{
  if (strcmp(n, "SHA512") == 0) return *hl = 64, EVP_sha512();
  if (strcmp(n, "SHA384") == 0) return *hl = 48, EVP_sha384();
  if (strcmp(n, "SHA256") == 0) return *hl = 32, EVP_sha256();
  if (strcmp(n, "SHA1") == 0) return *hl = 20, EVP_sha1();
  return NULL;
}

static uint8_t* agile_decrypt(const uint8_t* info, size_t in, const uint8_t* pkg, size_t pn, size_t* out_n)
{
  const char* x = (const char*) info + 8;  // version 4.4 + reserved u32, then the XML
  size_t xn = in - 8;
  char a[2048];
  uint8_t kd_salt[64], ke_salt[64], evhi[64], evhv[128], ekv[128];
  size_t kd_sl, ke_sl, evhi_l, evhv_l, ekv_l, hl, khl;
  xml_attr(x, xn, "keyData", "saltValue", a, sizeof(a));
  kd_sl = b64dec(a, strlen(a), kd_salt, sizeof(kd_salt));
  xml_attr(x, xn, "keyData", "hashAlgorithm", a, sizeof(a));
  const EVP_MD* kmd = md_by_name(a, &khl);
  xml_attr(x, xn, "keyData", "keyBits", a, sizeof(a));
  size_t kbits = (size_t) atoi(a);
  xml_attr(x, xn, "keyData", "blockSize", a, sizeof(a));
  size_t bsz = (size_t) atoi(a);
  xml_attr(x, xn, "encryptedKey", "saltValue", a, sizeof(a));
  ke_sl = b64dec(a, strlen(a), ke_salt, sizeof(ke_salt));
  xml_attr(x, xn, "encryptedKey", "hashAlgorithm", a, sizeof(a));
  const EVP_MD* md = md_by_name(a, &hl);
  xml_attr(x, xn, "encryptedKey", "spinCount", a, sizeof(a));
  long spin = atol(a);
  xml_attr(x, xn, "encryptedKey", "keyBits", a, sizeof(a));
  size_t ebits = (size_t) atoi(a);
  xml_attr(x, xn, "encryptedKey", "encryptedVerifierHashInput", a, sizeof(a));
  evhi_l = b64dec(a, strlen(a), evhi, sizeof(evhi));
  xml_attr(x, xn, "encryptedKey", "encryptedVerifierHashValue", a, sizeof(a));
  evhv_l = b64dec(a, strlen(a), evhv, sizeof(evhv));
  xml_attr(x, xn, "encryptedKey", "encryptedKeyValue", a, sizeof(a));
  ekv_l = b64dec(a, strlen(a), ekv, sizeof(ekv));
  if (md == NULL || kmd == NULL || spin <= 0 || spin > 10000000 || bsz != 16 || ke_sl < 16 || kd_sl < 16 ||
      (ebits != 128 && ebits != 192 && ebits != 256) || (kbits != 128 && kbits != 192 && kbits != 256) ||
      evhi_l % 16 || evhv_l % 16 || ekv_l % 16 || evhi_l == 0 || evhv_l == 0 || ekv_l == 0)
    return NULL;

  uint8_t pw16[sizeof(ooxml_pw) * 2], h[64], it[4];
  for (size_t i = 0; i + 1 < sizeof(ooxml_pw); i++)
    pw16[i * 2] = (uint8_t) ooxml_pw[i], pw16[i * 2 + 1] = 0;
  ds_digest(md, h, ke_salt, ke_sl, pw16, (sizeof(ooxml_pw) - 1) * 2, NULL, 0, NULL, 0);
  for (long i = 0; i < spin; i++)
  {
    it[0] = (uint8_t) i, it[1] = (uint8_t) (i >> 8), it[2] = (uint8_t) (i >> 16), it[3] = (uint8_t) (i >> 24);
    ds_digest(md, h, it, 4, h, hl, NULL, 0, NULL, 0);
  }
  static const uint8_t bk[3][8] = {{0xfe, 0xa7, 0xd2, 0x76, 0x3b, 0x4b, 0x9e, 0x79},
                                   {0xd7, 0xaa, 0x0f, 0x6d, 0x30, 0x61, 0x34, 0x4e},
                                   {0x14, 0x6e, 0x0b, 0xe7, 0xab, 0xac, 0xd0, 0xd6}};
  uint8_t keys[3][32], fin[64];
  size_t kl = ebits / 8;
  for (int k = 0; k < 3; k++)
  {
    ds_digest(md, fin, h, hl, bk[k], 8, NULL, 0, NULL, 0);
    memset(keys[k], 0x36, 32);
    memcpy(keys[k], fin, kl < hl ? kl : hl);
  }
  uint8_t vin[64], vhash[128], secret[128], chk[64];
  if (!ds_aes_cbc(keys[0], kl, ke_salt, evhi, evhi_l, vin, 0) || !ds_aes_cbc(keys[1], kl, ke_salt, evhv, evhv_l, vhash, 0))
    return NULL;
  ds_digest(md, chk, vin, ke_sl, NULL, 0, NULL, 0, NULL, 0);
  if (evhv_l < hl || memcmp(chk, vhash, hl) != 0)
    return NULL;  // not the default password
  if (!ds_aes_cbc(keys[2], kl, ke_salt, ekv, ekv_l, secret, 0))
    return NULL;

  if (pn < 8)
    return NULL;
  uint64_t size = 0;
  for (int b = 7; b >= 0; b--)
    size = size << 8 | pkg[b];
  if (size > pn - 8 || size > 512u * 1024 * 1024)
    size = pn - 8;
  uint8_t* out = (uint8_t*) malloc((size_t) size + 16);
  if (out == NULL)
    return NULL;
  size_t done = 0;
  for (uint32_t seg = 0; done < size; seg++)
  {
    size_t off = 8 + (size_t) seg * 4096;
    size_t cl = pn - off < 4096 ? (pn - off) / 16 * 16 : 4096;
    if (off >= pn || cl == 0)
      break;
    uint8_t s4[4] = {(uint8_t) seg, (uint8_t) (seg >> 8), (uint8_t) (seg >> 16), (uint8_t) (seg >> 24)}, iv[64];
    ds_digest(kmd, iv, kd_salt, kd_sl, s4, 4, NULL, 0, NULL, 0);
    uint8_t blk[4096];
    if (!ds_aes_cbc(secret, kbits / 8, iv, pkg + off, cl, blk, 0))
      break;
    size_t take = size - done < cl ? (size_t) (size - done) : cl;
    memcpy(out + done, blk, take);
    done += take;
  }
  *out_n = done;
  return out;
}

static uint8_t* standard_decrypt(const uint8_t* info, size_t in, const uint8_t* pkg, size_t pn, size_t* out_n)
{
  if (in < 12)
    return NULL;
  uint32_t hs = (uint32_t) info[8] | (uint32_t) info[9] << 8 | (uint32_t) info[10] << 16 | (uint32_t) info[11] << 24;
  size_t hp = 12;
  if (hs < 32 || hp + hs + 4 + 16 + 16 + 4 + 32 > in)
    return NULL;
  uint32_t ksize = (uint32_t) info[hp + 16] | (uint32_t) info[hp + 17] << 8 | (uint32_t) info[hp + 18] << 16 |
                   (uint32_t) info[hp + 19] << 24;
  size_t kl = ksize / 8;
  if (kl != 16 && kl != 24 && kl != 32)
    return NULL;
  const uint8_t* v = info + hp + hs;  // salt size, salt 16, encrypted verifier 16, hash size, encrypted hash 32
  const uint8_t* salt = v + 4;
  uint8_t pw16[sizeof(ooxml_pw) * 2], h[20], it[4];
  for (size_t i = 0; i + 1 < sizeof(ooxml_pw); i++)
    pw16[i * 2] = (uint8_t) ooxml_pw[i], pw16[i * 2 + 1] = 0;
  ds_digest(EVP_sha1(), h, salt, 16, pw16, (sizeof(ooxml_pw) - 1) * 2, NULL, 0, NULL, 0);
  for (uint32_t i = 0; i < 50000; i++)
  {
    it[0] = (uint8_t) i, it[1] = (uint8_t) (i >> 8), it[2] = (uint8_t) (i >> 16), it[3] = (uint8_t) (i >> 24);
    ds_digest(EVP_sha1(), h, it, 4, h, 20, NULL, 0, NULL, 0);
  }
  static const uint8_t zero4[4] = {0, 0, 0, 0};
  uint8_t fin[20], b1[64], b2[64], x[40];
  ds_digest(EVP_sha1(), fin, h, 20, zero4, 4, NULL, 0, NULL, 0);
  memset(b1, 0x36, 64);
  memset(b2, 0x5c, 64);
  for (int i = 0; i < 20; i++)
    b1[i] ^= fin[i], b2[i] ^= fin[i];
  ds_digest(EVP_sha1(), x, b1, 64, NULL, 0, NULL, 0, NULL, 0);
  ds_digest(EVP_sha1(), x + 20, b2, 64, NULL, 0, NULL, 0, NULL, 0);
  uint8_t ver[16], vh[32], chk[20];
  if (!ds_aes_ecb_dec(x, kl, v + 20, 16, ver) || !ds_aes_ecb_dec(x, kl, v + 40, 32, vh))
    return NULL;
  ds_digest(EVP_sha1(), chk, ver, 16, NULL, 0, NULL, 0, NULL, 0);
  if (memcmp(chk, vh, 20) != 0 || pn < 8)
    return NULL;
  uint64_t size = 0;
  for (int b = 7; b >= 0; b--)
    size = size << 8 | pkg[b];
  size_t cl = (pn - 8) / 16 * 16;
  uint8_t* out = (uint8_t*) malloc(cl ? cl : 1);
  if (out == NULL || !ds_aes_ecb_dec(x, kl, pkg + 8, cl, out))
  {
    free(out);
    return NULL;
  }
  *out_n = size <= cl ? (size_t) size : cl;
  return out;
}
#endif

// EncryptionInfo + EncryptedPackage opened with the default password: the package, or NULL
static uint8_t* ooxml_decrypt(const uint8_t* data, size_t size, size_t* out_n)
{
#if DOCSCAN_CRYPTO
  size_t in = 0, pn = 0;
  uint8_t* info = docscan_cfb_get_stream(data, size, "EncryptionInfo", 1u << 20, &in);
  uint8_t* pkg = info ? docscan_cfb_get_stream(data, size, "EncryptedPackage", 64u * 1024 * 1024, &pn) : NULL;
  uint8_t* out = NULL;
  if (info != NULL && pkg != NULL && in >= 8)
  {
    uint16_t major = (uint16_t) (info[0] | info[1] << 8), minor = (uint16_t) (info[2] | info[3] << 8);
    if (major == 4 && minor == 4)
      out = agile_decrypt(info, in, pkg, pn, out_n);
    else if ((major == 3 || major == 4) && minor == 2)
      out = standard_decrypt(info, in, pkg, pn, out_n);
  }
  free(info);
  free(pkg);
  return out;
#else
  (void) data, (void) size, (void) out_n;
  return NULL;
#endif
}

void docscan_inspect_ole(const uint8_t* data, size_t size, docscan_result_t* r)
{
  r->encrypted = ole_encrypted(data, size);

  // an encrypted OOXML package opened with the default password is inspected as the Office file it is
  if (r->encrypted && r->archive_depth == 0)
  {
    size_t pn = 0;
    uint8_t* pkg = ooxml_decrypt(data, size, &pn);
    if (pkg != NULL)
    {
      r->decrypted = 1;
      if (docscan_detect_magic(pkg, pn) == DOCSCAN_TYPE_OOXML)
        docscan_inspect_ooxml(pkg, pn, r);
      free(pkg);
    }
  }

  // Cheap marker (ASCII). The VBA scan below is authoritative anyway.
  if (docscan_contains(data, size, "_VBA_PROJECT"))
    r->macro_present = 1;

  // The whole file is a CFB — decompress VBA and check for suspicious constructs.
  docscan_scan_vba_container(data, size, r);

  // Package / Equation / ActiveX objects and XLM macro sheets in the file itself.
  docscan_scan_ole_objects(data, size, "ole", r);
}


// ---- OneNote section (.one) ----
// Embedded files are FileDataStoreObject structures: guidHeader {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC},
// cbLength u64, unused u32, reserved u64, then the file data (as onedump / pyOneNote find them). Each goes to
// the second scan as part "one:file[N]!<kind>"; the kind is told by the content. The names of the attached
// files are UTF-16 strings of the section: those that look like a file name are collected.

#define ONE_MAX_FILES 64

static const char* one_kind(const uint8_t* d, size_t n, int* exec)
{
  size_t h = n < 4096 ? n : 4096;
  *exec = 1;
  if (n >= 2 && d[0] == 'M' && d[1] == 'Z')
    return "program";
  if (n >= 4 && d[0] == 0x4C && d[1] == 0 && d[2] == 0 && d[3] == 0)
    return "shortcut";
  if (docscan_contains_ci(d, h, "<script") || docscan_contains_ci(d, h, "<hta:"))
    return "html";
  static const char* script[] = {"@echo", "powershell", "wscript", "createobject", "cmd /c", "cmd.exe",
                                 "start-process", "invoke-", "mshta", NULL};
  for (int i = 0; script[i] != NULL; i++)
    if (docscan_contains_ci(d, h, script[i]))
      return "script";
  *exec = 0;
  if (n >= 2 && d[0] == 'P' && d[1] == 'K')
    return "zip";
  if (n >= 4 && memcmp(d, "%PDF", 4) == 0)
    return "pdf";
  if (n >= 4 && d[0] == 0xD0 && d[1] == 0xCF && d[2] == 0x11 && d[3] == 0xE0)
    return "office";
  if (n >= 4 && ((d[0] == 0x89 && d[1] == 'P') || (d[0] == 0xFF && d[1] == 0xD8) || memcmp(d, "GIF8", 4) == 0))
    return "image";
  return "data";
}

// UTF-16LE strings like "name.ext" (ext 2-4 letters/digits) -> r->onenote_names
static void one_names(const uint8_t* d, size_t n, docscan_result_t* r)
{
  char s[130];
  size_t k = 0;
  for (size_t i = 0; i + 1 < n; i += 2)
  {
    uint8_t c = d[i];
    int ok = d[i + 1] == 0 && c >= 0x20 && c < 0x7F && c != '"' && c != '<' && c != '>' && c != '|';
    if (ok && k + 1 < sizeof(s))
    {
      s[k++] = (char) c;
      continue;
    }
    s[k] = '\0';
    char* dot = k >= 4 ? strrchr(s, '.') : NULL;
    size_t el = dot ? strlen(dot + 1) : 0;
    int ext_ok = el >= 2 && el <= 4 && dot > s;
    for (size_t e = 1; ext_ok && e <= el; e++)
    {
      char x = dot[e];
      ext_ok = (x >= 'a' && x <= 'z') || (x >= 'A' && x <= 'Z') || (x >= '0' && x <= '9');
    }
    if (ext_ok && strchr(s, ' ') == NULL && strstr(r->onenote_names, s) == NULL)
    {
      // the base name only (a path may precede it)
      const char* b = s;
      for (const char* p = s; *p; p++)
        if (*p == '\\' || *p == '/')
          b = p + 1;
      size_t l = strlen(r->onenote_names);
      if (l + strlen(b) + 3 < sizeof(r->onenote_names))
        snprintf(r->onenote_names + l, sizeof(r->onenote_names) - l, "%s%s", l ? "; " : "", b);
    }
    k = 0;
  }
}

void docscan_inspect_onenote(const uint8_t* data, size_t size, docscan_result_t* r)
{
  static const uint8_t hdr[16] = {0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45,
                                  0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC};
  size_t i = 0;
  while (i + 36 <= size && r->onenote_files < ONE_MAX_FILES)
  {
    const uint8_t* g = docscan_memmem(data + i, size - i, hdr, 16);
    if (g == NULL)
      break;
    size_t p = (size_t) (g - data);
    if (p + 36 > size)
      break;
    uint64_t len = 0;
    for (int b = 7; b >= 0; b--)
      len = len << 8 | data[p + 16 + b];
    size_t start = p + 36;
    size_t n = len > size - start ? size - start : (size_t) len;
    if (n > 0)
    {
      int exec;
      const char* kind = one_kind(data + start, n, &exec);
      char pn[64];
      snprintf(pn, sizeof(pn), "one:file[%d]!%s", r->onenote_files, kind);
      docscan_add_part(r, pn, data + start, n);
      r->onenote_files++;
      r->onenote_executable += exec;
    }
    i = start + n > p + 16 ? start + n : p + 16;
  }
  one_names(data, size, r);
}
