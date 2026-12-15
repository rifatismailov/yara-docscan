/*
Copyright (c) 2017-2021. The YARA Authors. All Rights Reserved.

Redistribution and use in source and binary forms, with or without modification,
are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
this list of conditions and the following disclaimer in the documentation and/or
other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors
may be used to endorse or promote products derived from this software without
specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#if defined(_WIN32)
#include <io.h>

// In Visual C++ use _taccess_s, in MinGW use _access_s.
#if defined(_MSC_VER)
#define access _taccess_s
#else
#define access _access_s
#endif

#else  // not _WIN32
#include <unistd.h>
#endif

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <yara.h>
#include <yara/docscan_enc.h>

#include "common.h"
#include "unicode.h"

#define exit_with_code(code) \
  {                          \
    result = code;           \
    goto _exit;              \
  }

#if defined(_UNICODE)
char* unicode_to_ansi(const char_t* str)
{
  if (str == NULL)
    return NULL;

  int str_len = WideCharToMultiByte(
      CP_ACP, WC_NO_BEST_FIT_CHARS, str, -1, NULL, 0, NULL, NULL);

  char* str_utf8 = (char*) malloc(str_len);

  WideCharToMultiByte(
      CP_ACP, WC_NO_BEST_FIT_CHARS, str, -1, str_utf8, str_len, NULL, NULL);

  return str_utf8;
}
#endif


// ---------------------------------------------------------------- DocScan: encrypted rules
// A rules file of the DocScan rules package is stored encrypted (yara/docscan_enc.h): read in memory,
// decrypted, its includes (relative to the file, encrypted too) put in place of the include lines - YARA's
// include is textual - and the whole text compiled with yr_compiler_add_string. Nothing in clear on disk.

#define DS_RULES_MAX_BYTES (512u << 20)
#define DS_INCLUDE_DEPTH   16

#if defined(_WIN32)
#include <windows.h>
static FILE* ds_fopen_utf8(const char* path)
{
  wchar_t w[4096];
  if (MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 4096) == 0)
    return NULL;
  return _wfopen(w, L"rb");
}
#else
static FILE* ds_fopen_utf8(const char* path)
{
  return fopen(path, "rb");
}
#endif

// whole file (+ NUL), NULL - cannot read / too big
static char* ds_read_whole(const char* path, size_t* n)
{
  FILE* f = ds_fopen_utf8(path);
  if (f == NULL)
    return NULL;
  char* b = NULL;
  size_t len = 0, cap = 0;
  for (;;)
  {
    if (len + 65536 + 1 > cap)
    {
      cap = cap ? cap * 2 : 1 << 20;
      char* nb = (char*) realloc(b, cap);
      if (nb == NULL || cap > DS_RULES_MAX_BYTES)
      {
        free(nb ? nb : b);
        fclose(f);
        return NULL;
      }
      b = nb;
    }
    size_t r = fread(b + len, 1, 65536, f);
    len += r;
    if (r < 65536)
      break;
  }
  fclose(f);
  b[len] = '\0';
  *n = len;
  return b;
}

// 1 - the file (UTF-8 path) starts with the magic of an encrypted file
int docscan_rules_file_encrypted(const char* path)
{
  FILE* f = ds_fopen_utf8(path);
  if (f == NULL)
    return 0;
  char m[DOCSCAN_ENC_MAGIC_LEN];
  size_t r = fread(m, 1, sizeof(m), f);
  fclose(f);
  return docscan_enc_is(m, r);
}

// the text of a rules file: decrypted if encrypted, as is otherwise (malloc, NUL-terminated)
char* docscan_rules_read(const char* path, size_t* n)
{
  size_t len;
  char* b = ds_read_whole(path, &len);
  if (b == NULL || !docscan_enc_is(b, len))
  {
    if (b != NULL)
      *n = len;
    return b;
  }
  uint8_t* p;
  size_t pl;
  int rc = docscan_enc_open(b, len, &p, &pl);
  free(b);
  if (rc != 0)
    return NULL;
  // docscan_enc_free == free (same CRT: libyara is linked statically on Windows)
  *n = pl;
  return (char*) p;
}

typedef struct
{
  char* p;
  size_t n, cap;
} ds_buf;

static int ds_put(ds_buf* b, const char* s, size_t n)
{
  if (b->n + n + 1 > b->cap)
  {
    size_t cap = b->cap ? b->cap : 1 << 20;
    while (b->n + n + 1 > cap)
      cap *= 2;
    if (cap > DS_RULES_MAX_BYTES)
      return 0;
    char* np = (char*) realloc(b->p, cap);
    if (np == NULL)
      return 0;
    b->p = np;
    b->cap = cap;
  }
  memcpy(b->p + b->n, s, n);
  b->n += n;
  b->p[b->n] = '\0';
  return 1;
}

static int ds_is_abs(const char* p)
{
  return p[0] == '/' || p[0] == '\\' ||
         (((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':');
}

// `include "name"` alone on the line (spaces, an optional // comment after) -> name in out
static int ds_include_line(const char* l, size_t n, char* out, size_t osz)
{
  size_t i = 0;
  while (i < n && (l[i] == ' ' || l[i] == '\t'))
    i++;
  if (n - i < 8 || strncmp(l + i, "include", 7) != 0 || (l[i + 7] != ' ' && l[i + 7] != '\t'))
    return 0;
  i += 7;
  while (i < n && (l[i] == ' ' || l[i] == '\t'))
    i++;
  if (i >= n || l[i] != '"')
    return 0;
  size_t s = ++i;
  while (i < n && l[i] != '"')
    i++;
  if (i >= n || i == s || i - s >= osz)
    return 0;
  memcpy(out, l + s, i - s);
  out[i - s] = '\0';
  i++;
  while (i < n && (l[i] == ' ' || l[i] == '\t' || l[i] == '\r'))
    i++;
  return i == n || (i + 1 < n && l[i] == '/' && l[i + 1] == '/');
}

static int ds_inline(const char* path, ds_buf* out, int depth)
{
  if (depth > DS_INCLUDE_DEPTH)
  {
    fprintf(stderr, "error: %s: includes depth exceeded\n", path);
    return 0;
  }
  size_t n;
  char* src = docscan_rules_read(path, &n);
  if (src == NULL)
  {
    fprintf(stderr, "error: could not read the rules file %s (or it does not decrypt)\n", path);
    return 0;
  }
  int ok = 1;
  const char* p = src;
  const char* end = src + n;
  while (ok && p < end)
  {
    const char* e = memchr(p, '\n', (size_t) (end - p));
    size_t ln = e ? (size_t) (e - p) : (size_t) (end - p);
    char inc[1024];
    if (ds_include_line(p, ln, inc, sizeof(inc)))
    {
      char full[4096];
      const char* sl = NULL;
      for (const char* q = path; *q; q++)
        if (*q == '/' || *q == '\\')
          sl = q;
      if (ds_is_abs(inc) || sl == NULL)
        snprintf(full, sizeof(full), "%s", inc);
      else
        snprintf(full, sizeof(full), "%.*s/%s", (int) (sl - path), path, inc);
      ok = ds_inline(full, out, depth + 1) && ds_put(out, "\n", 1);
    }
    else
    {
      ok = ds_put(out, p, ln) && ds_put(out, "\n", 1);
    }
    p += ln + 1;
  }
  free(src);
  return ok;
}

// The whole text of an encrypted rules file with its includes in place (malloc), NULL - error (printed)
char* docscan_rules_load(const char* path)
{
  ds_buf b = {NULL, 0, 0};
  if (!ds_inline(path, &b, 0))
  {
    free(b.p);
    return NULL;
  }
  return b.p;
}

bool compile_files(YR_COMPILER* compiler, int argc, const char_t** argv)
{
  for (int i = 0; i < argc - 1; i++)
  {
    FILE* rule_file;
    const char_t* ns;
    const char_t* file_name;
    char_t* colon = NULL;
    int errors;

    if (access(argv[i], 0) != 0)
    {
      // A file with the name specified by the command-line argument wasn't
      // found, it may be because the name is prefixed with a namespace, so
      // lets try to find the colon that separates the namespace from the
      /// actual file name.
      colon = (char_t*) _tcschr(argv[i], ':');
    }

    // The namespace delimiter must be a colon not followed by a backslash,
    // as :\ is the separator for a drive letter in Windows.
    if (colon && *(colon + 1) != '\\')
    {
      file_name = colon + 1;
      *colon = '\0';
      ns = argv[i];
    }
    else
    {
      file_name = argv[i];
      ns = NULL;
    }

    if (_tcscmp(file_name, _T("-")) != 0)
    {
      // DocScan: an encrypted rules file (the rules package) - decrypted and compiled in memory
#if defined(_UNICODE)
      char path_u8[4096];
      if (WideCharToMultiByte(CP_UTF8, 0, file_name, -1, path_u8, sizeof(path_u8), NULL, NULL) == 0)
        path_u8[0] = '\0';
      char* ns_u8 = unicode_to_ansi(ns);
#else
      const char* path_u8 = file_name;
      const char* ns_u8 = ns;
#endif
      if (path_u8[0] != '\0' && docscan_rules_file_encrypted(path_u8))
      {
        char* src = docscan_rules_load(path_u8);
        errors = src == NULL ? 1 : yr_compiler_add_string(compiler, src, ns_u8);
        free(src);
#if defined(_UNICODE)
        free(ns_u8);
#endif
        if (errors > 0)
          return false;
        continue;
      }
#if defined(_UNICODE)
      free(ns_u8);
#endif
    }

    if (_tcscmp(file_name, _T("-")) == 0)
      rule_file = stdin;
    else
      rule_file = _tfopen(file_name, _T("r"));

    if (rule_file == NULL)
    {
      _ftprintf(stderr, _T("error: could not open file: %s\n"), file_name);
      return false;
    }

#if defined(_UNICODE)
    char* file_name_mb = unicode_to_ansi(file_name);
    char* ns_mb = unicode_to_ansi(ns);

    errors = yr_compiler_add_file(compiler, rule_file, ns_mb, file_name_mb);

    free(file_name_mb);
    free(ns_mb);
#else
    errors = yr_compiler_add_file(compiler, rule_file, ns, file_name);
#endif

    fclose(rule_file);

    if (errors > 0)
      return false;
  }

  return true;
}

int define_external_variables(
    char** ext_vars,
    YR_RULES* rules,
    YR_COMPILER* compiler)
{
  int result = ERROR_SUCCESS;

  for (int i = 0; ext_vars[i] != NULL; i++)
  {
    char* equal_sign = strchr(ext_vars[i], '=');

    if (!equal_sign)
    {
      fprintf(stderr, "error: wrong syntax for `-d` option.\n");
      return ERROR_SUCCESS;
    }

    // Replace the equal sign with null character to split the external
    // variable definition (i.e: myvar=somevalue) in two strings: identifier
    // and value.

    *equal_sign = '\0';

    char* value = equal_sign + 1;
    char* identifier = ext_vars[i];

    if (is_float(value))
    {
      if (rules != NULL)
        result = yr_rules_define_float_variable(rules, identifier, atof(value));

      if (compiler != NULL)
        result = yr_compiler_define_float_variable(
            compiler, identifier, atof(value));
    }
    else if (is_integer(value))
    {
      if (rules != NULL)
        result = yr_rules_define_integer_variable(
            rules, identifier, atoi(value));

      if (compiler != NULL)
        result = yr_compiler_define_integer_variable(
            compiler, identifier, atoi(value));
    }
    else if (strcmp(value, "true") == 0 || strcmp(value, "false") == 0)
    {
      if (rules != NULL)
        result = yr_rules_define_boolean_variable(
            rules, identifier, strcmp(value, "true") == 0);

      if (compiler != NULL)
        result = yr_compiler_define_boolean_variable(
            compiler, identifier, strcmp(value, "true") == 0);
    }
    else
    {
      if (rules != NULL)
        result = yr_rules_define_string_variable(rules, identifier, value);

      if (compiler != NULL)
        result = yr_compiler_define_string_variable(
            compiler, identifier, value);
    }
  }

  return result;
}

bool is_integer(const char* str)
{
  if (*str == '-')
    str++;

  if (*str == '\0')
    return false;

  while (*str)
  {
    if (!isdigit(*str))
      return false;
    str++;
  }

  return true;
}

bool is_float(const char* str)
{
  bool has_dot = false;

  if (*str == '-')  // skip the minus sign if present
    str++;

  if (*str == '.')  // float can't start with a dot
    return false;

  while (*str)
  {
    if (*str == '.')
    {
      if (has_dot)  // two dots, not a float
        return false;

      has_dot = true;
    }
    else if (!isdigit(*str))
    {
      return false;
    }

    str++;
  }

  return has_dot;  // to be float must contain a dot
}
