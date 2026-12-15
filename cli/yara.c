/*
Copyright (c) 2007-2021. The YARA Authors. All Rights Reserved.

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

#if !defined(_WIN32) && !defined(__CYGWIN__)

// for getline(3)
#define _POSIX_C_SOURCE 200809L

#include <dirent.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <unistd.h>

#else

#include <fcntl.h>
#include <io.h>
#include <windows.h>

#define PRIx64 "I64x"
#define PRId64 "I64d"

#endif

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <yara.h>
#include <yara/docscan_critical.h>
#include <yara/docscan_disarm.h>
#include <yara/docscan_enc.h>

#include "args.h"
#include "common.h"
#include "docscan_sandbox.h"
#include "threading.h"
#include "unicode.h"

#define ERROR_COULD_NOT_CREATE_THREAD 100

#ifndef min
#define min(x, y) ((x < y) ? (x) : (y))
#endif

#define MAX_ARGS_TAG         32
#define MAX_ARGS_IDENTIFIER  32
#define MAX_ARGS_EXT_VAR     32
#define MAX_ARGS_MODULE_DATA 32
#define MAX_QUEUED_FILES     64

#define exit_with_code(code) \
  {                          \
    result = code;           \
    goto _exit;              \
  }

typedef struct _MODULE_DATA
{
  const char* module_name;
  YR_MAPPED_FILE mapped_file;
  struct _MODULE_DATA* next;

} MODULE_DATA;

// A decompressed piece of a document (docscan.parts[]), rescanned with the vendor rules.
struct ds_part
{
  char name[256];
  uint8_t* data;
  size_t len;
};

// Per-file docscan state. The module is unloaded before rule callbacks run,
// so its facts are copied at CALLBACK_MSG_MODULE_IMPORTED; matching policy
// rules (meta.severity) are collected at CALLBACK_MSG_RULE_MATCHING; the JSON
// line is printed at CALLBACK_MSG_SCAN_FINISHED.
typedef struct _DOCSCAN_STATE
{
  int active;                // docscan module ran for this file
  const char* ftype;
  char template_url[512];
  char dde_command[512];
  char vba_evidence[512];
  char lnk_target[512];
  char lnk_args[512];
  char pdf_launch_target[512];
  char archive_docs[1024];   // documents inside a plain ZIP archive that were inspected
  char* vba;                 // copy of docscan.vba_code (Layer-2 re-scan)
  struct ds_part* parts;     // copies of docscan.parts[] (Layer-2 re-scan of document pieces)
  int n_parts;
  size_t vba_len;
  int max_severity;          // 0 INFO, 1 MEDIUM, 2 HIGH
  char findings[2048];       // JSON tokens: "A","B"
  char details[8192];        // JSON objects, one per matching policy rule
  char file_matches[4096];   // JSON tokens: vendor rules matching the raw file
  char info_matches[4096];   // JSON tokens: vendor rules tagged docscan_info (indicators)
  char doc_matches[4096];    // JSON tokens: vendor rules tagged docscan_doc (document rules)
  char findings_text[4096];  // JSON tokens: meta.text of matching policy rules (human-readable)
  char descriptions[8192];   // JSON objects {"rule":..,"description":..} of matching vendor rules
                             // (fixed keys: rule names as keys would add an index field per rule)
  docscan_disarm_info ds;    // what --docscan-disarm should remove
} DOCSCAN_STATE;

typedef struct _CALLBACK_ARGS
{
  const char_t* file_path;
  int current_count;
  DOCSCAN_STATE dsc;

} CALLBACK_ARGS;

typedef struct _THREAD_ARGS
{
  YR_SCANNER* scanner;
  CALLBACK_ARGS callback_args;
  time_t deadline;
  int current_count;

} THREAD_ARGS;

typedef struct _QUEUED_FILE
{
  char_t* path;

} QUEUED_FILE;

typedef struct COMPILER_RESULTS
{
  int errors;
  int warnings;

} COMPILER_RESULTS;

typedef struct SCAN_OPTIONS
{
  bool follow_symlinks;
  bool recursive_search;
  time_t deadline;

} SCAN_OPTIONS;

#define MAX_ARGS_TAG         32
#define MAX_ARGS_IDENTIFIER  32
#define MAX_ARGS_EXT_VAR     32
#define MAX_ARGS_MODULE_DATA 32

static char* atom_quality_table;
static char* tags[MAX_ARGS_TAG + 1];
static char* identifiers[MAX_ARGS_IDENTIFIER + 1];
static char* ext_vars[MAX_ARGS_EXT_VAR + 1];
static char* modules_data[MAX_ARGS_MODULE_DATA + 1];

static bool follow_symlinks = true;
static bool recursive_search = false;
static bool scan_list_search = false;
static bool show_module_data = false;
static bool show_tags = false;
static bool show_stats = false;
static bool show_strings = false;
static bool show_string_length = false;
static bool show_xor_key = false;
static bool show_meta = false;
static bool show_module_names = false;
static bool show_namespace = false;
static bool show_version = false;
static bool show_help = false;
static bool ignore_warnings = false;
static bool fast_scan = false;
static bool negate = false;
static bool print_count_only = false;
static bool strict_escape = false;
static bool fail_on_warnings = false;
static bool rules_are_compiled = false;
static bool disable_console_logs = false;
static bool docscan_json = false;
// --file-vars (implied by --docscan-json): THOR/LOKI-style external variables
// filename, filepath, extension, filetype, owner — declared empty at compile
// time and set per scanned file. signature-base rules that use them compile
// and evaluate as in THOR.
static bool file_vars = false;
static char* docscan_extract = NULL;
// --docscan-extract FILE as UTF-8: on Windows taken from the wide argv (like --docscan-backup-dir),
// so a path with non-ANSI characters (e.g. Cyrillic) is written to exactly.
static char docscan_extract_utf8[4096];
// --docscan-objects FILE: the report of the active content (docscan_objects_report), UTF-8 path as above
static char* docscan_objects = NULL;
static char docscan_objects_utf8[4096];
static bool docscan_disarm_flag = false;
static bool docscan_confine_check = false;  // --docscan-confine-check (Windows test of the sandbox)
// Windows sandbox (docscan_sandbox.h): a docscan run of one file parses it in a locked-down worker.
// --docscan-worker=<pipe> - internal, the broker starts the worker with it; --docscan-no-sandbox - parse
// in this process (only confined by the job object / removed privileges), for diagnostics.
static char* docscan_worker_arg = NULL;
static bool docscan_no_sandbox = false;
// --docscan-encrypt-store (the watcher): backups / quarantine, the extracted macro code and the objects report
// are written encrypted (yara/docscan_enc.h) - nothing malicious in clear in DocScan's own folders
static bool docscan_encrypt_store = false;
// --docscan-backup-dir. The arg parser hands string options over as ANSI on
// Windows (lossy for Cyrillic), so there the UTF-8 value is taken from the
// original wide argv in _tmain (docscan_backup_dir_utf8).
static char* docscan_backup_dir = NULL;
static char docscan_backup_dir_utf8[4096];
// --critical-rules / --critical-out / --critical-chunk: critical-information
// mode. A phrase of the critical rules found in the document TEXT -> the full
// text in fragments (E5Search sender JSON 2.0) is appended as one line to the
// queue file; another program sends it on. Paths are UTF-8 (see above).
static char* critical_rules_arg = NULL;
static char* critical_out_arg = NULL;
static char* critical_chunk_arg = NULL;
static char critical_rules_utf8[4096];
static char critical_out_utf8[4096];
static int critical_chunk_size = 0;     // from --critical-chunk (0 = not set)
static int critical_chunk_overlap = -1;
static YR_RULES* critical_rules = NULL;
static YR_RULES* g_rules = NULL;  // loaded rules, for Layer-2 VBA re-scan
static long total_count = 0;
static long limit = 0;
static long timeout = 1000000;
static long stack_size = DEFAULT_STACK_SIZE;
static long threads = YR_MAX_THREADS;
static long max_strings_per_rule = DEFAULT_MAX_STRINGS_PER_RULE;
static long max_process_memory_chunk = DEFAULT_MAX_PROCESS_MEMORY_CHUNK;
static long long skip_larger = 0;

#define USAGE_STRING \
  "Usage: yara [OPTION]... [NAMESPACE:]RULES_FILE... FILE | DIR | PID"

args_option_t options[] = {
    OPT_STRING(
        0,
        _T("atom-quality-table"),
        &atom_quality_table,
        _T("path to a file with the atom quality table"),
        _T("FILE")),

    OPT_BOOLEAN(
        'C',
        _T("compiled-rules"),
        &rules_are_compiled,
        _T("load compiled rules")),

    OPT_BOOLEAN(
        0,
        _T("docscan-json"),
        &docscan_json,
        _T("print docscan module findings as JSON")),

    OPT_BOOLEAN(
        0,
        _T("file-vars"),
        &file_vars,
        _T("set filename/filepath/extension/filetype/owner externals per file")),

    OPT_STRING(
        0,
        _T("docscan-extract"),
        &docscan_extract,
        _T("write decompressed VBA to FILE (for a 2nd vendor-rules scan)"),
        _T("FILE")),

    OPT_STRING(
        0,
        _T("docscan-objects"),
        &docscan_objects,
        _T("write a report of the active content (PDF JS, links, DDE, objects) to FILE"),
        _T("FILE")),

    OPT_BOOLEAN(
        0,
        _T("docscan-disarm"),
        &docscan_disarm_flag,
        _T("cure (disarm) the document in place if a HIGH vector is found")),

    OPT_BOOLEAN(
        0,
        _T("docscan-confine-check"),
        &docscan_confine_check,
        _T("Windows: test the sandbox of a docscan run (worker: read/write/registry/cmd.exe must be blocked)")),

    OPT_BOOLEAN(
        0,
        _T("docscan-encrypt-store"),
        &docscan_encrypt_store,
        _T("write backups / quarantine, --docscan-extract and --docscan-objects encrypted (DocScan store)")),

    OPT_BOOLEAN(
        0,
        _T("docscan-no-sandbox"),
        &docscan_no_sandbox,
        _T("Windows: parse in this process instead of the locked-down worker (diagnostics)")),

    OPT_STRING(
        0,
        _T("docscan-worker"),
        &docscan_worker_arg,
        _T("internal: run as the sandboxed worker of a docscan run (started by yara itself)"),
        _T("PIPE")),

    OPT_STRING(
        0,
        _T("docscan-backup-dir"),
        &docscan_backup_dir,
        _T("store disarm backups and quarantined files in DIR (must exist)"),
        _T("DIR")),

    OPT_STRING(
        0,
        _T("critical-rules"),
        &critical_rules_arg,
        _T("critical-information rules: a .yar file or a folder of .yar files,")
        _T(" matched against the document text; a match appends the text as")
        _T(" JSON to --critical-out"),
        _T("FILE|DIR")),

    OPT_STRING(
        0,
        _T("critical-out"),
        &critical_out_arg,
        _T("queue file for --critical-rules (JSON Lines, one document per line;")
        _T(" keep it in a folder only SYSTEM/Administrators can read)"),
        _T("FILE")),

    OPT_STRING(
        0,
        _T("critical-chunk"),
        &critical_chunk_arg,
        _T("fragment size and overlap in characters (default 700,120; size")
        _T(" 200..1500, overlap 0..size/2; quality is measured on 700,120)"),
        _T("SIZE,OVERLAP")),

    OPT_BOOLEAN(
        'c',
        _T("count"),
        &print_count_only,
        _T("print only number of matches")),

    OPT_BOOLEAN(
        'E',
        _T("strict-escape"),
        &strict_escape,
        _T("warn on unknown escape sequences")),

    OPT_STRING_MULTI(
        'd',
        _T("define"),
        &ext_vars,
        MAX_ARGS_EXT_VAR,
        _T("define external variable"),
        _T("VAR=VALUE")),

    OPT_BOOLEAN(
        'q',
        _T("disable-console-logs"),
        &disable_console_logs,
        _T("disable printing console log messages")),

    OPT_BOOLEAN(
        0,
        _T("fail-on-warnings"),
        &fail_on_warnings,
        _T("fail on warnings")),

    OPT_BOOLEAN('f', _T("fast-scan"), &fast_scan, _T("fast matching mode")),

    OPT_BOOLEAN('h', _T("help"), &show_help, _T("show this help and exit")),

    OPT_STRING_MULTI(
        'i',
        _T("identifier"),
        &identifiers,
        MAX_ARGS_IDENTIFIER,
        _T("print only rules named IDENTIFIER"),
        _T("IDENTIFIER")),

    OPT_LONG(
        0,
        _T("max-process-memory-chunk"),
        &max_process_memory_chunk,
        _T("set maximum chunk size while reading process memory")
        _T(" (default=1073741824)"),
        _T("NUMBER")),

    OPT_LONG(
        'l',
        _T("max-rules"),
        &limit,
        _T("abort scanning after matching a NUMBER of rules"),
        _T("NUMBER")),

    OPT_LONG(
        0,
        _T("max-strings-per-rule"),
        &max_strings_per_rule,
        _T("set maximum number of strings per rule (default=10000)"),
        _T("NUMBER")),

    OPT_STRING_MULTI(
        'x',
        _T("module-data"),
        &modules_data,
        MAX_ARGS_MODULE_DATA,
        _T("pass FILE's content as extra data to MODULE"),
        _T("MODULE=FILE")),

    OPT_BOOLEAN(
        'n',
        _T("negate"),
        &negate,
        _T("print only not satisfied rules (negate)"),
        NULL),

    OPT_BOOLEAN(
        'N',
        _T("no-follow-symlinks"),
        &follow_symlinks,
        _T("do not follow symlinks when scanning")),

    OPT_BOOLEAN(
        'w',
        _T("no-warnings"),
        &ignore_warnings,
        _T("disable warnings")),

    OPT_BOOLEAN('m', _T("print-meta"), &show_meta, _T("print metadata")),

    OPT_BOOLEAN(
        'D',
        _T("print-module-data"),
        &show_module_data,
        _T("print module data")),

    OPT_BOOLEAN(
        'M',
        _T("module-names"),
        &show_module_names,
        _T("show module names")),

    OPT_BOOLEAN(
        'e',
        _T("print-namespace"),
        &show_namespace,
        _T("print rules' namespace")),

    OPT_BOOLEAN(
        'S',
        _T("print-stats"),
        &show_stats,
        _T("print rules' statistics")),

    OPT_BOOLEAN(
        's',
        _T("print-strings"),
        &show_strings,
        _T("print matching strings")),

    OPT_BOOLEAN(
        'L',
        _T("print-string-length"),
        &show_string_length,
        _T("print length of matched strings")),

    OPT_BOOLEAN(
        'X',
        _T("print-xor-key"),
        &show_xor_key,
        _T("print xor key and plaintext of matched strings")),

    OPT_BOOLEAN('g', _T("print-tags"), &show_tags, _T("print tags")),

    OPT_BOOLEAN(
        'r',
        _T("recursive"),
        &recursive_search,
        _T("recursively search directories")),

    OPT_BOOLEAN(
        0,
        _T("scan-list"),
        &scan_list_search,
        _T("scan files listed in FILE, one per line")),

    OPT_LONG_LONG(
        'z',
        _T("skip-larger"),
        &skip_larger,
        _T("skip files larger than the given size when scanning a directory"),
        _T("NUMBER")),

    OPT_LONG(
        'k',
        _T("stack-size"),
        &stack_size,
        _T("set maximum stack size (default=16384)"),
        _T("SLOTS")),

    OPT_STRING_MULTI(
        't',
        _T("tag"),
        &tags,
        MAX_ARGS_TAG,
        _T("print only rules tagged as TAG"),
        _T("TAG")),

    OPT_LONG(
        'p',
        _T("threads"),
        &threads,
        _T("use the specified NUMBER of threads to scan a directory"),
        _T("NUMBER")),

    OPT_LONG(
        'a',
        _T("timeout"),
        &timeout,
        _T("abort scanning after the given number of SECONDS"),
        _T("SECONDS")),

    OPT_BOOLEAN(
        'v',
        _T("version"),
        &show_version,
        _T("show version information")),

    OPT_END(),
};

// file_queue is size-limited queue stored as a circular array, files are
// removed from queue_head position and new files are added at queue_tail
// position. The array has room for one extra element to avoid queue_head
// being equal to queue_tail in a full queue. The only situation where
// queue_head == queue_tail is when queue is empty.

QUEUED_FILE file_queue[MAX_QUEUED_FILES + 1];

int queue_head;
int queue_tail;

SEMAPHORE used_slots;
SEMAPHORE unused_slots;

MUTEX queue_mutex;
MUTEX output_mutex;

MODULE_DATA* modules_data_list = NULL;

static int file_queue_init()
{
  int result;

  queue_tail = 0;
  queue_head = 0;

  result = cli_mutex_init(&queue_mutex);

  if (result != 0)
    return result;

  result = cli_semaphore_init(&used_slots, 0);

  if (result != 0)
    return result;

  return cli_semaphore_init(&unused_slots, MAX_QUEUED_FILES);
}

static void file_queue_destroy()
{
  cli_mutex_destroy(&queue_mutex);
  cli_semaphore_destroy(&unused_slots);
  cli_semaphore_destroy(&used_slots);
}

static void file_queue_finish()
{
  for (int i = 0; i < YR_MAX_THREADS; i++) cli_semaphore_release(&used_slots);
}

static int file_queue_put(const char_t* file_path, time_t deadline)
{
  if (cli_semaphore_wait(&unused_slots, deadline) == ERROR_SCAN_TIMEOUT)
    return ERROR_SCAN_TIMEOUT;

  cli_mutex_lock(&queue_mutex);

  file_queue[queue_tail].path = _tcsdup(file_path);
  queue_tail = (queue_tail + 1) % (MAX_QUEUED_FILES + 1);

  cli_mutex_unlock(&queue_mutex);
  cli_semaphore_release(&used_slots);

  return ERROR_SUCCESS;
}

static char_t* file_queue_get(time_t deadline)
{
  char_t* result;

  if (cli_semaphore_wait(&used_slots, deadline) == ERROR_SCAN_TIMEOUT)
    return NULL;

  cli_mutex_lock(&queue_mutex);

  if (queue_head == queue_tail)  // queue is empty
  {
    result = NULL;
  }
  else
  {
    result = file_queue[queue_head].path;
    queue_head = (queue_head + 1) % (MAX_QUEUED_FILES + 1);
  }

  cli_mutex_unlock(&queue_mutex);
  cli_semaphore_release(&unused_slots);

  return result;
}

// ---- --file-vars: THOR/LOKI external variables ----

static const char* file_vars_names[] = {
    "filename", "filepath", "extension", "filetype", "owner", NULL};

// THOR-style type name from the first bytes; text types by extension.
static const char* file_vars_type(const uint8_t* h, size_t n, const char* ext)
{
  if (n >= 2 && h[0] == 'M' && h[1] == 'Z') return "EXE";
  if (n >= 4 && memcmp(h, "\x7f" "ELF", 4) == 0) return "ELF";
  if (n >= 4 && (memcmp(h, "\xfe\xed\xfa\xce", 4) == 0 ||
                 memcmp(h, "\xfe\xed\xfa\xcf", 4) == 0 ||
                 memcmp(h, "\xce\xfa\xed\xfe", 4) == 0 ||
                 memcmp(h, "\xcf\xfa\xed\xfe", 4) == 0))
    return "MACH-O";
  if (n >= 4 && memcmp(h, "MDMP", 4) == 0) return "MDMP";
  if (n >= 4 && memcmp(h, "PK\x03\x04", 4) == 0) return "ZIP";
  if (n >= 4 && memcmp(h, "Rar!", 4) == 0) return "RAR";
  if (n >= 4 && memcmp(h, "7z\xbc\xaf", 4) == 0) return "7Z";
  if (n >= 5 && memcmp(h, "{\\rtf", 5) == 0) return "RTF";
  if (n >= 4 && memcmp(h, "%PDF", 4) == 0) return "PDF";
  if (n >= 8 && memcmp(h, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 8) == 0)
    return "OLE";
  static const char* by_ext[][2] = {
      {".vbs", "VBS"},     {".vbe", "VBS"},        {".bat", "BATCH"},
      {".cmd", "BATCH"},   {".ps1", "PowerShell"}, {".psm1", "PowerShell"},
      {".py", "Python"},   {".php", "PHP"},        {".jsp", "JSP"},
      {".asp", "ASP"},     {".aspx", "ASP"},       {".js", "JS"},
      {".hta", "HTA"},     {NULL, NULL}};
  for (int i = 0; by_ext[i][0] != NULL; i++)
    if (strcmp(ext, by_ext[i][0]) == 0) return by_ext[i][1];
  return "";
}

// head / head_len: the file's first bytes when already in memory (sandbox worker: it cannot open files);
// NULL - read them from path
static void file_vars_set(YR_SCANNER* scanner, const char_t* path, const uint8_t* head, size_t head_len)
{
  // absolute path, as THOR/LOKI see it
  char p[4096];
#if defined(_WIN32) && defined(_UNICODE)
  wchar_t full[4096];
  const wchar_t* src = path;
  DWORD fl = GetFullPathNameW(path, 4096, full, NULL);
  if (fl > 0 && fl < 4096) src = full;
  if (WideCharToMultiByte(CP_UTF8, 0, src, -1, p, sizeof(p), NULL, NULL) == 0)
    p[0] = '\0';
#elif defined(_WIN32) || defined(__CYGWIN__)
  if (GetFullPathNameA(path, sizeof(p), p, NULL) == 0)
    snprintf(p, sizeof(p), "%s", path);
#else
  if (realpath(path, p) == NULL)
    snprintf(p, sizeof(p), "%s", path);
#endif
  char* slash = NULL;
  for (char* c = p; *c; c++)
    if (*c == '/' || *c == '\\') slash = c;
  const char* name = slash ? slash + 1 : p;
  char dir[4096] = "";
  if (slash)
  {
    size_t dl = (size_t) (slash - p);
    memcpy(dir, p, dl);
    dir[dl] = '\0';
  }
  char ext[64] = "";
  const char* dot = strrchr(name, '.');
  if (dot && dot != name && strlen(dot) < sizeof(ext))
    for (size_t i = 0; (ext[i] = (char) tolower((unsigned char) dot[i])); i++)
      ;
  uint8_t h[16];
  size_t n = 0;
  if (head != NULL)
  {
    n = head_len < sizeof(h) ? head_len : sizeof(h);
    memcpy(h, head, n);
  }
  else
  {
    FILE* fh = _tfopen(path, _T("rb"));
    if (fh != NULL)
    {
      n = fread(h, 1, sizeof(h), fh);
      fclose(fh);
    }
  }
  // errors ignored: a rule set that does not use a variable does not know it
  yr_scanner_define_string_variable(scanner, "filename", name);
  yr_scanner_define_string_variable(scanner, "filepath", dir);
  yr_scanner_define_string_variable(scanner, "extension", ext);
  yr_scanner_define_string_variable(
      scanner, "filetype", file_vars_type(h, n, ext));
  yr_scanner_define_string_variable(scanner, "owner", "");
}

#if defined(_WIN32) || defined(__CYGWIN__)

static bool is_directory(const char_t* path)
{
  DWORD attributes = GetFileAttributes(path);

  if (attributes != INVALID_FILE_ATTRIBUTES &&
      attributes & FILE_ATTRIBUTE_DIRECTORY)
    return true;
  else
    return false;
}

static int scan_dir(const char_t* dir, SCAN_OPTIONS* scan_opts)
{
  int result = ERROR_SUCCESS;
  char_t path[YR_MAX_PATH];

  _sntprintf(path, YR_MAX_PATH, _T("%s\\*"), dir);

  WIN32_FIND_DATA FindFileData;
  HANDLE hFind = FindFirstFile(path, &FindFileData);

  if (hFind != INVALID_HANDLE_VALUE)
  {
    do
    {
      _sntprintf(path, YR_MAX_PATH, _T("%s\\%s"), dir, FindFileData.cFileName);

      // If symbolic links must not be followed, and this entry is a symbolic
      // link, ignore it and continue with the next one.
      if (!scan_opts->follow_symlinks && 
          FindFileData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) 
      {
        continue;
      }

      if (!(FindFileData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
      {
        LARGE_INTEGER file_size;

        file_size.HighPart = FindFileData.nFileSizeHigh;
        file_size.LowPart = FindFileData.nFileSizeLow;

        if (skip_larger > file_size.QuadPart || skip_larger <= 0)
        {
          result = file_queue_put(path, scan_opts->deadline);
        }
        else if (!ignore_warnings)
        {
          _ftprintf(
              stderr,
              _T("skipping %s (%" PRIu64
                 " bytes) because it's larger than %lld bytes.\n"),
              path,
              file_size.QuadPart,
              skip_larger);
        }
      }
      else if (
          scan_opts->recursive_search &&
          _tcscmp(FindFileData.cFileName, _T(".")) != 0 &&
          _tcscmp(FindFileData.cFileName, _T("..")) != 0)
      {
        result = scan_dir(path, scan_opts);
      }

    } while (result != ERROR_SCAN_TIMEOUT &&
             FindNextFile(hFind, &FindFileData));

    FindClose(hFind);
  }

  return result;
}

static int scan_file(YR_SCANNER* scanner, const char_t* filename)
{
  // sandbox worker: the file was mapped before the lockdown, nothing can be opened now
  if (docscan_worker_active())
  {
    size_t size = 0;
    int open_failed = 0;
    const uint8_t* data = docscan_worker_data(&size, &open_failed);
    if (open_failed)
      return ERROR_COULD_NOT_OPEN_FILE;
    static const uint8_t empty[1] = {0};
    if (file_vars)
      file_vars_set(scanner, filename, data ? data : empty, data ? size : 0);
    return yr_scanner_scan_mem(scanner, data ? data : empty, data ? size : 0);
  }

  YR_FILE_DESCRIPTOR fd = CreateFile(
      filename,
      GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE,
      NULL,
      OPEN_EXISTING,
      FILE_FLAG_SEQUENTIAL_SCAN,
      NULL);

  if (fd == INVALID_HANDLE_VALUE)
    return ERROR_COULD_NOT_OPEN_FILE;

  if (file_vars)
    file_vars_set(scanner, filename, NULL, 0);

  int result = yr_scanner_scan_fd(scanner, fd);

  CloseHandle(fd);

  return result;
}

static int populate_scan_list(const char_t* filename, SCAN_OPTIONS* scan_opts)
{
  char_t* context;
  DWORD nread;
  int result = ERROR_SUCCESS;

  HANDLE hFile = CreateFile(
      filename,
      GENERIC_READ,
      FILE_SHARE_READ,
      NULL,
      OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL,
      NULL);

  if (hFile == INVALID_HANDLE_VALUE)
  {
    _ftprintf(stderr, _T("error: could not open file \"%s\".\n"), filename);
    return ERROR_COULD_NOT_OPEN_FILE;
  }

  DWORD fileSize = GetFileSize(hFile, NULL);

  if (fileSize == INVALID_FILE_SIZE)
  {
    _ftprintf(
        stderr,
        _T("error: could not determine size of file \"%s\".\n"),
        filename);
    CloseHandle(hFile);
    return ERROR_COULD_NOT_READ_FILE;
  }

  // INVALID_FILE_SIZE is 0xFFFFFFFF, so (+1) will not overflow
  char_t* buf = (char_t*) VirtualAlloc(
      NULL, fileSize + 1, MEM_COMMIT, PAGE_READWRITE);

  if (buf == NULL)
  {
    _ftprintf(
        stderr,
        _T("error: could not allocate memory for file \"%s\".\n"),
        filename);
    CloseHandle(hFile);
    return ERROR_INSUFFICIENT_MEMORY;
  }

  DWORD total = 0;

  while (total < fileSize)
  {
    if (!ReadFile(hFile, buf + total, fileSize - total, &nread, NULL))
    {
      _ftprintf(stderr, _T("error: could not read file \"%s\".\n"), filename);
      CloseHandle(hFile);
      return ERROR_COULD_NOT_READ_FILE;
    }
    total += nread;
  }

  char_t* path = _tcstok_s(buf, _T("\n"), &context);

  while (result != ERROR_SCAN_TIMEOUT && path != NULL)
  {
    // Remove trailing carriage return, if present.
    if (*path != '\0')
    {
      char_t* final = path + _tcslen(path) - 1;

      if (*final == '\r')
        *final = '\0';
    }

    if (is_directory(path))
      result = scan_dir(path, scan_opts);
    else
      result = file_queue_put(path, scan_opts->deadline);

    path = _tcstok_s(NULL, _T("\n"), &context);
  }

  CloseHandle(hFile);

  return result;
}

#else

static bool is_directory(const char* path)
{
  struct stat st;

  if (stat(path, &st) == 0)
    return S_ISDIR(st.st_mode);

  return 0;
}

static int scan_dir(const char* dir, SCAN_OPTIONS* scan_opts)
{
  int result = ERROR_SUCCESS;
  DIR* dp = opendir(dir);

  if (dp)
  {
    struct dirent* de = readdir(dp);

    char* full_path = calloc(YR_MAX_PATH, sizeof(char));
    const size_t full_path_size = YR_MAX_PATH * sizeof(char);

    while (de && result != ERROR_SCAN_TIMEOUT)
    {
      struct stat st;

      snprintf(full_path, full_path_size, "%s/%s", dir, de->d_name);

      int err = lstat(full_path, &st);

      // If lstat returned error, or this directory entry is a symlink and the
      // user doesn't want to follow symlinks, skip the entry and continue with
      // the next one.
      if (err != 0 || (S_ISLNK(st.st_mode) && !scan_opts->follow_symlinks))
      {
        de = readdir(dp);
        continue;
      }
      // If the directory entry is a symlink, check if it points to . or .. and
      // skip it in those cases.
      else if (S_ISLNK(st.st_mode))
      {
        char buf[2];
        int len = readlink(full_path, buf, sizeof(buf));

        if ((len == 1 && buf[0] == '.') ||
            (len == 2 && buf[0] == '.' && buf[1] == '.'))
        {
          de = readdir(dp);
          continue;
        }
      }

      err = stat(full_path, &st);

      if (err == 0)
      {
        if (S_ISREG(st.st_mode))
        {
          if (skip_larger > st.st_size || skip_larger <= 0)
          {
            result = file_queue_put(full_path, scan_opts->deadline);
          }
          else if (!ignore_warnings)
          {
            fprintf(
                stderr,
                "skipping %s (%" PRId64 " bytes) because it's larger than %lld"
                " bytes.\n",
                full_path,
                st.st_size,
                skip_larger);
          }
        }
        else if (
            scan_opts->recursive_search && S_ISDIR(st.st_mode) &&
            strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
        {
          result = scan_dir(full_path, scan_opts);
        }
      }

      de = readdir(dp);
    }

    free(full_path);
    closedir(dp);
  }

  return result;
}

static int scan_file(YR_SCANNER* scanner, const char_t* filename)
{
  YR_FILE_DESCRIPTOR fd = open(filename, O_RDONLY);

  if (fd == -1)
    return ERROR_COULD_NOT_OPEN_FILE;

  if (file_vars)
    file_vars_set(scanner, filename, NULL, 0);

  int result = yr_scanner_scan_fd(scanner, fd);

  close(fd);

  return result;
}

static int populate_scan_list(const char* filename, SCAN_OPTIONS* scan_opts)
{
  size_t nsize = 0;
  ssize_t nread;
  char* path = NULL;
  int result = ERROR_SUCCESS;

  FILE* fh_scan_list = fopen(filename, "r");

  if (fh_scan_list == NULL)
  {
    fprintf(stderr, "error: could not open file \"%s\".\n", filename);
    return ERROR_COULD_NOT_OPEN_FILE;
  }

  while (result != ERROR_SCAN_TIMEOUT &&
         (nread = getline(&path, &nsize, fh_scan_list)) != -1)
  {
    // remove trailing newline
    if (nread && path[nread - 1] == '\n')
    {
      path[nread - 1] = '\0';
      nread--;
    }

    if (is_directory(path))
      result = scan_dir(path, scan_opts);
    else
      result = file_queue_put(path, scan_opts->deadline);
  }

  free(path);
  fclose(fh_scan_list);

  return result;
}

#endif

static void print_string(const uint8_t* data, int length, uint8_t xor_key)
{
  for (int i = 0; i < length; i++)
  {
    uint8_t c = data[i] ^ xor_key;
    if (c >= 32 && c <= 126)
      _tprintf(_T("%c"), c);
    else
      _tprintf(_T("\\x%02X"), c);
  }
}

static char cescapes[] = {
    0, 0, 0, 0, 0, 0, 0, 'a', 'b', 't', 'n', 'v', 'f', 'r', 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,   0,   0,   0,   0,   0,   0,   0, 0,
};

static void print_escaped_data(const uint8_t* data, size_t length)
{
  for (size_t i = 0; i < length; i++)
  {
    switch (data[i])
    {
    case '\"':
    case '\'':
    case '\\':
      _tprintf(_T("\\%" PF_C), data[i]);
      break;

    default:
      if (data[i] >= 127)
        _tprintf(_T("\\%03o"), data[i]);
      else if (data[i] >= 32)
        _tprintf(_T("%" PF_C), data[i]);
      else if (cescapes[data[i]] != 0)
        _tprintf(_T("\\%" PF_C), cescapes[data[i]]);
      else
        _tprintf(_T("\\%03o"), data[i]);
    }
  }
}

void print_escaped_file_path(const char_t* str) {
    for (size_t i = 0; str[i] != '\0'; ++i) {
        if (str[i] == _T('\n')) {
            _tprintf(_T("\\n"));
        } else if (str[i] == _T('\r')) {
            _tprintf(_T("\\r"));
        }
        else {
            _tprintf(_T("%c"), str[i]);
        }
    }
    _tprintf(_T("\n"));
}

static void print_hex_string(const uint8_t* data, int length)
{
  for (int i = 0; i < min(64, length); i++)
    _tprintf(_T("%s%02X"), (i == 0 ? _T("") : _T(" ")), data[i]);

  if (length > 64)
    _tprintf(_T(" ..."));
}

static void print_error(int error)
{
  switch (error)
  {
  case ERROR_SUCCESS:
    break;
  case ERROR_COULD_NOT_ATTACH_TO_PROCESS:
    fprintf(stderr, "can not attach to process (try running as root)\n");
    break;
  case ERROR_INSUFFICIENT_MEMORY:
    fprintf(stderr, "not enough memory\n");
    break;
  case ERROR_SCAN_TIMEOUT:
    fprintf(stderr, "scanning timed out\n");
    break;
  case ERROR_COULD_NOT_OPEN_FILE:
    fprintf(stderr, "could not open file\n");
    break;
  case ERROR_UNSUPPORTED_FILE_VERSION:
    fprintf(stderr, "rules were compiled with a different version of YARA\n");
    break;
  case ERROR_INVALID_FILE:
    fprintf(stderr, "invalid compiled rules file.\n");
    break;
  case ERROR_CORRUPT_FILE:
    fprintf(stderr, "corrupt compiled rules file.\n");
    break;
  case ERROR_EXEC_STACK_OVERFLOW:
    fprintf(
        stderr,
        "stack overflow while evaluating condition "
        "(see --stack-size argument) \n");
    break;
  case ERROR_INVALID_EXTERNAL_VARIABLE_TYPE:
    fprintf(stderr, "invalid type for external variable\n");
    break;
  case ERROR_TOO_MANY_MATCHES:
    fprintf(stderr, "too many matches\n");
    break;
  default:
    fprintf(stderr, "error: %d\n", error);
    break;
  }
}

static void print_scanner_error(YR_SCANNER* scanner, int error)
{
  YR_RULE* rule = yr_scanner_last_error_rule(scanner);
  YR_STRING* string = yr_scanner_last_error_string(scanner);

  if (rule != NULL && string != NULL)
  {
    fprintf(
        stderr,
        "string \"%s\" in rule \"%s\" caused ",
        string->identifier,
        rule->identifier);
  }
  else if (rule != NULL)
  {
    fprintf(stderr, "rule \"%s\" caused ", rule->identifier);
  }

  print_error(error);
}

static void print_compiler_error(
    int error_level,
    const char* file_name,
    int line_number,
    const YR_RULE* rule,
    const char* message,
    void* user_data)
{
  char* msg_type;

  if (error_level == YARA_ERROR_LEVEL_ERROR)
  {
    msg_type = "error";
  }
  else if (!ignore_warnings)
  {
    COMPILER_RESULTS* compiler_results = (COMPILER_RESULTS*) user_data;
    compiler_results->warnings++;
    msg_type = "warning";
  }
  else
  {
    return;
  }

  if (rule != NULL)
  {
    fprintf(
        stderr,
        "%s: rule \"%s\" in %s(%d): %s\n",
        msg_type,
        rule->identifier,
        file_name,
        line_number,
        message);
  }
  else
  {
    fprintf(
        stderr, "%s(%d): %s: %s\n", file_name, line_number, msg_type, message);
  }
}

static void print_rules_stats(YR_RULES* rules)
{
  YR_RULES_STATS stats;

  int t = sizeof(stats.top_ac_match_list_lengths) /
          sizeof(stats.top_ac_match_list_lengths[0]);

  int result = yr_rules_get_stats(rules, &stats);

  if (result != ERROR_SUCCESS)
  {
    print_error(result);
    return;
  }

  _tprintf(
      _T("size of AC transition table        : %d\n"), stats.ac_tables_size);

  _tprintf(
      _T("average length of AC matches lists : %f\n"),
      stats.ac_average_match_list_length);

  _tprintf(_T("number of rules                    : %d\n"), stats.num_rules);

  _tprintf(_T("number of strings                  : %d\n"), stats.num_strings);

  _tprintf(_T("number of AC matches               : %d\n"), stats.ac_matches);

  _tprintf(
      _T("number of AC matches in root node  : %d\n"),
      stats.ac_root_match_list_length);

  _tprintf(_T("number of AC matches in top %d longest lists\n"), t);

  for (int i = 0; i < t; i++)
    _tprintf(_T(" %3d: %d\n"), i + 1, stats.top_ac_match_list_lengths[i]);

  _tprintf(_T("match list length percentiles\n"));

  for (int i = 100; i >= 0; i--)
    _tprintf(_T(" %3d: %d\n"), i, stats.ac_match_list_length_pctls[i]);
}

static int handle_message(
    YR_SCAN_CONTEXT* context,
    int message,
    YR_RULE* rule,
    void* data)
{
  const char* tag;
  bool show = true;

  if (tags[0] != NULL)
  {
    // The user specified one or more -t <tag> arguments, let's show this rule
    // only if it's tagged with some of the specified tags.

    show = false;

    for (int i = 0; !show && tags[i] != NULL; i++)
    {
      yr_rule_tags_foreach(rule, tag)
      {
        if (strcmp(tag, tags[i]) == 0)
        {
          show = true;
          break;
        }
      }
    }
  }

  if (identifiers[0] != NULL)
  {
    // The user specified one or more -i <identifier> arguments, let's show
    // this rule only if it's identifier is among of the provided ones.

    show = false;

    for (int i = 0; !show && identifiers[i] != NULL; i++)
    {
      if (strcmp(identifiers[i], rule->identifier) == 0)
      {
        show = true;
        break;
      }
    }
  }

  bool is_matching = (message == CALLBACK_MSG_RULE_MATCHING);

  show = show && ((!negate && is_matching) || (negate && !is_matching));

  if (show && !print_count_only)
  {
    cli_mutex_lock(&output_mutex);

    if (show_namespace)
      _tprintf(_T("%" PF_S ":"), rule->ns->name);

    _tprintf(_T("%" PF_S " "), rule->identifier);

    if (show_tags)
    {
      _tprintf(_T("["));

      yr_rule_tags_foreach(rule, tag)
      {
        // print a comma except for the first tag
        if (tag != rule->tags)
          _tprintf(_T(","));

        _tprintf(_T("%" PF_S), tag);
      }

      _tprintf(_T("] "));
    }

    // Show meta-data.

    if (show_meta)
    {
      YR_META* meta;

      _tprintf(_T("["));

      yr_rule_metas_foreach(rule, meta)
      {
        if (meta != rule->metas)
          _tprintf(_T(","));

        if (meta->type == META_TYPE_INTEGER)
        {
          _tprintf(_T("%" PF_S " =%" PRId64), meta->identifier, meta->integer);
        }
        else if (meta->type == META_TYPE_BOOLEAN)
        {
          _tprintf(
              _T("%" PF_S "=%" PF_S),
              meta->identifier,
              meta->integer ? "true" : "false");
        }
        else
        {
          _tprintf(_T("%" PF_S "=\""), meta->identifier);
          print_escaped_data((uint8_t*) (meta->string), strlen(meta->string));
          _tprintf(_T("\""));
        }
      }

      _tprintf(_T("] "));
    }

    print_escaped_file_path(((CALLBACK_ARGS*) data)->file_path);

    // Show matched strings.

    if (show_strings || show_string_length || show_xor_key)
    {
      YR_STRING* string;

      yr_rule_strings_foreach(rule, string)
      {
        YR_MATCH* match;

        yr_string_matches_foreach(context, string, match)
        {
          if (show_string_length)
            _tprintf(
                _T("0x%" PRIx64 ":%d:%" PF_S),
                match->base + match->offset,
                match->data_length,
                string->identifier);
          else
            _tprintf(
                _T("0x%" PRIx64 ":%" PF_S),
                match->base + match->offset,
                string->identifier);

          if (show_xor_key)
          {
            _tprintf(_T(":xor(0x%02x,"), match->xor_key);
            print_string(match->data, match->data_length, match->xor_key);
            _tprintf(_T(")"));
          }

          if (show_strings)
          {
            _tprintf(_T(": "));

            if (STRING_IS_HEX(string))
              print_hex_string(match->data, match->data_length);
            else
              print_string(match->data, match->data_length, 0);
          }

          _tprintf(_T("\n"));
        }
      }
    }

    cli_mutex_unlock(&output_mutex);
  }

  if (is_matching)
  {
    ((CALLBACK_ARGS*) data)->current_count++;
    total_count++;
  }

  if (limit != 0 && total_count >= limit)
    return CALLBACK_ABORT;

  return CALLBACK_CONTINUE;
}

// ---- docscan JSON output (--docscan-json) ----

// length of the valid UTF-8 sequence at p (1-4), 0 if it is not one (overlong, surrogate, cut, stray byte)
static int docscan_utf8_len(const unsigned char* p)
{
  unsigned char c = p[0];
  int n = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
  if (n <= 1)
    return n;
  uint32_t cp = c & (0x7F >> n);
  for (int i = 1; i < n; i++)
  {
    if ((p[i] & 0xC0) != 0x80)  // also stops at the terminating NUL
      return 0;
    cp = cp << 6 | (p[i] & 0x3F);
  }
  static const uint32_t min[5] = {0, 0, 0x80, 0x800, 0x10000};
  if (cp < min[n] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF))
    return 0;
  return n;
}

// a JSON string body: escaped, and always valid UTF-8 - evidence can carry bytes that are not (a ZIP name in
// CP437, a PDF string in PDFDocEncoding, a value cut in the middle of a character); those become U+FFFD,
// otherwise the whole line is rejected by the watcher / Wazuh
static void docscan_json_puts(const char* s)
{
  for (const unsigned char* p = (const unsigned char*) s; *p;)
  {
    unsigned char c = *p;
    int n = docscan_utf8_len(p);
    if (n == 0)
    {
      fputs("\xEF\xBF\xBD", stdout);
      p++;
      continue;
    }
    if (n > 1)
    {
      fwrite(p, 1, (size_t) n, stdout);
      p += n;
      continue;
    }
    switch (c)
    {
    case '"': fputs("\\\"", stdout); break;
    case '\\': fputs("\\\\", stdout); break;
    case '\n': fputs("\\n", stdout); break;
    case '\r': fputs("\\r", stdout); break;
    case '\t': fputs("\\t", stdout); break;
    default:
      if (c < 0x20)
        printf("\\u%04x", c);
      else
        putchar(c);
    }
    p++;
  }
}

static void docscan_defang(char* s)
{
  for (char* p = s; *p; p++)
  {
    if (strncmp(p, "http", 4) == 0)
      memcpy(p, "hxxp", 4);
    else if (strncmp(p, "ftp", 3) == 0)
      memcpy(p, "fxp", 3);
  }
}

static void docscan_json_evidence(
    const char* field,
    const char* value,
    int defang,
    int* first)
{
  if (value == NULL || value[0] == '\0')
    return;

  char buf[1024];
  snprintf(buf, sizeof(buf), "%s", value);

  if (defang)
    docscan_defang(buf);

  printf("%s\"%s\":\"", *first ? "" : ",", field);
  docscan_json_puts(buf);
  putchar('"');
  *first = 0;
}

// src as a JSON string body into out (escaped like docscan_json_puts, control characters as \u00XX or - with
// ctl_space - a space; never cut inside an escape or a character); returns its length
static size_t docscan_json_escape(char* out, size_t sz, const char* src, int ctl_space)
{
  size_t k = 0;
  for (const unsigned char* p = (const unsigned char*) src; *p;)
  {
    char e[8];
    size_t el;
    int n = docscan_utf8_len(p);
    if (n == 0)  // not UTF-8: U+FFFD
    {
      memcpy(e, "\xEF\xBF\xBD", 3);
      el = 3;
      n = 1;
    }
    else if (n > 1)
    {
      memcpy(e, p, (size_t) n);
      el = (size_t) n;
    }
    else if (*p == '"' || *p == '\\')
    {
      e[0] = '\\';
      e[1] = (char) *p;
      el = 2;
    }
    else if (*p < 0x20 && ctl_space)
    {
      e[0] = ' ';
      el = 1;
    }
    else if (*p < 0x20)
      el = (size_t) snprintf(e, sizeof(e), "\\u%04x", *p);
    else
    {
      e[0] = (char) *p;
      el = 1;
    }
    if (k + el + 1 > sz)
      break;
    memcpy(out + k, e, el);
    k += el;
    p += n;
  }
  out[k] = '\0';
  return k;
}

// Appends a JSON-quoted, escaped token to a comma-separated list (bounded).
static void docscan_list_add(char* list, size_t sz, const char* token)
{
  size_t l = strlen(list);
  char esc[512];
  size_t k = docscan_json_escape(esc, sizeof(esc), token, 0);
  if (l + k + 4 < sz)
    snprintf(list + l, sz - l, "%s\"%s\"", l ? "," : "", esc);
}

// Append {"rule":"key","description":"value"} to a JSON array body (escaped,
// silently capped). Fixed keys: Wazuh/OpenSearch maps every distinct object key
// to a field, so rule names must be values, never keys.
static void docscan_obj_add(char* obj, size_t sz, const char* key, const char* val)
{
  char k[256], v[512];
  size_t a = docscan_json_escape(k, sizeof(k), key, 0);
  size_t b = docscan_json_escape(v, sizeof(v), val, 1);
  size_t l = strlen(obj);
  if (l + a + b + 8 < sz)
    snprintf(obj + l, sz - l, "%s{\"rule\":\"%s\",\"description\":\"%s\"}", l ? "," : "", k, v);
}

static int docscan_list_has(const char* list, const char* token)
{
  char q[512];
  snprintf(q, sizeof(q), "\"%s\"", token);
  return strstr(list, q) != NULL;
}

static void docscan_state_reset(DOCSCAN_STATE* st)
{
  for (int i = 0; i < st->n_parts; i++)
    free(st->parts[i].data);
  free(st->parts);
  free(st->vba);
  memset(st, 0, sizeof(*st));
}

static void docscan_copy_string(YR_OBJECT* m, const char* field, char* out, size_t sz)
{
  // field is always one of our literal names; do NOT wrap it as ("%s", field):
  // libyara's lookup only expands %s / %i inside [...] (array index / dict key)
  SIZED_STRING* s = yr_object_get_string(m, field);
  size_t n = (s == NULL) ? 0 : (size_t) s->length;
  if (n >= sz)
    n = sz - 1;
  if (n)
    memcpy(out, s->c_string, n);
  out[n] = '\0';
}

// CALLBACK_MSG_MODULE_IMPORTED: copy the facts the JSON line and disarm need.
static void docscan_capture(YR_OBJECT* m, DOCSCAN_STATE* st)
{
  docscan_state_reset(st);
  st->active = 1;
  st->ds.present = 1;

  st->ftype = "unknown";
  // an archive (ZIP, ISO, RAR, 7z): disarm type 6 = quarantine the whole archive (a document inside is not
  // cured in place)
  if (yr_object_get_integer(m, "is_iso") == 1) { st->ftype = "iso"; st->ds.type = 6; }
  else if (yr_object_get_integer(m, "is_rar") == 1) { st->ftype = "rar"; st->ds.type = 6; }
  else if (yr_object_get_integer(m, "is_7z") == 1) { st->ftype = "7z"; st->ds.type = 6; }
  else if (yr_object_get_integer(m, "is_archive") == 1) { st->ftype = "zip"; st->ds.type = 6; }
  else if (yr_object_get_integer(m, "is_ooxml") == 1) { st->ftype = "ooxml"; st->ds.type = 1; }
  else if (yr_object_get_integer(m, "is_ole") == 1) { st->ftype = "ole"; st->ds.type = 2; }
  else if (yr_object_get_integer(m, "is_rtf") == 1) { st->ftype = "rtf"; st->ds.type = 3; }
  else if (yr_object_get_integer(m, "is_pdf") == 1) { st->ftype = "pdf"; st->ds.type = 4; }
  else if (yr_object_get_integer(m, "is_lnk") == 1) { st->ftype = "lnk"; st->ds.type = 5; }
  else if (yr_object_get_integer(m, "is_onenote") == 1) { st->ftype = "onenote"; st->ds.type = 7; }

  docscan_copy_string(m, "template_url", st->template_url, sizeof(st->template_url));
  docscan_copy_string(m, "archive_docs", st->archive_docs, sizeof(st->archive_docs));
  docscan_copy_string(m, "dde_command", st->dde_command, sizeof(st->dde_command));
  docscan_copy_string(m, "vba_evidence", st->vba_evidence, sizeof(st->vba_evidence));
  docscan_copy_string(m, "lnk_target", st->lnk_target, sizeof(st->lnk_target));
  docscan_copy_string(m, "lnk_args", st->lnk_args, sizeof(st->lnk_args));
  docscan_copy_string(m, "pdf_launch_target", st->pdf_launch_target, sizeof(st->pdf_launch_target));

  int np = (int) yr_object_get_integer(m, "number_of_parts");
  if (np > 0 && np <= 1024)
  {
    st->parts = (struct ds_part*) calloc((size_t) np, sizeof(struct ds_part));
    for (int i = 0; st->parts != NULL && i < np; i++)
    {
      SIZED_STRING* nm = yr_object_get_string(m, "parts[%i].name", i);
      SIZED_STRING* dt = yr_object_get_string(m, "parts[%i].data", i);
      if (dt == NULL || dt->length == 0)
        continue;
      struct ds_part* p = &st->parts[st->n_parts];
      p->data = (uint8_t*) malloc((size_t) dt->length);
      if (p->data == NULL)
        continue;
      memcpy(p->data, dt->c_string, (size_t) dt->length);
      p->len = (size_t) dt->length;
      snprintf(p->name, sizeof(p->name), "%s", nm ? nm->c_string : "");
      st->n_parts++;
    }
  }

  SIZED_STRING* vba = yr_object_get_string(m, "vba_code");
  if (vba != NULL && vba->length > 0)
  {
    st->vba = (char*) malloc((size_t) vba->length);
    if (st->vba != NULL)
    {
      memcpy(st->vba, vba->c_string, (size_t) vba->length);
      st->vba_len = (size_t) vba->length;
    }
  }
}

static const char* docscan_meta(YR_RULE* rule, const char* name)
{
  YR_META* meta;
  yr_rule_metas_foreach(rule, meta)
  {
    if (meta->type == META_TYPE_STRING && strcmp(meta->identifier, name) == 0)
      return meta->string;
  }
  return NULL;
}

// Vendor rules tagged "docscan_info" are indicators, not detections: they are
// reported in "yara_info_matches" and never counted as a vendor detection.
static int docscan_has_tag(YR_RULE* rule, const char* want)
{
  const char* tag;
  yr_rule_tags_foreach(rule, tag)
  {
    if (strcmp(tag, want) == 0)
      return 1;
  }
  return 0;
}

static int docscan_is_info(YR_RULE* rule)
{
  return docscan_has_tag(rule, "docscan_info");
}

// CALLBACK_MSG_RULE_MATCHING: a rule with meta.severity is a policy rule
// (finding + severity + disarm action); any other rule is a vendor match.
static void docscan_on_match(YR_RULE* rule, DOCSCAN_STATE* st)
{
  const char* sev = docscan_meta(rule, "severity");

  if (sev == NULL)
  {
    // docscan_doc: a document rule (shellcode patterns, PDF/Office keywords) — reported
    // separately; the caller decides by file category whether it is a detection
    // (watcher: only for documents — in any binary such patterns are ordinary code)
    if (docscan_is_info(rule))
    {
      docscan_list_add(st->info_matches, sizeof(st->info_matches), rule->identifier);
      return;
    }
    if (docscan_has_tag(rule, "docscan_doc"))
      docscan_list_add(st->doc_matches, sizeof(st->doc_matches), rule->identifier);
    else
      docscan_list_add(st->file_matches, sizeof(st->file_matches), rule->identifier);
    // human-readable: the vendor rule's own description
    const char* desc = docscan_meta(rule, "description");
    if (desc == NULL)
      desc = docscan_meta(rule, "Description");
    if (desc != NULL)
      docscan_obj_add(st->descriptions, sizeof(st->descriptions), rule->identifier, desc);
    return;
  }

  int level = 0;
  if (strcmp(sev, "HIGH") == 0 || strcmp(sev, "high") == 0)
    level = 2;
  else if (strcmp(sev, "MEDIUM") == 0 || strcmp(sev, "medium") == 0)
    level = 1;
  if (level > st->max_severity)
    st->max_severity = level;

  const char* finding = docscan_meta(rule, "finding");
  if (finding == NULL)
    finding = rule->identifier;
  if (!docscan_list_has(st->findings, finding))
  {
    docscan_list_add(st->findings, sizeof(st->findings), finding);
    const char* text = docscan_meta(rule, "text");
    if (text != NULL)
      docscan_list_add(st->findings_text, sizeof(st->findings_text), text);
  }

  const char* disarm = docscan_meta(rule, "disarm");
  const char* mitre = docscan_meta(rule, "mitre");

  // {"rule":"..","finding":"..","severity":"..","disarm":"..","mitre":".."}
  char obj[1024], tok[512];
  tok[0] = '\0'; docscan_list_add(tok, sizeof(tok), rule->identifier);
  snprintf(obj, sizeof(obj), "{\"rule\":%s", tok);
  tok[0] = '\0'; docscan_list_add(tok, sizeof(tok), finding);
  snprintf(obj + strlen(obj), sizeof(obj) - strlen(obj), ",\"finding\":%s", tok);
  tok[0] = '\0'; docscan_list_add(tok, sizeof(tok), level == 2 ? "HIGH" : level == 1 ? "MEDIUM" : "INFO");
  snprintf(obj + strlen(obj), sizeof(obj) - strlen(obj), ",\"severity\":%s", tok);
  if (disarm != NULL)
  {
    tok[0] = '\0'; docscan_list_add(tok, sizeof(tok), disarm);
    snprintf(obj + strlen(obj), sizeof(obj) - strlen(obj), ",\"disarm\":%s", tok);
  }
  if (mitre != NULL)
  {
    tok[0] = '\0'; docscan_list_add(tok, sizeof(tok), mitre);
    snprintf(obj + strlen(obj), sizeof(obj) - strlen(obj), ",\"mitre\":%s", tok);
  }
  snprintf(obj + strlen(obj), sizeof(obj) - strlen(obj), "}");
  size_t l = strlen(st->details);
  if (l + strlen(obj) + 2 < sizeof(st->details))
    snprintf(st->details + l, sizeof(st->details) - l, "%s%s", l ? "," : "", obj);

  // Disarm actions are chosen by the policy, not by the module.
  if (disarm != NULL)
  {
    docscan_disarm_info* ds = &st->ds;
    if (strcmp(disarm, "macro") == 0) ds->macro = 1;
    else if (strcmp(disarm, "remote_template") == 0) ds->remote_template = 1;
    else if (strcmp(disarm, "protocol_handler") == 0) ds->protocol_handler = 1;
    else if (strcmp(disarm, "dde") == 0) ds->dde_auto = 1;
    else if (strcmp(disarm, "embedded") == 0) ds->embedded = 1;
    else if (strcmp(disarm, "rtf_objupdate") == 0) ds->rtf_objupdate = 1;
    else if (strcmp(disarm, "lnk_delete") == 0) ds->lnk_bad = 1;
    else if (strcmp(disarm, "quarantine") == 0) ds->quarantine = 1;
    else return;
    ds->high = 1;  // "something to cure"
  }
}

// Collects matched rule names (as JSON-quoted tokens) during the VBA re-scan.
typedef struct
{
  char* buf;
  size_t sz;
  char* desc;       // JSON array body {"rule":..,"description":..} (may be NULL)
  size_t desc_sz;
} vmatch_collect;

static int vendor_match_cb(
    YR_SCAN_CONTEXT* context,
    int message,
    void* message_data,
    void* user_data)
{
  if (message == CALLBACK_MSG_RULE_MATCHING)
  {
    YR_RULE* r = (YR_RULE*) message_data;
    // policy rules (meta.severity) describe documents, not VBA text;
    // indicator rules (docscan_info) are not detections
    if (r->identifier && docscan_meta(r, "severity") == NULL && !docscan_is_info(r))
    {
      vmatch_collect* v = (vmatch_collect*) user_data;
      docscan_list_add(v->buf, v->sz, r->identifier);
      char needle[300];
      snprintf(needle, sizeof(needle), "\"rule\":\"%s\"", r->identifier);
      if (v->desc != NULL && !strstr(v->desc, needle))
      {
        const char* d = docscan_meta(r, "description");
        if (d == NULL)
          d = docscan_meta(r, "Description");
        if (d != NULL)
          docscan_obj_add(v->desc, v->desc_sz, r->identifier, d);
      }
    }
  }
  return CALLBACK_CONTINUE;
}

// CALLBACK_MSG_SCAN_FINISHED: one JSON line per file.
static void print_docscan_json(DOCSCAN_STATE* st)
{
  const char* verdict = st->max_severity == 2   ? "HIGH"
                        : st->max_severity == 1 ? "MEDIUM"
                                                : "INFO";

  printf("{\"ftype\":\"%s\",\"findings\":[%s],\"verdict\":\"%s\",\"evidence\":{",
         st->ftype, st->findings, verdict);

  int fe = 1;
  docscan_json_evidence("template_url", st->template_url, 1, &fe);
  docscan_json_evidence("dde_command", st->dde_command, 1, &fe);
  docscan_json_evidence("vba_evidence", st->vba_evidence, 0, &fe);
  docscan_json_evidence("lnk_target", st->lnk_target, 0, &fe);
  docscan_json_evidence("lnk_args", st->lnk_args, 1, &fe);
  docscan_json_evidence("pdf_launch_target", st->pdf_launch_target, 1, &fe);
  docscan_json_evidence("archive_docs", st->archive_docs, 0, &fe);
  printf("}");  // close "evidence"

  // Layer-2: re-scan the decompressed VBA with the loaded rules.
  char vmatches[4096] = "";
  if (g_rules != NULL && st->vba != NULL && st->vba_len > 0)
  {
    YR_SCANNER* sc2 = NULL;
    if (yr_scanner_create(g_rules, &sc2) == ERROR_SUCCESS)
    {
      vmatch_collect vm = {vmatches, sizeof(vmatches), st->descriptions, sizeof(st->descriptions)};
      yr_scanner_set_callback(sc2, vendor_match_cb, &vm);
      yr_scanner_scan_mem(sc2, (const uint8_t*) st->vba, st->vba_len);
      yr_scanner_destroy(sc2);
    }
  }

  // Layer-2: re-scan every decompressed part of the document (XML, embeddings,
  // OLE Package payloads, RTF objects) -> [{"part":..,"rules":[..]}, ...]
  char* pmatches = (char*) calloc(1, 16384);
  if (g_rules != NULL && pmatches != NULL && st->n_parts > 0)
  {
    YR_SCANNER* sc3 = NULL;
    if (yr_scanner_create(g_rules, &sc3) == ERROR_SUCCESS)
    {
      for (int i = 0; i < st->n_parts; i++)
      {
        char rules_found[2048] = "";
        vmatch_collect pm = {rules_found, sizeof(rules_found), st->descriptions, sizeof(st->descriptions)};
        yr_scanner_set_callback(sc3, vendor_match_cb, &pm);
        yr_scanner_scan_mem(sc3, st->parts[i].data, st->parts[i].len);
        if (rules_found[0] == '\0')
          continue;
        size_t l = strlen(pmatches);
        char pname[600];
        pname[0] = '\0';
        docscan_list_add(pname, sizeof(pname), st->parts[i].name);  // "escaped name"
        if (l + strlen(pname) + strlen(rules_found) + 32 < 16384)
          snprintf(pmatches + l, 16384 - l, "%s{\"part\":%s,\"rules\":[%s]}",
                   l ? "," : "", pname, rules_found);
      }
      yr_scanner_destroy(sc3);
    }
  }

  printf(",\"yara_matches\":[%s]", vmatches);
  printf(",\"yara_part_matches\":[%s]", pmatches ? pmatches : "");
  free(pmatches);
  printf(",\"yara_file_matches\":[%s]", st->file_matches);
  printf(",\"yara_doc_matches\":[%s]", st->doc_matches);
  printf(",\"yara_info_matches\":[%s]", st->info_matches);
  printf(",\"findings_text\":[%s]", st->findings_text);
  printf(",\"yara_descriptions\":[%s]", st->descriptions);
  printf(",\"details\":[%s]", st->details);
  printf("}\n");  // close root object
  fflush(stdout);
}

// Cure a file in place and print the action (handles wide paths on Windows).
static void do_disarm(const char_t* file_path, docscan_disarm_info* ds)
{
  char action[256];
#if defined(_WIN32)
  // sandbox worker: cure in memory (the parsing half), the broker backs up / replaces / deletes and
  // prints the "docscan-disarm:" line
  if (docscan_worker_active())
  {
    size_t size = 0;
    int open_failed = 0;
    const uint8_t* data = docscan_worker_data(&size, &open_failed);
    unsigned char* cured = NULL;
    size_t cured_len = 0;
    char plan[256] = "";
    int kind = open_failed ? DOCSCAN_DISARM_FAILED
                           : docscan_disarm_plan(data ? data : (const uint8_t*) "", data ? size : 0, ds,
                                                 &cured, &cured_len, plan, sizeof(plan));
    char head[1 + sizeof(plan)];
    head[0] = (char) kind;
    size_t pl = strlen(plan);
    memcpy(head + 1, plan, pl + 1);
    if (!docscan_worker_send(DOCSCAN_REC_DISARM, head, 1 + pl + 1, cured, cured_len))
      fprintf(stderr, "error: docscan worker: cannot pass the disarm result to the broker\n");
    docscan_disarm_free(cured);
    return;
  }
#endif
#if defined(_WIN32) && defined(_UNICODE)
  char utf8[4096];
  WideCharToMultiByte(
      CP_UTF8, 0, file_path, -1, utf8, (int) sizeof(utf8), NULL, NULL);
  ds->backup_dir = docscan_backup_dir_utf8[0] ? docscan_backup_dir_utf8 : NULL;
  docscan_disarm(utf8, ds, action, sizeof(action));
  // Print the whole line in narrow mode (wide/narrow mixing drops output).
  fflush(stdout);
  _setmode(_fileno(stdout), _O_TEXT);
  printf("docscan-disarm: %s -> %s\n", utf8, action[0] ? action : "none");
  fflush(stdout);
  _setmode(_fileno(stdout), _O_U8TEXT);
#else
  ds->backup_dir = docscan_backup_dir_utf8[0] ? docscan_backup_dir_utf8 : NULL;
  docscan_disarm(file_path, ds, action, sizeof(action));
  printf("docscan-disarm: %s -> %s\n", file_path, action[0] ? action : "none");
  fflush(stdout);
#endif
}

// ------------------------------------------------- critical information --

// One ASCII/UTF-8 message line on stderr / stdout. On Windows the console
// streams are switched to wide mode, so go through the narrow mode here.
static void critical_print(FILE* fh, const char* line)
{
#if defined(_WIN32) && defined(_UNICODE)
  fflush(fh);
  _setmode(_fileno(fh), _O_TEXT);
  fputs(line, fh);
  fflush(fh);
  _setmode(_fileno(fh), _O_U8TEXT);
#else
  fputs(line, fh);
  fflush(fh);
#endif
}

static void iso_utc(time_t t, char* out, size_t osz)
{
  struct tm tmv;
#if defined(_WIN32)
  if (gmtime_s(&tmv, &t) != 0)
  {
    out[0] = '\0';
    return;
  }
#else
  if (gmtime_r(&t, &tmv) == NULL)
  {
    out[0] = '\0';
    return;
  }
#endif
  strftime(out, osz, "%Y-%m-%dT%H:%M:%SZ", &tmv);
}

#if defined(_WIN32)
static void filetime_utc(const FILETIME* ft, char* out, size_t osz)
{
  uint64_t v = ((uint64_t) ft->dwHighDateTime << 32) | ft->dwLowDateTime;
  if (v == 0)
  {
    out[0] = '\0';
    return;
  }
  iso_utc((time_t) (v / 10000000ULL - 11644473600ULL), out, osz);
}

static FILE* fopen_utf8(const char* path, const wchar_t* mode)
{
  wchar_t w[4096];
  if (MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 4096) == 0)
    return NULL;
  return _wfopen(w, mode);
}
#endif

typedef struct
{
  const char* names[64];
  int n;
  int size;      // from the first matched rule that has e5_chunk_size
  int overlap;   // ... e5_chunk_overlap
} CRITICAL_MATCHES;

static int critical_callback(
    YR_SCAN_CONTEXT* context,
    int message,
    void* message_data,
    void* user_data)
{
  (void) context;
  if (message == CALLBACK_MSG_RULE_MATCHING)
  {
    YR_RULE* rule = (YR_RULE*) message_data;
    CRITICAL_MATCHES* m = (CRITICAL_MATCHES*) user_data;
    if (m->n < 64)
      m->names[m->n++] = rule->identifier;
    YR_META* meta;
    yr_rule_metas_foreach(rule, meta)
    {
      if (meta->type != META_TYPE_INTEGER)
        continue;
      if (m->size == 0 && strcmp(meta->identifier, "e5_chunk_size") == 0)
        m->size = (int) meta->integer;
      if (m->overlap < 0 && strcmp(meta->identifier, "e5_chunk_overlap") == 0)
        m->overlap = (int) meta->integer;
    }
  }
  return CALLBACK_CONTINUE;
}

#define CRITICAL_MAX_FILE (100u * 1024 * 1024)

// Critical-information step for one file: extract the text, scan the search
// copy with the critical rules, on a match append one JSON line to the queue.
// Never prints the document text.
static void critical_process(const char_t* file_path)
{
  char msg[4600];
  char received[32];
  iso_utc(time(NULL), received, sizeof(received));

  // path / name / extension in UTF-8
  char path[4096];
#if defined(_WIN32) && defined(_UNICODE)
  wchar_t full[4096];
  const wchar_t* src = file_path;
  DWORD fl = GetFullPathNameW(file_path, 4096, full, NULL);
  if (fl > 0 && fl < 4096)
    src = full;
  if (WideCharToMultiByte(CP_UTF8, 0, src, -1, path, sizeof(path), NULL, NULL) == 0)
    return;
#else
  if (realpath(file_path, path) == NULL)
    snprintf(path, sizeof(path), "%s", file_path);
#endif
  const char* name = path;
  for (const char* c = path; *c; c++)
    if (*c == '/' || *c == '\\')
      name = c + 1;
  char ext[16] = "";
  const char* dot = strrchr(name, '.');
  if (dot != NULL && strlen(dot + 1) < sizeof(ext))
  {
    size_t k = 0;
    for (const char* c = dot + 1; *c; c++)
      ext[k++] = (char) ((*c >= 'A' && *c <= 'Z') ? *c + 32 : *c);
    ext[k] = '\0';
  }

  // the file: read it, or (sandbox worker) the view mapped before the lockdown
  const uint8_t* data = NULL;
  uint8_t* owned = NULL;  // what to free
  size_t size = 0;
  long long fsz = 0;
#if defined(_WIN32)
  if (docscan_worker_active())
  {
    int open_failed = 0;
    size_t wsz = 0;
    const uint8_t* view = docscan_worker_data(&wsz, &open_failed);
    if (open_failed)
      return;
    fsz = (long long) wsz;
    if (wsz > 0 && wsz <= CRITICAL_MAX_FILE)
    {
      data = view;
      size = wsz;
    }
  }
  else
#endif
  {
#if defined(_WIN32) && defined(_UNICODE)
    FILE* fh = _wfopen(file_path, L"rb");
#else
    FILE* fh = fopen(file_path, "rb");
#endif
    if (fh == NULL)
      return;
#if defined(_WIN32)
    _fseeki64(fh, 0, SEEK_END);
    fsz = _ftelli64(fh);
    _fseeki64(fh, 0, SEEK_SET);
#else
    fseeko(fh, 0, SEEK_END);
    fsz = (long long) ftello(fh);
    fseeko(fh, 0, SEEK_SET);
#endif
    if (fsz > 0 && (unsigned long long) fsz <= CRITICAL_MAX_FILE)
    {
      owned = (uint8_t*) malloc((size_t) fsz);
      if (owned != NULL)
        size = fread(owned, 1, (size_t) fsz, fh);
      data = owned;
    }
    fclose(fh);
  }
  if (data == NULL || size == 0)
  {
    if (fsz > 0 && (unsigned long long) fsz > CRITICAL_MAX_FILE)
      critical_print(stderr, "docscan-critical: skipped (file larger than 100 MB)\n");
    free(owned);
    return;
  }

  docscan_text_t t;
  int rc = docscan_text_extract(data, size, ext, &t);
  if (rc != DOCSCAN_TEXT_OK)
  {
    snprintf(msg, sizeof(msg), "docscan-critical: skipped (%s)\n", docscan_text_strerror(rc));
    critical_print(stderr, msg);
    free(owned);
    return;
  }

  size_t nlen = 0;
  char* norm = docscan_text_normalize(t.text, t.len, &nlen);
  CRITICAL_MATCHES m;
  memset(&m, 0, sizeof(m));
  m.overlap = -1;
  int sr = norm ? yr_rules_scan_mem(critical_rules, (const uint8_t*) norm, nlen,
                                    SCAN_FLAGS_FAST_MODE, critical_callback, &m, (int) timeout)
                : ERROR_INSUFFICIENT_MEMORY;
  free(norm);
  if (sr != ERROR_SUCCESS)
  {
    snprintf(msg, sizeof(msg), "docscan-critical: scan error %d\n", sr);
    critical_print(stderr, msg);
  }
  if (sr != ERROR_SUCCESS || m.n == 0)
  {
    docscan_text_free(&t);
    free(owned);
    return;
  }

  // chunking: rule meta, then --critical-chunk, then 700/120
  int csize = m.size > 0 ? m.size : (critical_chunk_size > 0 ? critical_chunk_size : 700);
  int cover = m.overlap >= 0 ? m.overlap : (critical_chunk_overlap >= 0 ? critical_chunk_overlap : 120);
  if (csize < 200 || csize > 1500 || cover < 0 || cover > csize / 2)
  {
    snprintf(msg, sizeof(msg),
             "docscan-critical: invalid chunk size/overlap %d,%d (size 200..1500,"
             " overlap 0..size/2) - not queued\n", csize, cover);
    critical_print(stderr, msg);
    docscan_text_free(&t);
    free(owned);
    return;
  }

  char sha[65];
  docscan_sha256_hex(data, size, sha);
  free(owned);

  // file-system dates when the document has none of its own
  char fs_created[32] = "", fs_modified[32] = "";
  if (!t.created_at[0] || !t.modified_at[0])
  {
#if defined(_WIN32) && defined(_UNICODE)
    WIN32_FILE_ATTRIBUTE_DATA fa;
    FILETIME wc, wm;
    if (docscan_worker_active())
    {
      // taken from the file handle before the lockdown
      if (docscan_worker_times(&wc, &wm))
      {
        filetime_utc(&wc, fs_created, sizeof(fs_created));
        filetime_utc(&wm, fs_modified, sizeof(fs_modified));
      }
    }
    else if (GetFileAttributesExW(file_path, GetFileExInfoStandard, &fa))
    {
      filetime_utc(&fa.ftCreationTime, fs_created, sizeof(fs_created));
      filetime_utc(&fa.ftLastWriteTime, fs_modified, sizeof(fs_modified));
    }
#else
    struct stat stt;
    if (stat(file_path, &stt) == 0)
    {
      iso_utc(stt.st_mtime, fs_modified, sizeof(fs_modified));
#if defined(__APPLE__)
      iso_utc(stt.st_birthtime, fs_created, sizeof(fs_created));
#endif
    }
#endif
  }

  docscan_critical_doc d;
  memset(&d, 0, sizeof(d));
  d.name = name;
  d.path = path;
  d.format = ext[0] ? ext : t.kind;
  d.size_bytes = size;
  d.sha256 = sha;
  d.author = t.author;
  d.last_modified_by = t.last_modified_by;
  d.title = t.title;
  d.created_at = t.created_at[0] ? t.created_at : fs_created;
  d.modified_at = t.modified_at[0] ? t.modified_at : fs_modified;
  d.received_at = received;
  d.matches = m.names;
  d.n_matches = m.n;
  d.chunk_size = csize;
  d.chunk_overlap = cover;

  size_t jl = 0;
  int nfrag = 0;
  char* json = docscan_critical_json(t.text, t.len, &d, &jl, &nfrag);
  docscan_text_free(&t);
  if (json == NULL)
  {
    critical_print(stderr, "docscan-critical: could not build the JSON - not queued\n");
    return;
  }

  size_t o = (size_t) snprintf(msg, sizeof(msg), "docscan-critical: queued fragments=%d rules=", nfrag);
  for (int i = 0; i < m.n && o + 2 < sizeof(msg); i++)
    o += (size_t) snprintf(msg + o, sizeof(msg) - o, "%s%s", i ? "," : "", m.names[i]);
  if (o + 2 < sizeof(msg))
    snprintf(msg + o, sizeof(msg) - o, "\n");

#if defined(_WIN32)
  // sandbox worker: the broker appends to the queue and prints the message if that worked
  if (docscan_worker_active())
  {
    if (!docscan_worker_send(DOCSCAN_REC_CRITICAL, msg, strlen(msg) + 1, json, jl))
      critical_print(stderr, "docscan-critical: could not write the queue file - not queued\n");
    free(json);
    return;
  }
#endif

  // one line, one write, appended; the reader takes the file by renaming it
  cli_mutex_lock(&output_mutex);
#if defined(_WIN32)
  FILE* q = fopen_utf8(critical_out_utf8, L"ab");
#else
  FILE* q = fopen(critical_out_utf8, "ab");
#endif
  int ok = q != NULL && fwrite(json, 1, jl, q) == jl;
  if (q != NULL && fclose(q) != 0)
    ok = 0;
  if (ok)
    critical_print(stdout, msg);
  else
    critical_print(stderr, "docscan-critical: could not write the queue file - not queued\n");
  cli_mutex_unlock(&output_mutex);
  free(json);
}

// --critical-rules: one .yar file, or a folder whose *.yar files (top level, sorted by name) are compiled
// together - each file in its own namespace (its name without .yar), so two organisations' files may use the
// same rule names. Other files in the folder (VERSION.txt, critical-manifest.json, ...) are ignored.
#define CRITICAL_MAX_FILES 256
#define CRITICAL_MAX_BYTES (64u * 1024 * 1024)

static FILE* critical_fopen(const char* path)
{
#if defined(_WIN32)
  return fopen_utf8(path, L"rb");
#else
  return fopen(path, "rb");
#endif
}

// whole file -> NUL-terminated buffer (caller frees); NULL - cannot read / too large (*total over the limit)
static char* critical_read(const char* path, size_t* total)
{
  FILE* fh = critical_fopen(path);
  if (fh == NULL)
    return NULL;
  char* src = NULL;
  size_t n = 0, cap = 0;
  for (;;)
  {
    if (n + 4096 + 1 > cap)
    {
      cap = cap ? cap * 2 : 65536;
      char* ns = (char*) realloc(src, cap);
      if (ns == NULL || *total + cap > 2 * (size_t) CRITICAL_MAX_BYTES)
      {
        free(ns ? ns : src);
        fclose(fh);
        return NULL;
      }
      src = ns;
    }
    size_t r = fread(src + n, 1, 4096, fh);
    n += r;
    if (r < 4096)
      break;
  }
  fclose(fh);
  src[n] = '\0';
  if (docscan_enc_is(src, n))  // critical\*.yar of the rules package are stored encrypted
  {
    uint8_t* p;
    size_t pl;
    int rc = docscan_enc_open(src, n, &p, &pl);
    free(src);
    if (rc != 0)
      return NULL;
    src = (char*) p;
    n = pl;
  }
  *total += n;
  if (*total > CRITICAL_MAX_BYTES)
  {
    free(src);
    return NULL;
  }
  return src;
}

static int critical_is_yar(const char* name)
{
  size_t l = strlen(name);
  return l > 4 && name[0] != '.' && (strcmp(name + l - 4, ".yar") == 0 || strcmp(name + l - 4, ".YAR") == 0);
}

static int critical_cmp(const void* a, const void* b)
{
  return strcmp(*(const char* const*) a, *(const char* const*) b);
}

// folder -> sorted file names (UTF-8) of its *.yar; -1 - not a folder
static int critical_list(const char* dir, char** names, int max)
{
  int n = 0;
#if defined(_WIN32)
  wchar_t w[4096 + 4];
  if (MultiByteToWideChar(CP_UTF8, 0, dir, -1, w, 4096) == 0)
    return -1;
  DWORD at = GetFileAttributesW(w);
  if (at == INVALID_FILE_ATTRIBUTES || !(at & FILE_ATTRIBUTE_DIRECTORY))
    return -1;
  wcscat(w, L"\\*");
  WIN32_FIND_DATAW fd;
  HANDLE h = FindFirstFileW(w, &fd);
  if (h == INVALID_HANDLE_VALUE)
    return 0;
  do
  {
    if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
      continue;
    char u[1024];
    if (WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, u, sizeof(u), NULL, NULL) == 0 ||
        !critical_is_yar(u))
      continue;
    if (n < max)
      names[n] = strdup(u);
    n++;
  } while (FindNextFileW(h, &fd));
  FindClose(h);
#else
  struct stat st;
  if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode))
    return -1;
  DIR* dp = opendir(dir);
  if (dp == NULL)
    return 0;
  struct dirent* de;
  char full[4096 + 1024];
  while ((de = readdir(dp)) != NULL)
  {
    snprintf(full, sizeof(full), "%s/%s", dir, de->d_name);
    if (!critical_is_yar(de->d_name) || lstat(full, &st) != 0 || !S_ISREG(st.st_mode))
      continue;
    if (n < max)
      names[n] = strdup(de->d_name);
    n++;
  }
  closedir(dp);
#endif
  if (n > max)
  {
    for (int i = 0; i < max; i++)
      free(names[i]);
    return -2;
  }
  qsort(names, n, sizeof(char*), critical_cmp);
  return n;
}

// Compile --critical-rules (a separate rule set: it scans text, not files).
static int critical_setup(void)
{
  if (critical_rules_utf8[0] == '\0')
    return 1;
  if (critical_out_utf8[0] == '\0')
  {
    fprintf(stderr, "error: --critical-rules needs --critical-out\n");
    return 0;
  }
  if (critical_chunk_arg != NULL)
  {
    int a = 0, b = -1;
    if (sscanf(critical_chunk_arg, "%d,%d", &a, &b) != 2 || a < 200 || a > 1500 ||
        b < 0 || b > a / 2)
    {
      fprintf(stderr, "error: --critical-chunk must be SIZE,OVERLAP with size"
                      " 200..1500 and overlap 0..size/2\n");
      return 0;
    }
    critical_chunk_size = a;
    critical_chunk_overlap = b;
  }

  char* names[CRITICAL_MAX_FILES];
  int nf = critical_list(critical_rules_utf8, names, CRITICAL_MAX_FILES);
  if (nf == -2)
  {
    fprintf(stderr, "error: --critical-rules folder has more than %d .yar files\n", CRITICAL_MAX_FILES);
    return 0;
  }
  if (nf == 0)
  {
    fprintf(stderr, "error: --critical-rules folder has no .yar files\n");
    return 0;
  }

  YR_COMPILER* c = NULL;
  int ok = 0;
  size_t total = 0;
  if (yr_compiler_create(&c) == ERROR_SUCCESS)
  {
    COMPILER_RESULTS cr = {0, 0};
    yr_compiler_set_callback(c, print_compiler_error, &cr);
    ok = 1;
    if (nf < 0)  // one file (the default namespace, as before)
    {
      char* src = critical_read(critical_rules_utf8, &total);
      if (src == NULL)
      {
        fprintf(stderr, "error: could not open --critical-rules file\n");
        ok = 0;
      }
      else
      {
        if (yr_compiler_add_string(c, src, NULL) != 0 || cr.errors != 0)
          ok = 0;
        free(src);
      }
    }
    else
    {
      for (int i = 0; i < nf && ok; i++)
      {
        char path[4096 + 1024];
        char ns[1024];
        snprintf(path, sizeof(path), "%s/%s", critical_rules_utf8, names[i]);
        snprintf(ns, sizeof(ns), "%.*s", (int) (strlen(names[i]) - 4), names[i]);
        char* src = critical_read(path, &total);
        if (src == NULL)
        {
          fprintf(stderr, "error: could not read --critical-rules file %s (or the folder is over %u MB)\n",
                  names[i], CRITICAL_MAX_BYTES >> 20);
          ok = 0;
          break;
        }
        int before = cr.errors;
        if (yr_compiler_add_string(c, src, ns) != 0 || cr.errors != before)
        {
          fprintf(stderr, "error: in --critical-rules file %s\n", names[i]);
          ok = 0;
        }
        free(src);
      }
    }
    if (ok && yr_compiler_get_rules(c, &critical_rules) != ERROR_SUCCESS)
      ok = 0;
    yr_compiler_destroy(c);
  }
  for (int i = 0; i < nf; i++)
    free(names[i]);
  if (!ok)
    fprintf(stderr, "error: --critical-rules do not compile\n");
  return ok;
}

// ---- --docscan-objects: a text report of the active content found in the document --------------------------
// UTF-8 text, one section per object: a header line "### <kind>: <title>", then its content (code, target,
// command). A content line starting with "###" gets a leading space, so headers stay unambiguous. The VBA code
// is not repeated here (--docscan-extract has it). Nothing is written when the document has no such object.
// The watcher keeps the file next to the macro code; the web page "Objects" reads it. Capped at 8 MB.

#define DOCSCAN_OBJECTS_MAX (8u * 1024 * 1024)

typedef struct
{
  char* p;
  size_t n, cap;
  int sections;
} objrep;

static void objrep_put(objrep* r, const char* s, size_t n)
{
  if (r->n + n + 1 > DOCSCAN_OBJECTS_MAX)
    n = r->n + 1 < DOCSCAN_OBJECTS_MAX ? DOCSCAN_OBJECTS_MAX - r->n - 1 : 0;
  if (n == 0)
    return;
  if (r->n + n + 1 > r->cap)
  {
    size_t nc = r->cap ? r->cap : 4096;
    while (nc < r->n + n + 1)
      nc *= 2;
    char* np = (char*) realloc(r->p, nc);
    if (np == NULL)
      return;
    r->p = np;
    r->cap = nc;
  }
  memcpy(r->p + r->n, s, n);
  r->n += n;
  r->p[r->n] = '\0';
}

static void objrep_head(objrep* r, const char* kind, const char* title)
{
  objrep_put(r, "### ", 4);
  objrep_put(r, kind, strlen(kind));
  objrep_put(r, ": ", 2);
  objrep_put(r, title, strlen(title));
  objrep_put(r, "\n", 1);
  r->sections++;
}

// the content of a section: NUL / control bytes (except tab, CR, LF) shown as spaces, "###" lines escaped
static void objrep_body(objrep* r, const char* s, size_t n)
{
  char buf[1024];
  size_t k = 0;
  int bol = 1;
  for (size_t i = 0; i < n; i++)
  {
    unsigned char c = (unsigned char) s[i];
    if (bol && n - i >= 3 && memcmp(s + i, "###", 3) == 0)
      buf[k++] = ' ';
    buf[k++] = (c < 0x20 && c != '\t' && c != '\r' && c != '\n') ? ' ' : (char) c;
    bol = c == '\n';
    if (k >= sizeof(buf) - 2)
    {
      objrep_put(r, buf, k);
      k = 0;
    }
  }
  if (n > 0 && s[n - 1] != '\n')
    buf[k++] = '\n';
  objrep_put(r, buf, k);
}

static void objrep_field(objrep* r, YR_OBJECT* m, const char* field, const char* kind, const char* title)
{
  SIZED_STRING* v = yr_object_get_string(m, field);
  if (v != NULL && v->length > 0)
  {
    objrep_head(r, kind, title);
    objrep_body(r, v->c_string, (size_t) v->length);
  }
}

// formulas (<f>...</f>) of an Excel macro sheet XML part, XML entities decoded, one per line
static void objrep_xlm(objrep* r, const char* x, size_t n)
{
  size_t i = 0;
  while (i + 3 < n)
  {
    const char* f = (const char*) memchr(x + i, '<', n - i);
    if (f == NULL)
      break;
    i = (size_t) (f - x) + 1;
    if (i + 1 >= n || x[i] != 'f' || (x[i + 1] != '>' && x[i + 1] != ' '))
      continue;
    const char* gt = (const char*) memchr(x + i, '>', n - i);
    if (gt == NULL || gt[-1] == '/')
      continue;
    size_t a = (size_t) (gt - x) + 1, e = a;
    while (e + 3 < n && memcmp(x + e, "</f>", 4) != 0) e++;
    if (e + 3 >= n)
      break;
    char line[1024];
    size_t k = 0;
    for (size_t j = a; j < e && k + 2 < sizeof(line); j++)
    {
      static const struct { const char* ent; char ch; } ents[] = {
          {"&amp;", '&'}, {"&lt;", '<'}, {"&gt;", '>'}, {"&quot;", '"'}, {"&apos;", '\''}};
      int hit = 0;
      for (size_t t = 0; t < sizeof(ents) / sizeof(ents[0]) && !hit; t++)
      {
        size_t el = strlen(ents[t].ent);
        if (e - j >= el && memcmp(x + j, ents[t].ent, el) == 0)
        {
          line[k++] = ents[t].ch;
          j += el - 1;
          hit = 1;
        }
      }
      if (!hit)
        line[k++] = x[j];
    }
    line[k++] = '\n';
    objrep_body(r, line, k);
    i = e + 4;
  }
}

// what a carried file is, by its first bytes
static const char* objrep_kind(const uint8_t* d, size_t n)
{
  if (n >= 2 && d[0] == 'M' && d[1] == 'Z')
    return "program (MZ)";
  if (n >= 4 && d[0] == 0x4C && d[1] == 0 && d[2] == 0 && d[3] == 0)
    return "Windows shortcut (LNK)";
  if (n >= 2 && d[0] == 'P' && d[1] == 'K')
    return "ZIP / Office";
  if (n >= 4 && d[0] == 0xD0 && d[1] == 0xCF && d[2] == 0x11 && d[3] == 0xE0)
    return "OLE / Office 97-2003";
  size_t look = n < 4096 ? n : 4096, text = 0;
  for (size_t i = 0; i < look; i++)
    text += d[i] == '\t' || d[i] == '\r' || d[i] == '\n' || d[i] >= 0x20;
  return look > 0 && text * 100 >= look * 95 ? "text (script?)" : "data";
}

static void objrep_line(objrep* r, const char* fmt, ...)
{
  char line[1200];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);
  objrep_body(r, line, strlen(line));
}

// a carried file: size and kind; a text one (script, HTML) shown, first 64 KB
static void objrep_file(objrep* r, const char* d, size_t n)
{
  const char* kind = objrep_kind((const uint8_t*) d, n);
  objrep_line(r, "%zu bytes, %s\n", n, kind);
  if (strncmp(kind, "text", 4) == 0)
    objrep_body(r, d, n < 65536 ? n : 65536);
}

// ASCII strings equal without regard to case (MSVC has no strcasecmp)
static int objrep_ieq(const char* a, const char* b)
{
  for (; *a && *b; a++, b++)
  {
    char x = *a >= 'A' && *a <= 'Z' ? (char) (*a + 32) : *a;
    char y = *b >= 'A' && *b <= 'Z' ? (char) (*b + 32) : *b;
    if (x != y)
      return 0;
  }
  return *a == *b;
}

// the data of part `name` (exact), or NULL
static SIZED_STRING* objrep_part(YR_OBJECT* m, int np, const char* name)
{
  for (int i = 0; i < np; i++)
  {
    SIZED_STRING* nm = yr_object_get_string(m, "parts[%i].name", i);
    if (nm != NULL && strcmp(nm->c_string, name) == 0)
      return yr_object_get_string(m, "parts[%i].data", i);
  }
  return NULL;
}

// Equation Editor 3.0 data (an "Equation Native" stream, or an RTF object holding one). Shown: the class, the
// formula header (EQNOLEFILEHDR: 28 bytes, then MTEF: version, platform, product) and its font records (tag 0x08,
// typeface, style, NUL-ended name). CVE-2017-11882 overflows EQNEDT32's 32-byte font name buffer: a longer name
// (a command + the return address) is the exploit itself; a formula without font records cannot carry it.
static void objrep_equation(objrep* r, const uint8_t* d, size_t n, const char* cls)
{
  objrep_line(r, "class: %s - Equation Editor 3.0 (EQNEDT32, removed from Office in 2018)\n", cls);
  // the formula: EQNOLEFILEHDR (cbHdr 0x1C, version 0x00020000), cbObject at +8, MTEF from +28
  size_t a = 0, mn = 0;
  for (size_t i = 0; i + 28 < n; i++)
    if (d[i] == 0x1C && d[i + 1] == 0 && d[i + 2] == 0 && d[i + 3] == 0 && d[i + 4] == 2 && d[i + 5] == 0)
    {
      uint32_t cb = (uint32_t) d[i + 8] | (uint32_t) d[i + 9] << 8 | (uint32_t) d[i + 10] << 16 | (uint32_t) d[i + 11] << 24;
      a = i + 28;
      mn = cb <= n - a ? cb : n - a;
      break;
    }
  if (mn >= 5)
  {
    static const char* plat[] = {"Mac", "Windows"};
    static const char* prod[] = {"MathType", "Equation Editor"};
    objrep_line(r, "formula: MTEF v%u, %s, %s %u.%u, %zu bytes\n", d[a], d[a + 1] < 2 ? plat[d[a + 1]] : "?",
                d[a + 2] < 2 ? prod[d[a + 2]] : "?", d[a + 3], d[a + 4], mn);
  }
  else
  {
    objrep_line(r, "formula: header not found - the whole object (%zu bytes) is searched\n", n);
    a = 0;
    mn = n;
  }
  int fonts = 0, overflow = 0;
  for (size_t i = a; i + 4 < a + mn && fonts < 8; i++)
  {
    if (d[i] != 0x08)
      continue;
    size_t b = i + 3, e = b;
    while (e < a + mn && e - b < 256 && d[e] != 0)
      e++;
    // a font name: NUL-ended, at least 3 bytes (any bytes: an exploit's name is often pure shellcode)
    if (e >= a + mn || d[e] != 0 || e - b < 3)
      continue;
    char line[400];
    size_t k = (size_t) snprintf(line, sizeof(line), "font record: \"");
    for (size_t q = b; q < e && k + 6 < sizeof(line); q++)
      k += (size_t) snprintf(line + k, sizeof(line) - k, d[q] >= 0x20 && d[q] < 0x7F ? "%c" : "\\x%02x", d[q]);
    snprintf(line + k, sizeof(line) - k, "\" (%u bytes)%s\n", (unsigned) (e - b),
             e - b > 32 ? "  <- longer than the 32-byte buffer of EQNEDT32: the CVE-2017-11882 overflow" : "");
    objrep_body(r, line, strlen(line));
    overflow |= e - b > 32;
    fonts++;
    i = e;
  }
  if (fonts == 0)
    objrep_line(r, "font records: none - the CVE-2017-11882 overflow needs one: an ordinary old formula, no exploit seen\n");
  else if (overflow)
    objrep_line(r, "conclusion: an overflowing font name - the CVE-2017-11882 exploit\n");
  else
    objrep_line(r, "conclusion: ordinary font names - an old formula, no overflow seen\n");
  objrep_line(r, "verdict: HIGH all the same - the policy blocks every Equation Editor 3.0 object (DS_EQUATION_EDITOR)\n");
}

static void docscan_objects_report(YR_OBJECT* m, objrep* r)
{
  char title[600];
  int np = (int) yr_object_get_integer(m, "number_of_parts");
  if (np < 0 || np > 1024)
    np = 0;

  // PDF
  for (int i = 0; i < np; i++)
  {
    SIZED_STRING* nm = yr_object_get_string(m, "parts[%i].name", i);
    SIZED_STRING* dt = yr_object_get_string(m, "parts[%i].data", i);
    if (nm == NULL || dt == NULL)
      continue;
    if (strncmp(nm->c_string, "pdf:js[", 7) == 0 || strncmp(nm->c_string, "pdf:xfa[", 8) == 0)
    {
      objrep_head(r, "pdf-js", nm->c_string);
      objrep_body(r, dt->c_string, (size_t) dt->length);
    }
    else if (strncmp(nm->c_string, "pdf:embedded[", 13) == 0)
    {
      const char* bang = strchr(nm->c_string, '!');
      int pe = dt->length > 2 && dt->c_string[0] == 'M' && dt->c_string[1] == 'Z';
      snprintf(title, sizeof(title), "%s (%lld bytes%s)", bang ? bang + 1 : nm->c_string, (long long) dt->length,
               pe ? ", program MZ" : "");
      objrep_head(r, "pdf-embedded", title);
      objrep_file(r, dt->c_string, (size_t) dt->length);
    }
  }
  objrep_field(r, m, "pdf_launch_target", "pdf-launch", "program");
  objrep_field(r, m, "pdf_uris", "pdf-uri", "links");

  // OneNote: embedded files (parts "one:file[N]!<kind>") and the file names of the section
  for (int i = 0; i < np; i++)
  {
    SIZED_STRING* nm = yr_object_get_string(m, "parts[%i].name", i);
    SIZED_STRING* dt = yr_object_get_string(m, "parts[%i].data", i);
    if (nm == NULL || dt == NULL || strncmp(nm->c_string, "one:file[", 9) != 0)
      continue;
    const char* bang = strchr(nm->c_string, '!');
    snprintf(title, sizeof(title), "%.*s (%lld bytes, %s)", bang ? (int) (bang - nm->c_string) : (int) nm->length,
             nm->c_string, (long long) dt->length, bang ? bang + 1 : "?");
    objrep_head(r, "onenote", title);
    objrep_file(r, dt->c_string, (size_t) dt->length);  // scripts / HTML shown, binary described
  }
  objrep_field(r, m, "onenote_names", "onenote", "file names in the section");

  // Windows shortcut
  objrep_field(r, m, "lnk_target", "lnk", "target");
  objrep_field(r, m, "lnk_args", "lnk", "arguments");

  // DDE fields
  int nd = (int) yr_object_get_integer(m, "number_of_dde");
  for (int i = 0; i >= 0 && i < nd && i < 1024; i++)
  {
    SIZED_STRING* v = yr_object_get_string(m, "dde[%i]", i);
    if (v == NULL || v->length == 0)
      continue;
    snprintf(title, sizeof(title), "field %d", i + 1);
    objrep_head(r, "dde", title);
    objrep_body(r, v->c_string, (size_t) v->length);
  }

  // Excel 4.0 macro sheets: the formulas of the XLSX/XLSM macro-sheet parts
  int64_t xlm = yr_object_get_integer(m, "xlm_macrosheets");
  if (xlm > 0 && xlm != YR_UNDEFINED)
  {
    int shown = 0;
    for (int i = 0; i < np; i++)
    {
      SIZED_STRING* nm = yr_object_get_string(m, "parts[%i].name", i);
      SIZED_STRING* dt = yr_object_get_string(m, "parts[%i].data", i);
      if (nm == NULL || dt == NULL || strstr(nm->c_string, "xl/macrosheets/") == NULL)
        continue;
      objrep_head(r, "xlm", nm->c_string);
      objrep_xlm(r, dt->c_string, (size_t) dt->length);
      shown = 1;
    }
    SIZED_STRING* xf = yr_object_get_string(m, "xlm_formulas");
    if (xf != NULL && xf->length > 0)
    {
      objrep_head(r, "xlm", "Excel 97-2003 macro sheets");
      objrep_body(r, xf->c_string, (size_t) xf->length);
      shown = 1;
    }
    if (!shown)
    {
      snprintf(title, sizeof(title), "%lld macro sheet(s), formulas not extracted", (long long) xlm);
      objrep_head(r, "xlm", title);
    }
  }

  // relationships to outside the document (remote template, OLE link, frame, Follina handler ...)
  int ne = (int) yr_object_get_integer(m, "number_of_external_rels");
  for (int i = 0; i >= 0 && i < ne && i < 1024; i++)
  {
    SIZED_STRING* ty = yr_object_get_string(m, "external_rels[%i].type", i);
    SIZED_STRING* tg = yr_object_get_string(m, "external_rels[%i].target", i);
    if (tg == NULL || tg->length == 0)
      continue;
    const char* t = ty ? ty->c_string : "";
    const char* sl = strrchr(t, '/');
    objrep_head(r, "external", sl ? sl + 1 : t);
    objrep_body(r, tg->c_string, (size_t) tg->length);
  }

  // embedded objects
  int nk = (int) yr_object_get_integer(m, "number_of_packages");
  for (int i = 0; i >= 0 && i < nk && i < 1024; i++)
  {
    SIZED_STRING* nm = yr_object_get_string(m, "packages[%i].name", i);
    SIZED_STRING* src = yr_object_get_string(m, "packages[%i].source", i);
    SIZED_STRING* path = yr_object_get_string(m, "packages[%i].path", i);
    int64_t size = yr_object_get_integer(m, "packages[%i].size", i);
    snprintf(title, sizeof(title), "%s (%s)", nm ? nm->c_string : "?", src ? src->c_string : "?");
    objrep_head(r, "package", title);
    char line[700];
    if (path != NULL && path->length > 0)
    {
      snprintf(line, sizeof(line), "path: %s\n", path->c_string);
      objrep_body(r, line, strlen(line));
    }
    if (size <= 0 || size == YR_UNDEFINED)
    {
      snprintf(line, sizeof(line), "no file inside: a link package - double click starts the path above\n");
      objrep_body(r, line, strlen(line));
      continue;
    }
    char pn[600];
    snprintf(pn, sizeof(pn), "%s!%s", src ? src->c_string : "", nm ? nm->c_string : "");
    SIZED_STRING* dt = objrep_part(m, np, pn);
    const char* kind = dt != NULL ? objrep_kind((const uint8_t*) dt->c_string, (size_t) dt->length) : "?";
    snprintf(line, sizeof(line), "file inside: %lld bytes, %s\n", (long long) size, kind);
    objrep_body(r, line, strlen(line));
    if (dt != NULL && strncmp(kind, "text", 4) == 0)  // a script: shown (first 64 KB)
      objrep_body(r, dt->c_string, dt->length < 65536 ? (size_t) dt->length : 65536);
  }
  int nb = (int) yr_object_get_integer(m, "number_of_embedded");
  for (int i = 0; i >= 0 && i < nb && i < 1024; i++)
  {
    SIZED_STRING* nm = yr_object_get_string(m, "embedded[%i].name", i);
    int64_t sz = yr_object_get_integer(m, "embedded[%i].size", i);
    int pe = yr_object_get_integer(m, "embedded[%i].is_pe", i) == 1;
    int lnk = yr_object_get_integer(m, "embedded[%i].is_lnk", i) == 1;
    snprintf(title, sizeof(title), "%s (%lld bytes%s%s)", nm ? nm->c_string : "?",
             (long long) (sz == YR_UNDEFINED ? 0 : sz), pe ? ", program MZ" : "", lnk ? ", shortcut" : "");
    objrep_head(r, "embedded", title);
    objrep_line(r, "%s%s\n", pe ? "holds a program (MZ ... PE)" : lnk ? "holds a Windows shortcut" : "OLE object",
                pe || lnk ? " - runs when the object is opened" : "");
    // what was taken out of it for the second scan: "<name>!<carried file>"
    size_t nl = nm ? (size_t) nm->length : 0;
    for (int k = 0; nl > 0 && k < np; k++)
    {
      SIZED_STRING* pn = yr_object_get_string(m, "parts[%i].name", k);
      SIZED_STRING* pd = yr_object_get_string(m, "parts[%i].data", k);
      if (pn == NULL || pd == NULL || (size_t) pn->length <= nl + 1 || strncmp(pn->c_string, nm->c_string, nl) != 0 ||
          pn->c_string[nl] != '!')
        continue;
      objrep_line(r, "inside: %s - ", pn->c_string + nl + 1);
      objrep_file(r, pd->c_string, (size_t) pd->length);
    }
  }
  int na = (int) yr_object_get_integer(m, "number_of_activex");
  for (int i = 0; i >= 0 && i < na && i < 1024; i++)
  {
    SIZED_STRING* v = yr_object_get_string(m, "activex[%i]", i);
    if (v == NULL || v->length == 0)
      continue;
    static const struct { const char* clsid; const char* what; } known[] = {
        {"{8856F961-340A-11D0-A96B-00C04FD705A2}", "Microsoft Web Browser (Shell.Explorer): opens a web page / runs script"},
        {"{EAB22AC3-30C1-11CF-A7EB-0000C05BAE0B}", "Microsoft Web Browser (old Shell.Explorer.1)"},
        {"{D27CDB6E-AE6D-11CF-96B8-444553540000}", "Adobe Flash Player (exploited in documents until 2020)"},
        {"{6BF52A52-394A-11D3-B153-00C04F79FAA6}", "Windows Media Player"},
        {"{0002E559-0000-0000-C000-000000000046}", "Office Web Components"},
        {"{00024512-0000-0000-C000-000000000046}", "RefEdit control"},
        {"{8BD21D10-EC42-11CE-9E0D-00AA006002F3}", "Forms 2.0 TextBox"},
        {"{D7053240-CE69-11CD-A777-00DD01143C57}", "Forms 2.0 CommandButton"}};
    objrep_head(r, "activex", v->c_string);
    const char* what = strcmp(v->c_string, "ocx") == 0 ? "an ActiveX control (class not stored)" : "a control not in the list";
    for (size_t k = 0; k < sizeof(known) / sizeof(known[0]); k++)
      if (objrep_ieq(v->c_string, known[k].clsid))
        what = known[k].what;
    objrep_line(r, "%s\n", what);
  }
  int64_t eq = yr_object_get_integer(m, "equation_objects");
  if (eq > 0 && eq != YR_UNDEFINED)
  {
    int shown = 0;
    for (int i = 0; i < np; i++)
    {
      SIZED_STRING* nm = yr_object_get_string(m, "parts[%i].name", i);
      SIZED_STRING* dt = yr_object_get_string(m, "parts[%i].data", i);
      if (nm == NULL || dt == NULL)
        continue;
      size_t nl = (size_t) nm->length;
      int native = nl >= 16 && strcmp(nm->c_string + nl - 16, "!Equation Native") == 0;
      // an RTF object of class Equation (OLE1: version, format, class name length, class name)
      int rtf = strncmp(nm->c_string, "rtf:objdata[", 12) == 0 && dt->length > 20 &&
                memcmp(dt->c_string + 12, "Equation", 8) == 0;
      if (!native && !rtf)
        continue;
      // the class: an RTF object's OLE1 class name ("Equation.3"); an "Equation Native" stream is Equation.3
      char cls[64] = "Equation.3";
      if (rtf)
      {
        size_t cl = (size_t) (unsigned char) dt->c_string[8];
        snprintf(cls, sizeof(cls), "%.*s", (int) (cl > 1 && cl < 40 && 12 + cl <= (size_t) dt->length ? cl - 1 : 10),
                 dt->c_string + 12);
      }
      objrep_head(r, "equation", nm->c_string);
      objrep_equation(r, (const uint8_t*) dt->c_string, (size_t) dt->length, cls);
      shown = 1;
    }
    if (!shown)
    {
      snprintf(title, sizeof(title), "%lld Equation Editor object(s), data not extracted", (long long) eq);
      objrep_head(r, "equation", title);
    }
  }
  int nc = (int) yr_object_get_integer(m, "number_of_altchunks");
  for (int i = 0; i >= 0 && i < nc && i < 1024; i++)
  {
    SIZED_STRING* v = yr_object_get_string(m, "altchunks[%i]", i);
    if (v == NULL || v->length == 0)
      continue;
    objrep_head(r, "altchunk", v->c_string);
    objrep_line(r, "a whole document (RTF / HTML / MHT / docx) imported into this one when it opens\n");
    // the part: Target is relative to word/ ("afchunk.rtf") or absolute ("/word/afchunk.mht")
    char pn[600];
    snprintf(pn, sizeof(pn), v->c_string[0] == '/' ? "%s" : "word/%s", v->c_string[0] == '/' ? v->c_string + 1 : v->c_string);
    SIZED_STRING* dt = objrep_part(m, np, pn);
    if (dt != NULL)
      objrep_file(r, dt->c_string, (size_t) dt->length);
  }

  objrep_field(r, m, "archive_docs", "archive", "documents inside");
  int nae = (int) yr_object_get_integer(m, "number_of_archive_entries");
  if (nae > 0 && nae <= 1024)
  {
    int64_t enc = yr_object_get_integer(m, "archive_encrypted");
    snprintf(title, sizeof(title), "%d file(s)%s%s", nae, enc > 0 ? ", password-protected: " : "",
             enc > 0 ? "yes" : "");
    objrep_head(r, "archive", title);
    for (int i = 0; i < nae; i++)
    {
      SIZED_STRING* nm = yr_object_get_string(m, "archive_entries[%i].name", i);
      int64_t sz = yr_object_get_integer(m, "archive_entries[%i].size", i);
      int en = yr_object_get_integer(m, "archive_entries[%i].encrypted", i) == 1;
      objrep_line(r, "%s  (%lld bytes%s)\n", nm ? nm->c_string : "?", (long long) (sz == YR_UNDEFINED ? 0 : sz),
                  en ? ", password" : "");
    }
    if (yr_object_get_integer(m, "archive_truncated") == 1)
      objrep_line(r, "... more files than listed\n");
  }
  else if (yr_object_get_integer(m, "archive_encrypted") > 0)
  {
    objrep_head(r, "archive", "encrypted headers");
    objrep_line(r, "the file names are encrypted too (rar -hp / 7z -mhe): nothing inside can be read\n");
  }

  // encryption: opened with a password that needs no typing, or not readable
  int64_t pe = yr_object_get_integer(m, "pdf_encrypted");
  if (pe == 1)
  {
    objrep_head(r, "encrypted", "PDF, empty user password");
    objrep_line(r, "opens without asking (only an owner password): decrypted, its content is checked\n");
  }
  else if (pe == 2)
  {
    objrep_head(r, "encrypted", "PDF, user password");
    objrep_line(r, "needs a password to open: its content is not read\n");
  }
  if (yr_object_get_integer(m, "decrypted") == 1)
  {
    objrep_head(r, "encrypted", "Office, default password");
    objrep_line(r, "encrypted with Excel's built-in password VelvetSweatshop - opens without asking: decrypted, checked\n");
  }
  else if (yr_object_get_integer(m, "encrypted") == 1)
  {
    objrep_head(r, "encrypted", "Office, password");
    objrep_line(r, "needs a password to open: macros, links and objects inside are not read\n");
  }
}

// CALLBACK_MSG_MODULE_IMPORTED: write (or, in the sandbox worker, hand to the broker) the objects report
static void docscan_objects_write(YR_OBJECT* m)
{
  objrep r = {0};
  docscan_objects_report(m, &r);
  if (r.sections > 0 && r.n > 0)
  {
#if defined(_WIN32)
    if (docscan_worker_active())
    {
      if (!docscan_worker_send(DOCSCAN_REC_OBJECTS, r.p, r.n, NULL, 0))
        fprintf(stderr, "error: docscan worker: cannot pass the objects report to the broker\n");
    }
    else
    {
      FILE* fh = fopen_utf8(docscan_objects_utf8, L"wb");
#else
    {
      FILE* fh = fopen(docscan_objects_utf8, "wb");
#endif
      if (fh != NULL)
      {
        const void* wb;
        size_t wn;
        void* tofree;
        if (docscan_enc_store_buf(r.p, r.n, &wb, &wn, &tofree) == 0)
          fwrite(wb, 1, wn, fh);
        docscan_enc_free(tofree);
        fclose(fh);
      }
    }
  }
  free(r.p);
}


static int callback(
    YR_SCAN_CONTEXT* context,
    int message,
    void* message_data,
    void* user_data)
{
  YR_MODULE_IMPORT* mi;
  YR_STRING* string;
  YR_RULE* rule;
  YR_OBJECT* object;
  MODULE_DATA* module_data;

  switch (message)
  {
  case CALLBACK_MSG_RULE_MATCHING:
  case CALLBACK_MSG_RULE_NOT_MATCHING:
    if ((docscan_json || docscan_disarm_flag) &&
        message == CALLBACK_MSG_RULE_MATCHING &&
        ((CALLBACK_ARGS*) user_data)->dsc.active)
      docscan_on_match((YR_RULE*) message_data, &((CALLBACK_ARGS*) user_data)->dsc);
    if (docscan_json)  // in docscan-json mode we only emit the JSON line
      return CALLBACK_CONTINUE;
    return handle_message(context, message, (YR_RULE*) message_data, user_data);

  case CALLBACK_MSG_SCAN_FINISHED:
    if (docscan_json && ((CALLBACK_ARGS*) user_data)->dsc.active)
    {
      cli_mutex_lock(&output_mutex);
#if defined(_WIN32) && defined(_UNICODE)
      fflush(stdout);
      _setmode(_fileno(stdout), _O_TEXT);
#endif
      print_docscan_json(&((CALLBACK_ARGS*) user_data)->dsc);
#if defined(_WIN32) && defined(_UNICODE)
      fflush(stdout);
      _setmode(_fileno(stdout), _O_U8TEXT);
#endif
      cli_mutex_unlock(&output_mutex);
    }
    return CALLBACK_CONTINUE;

  case CALLBACK_MSG_IMPORT_MODULE:

    mi = (YR_MODULE_IMPORT*) message_data;
    module_data = modules_data_list;

    while (module_data != NULL)
    {
      if (strcmp(module_data->module_name, mi->module_name) == 0)
      {
        mi->module_data = (void*) module_data->mapped_file.data;
        mi->module_data_size = module_data->mapped_file.size;
        break;
      }

      module_data = module_data->next;
    }

    return CALLBACK_CONTINUE;

  case CALLBACK_MSG_MODULE_IMPORTED:

    if (docscan_json || docscan_extract != NULL || docscan_objects != NULL || docscan_disarm_flag)
    {
      object = (YR_OBJECT*) message_data;

      if (object->identifier != NULL &&
          strcmp(object->identifier, "docscan") == 0)
      {
        // Copy facts now: the module is unloaded before rule callbacks run.
        docscan_capture(object, &((CALLBACK_ARGS*) user_data)->dsc);

        // Extract the decompressed VBA to a file for a 2nd vendor-rules scan.
        if (docscan_extract != NULL)
        {
          SIZED_STRING* vc = yr_object_get_string(object, "vba_code");
#if defined(_WIN32)
          // sandbox worker: the broker writes the file
          if (vc != NULL && vc->length > 0 && docscan_worker_active())
          {
            if (!docscan_worker_send(DOCSCAN_REC_EXTRACT, vc->c_string, (size_t) vc->length, NULL, 0))
              fprintf(stderr, "error: docscan worker: cannot pass the macro code to the broker\n");
          }
          else
#endif
          if (vc != NULL && vc->length > 0)
          {
#if defined(_WIN32)
            FILE* fh = fopen_utf8(docscan_extract_utf8, L"wb");
#else
            FILE* fh = fopen(docscan_extract_utf8, "wb");
#endif
            if (fh != NULL)
            {
              const void* wb;
              size_t wn;
              void* tofree;
              if (docscan_enc_store_buf(vc->c_string, (size_t) vc->length, &wb, &wn, &tofree) == 0)
                fwrite(wb, 1, wn, fh);
              docscan_enc_free(tofree);
              fclose(fh);
            }
          }
        }

        if (docscan_objects != NULL)
          docscan_objects_write(object);

        // The JSON line is printed at CALLBACK_MSG_SCAN_FINISHED.
      }
    }

    if (show_module_data)
    {
      object = (YR_OBJECT*) message_data;

      cli_mutex_lock(&output_mutex);

#if defined(_WIN32)
      // In Windows restore stdout to normal text mode as yr_object_print_data
      // calls printf which is not supported in UTF-8 mode.
      // Explicitly flush the buffer before the switch in case we already
      // printed something and it haven't been flushed automatically.
      fflush(stdout);
      _setmode(_fileno(stdout), _O_TEXT);
#endif

      yr_object_print_data(object, 0, 1);
      printf("\n");

#if defined(_WIN32)
      // Go back to UTF-8 mode.
      // Explicitly flush the buffer before the switch in case we already
      // printed something and it haven't been flushed automatically.
      fflush(stdout);
      _setmode(_fileno(stdout), _O_U8TEXT);
#endif

      cli_mutex_unlock(&output_mutex);
    }

    return CALLBACK_CONTINUE;

  case CALLBACK_MSG_TOO_SLOW_SCANNING:
    if (ignore_warnings)
      return CALLBACK_CONTINUE;

    string = (YR_STRING*) message_data;
    rule = &context->rules->rules_table[string->rule_idx];

    if (rule != NULL && string != NULL)
      fprintf(
          stderr,
          "warning: rule \"%s\": scanning with string %s is taking a very long "
          "time, it is either too general or very common.\n",
          rule->identifier,
          string->identifier);
    else
      return CALLBACK_CONTINUE;

    if (fail_on_warnings)
      return CALLBACK_ERROR;

    return CALLBACK_CONTINUE;

  case CALLBACK_MSG_TOO_MANY_MATCHES:
    if (ignore_warnings)
      return CALLBACK_CONTINUE;

    string = (YR_STRING*) message_data;
    rule = &context->rules->rules_table[string->rule_idx];

    fprintf(
        stderr,
        "warning: rule \"%s\": too many matches for %s, results for this rule "
        "may be incorrect\n",
        rule->identifier,
        string->identifier);

    if (fail_on_warnings)
      return CALLBACK_ERROR;

    return CALLBACK_CONTINUE;

  case CALLBACK_MSG_CONSOLE_LOG:
    if (!disable_console_logs)
      _tprintf(_T("%" PF_S "\n"), (char*) message_data);
    return CALLBACK_CONTINUE;
  }

  return CALLBACK_ERROR;
}

#if defined(_WIN32) || defined(__CYGWIN__)
static DWORD WINAPI scanning_thread(LPVOID param)
#else
static void* scanning_thread(void* param)
#endif
{
  int result = ERROR_SUCCESS;
  THREAD_ARGS* args = (THREAD_ARGS*) param;

  char_t* file_path = file_queue_get(args->deadline);

  while (file_path != NULL)
  {
    args->callback_args.current_count = 0;
    args->callback_args.file_path = file_path;
    docscan_state_reset(&args->callback_args.dsc);

    time_t current_time = time(NULL);

    if (current_time < args->deadline)
    {
      yr_scanner_set_timeout(
          args->scanner, (int) (args->deadline - current_time));

      result = scan_file(args->scanner, file_path);

      if (print_count_only)
      {
        cli_mutex_lock(&output_mutex);
        _tprintf(_T("%s: %d\n"), file_path, args->callback_args.current_count);
        cli_mutex_unlock(&output_mutex);
      }

      if (result != ERROR_SUCCESS)
      {
        cli_mutex_lock(&output_mutex);
        _ftprintf(stderr, _T("error scanning %s: "), file_path);
        print_scanner_error(args->scanner, result);
        cli_mutex_unlock(&output_mutex);
      }

      // critical information: on the original, before any disarm
      if (critical_rules != NULL && result == ERROR_SUCCESS)
        critical_process(file_path);

      // cure what the policy asked for; a HIGH without actions -> "detect-only"
      if (docscan_disarm_flag && args->callback_args.dsc.ds.present &&
          (args->callback_args.dsc.ds.high ||
           args->callback_args.dsc.max_severity == 2))
      {
        cli_mutex_lock(&output_mutex);
        do_disarm(file_path, &args->callback_args.dsc.ds);
        cli_mutex_unlock(&output_mutex);
      }

      free(file_path);
      file_path = file_queue_get(args->deadline);
    }
    else
    {
      file_path = NULL;
    }
  }

  return 0;
}

static int load_modules_data()
{
  for (int i = 0; modules_data[i] != NULL; i++)
  {
    char* equal_sign = strchr(modules_data[i], '=');

    if (!equal_sign)
    {
      fprintf(stderr, "error: wrong syntax for `-x` option.\n");
      return false;
    }

    *equal_sign = '\0';

    MODULE_DATA* module_data = (MODULE_DATA*) malloc(sizeof(MODULE_DATA));

    if (module_data != NULL)
    {
      module_data->module_name = modules_data[i];

      int result = yr_filemap_map(equal_sign + 1, &module_data->mapped_file);

      if (result != ERROR_SUCCESS)
      {
        free(module_data);

        fprintf(stderr, "error: could not open file \"%s\".\n", equal_sign + 1);

        return false;
      }

      module_data->next = modules_data_list;
      modules_data_list = module_data;
    }
  }

  return true;
}

static void unload_modules_data()
{
  MODULE_DATA* module_data = modules_data_list;

  while (module_data != NULL)
  {
    MODULE_DATA* next_module_data = module_data->next;

    yr_filemap_unmap(&module_data->mapped_file);
    free(module_data);

    module_data = next_module_data;
  }

  modules_data_list = NULL;
}

#if defined(_WIN32)
static int warmup_callback(YR_SCAN_CONTEXT* context, int message, void* message_data, void* user_data)
{
  (void) context;
  (void) message;
  (void) message_data;
  (void) user_data;
  return CALLBACK_CONTINUE;
}

// Sandbox worker, before the lockdown: libraries that initialise lazily (the OpenSSL digests behind the
// hash and pe modules may load providers / read their configuration on first use) do it now, while files
// and the registry are still reachable - otherwise their first use in the scan could fail silently.
static void docscan_worker_warmup(void)
{
  YR_COMPILER* c = NULL;
  YR_RULES* r = NULL;
  if (yr_compiler_create(&c) != ERROR_SUCCESS)
    return;
  if (yr_compiler_add_string(
          c,
          "import \"hash\" rule docscan_warmup { condition: hash.md5(0, filesize) == \"\" or "
          "hash.sha1(0, filesize) == \"\" or hash.sha256(0, filesize) == \"\" or hash.crc32(0, filesize) == 0 }",
          NULL) == 0 &&
      yr_compiler_get_rules(c, &r) == ERROR_SUCCESS)
  {
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    yr_rules_scan_mem(r, buf, sizeof(buf), 0, warmup_callback, NULL, 0);
    yr_rules_destroy(r);
  }
  yr_compiler_destroy(c);
}
#endif

// a YR_STREAM over a buffer in memory (decrypted compiled rules)
typedef struct
{
  const uint8_t* p;
  size_t n, off;
} docscan_mem_stream;

static size_t docscan_mem_read(void* ptr, size_t size, size_t count, void* user_data)
{
  docscan_mem_stream* m = (docscan_mem_stream*) user_data;
  if (size == 0)
    return 0;
  size_t want = size * count, left = m->n - m->off;
  size_t got = (want < left ? want : left) / size;
  memcpy(ptr, m->p + m->off, got * size);
  m->off += got * size;
  return got;
}

int _tmain(int argc, const char_t** argv)
{
  COMPILER_RESULTS cr;

  YR_COMPILER* compiler = NULL;
  YR_RULES* rules = NULL;
  YR_SCANNER* scanner = NULL;
  SCAN_OPTIONS scan_opts;

  bool arg_is_dir = false;
  int flags = 0;
  int result;

#if defined(_WIN32) && defined(_UNICODE)
  // Keep --docscan-backup-dir lossless: read it from the wide argv as UTF-8.
  for (int i = 1; i < argc; i++)
  {
    const wchar_t* opt = L"--docscan-backup-dir";
    size_t ol = wcslen(opt);
    const wchar_t* val = NULL;
    if (wcsncmp(argv[i], opt, ol) == 0 && argv[i][ol] == L'=')
      val = argv[i] + ol + 1;
    else if (wcscmp(argv[i], opt) == 0 && i + 1 < argc)
      val = argv[i + 1];
    if (val != NULL)
      WideCharToMultiByte(CP_UTF8, 0, val, -1, docscan_backup_dir_utf8,
                          (int) sizeof(docscan_backup_dir_utf8), NULL, NULL);
  }
  // the same for the --critical-* paths
  {
    const wchar_t* copts[4] = {L"--critical-rules", L"--critical-out", L"--docscan-extract", L"--docscan-objects"};
    char* cdst[4] = {critical_rules_utf8, critical_out_utf8, docscan_extract_utf8, docscan_objects_utf8};
    for (int k = 0; k < 4; k++)
      for (int i = 1; i < argc; i++)
      {
        size_t ol = wcslen(copts[k]);
        const wchar_t* val = NULL;
        if (wcsncmp(argv[i], copts[k], ol) == 0 && argv[i][ol] == L'=')
          val = argv[i] + ol + 1;
        else if (wcscmp(argv[i], copts[k]) == 0 && i + 1 < argc)
          val = argv[i + 1];
        if (val != NULL)
          WideCharToMultiByte(CP_UTF8, 0, val, -1, cdst[k], 4096, NULL, NULL);
      }
  }
#endif

  argc = args_parse(options, argc, argv);

  if (docscan_json)
    file_vars = true;

  docscan_enc_set_store(docscan_encrypt_store);

#if !(defined(_WIN32) && defined(_UNICODE))
  if (docscan_backup_dir != NULL)
    snprintf(docscan_backup_dir_utf8, sizeof(docscan_backup_dir_utf8), "%s",
             docscan_backup_dir);
  if (critical_rules_arg != NULL)
    snprintf(critical_rules_utf8, sizeof(critical_rules_utf8), "%s", critical_rules_arg);
  if (critical_out_arg != NULL)
    snprintf(critical_out_utf8, sizeof(critical_out_utf8), "%s", critical_out_arg);
  if (docscan_extract != NULL)
    snprintf(docscan_extract_utf8, sizeof(docscan_extract_utf8), "%s", docscan_extract);
  if (docscan_objects != NULL)
    snprintf(docscan_objects_utf8, sizeof(docscan_objects_utf8), "%s", docscan_objects);
#endif

#if defined(_WIN32)
  // A docscan run (the watcher's) never parses a document with its own rights (docscan_sandbox.h):
  //   --docscan-worker  this process IS the sandboxed worker - it locks itself down before the scan;
  //   one file          this process becomes the BROKER: the worker parses, the broker only applies;
  //   otherwise         (a folder, a list, --docscan-no-sandbox, the worker cannot start) in-process,
  //                     confined by the job object and removed privileges.
  if (docscan_worker_arg != NULL)
  {
    if (!docscan_worker_init(docscan_worker_arg))
    {
      fprintf(stderr, "error: --docscan-worker is internal (yara starts it itself)\n");
      return EXIT_FAILURE;
    }
    if (docscan_confine_check)
      return docscan_worker_confine_check();
  }
  else if (docscan_json || docscan_disarm_flag || docscan_extract != NULL || docscan_objects != NULL ||
           critical_rules_arg != NULL ||
           docscan_confine_check)
  {
#if defined(_UNICODE)
    DWORD fa = argc >= 2 ? GetFileAttributesW(argv[argc - 1]) : INVALID_FILE_ATTRIBUTES;
    bool one_file = fa != INVALID_FILE_ATTRIBUTES && !(fa & FILE_ATTRIBUTE_DIRECTORY) && !scan_list_search;
    if (!docscan_no_sandbox && !show_help && !show_version && (one_file || docscan_confine_check))
    {
      char target_utf8[4096] = "";
      if (one_file)
        WideCharToMultiByte(CP_UTF8, 0, argv[argc - 1], -1, target_utf8, (int) sizeof(target_utf8), NULL, NULL);
      docscan_broker_cfg cfg;
      cfg.target = one_file ? argv[argc - 1] : NULL;
      cfg.target_utf8 = target_utf8;
      cfg.extract_utf8 = docscan_extract != NULL ? docscan_extract_utf8 : "";
      cfg.objects_utf8 = docscan_objects != NULL ? docscan_objects_utf8 : "";
      cfg.critical_utf8 = critical_out_utf8;
      cfg.backup_utf8 = docscan_backup_dir_utf8;
      cfg.timeout = timeout;
      cfg.confine_check = docscan_confine_check;
      int brc = EXIT_FAILURE;
      if (docscan_broker_run(&cfg, &brc))
        return brc;  // the worker ran (or crashed): never scan the file again here
      DWORD err = GetLastError();
      if (docscan_confine_check)
      {
        printf("sandbox: the worker could not be started (%lu)\nRESULT: NOT CONFINED\n", err);
        return EXIT_FAILURE;
      }
      fprintf(stderr, "docscan-sandbox: the worker could not be started (%lu) - scanning in-process\n", err);
    }
#endif
    docscan_confine();
    if (docscan_confine_check)
      return docscan_confine_report();
  }
#else
  if (docscan_confine_check)
  {
    printf("RESULT: SKIP (the sandbox is implemented for Windows)\n");
    return EXIT_SUCCESS;
  }
#endif

  scan_opts.follow_symlinks = follow_symlinks;
  scan_opts.recursive_search = recursive_search;

  if (show_version)
  {
    printf("%s\n", YR_VERSION);
    return EXIT_SUCCESS;
  }

  if (show_help)
  {
    printf(
        "YARA %s, the pattern matching swiss army knife.\n"
        "%s\n\n"
        "Mandatory arguments to long options are mandatory for "
        "short options too.\n\n",
        YR_VERSION,
        USAGE_STRING);

    args_print_usage(options, 43);
    printf(
        "\nSend bug reports and suggestions to: vmalvarez@virustotal.com.\n");

    return EXIT_SUCCESS;
  }

  if (threads > YR_MAX_THREADS)
  {
    fprintf(stderr, "maximum number of threads is %d\n", YR_MAX_THREADS);
    return EXIT_FAILURE;
  }

  // This can be done before yr_initialize() because we aren't calling any
  // module functions, just accessing the name pointer for each module.
  if (show_module_names)
  {
    for (YR_MODULE* module = yr_modules_get_table(); module->name != NULL;
         module++)
    {
      printf("%s\n", module->name);
    }
    return EXIT_SUCCESS;
  }

  if (argc < 2)
  {
    // After parsing the command-line options we expect two additional
    // arguments, the rules file and the target file, directory or pid to
    // be scanned.

    fprintf(stderr, "yara: wrong number of arguments\n");
    fprintf(stderr, "%s\n\n", USAGE_STRING);
    fprintf(stderr, "Try `--help` for more options\n");

    return EXIT_FAILURE;
  }

#if defined(_WIN32) && defined(_UNICODE)
  // In Windows set stdout to UTF-8 mode.
  if (_setmode(_fileno(stdout), _O_U8TEXT) == -1)
  {
    return EXIT_FAILURE;
  }
#endif

  if (!load_modules_data())
    exit_with_code(EXIT_FAILURE);

  result = yr_initialize();

  if (result != ERROR_SUCCESS)
  {
    fprintf(stderr, "error: initialization error (%d)\n", result);
    exit_with_code(EXIT_FAILURE);
  }

  yr_set_configuration_uint32(YR_CONFIG_STACK_SIZE, (uint32_t) stack_size);

  yr_set_configuration_uint32(
      YR_CONFIG_MAX_STRINGS_PER_RULE, (uint32_t) max_strings_per_rule);

  yr_set_configuration_uint64(
      YR_CONFIG_MAX_PROCESS_MEMORY_CHUNK, max_process_memory_chunk);

  // Try to load the rules file as a binary file containing
  // compiled rules first

  if (rules_are_compiled)
  {
    // When a binary file containing compiled rules is provided, yara accepts
    // only two arguments, the compiled rules file and the target to be scanned.

    if (argc != 2)
    {
      fprintf(
          stderr,
          "error: can't accept multiple rules files if one of them is in "
          "compiled form.\n");
      exit_with_code(EXIT_FAILURE);
    }

    // Not using yr_rules_load because it does not have support for unicode
    // file names. Instead use open _tfopen for openning the file and
    // yr_rules_load_stream for loading the rules from it.

    FILE* fh = _tfopen(argv[0], _T("rb"));

    if (fh != NULL)
    {
      YR_STREAM stream;

      // DocScan: compiled rules stored encrypted (yarac --docscan-encrypt) - decrypted in memory
      char magic[DOCSCAN_ENC_MAGIC_LEN];
      size_t mr = fread(magic, 1, sizeof(magic), fh);
      fseek(fh, 0, SEEK_SET);
      if (docscan_enc_is(magic, mr))
      {
        result = ERROR_CORRUPT_FILE;
        uint8_t* enc = NULL;
        size_t en = 0, cap = 0, r;
        do
        {
          if (en + 65536 > cap)
          {
            cap = cap ? cap * 2 : 1 << 20;
            uint8_t* nb = (uint8_t*) realloc(enc, cap);
            if (nb == NULL)
            {
              free(enc);
              enc = NULL;
              break;
            }
            enc = nb;
          }
          r = fread(enc + en, 1, 65536, fh);
          en += r;
        } while (r == 65536);
        uint8_t* plain;
        size_t pl;
        if (enc != NULL && docscan_enc_open(enc, en, &plain, &pl) == 0)
        {
          docscan_mem_stream ms = {plain, pl, 0};
          stream.user_data = &ms;
          stream.read = docscan_mem_read;
          result = yr_rules_load_stream(&stream, &rules);
          memset(plain, 0, pl);
          docscan_enc_free(plain);
        }
        free(enc);
      }
      else
      {
        stream.user_data = fh;
        stream.read = (YR_STREAM_READ_FUNC) fread;

        result = yr_rules_load_stream(&stream, &rules);
      }

      fclose(fh);

      if (result == ERROR_SUCCESS)
        result = define_external_variables(ext_vars, rules, NULL);
    }
    else
    {
      result = ERROR_COULD_NOT_OPEN_FILE;
    }
  }
  else
  {
    // Rules file didn't contain compiled rules, let's handle it
    // as a text file containing rules in source form.

    if (yr_compiler_create(&compiler) != ERROR_SUCCESS)
      exit_with_code(EXIT_FAILURE);

    result = define_external_variables(ext_vars, NULL, compiler);

    if (result != ERROR_SUCCESS)
    {
      print_error(result);
      exit_with_code(EXIT_FAILURE);
    }

    // --file-vars: declare the THOR/LOKI externals (empty) unless -d did
    if (file_vars)
      for (int i = 0; file_vars_names[i] != NULL; i++)
        yr_compiler_define_string_variable(compiler, file_vars_names[i], "");

    if (atom_quality_table != NULL)
    {
      result = yr_compiler_load_atom_quality_table(
          compiler, atom_quality_table, 0);

      if (result != ERROR_SUCCESS)
      {
        fprintf(stderr, "error loading atom quality table: ");
        print_error(result);
        exit_with_code(EXIT_FAILURE);
      }
    }

    cr.errors = 0;
    cr.warnings = 0;

    yr_compiler_set_callback(compiler, print_compiler_error, &cr);

    if (strict_escape)
      compiler->strict_escape = true;
    else
      compiler->strict_escape = false;

    if (!compile_files(compiler, argc, argv))
      exit_with_code(EXIT_FAILURE);

    if (cr.errors > 0)
      exit_with_code(EXIT_FAILURE);

    if (fail_on_warnings && cr.warnings > 0)
      exit_with_code(EXIT_FAILURE);

    result = yr_compiler_get_rules(compiler, &rules);

    yr_compiler_destroy(compiler);

    compiler = NULL;
  }

  g_rules = rules;  // for Layer-2 VBA re-scan

  if (result != ERROR_SUCCESS)
  {
    print_error(result);
    exit_with_code(EXIT_FAILURE);
  }

  if (!critical_setup())
    exit_with_code(EXIT_FAILURE);

  if (show_stats)
    print_rules_stats(rules);

  cli_mutex_init(&output_mutex);

  if (fast_scan)
    flags |= SCAN_FLAGS_FAST_MODE;

  scan_opts.deadline = time(NULL) + timeout;

#if defined(_WIN32)
  // sandbox worker: rules are loaded; map the file, then drop to the lockdown token. From here on
  // nothing can be opened - the scan, the second pass, the text and the disarm plan work in memory.
  if (docscan_worker_active())
  {
    docscan_worker_warmup();
    if (!docscan_worker_lockdown(argv[argc - 1]))
      exit_with_code(EXIT_FAILURE);
  }
#endif

  arg_is_dir = is_directory(argv[argc - 1]);

  if (scan_list_search && arg_is_dir)
  {
    fprintf(stderr, "error: cannot use a directory as scan list.\n");
    exit_with_code(EXIT_FAILURE);
  }
  else if (scan_list_search || arg_is_dir)
  {
    if (file_queue_init() != 0)
    {
      print_error(ERROR_INTERNAL_FATAL_ERROR);
      exit_with_code(EXIT_FAILURE);
    }

    THREAD thread[YR_MAX_THREADS];
    // On the heap: every THREAD_ARGS carries a DOCSCAN_STATE (tens of KB);
    // YR_MAX_THREADS of them overflow the 1 MB main-thread stack on Windows.
    THREAD_ARGS* thread_args = (THREAD_ARGS*) calloc(YR_MAX_THREADS, sizeof(THREAD_ARGS));
    if (thread_args == NULL)
    {
      print_error(ERROR_INSUFFICIENT_MEMORY);
      exit_with_code(EXIT_FAILURE);
    }

    for (int i = 0; i < threads; i++)
    {
      thread_args[i].deadline = scan_opts.deadline;
      thread_args[i].current_count = 0;
      memset(&thread_args[i].callback_args, 0, sizeof(CALLBACK_ARGS));

      result = yr_scanner_create(rules, &thread_args[i].scanner);

      if (result != ERROR_SUCCESS)
      {
        print_error(result);
        exit_with_code(EXIT_FAILURE);
      }

      yr_scanner_set_callback(
          thread_args[i].scanner, callback, &thread_args[i].callback_args);

      yr_scanner_set_flags(thread_args[i].scanner, flags);

      if (cli_create_thread(
              &thread[i], scanning_thread, (void*) &thread_args[i]))
      {
        print_error(ERROR_COULD_NOT_CREATE_THREAD);
        exit_with_code(EXIT_FAILURE);
      }
    }

    if (arg_is_dir)
    {
      scan_dir(argv[argc - 1], &scan_opts);
    }
    else
    {
      result = populate_scan_list(argv[argc - 1], &scan_opts);
    }

    file_queue_finish();

    // Wait for scan threads to finish
    for (int i = 0; i < threads; i++) cli_thread_join(&thread[i]);

    for (int i = 0; i < threads; i++)
      yr_scanner_destroy(thread_args[i].scanner);

    free(thread_args);
    file_queue_destroy();

    if (result != ERROR_SUCCESS)
      exit_with_code(EXIT_FAILURE);
  }
  else
  {
    CALLBACK_ARGS user_data = {argv[argc - 1], 0};

    result = yr_scanner_create(rules, &scanner);

    if (result != ERROR_SUCCESS)
    {
      _ftprintf(stderr, _T("error: %d\n"), result);
      exit_with_code(EXIT_FAILURE);
    }

    yr_scanner_set_callback(scanner, callback, &user_data);
    yr_scanner_set_flags(scanner, flags);
    yr_scanner_set_timeout(scanner, timeout);

    // Assume the last argument is a file first. This assures we try to process
    // files that start with numbers first.
    result = scan_file(scanner, argv[argc - 1]);

    if (result == ERROR_COULD_NOT_OPEN_FILE)
    {
      // Is it a PID? To be a PID it must be made up entirely of digits.
      char_t* endptr = NULL;
      long pid = _tcstol(argv[argc - 1], &endptr, 10);

      if (pid > 0 && argv[argc - 1] != NULL && *endptr == '\x00')
        result = yr_scanner_scan_proc(scanner, (int) pid);
    }

    if (result != ERROR_SUCCESS)
    {
      _ftprintf(stderr, _T("error scanning %s: "), argv[argc - 1]);
      print_scanner_error(scanner, result);
      exit_with_code(EXIT_FAILURE);
    }

    if (critical_rules != NULL)
      critical_process(argv[argc - 1]);

    if (docscan_disarm_flag && user_data.dsc.ds.present &&
        (user_data.dsc.ds.high || user_data.dsc.max_severity == 2))
      do_disarm(argv[argc - 1], &user_data.dsc.ds);
    docscan_state_reset(&user_data.dsc);

    if (print_count_only)
      _tprintf(_T("%d\n"), user_data.current_count);

#ifdef YR_PROFILING_ENABLED
    yr_scanner_print_profiling_info(scanner);
#endif
  }

  result = EXIT_SUCCESS;

_exit:

  unload_modules_data();

  if (scanner != NULL)
    yr_scanner_destroy(scanner);

  if (compiler != NULL)
    yr_compiler_destroy(compiler);

  if (rules != NULL)
    yr_rules_destroy(rules);

  if (critical_rules != NULL)
    yr_rules_destroy(critical_rules);

  yr_finalize();

  args_free(options);

  return result;
}
