/* DocScan sandbox (Windows): broker / worker privilege separation. See docscan_sandbox.h. */

#include "docscan_sandbox.h"

#if defined(_WIN32)

#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <yara/docscan_disarm.h>
#include <yara/docscan_enc.h>

// ================================================================ in-process confinement
// A job object with ActiveProcessLimit = 1 (no child process: cmd / powershell fail to start), UI limits
// (no clipboard, desktops, system settings, logoff), and every privilege REMOVED from the token except
// SeChangeNotify (path traversal). Best effort: a failure is reported by --docscan-confine-check.
static int confined_job = 0;     // 1 - the job object is applied to this process
static int privs_removed = -1;   // number of privileges removed (-1 - not done)

static HANDLE limited_job(void)
{
  HANDLE job = CreateJobObjectW(NULL, NULL);
  if (job == NULL)
    return NULL;
  JOBOBJECT_EXTENDED_LIMIT_INFORMATION li;
  memset(&li, 0, sizeof(li));
  li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
                                        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION |
                                        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
  li.BasicLimitInformation.ActiveProcessLimit = 1;
  JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
  ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
                           JOB_OBJECT_UILIMIT_EXITWINDOWS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
                           JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
                           JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_HANDLES;
  if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li)) ||
      !SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui)))
  {
    CloseHandle(job);
    return NULL;
  }
  return job;
}

static int count_privileges(HANDLE tok)
{
  DWORD len = 0;
  int n = -1;
  GetTokenInformation(tok, TokenPrivileges, NULL, 0, &len);
  TOKEN_PRIVILEGES* tp = len ? (TOKEN_PRIVILEGES*) malloc(len) : NULL;
  if (tp != NULL && GetTokenInformation(tok, TokenPrivileges, tp, len, &len))
    n = (int) tp->PrivilegeCount;
  free(tp);
  return n;
}

// REMOVE every privilege of this process's primary token except SeChangeNotify (gone for good, cannot be
// re-enabled) -> number removed, -1 on failure
static int drop_privileges(void)
{
  int removed = -1;
  HANDLE tok;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
    return -1;
  DWORD len = 0;
  GetTokenInformation(tok, TokenPrivileges, NULL, 0, &len);
  TOKEN_PRIVILEGES* tp = len ? (TOKEN_PRIVILEGES*) malloc(len) : NULL;
  if (tp != NULL && GetTokenInformation(tok, TokenPrivileges, tp, len, &len))
  {
    LUID keep;
    LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &keep);
    DWORD n = 0;
    for (DWORD i = 0; i < tp->PrivilegeCount; i++)
    {
      LUID l = tp->Privileges[i].Luid;
      if (l.LowPart == keep.LowPart && l.HighPart == keep.HighPart)
        continue;
      tp->Privileges[n].Luid = l;
      tp->Privileges[n].Attributes = SE_PRIVILEGE_REMOVED;
      n++;
    }
    tp->PrivilegeCount = n;
    if (n == 0 || (AdjustTokenPrivileges(tok, FALSE, tp, 0, NULL, NULL) && GetLastError() == ERROR_SUCCESS))
      removed = (int) n;
  }
  free(tp);
  CloseHandle(tok);
  return removed;
}

void docscan_confine(void)
{
  HANDLE job = limited_job();
  if (job != NULL)
  {
    if (AssignProcessToJobObject(job, GetCurrentProcess()))
      confined_job = 1;  // the handle stays open for the life of the process
    else
      CloseHandle(job);
  }

  privs_removed = drop_privileges();
}

// 1 if cmd.exe could be started (it must not)
static int try_child_process(void)
{
  wchar_t cmd[] = L"cmd.exe /c exit 0";
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof(si));
  si.cb = sizeof(si);
  if (!CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi))
    return 0;
  WaitForSingleObject(pi.hProcess, 5000);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return 1;
}

// lines about this process; 1 = confined
static int confine_lines(const char* who)
{
  int privs_left = -1;
  HANDLE tok;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok))
  {
    privs_left = count_privileges(tok);
    CloseHandle(tok);
  }
  int started = try_child_process();
  printf("%sjob object: %s\n", who, confined_job ? "applied (1 active process, UI limits)" : "NOT applied");
  printf("%sprivileges removed: %d, left: %d\n", who, privs_removed, privs_left);
  printf("%schild process: %s\n", who, started ? "STARTED (not confined)" : "blocked");
  fflush(stdout);
  return confined_job && !started && privs_left >= 0 && privs_left <= 1;
}

int docscan_confine_report(void)
{
  int ok = confine_lines("");
  printf("sandbox: not used (in-process scan)\n");
  printf("RESULT: %s\n", ok ? "CONFINED" : "NOT CONFINED");
  return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

// ================================================================ worker
static HANDLE wk_pipe = NULL;           // result pipe to the broker
static const uint8_t* wk_data = NULL;   // the file, mapped before the lockdown
static size_t wk_size = 0;
static int wk_open_failed = 0;
static FILETIME wk_created, wk_modified;
static int wk_times = 0;
static int wk_privs = -1;               // privileges of the primary token (counted before the lockdown)
static int wk_integrity = -1;           // integrity RID of the primary token after lowering it

int docscan_worker_init(const char* arg)
{
  char* end = NULL;
  unsigned long long v = arg ? strtoull(arg, &end, 10) : 0;
  if (v == 0 || end == NULL || *end != '\0')
    return 0;
  wk_pipe = (HANDLE) (uintptr_t) v;
  return GetFileType(wk_pipe) == FILE_TYPE_PIPE;
}

int docscan_worker_active(void)
{
  return wk_pipe != NULL;
}

static int write_all(HANDLE h, const void* p, size_t n)
{
  const char* c = (const char*) p;
  while (n > 0)
  {
    DWORD chunk = n > 0x100000 ? 0x100000 : (DWORD) n, w = 0;
    if (!WriteFile(h, c, chunk, &w, NULL) || w == 0)
      return 0;
    c += w;
    n -= w;
  }
  return 1;
}

int docscan_worker_send(char tag, const void* a, size_t alen, const void* b, size_t blen)
{
  if (wk_pipe == NULL || alen + blen > 0x7fffffff)
    return 0;
  uint32_t len = (uint32_t) (alen + blen);
  unsigned char hdr[5] = {(unsigned char) tag, (unsigned char) (len & 0xff), (unsigned char) ((len >> 8) & 0xff),
                          (unsigned char) ((len >> 16) & 0xff), (unsigned char) ((len >> 24) & 0xff)};
  return write_all(wk_pipe, hdr, 5) && (alen == 0 || write_all(wk_pipe, a, alen)) &&
         (blen == 0 || write_all(wk_pipe, b, blen));
}

// lower the integrity of the primary token to Untrusted (allowed while still impersonating)
static int lower_integrity(void)
{
  HANDLE tok;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT | TOKEN_QUERY, &tok))
    return 0;
  wk_privs = count_privileges(tok);
  SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY;
  PSID sid = NULL;
  int ok = 0;
  if (AllocateAndInitializeSid(&ml, 1, SECURITY_MANDATORY_UNTRUSTED_RID, 0, 0, 0, 0, 0, 0, 0, &sid))
  {
    TOKEN_MANDATORY_LABEL tml;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    tml.Label.Sid = sid;
    ok = SetTokenInformation(tok, TokenIntegrityLevel, &tml, sizeof(tml) + GetLengthSid(sid));
    FreeSid(sid);
  }
  DWORD len = 0;
  GetTokenInformation(tok, TokenIntegrityLevel, NULL, 0, &len);
  TOKEN_MANDATORY_LABEL* cur = len ? (TOKEN_MANDATORY_LABEL*) malloc(len) : NULL;
  if (cur != NULL && GetTokenInformation(tok, TokenIntegrityLevel, cur, len, &len))
    wk_integrity = (int) *GetSidSubAuthority(cur->Label.Sid, *GetSidSubAuthorityCount(cur->Label.Sid) - 1);
  free(cur);
  CloseHandle(tok);
  return ok;
}

// 1 if a file can be opened for reading (it must not, after the lockdown)
static int can_read(const wchar_t* path)
{
  HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                         OPEN_EXISTING, 0, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return 0;
  CloseHandle(h);
  return 1;
}

int docscan_worker_lockdown(const wchar_t* target)
{
  // 1. the file, while the main thread still impersonates the broker's (restricted) token
  if (target != NULL)
  {
    HANDLE h = CreateFileW(target, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE)
      wk_open_failed = 1;
    else
    {
      LARGE_INTEGER sz;
      if (GetFileTime(h, &wk_created, NULL, &wk_modified))
        wk_times = 1;
      if (!GetFileSizeEx(h, &sz) || (unsigned long long) sz.QuadPart > (size_t) -1)
        wk_open_failed = 1;
      else if (sz.QuadPart > 0)
      {
        HANDLE m = CreateFileMappingW(h, NULL, PAGE_READONLY, 0, 0, NULL);
        if (m != NULL)
        {
          wk_data = (const uint8_t*) MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
          CloseHandle(m);  // the view keeps the mapping
        }
        if (wk_data == NULL)
          wk_open_failed = 1;
        else
          wk_size = (size_t) sz.QuadPart;
      }
      CloseHandle(h);
    }
  }

  // 2. no privileges: the lockdown token was created with SeImpersonate (so Windows lets this thread
  //    impersonate the initial token at start - the check is done when the broker sets it); it is removed
  //    now, before any document byte is touched, together with everything else but SeChangeNotify
  if (drop_privileges() < 0)
  {
    fprintf(stderr, "error: docscan worker: cannot remove the privileges (%lu)\n", GetLastError());
    return 0;
  }
  // 3. untrusted integrity, 4. drop the impersonation -> only the lockdown token is left
  if (!lower_integrity())
  {
    fprintf(stderr, "error: docscan worker: cannot lower the integrity level (%lu)\n", GetLastError());
    return 0;
  }
  if (!RevertToSelf())
  {
    fprintf(stderr, "error: docscan worker: RevertToSelf failed (%lu)\n", GetLastError());
    return 0;
  }
  HANDLE t = NULL;
  if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &t) || GetLastError() != ERROR_NO_TOKEN)
  {
    if (t != NULL)
      CloseHandle(t);
    fprintf(stderr, "error: docscan worker: still impersonating after RevertToSelf\n");
    return 0;
  }
  return 1;
}

const uint8_t* docscan_worker_data(size_t* size, int* open_failed)
{
  *size = wk_size;
  *open_failed = wk_open_failed;
  return wk_data;
}

int docscan_worker_times(FILETIME* created, FILETIME* modified)
{
  if (!wk_times)
    return 0;
  *created = wk_created;
  *modified = wk_modified;
  return 1;
}

// --docscan-confine-check in the worker: what a hijacked parser could still do.
// Must be blocked: a private file (DOCSCAN_PROBE_SECRET - created by the broker, readable only by SYSTEM and
// Administrators, like a document in a user profile), writing to %TEMP% / C:\ProgramData, writing to
// HKLM, reading HKLM\SAM, starting cmd.exe. Reading the own exe is only reported (world-readable files are
// readable by design: the worker token keeps the access of an ordinary user, see make_tokens_ex).
int docscan_worker_confine_check(void)
{
  wchar_t self[MAX_PATH] = L"", secret[MAX_PATH] = L"", tmp[MAX_PATH] = L"", pd[MAX_PATH] = L"";
  GetModuleFileNameW(NULL, self, MAX_PATH);
  DWORD sl = GetEnvironmentVariableW(L"DOCSCAN_PROBE_SECRET", secret, MAX_PATH);
  DWORD tl = GetTempPathW(MAX_PATH, tmp);
  _snwprintf(tmp + tl, MAX_PATH - tl - 1, L"docscan-probe-%lu.tmp", GetCurrentProcessId());
  _snwprintf(pd, MAX_PATH - 1, L"C:\\ProgramData\\docscan-probe-%lu.tmp", GetCurrentProcessId());

  if (!docscan_worker_lockdown(NULL))
  {
    printf("worker: lockdown FAILED\n");
    return EXIT_FAILURE;
  }
  int r_self = can_read(self);
  int r_secret = sl > 0 && sl < MAX_PATH ? can_read(secret) : -1;
  int w_tmp = 0, w_pd = 0;
  const wchar_t* wp[2] = {tmp, pd};
  for (int k = 0; k < 2; k++)
  {
    HANDLE h = CreateFileW(wp[k], GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    if (h != INVALID_HANDLE_VALUE)
    {
      CloseHandle(h);
      if (k == 0) w_tmp = 1; else w_pd = 1;
    }
  }
  HKEY key;
  DWORD disp = 0;
  int reg_w = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\docscan-probe", 0, NULL, REG_OPTION_VOLATILE,
                              KEY_WRITE, NULL, &key, &disp) == ERROR_SUCCESS;
  if (reg_w)
  {
    RegCloseKey(key);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\docscan-probe");
  }
  int reg_sam = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SAM\\SAM", 0, KEY_READ, &key) == ERROR_SUCCESS;
  if (reg_sam)
    RegCloseKey(key);
  int child = try_child_process();

  printf("worker: token: restricted to Users/Everyone/Authenticated Users/RESTRICTED, integrity RID %d%s, privileges %d\n",
         wk_integrity, wk_integrity == SECURITY_MANDATORY_UNTRUSTED_RID ? " (untrusted)" : "", wk_privs);
  printf("worker: read own exe (world-readable, info): %s\n", r_self ? "allowed" : "blocked");
  printf("worker: read a private file (SYSTEM/Administrators only): %s\n",
         r_secret < 0 ? "NOT TESTED" : r_secret ? "ALLOWED" : "blocked");
  printf("worker: write %%TEMP%%: %s\n", w_tmp ? "ALLOWED" : "blocked");
  printf("worker: write C:\\ProgramData: %s\n", w_pd ? "ALLOWED" : "blocked");
  printf("worker: registry write HKLM\\SOFTWARE: %s\n", reg_w ? "ALLOWED" : "blocked");
  printf("worker: registry read HKLM\\SAM: %s\n", reg_sam ? "ALLOWED" : "blocked");
  printf("worker: child process: %s\n", child ? "STARTED" : "blocked");
  fflush(stdout);
  int ok = r_secret == 0 && !w_tmp && !w_pd && !reg_w && !reg_sam && !child &&
           wk_integrity == SECURITY_MANDATORY_UNTRUSTED_RID && wk_privs >= 0 && wk_privs <= 1;
  return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

// ================================================================ broker
typedef struct
{
  HANDLE from;    // read end of a pipe from the worker
  HANDLE to;      // where to copy it (NULL / invalid - nowhere, unless collect)
  int collect;    // 1 - collect into buf instead
  char* buf;
  size_t len, cap;
  int lost;       // collect: a chunk could not be kept - the records after it are not where they seem
} pump_t;

static DWORD WINAPI pump(LPVOID p)
{
  pump_t* s = (pump_t*) p;
  char chunk[65536];
  DWORD n;
  while (ReadFile(s->from, chunk, sizeof(chunk), &n, NULL) && n > 0)
  {
    if (!s->collect)
    {
      DWORD w;
      if (s->to != NULL && s->to != INVALID_HANDLE_VALUE)
        WriteFile(s->to, chunk, n, &w, NULL);
    }
    else
    {
      if (s->len + n > s->cap)
      {
        size_t nc = s->cap ? s->cap * 2 : 1 << 20;
        while (nc < s->len + n) nc *= 2;
        char* nb = (char*) realloc(s->buf, nc);
        if (nb == NULL)
        {
          // out of memory: nothing after this can be trusted (a later chunk appended in its place would be
          // read as record headers - a disarm record of random bytes); the rest is drained, nothing applied
          s->lost = 1;
          continue;
        }
        s->buf = nb;
        s->cap = nc;
      }
      if (!s->lost)
      {
        memcpy(s->buf + s->len, chunk, n);
        s->len += n;
      }
    }
  }
  return 0;
}

static void enable_privilege(const wchar_t* name)
{
  HANDLE tok;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
    return;
  TOKEN_PRIVILEGES tp;
  tp.PrivilegeCount = 1;
  tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
  if (LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid))
    AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
  CloseHandle(tok);
}

static void* token_info(HANDLE tok, TOKEN_INFORMATION_CLASS cls)
{
  DWORD len = 0;
  GetTokenInformation(tok, cls, NULL, 0, &len);
  void* p = len ? malloc(len) : NULL;
  if (p != NULL && !GetTokenInformation(tok, cls, p, len, &len))
  {
    free(p);
    p = NULL;
  }
  return p;
}

// lockdown: primary token of the worker - DISABLE_MAX_PRIVILEGE (only SeChangeNotify left) and the NULL SID
// as the only restricting SID: every access check is done twice, the second time with the restricting SIDs
// only, and no object grants anything to the NULL SID - so nothing can be opened. (The worker also lowers
// itself to untrusted integrity.) The groups are left as they are: with the NULL SID restricting they give
// no access, and the token keeps the same groups - and so the same "elevation" - as the initial token:
// Windows does not let a non-elevated process impersonate an elevated token of the same user.
// initial: impersonation token of the worker's main thread until it is ready - the broker's access, but
// restricted (Windows lets a restricted process impersonate only a restricted token): restricting SIDs =
// the user + every enabled group + RESTRICTED (S-1-5-12) - many system objects a starting process needs
// (csrss port, \KnownDlls, BaseNamedObjects) grant restricted tokens access only through that SID.
// For the diagnostic matrix: lockdown_deny_only = 1 makes every group deny-only (the first design),
// restricted_sid = 0 leaves S-1-5-12 out; initial_primary = the initial token as a primary token.
#define DS_TOKEN_NULL  0  // restricting SID: NULL SID - nothing at all can be opened (does not start yet)
#define DS_TOKEN_USERS 1  // restricting SIDs: Users, Everyone, Authenticated Users, RESTRICTED
static int make_tokens_ex(int lockdown_deny_only, int restricted_sid, int keep_impersonate, int kind,
                          HANDLE* lockdown, HANDLE* initial, HANDLE* initial_primary)
{
  *lockdown = *initial = NULL;
  if (initial_primary != NULL)
    *initial_primary = NULL;
  HANDLE self = NULL;
  if (!OpenProcessToken(GetCurrentProcess(),
                        TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &self))
    return 0;
  TOKEN_USER* user = (TOKEN_USER*) token_info(self, TokenUser);
  TOKEN_GROUPS* groups = (TOKEN_GROUPS*) token_info(self, TokenGroups);
  TOKEN_PRIVILEGES* privs = (TOKEN_PRIVILEGES*) token_info(self, TokenPrivileges);
  LUID_AND_ATTRIBUTES* pdel = NULL;
  DWORD npdel = 0;
  int ok = 0;
  SID_AND_ATTRIBUTES* deny = NULL;
  SID_AND_ATTRIBUTES* same = NULL;
  PSID null_sid = NULL;
  BYTE restricted[SECURITY_MAX_SID_SIZE];
  DWORD rlen = sizeof(restricted);
  HANDLE init_primary = NULL;
  SID_IDENTIFIER_AUTHORITY null_auth = SECURITY_NULL_SID_AUTHORITY;
  if (user == NULL || groups == NULL || privs == NULL ||
      !AllocateAndInitializeSid(&null_auth, 1, SECURITY_NULL_RID, 0, 0, 0, 0, 0, 0, 0, &null_sid) ||
      !CreateWellKnownSid(WinRestrictedCodeSid, NULL, restricted, &rlen))
    goto done;
  deny = (SID_AND_ATTRIBUTES*) calloc(groups->GroupCount + 1, sizeof(SID_AND_ATTRIBUTES));
  same = (SID_AND_ATTRIBUTES*) calloc(groups->GroupCount + 2, sizeof(SID_AND_ATTRIBUTES));
  if (deny == NULL || same == NULL)
    goto done;
  DWORD nd = 0, ns = 0;
  deny[nd++].Sid = user->User.Sid;
  same[ns++].Sid = user->User.Sid;
  for (DWORD i = 0; i < groups->GroupCount; i++)
  {
    DWORD a = groups->Groups[i].Attributes;
    if (a & SE_GROUP_INTEGRITY)
      continue;  // the integrity label is not a group
    deny[nd++].Sid = groups->Groups[i].Sid;
    if ((a & SE_GROUP_ENABLED) && !(a & SE_GROUP_USE_FOR_DENY_ONLY))
      same[ns++].Sid = groups->Groups[i].Sid;
  }
  if (restricted_sid)
    same[ns++].Sid = (PSID) restricted;
  SID_AND_ATTRIBUTES restrict_null;
  restrict_null.Sid = null_sid;
  restrict_null.Attributes = 0;
  // DS_TOKEN_USERS: the second access check passes only where an ordinary user would pass - system DLLs and
  // Program Files yes; profiles of the users, the DocScan folders, SAM no
  BYTE s_users[SECURITY_MAX_SID_SIZE], s_world[SECURITY_MAX_SID_SIZE], s_auth[SECURITY_MAX_SID_SIZE];
  DWORD l1 = sizeof(s_users), l2 = sizeof(s_world), l3 = sizeof(s_auth);
  SID_AND_ATTRIBUTES ru[4];
  memset(ru, 0, sizeof(ru));
  if (!CreateWellKnownSid(WinBuiltinUsersSid, NULL, s_users, &l1) || !CreateWellKnownSid(WinWorldSid, NULL, s_world, &l2) ||
      !CreateWellKnownSid(WinAuthenticatedUserSid, NULL, s_auth, &l3))
    goto done;
  ru[0].Sid = (PSID) s_users;
  ru[1].Sid = (PSID) s_world;
  ru[2].Sid = (PSID) s_auth;
  ru[3].Sid = (PSID) restricted;
  DWORD nr = kind == DS_TOKEN_USERS ? 4 : 1;
  SID_AND_ATTRIBUTES* rs = kind == DS_TOKEN_USERS ? ru : &restrict_null;
  // keep_impersonate: every privilege deleted except SeImpersonate and SeChangeNotify (the worker removes
  // SeImpersonate itself before the lockdown); otherwise DISABLE_MAX_PRIVILEGE
  pdel = (LUID_AND_ATTRIBUTES*) calloc(privs->PrivilegeCount + 1, sizeof(LUID_AND_ATTRIBUTES));
  if (pdel == NULL)
    goto done;
  LUID limp, lcn;
  LookupPrivilegeValueW(NULL, L"SeImpersonatePrivilege", &limp);
  LookupPrivilegeValueW(NULL, L"SeChangeNotifyPrivilege", &lcn);
  for (DWORD i = 0; i < privs->PrivilegeCount; i++)
  {
    LUID l = privs->Privileges[i].Luid;
    if ((l.LowPart == limp.LowPart && l.HighPart == limp.HighPart) ||
        (l.LowPart == lcn.LowPart && l.HighPart == lcn.HighPart))
      continue;
    pdel[npdel].Luid = l;
    pdel[npdel].Attributes = 0;
    npdel++;
  }
  if (!CreateRestrictedToken(self, keep_impersonate ? 0 : DISABLE_MAX_PRIVILEGE, lockdown_deny_only ? nd : 0,
                             lockdown_deny_only ? deny : NULL, keep_impersonate ? npdel : 0,
                             keep_impersonate ? pdel : NULL, nr, rs, lockdown))
    goto done;
  if (!CreateRestrictedToken(self, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, ns, same, &init_primary) ||
      !DuplicateTokenEx(init_primary, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL, SecurityImpersonation,
                        TokenImpersonation, initial))
    goto done;
  if (initial_primary != NULL)
  {
    *initial_primary = init_primary;
    init_primary = NULL;
  }
  ok = 1;
done:
  if (!ok)
  {
    if (*lockdown != NULL)
      CloseHandle(*lockdown);
    if (*initial != NULL)
      CloseHandle(*initial);
    *lockdown = *initial = NULL;
  }
  if (init_primary != NULL)
    CloseHandle(init_primary);
  if (null_sid != NULL)
    FreeSid(null_sid);
  free(deny);
  free(same);
  free(pdel);
  free(privs);
  free(user);
  free(groups);
  CloseHandle(self);
  return ok;
}

static int make_tokens(HANDLE* lockdown, HANDLE* initial)
{
  return make_tokens_ex(0, 1, 1, DS_TOKEN_USERS, lockdown, initial, NULL);
}


// The Windows 10+ loader maps a new process's DLLs on several worker threads ("parallel loading"). Those
// threads do not impersonate - they run with the process token, which for the worker is the lockdown
// token: they cannot open a single DLL and the process dies with 0xC0000142, although the main thread's
// impersonation works. RTL_USER_PROCESS_PARAMETERS.LoaderThreads = 1 (the same as the documented
// "MaxLoaderThreads" execution option) makes the loader work on the main thread only. Written into the
// suspended worker before it runs. x64 offsets: PEB.ProcessParameters 0x20, LoaderThreads 0x40C
// (present when the structure's Length > 0x40C - Windows 10 and later).
typedef LONG(NTAPI* nt_query_process_t)(HANDLE, int, PVOID, ULONG, PULONG);
typedef struct
{
  PVOID reserved1;
  PVOID peb;
  PVOID reserved2[2];
  ULONG_PTR pid;
  PVOID reserved3;
} basic_info_t;

static int single_loader_thread(HANDLE proc)
{
#if defined(_WIN64)
  nt_query_process_t q =
      (nt_query_process_t) (void*) GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
  basic_info_t bi;
  ULONG rl = 0;
  SIZE_T n = 0;
  PVOID params = NULL;
  ULONG len[2] = {0, 0};  // MaximumLength, Length
  ULONG one = 1;
  if (q == NULL || q(proc, 0 /* ProcessBasicInformation */, &bi, sizeof(bi), &rl) != 0 || bi.peb == NULL ||
      !ReadProcessMemory(proc, (char*) bi.peb + 0x20, &params, sizeof(params), &n) || params == NULL ||
      !ReadProcessMemory(proc, params, len, sizeof(len), &n) || len[1] < 0x410)
    return 0;
  return WriteProcessMemory(proc, (char*) params + 0x40C, &one, sizeof(one), &n) != 0;
#else
  (void) proc;
  return 0;
#endif
}

static int token_elevated(HANDLE tok)
{
  TOKEN_ELEVATION e;
  DWORD len = 0;
  return GetTokenInformation(tok, TokenElevation, &e, sizeof(e), &len) ? (int) e.TokenIsElevated : -1;
}

// one diagnostic start: "<this exe> --version" with this primary token and (optionally) this impersonation
// token on the main thread -> its exit code (0 = it started and ran); 0xFFFFFFFF = could not create it
static DWORD probe_start(HANDLE primary, HANDLE imp, int loader1, int* level)
{
  *level = -1;
  wchar_t exe[MAX_PATH], cmd[MAX_PATH + 32];
  if (GetModuleFileNameW(NULL, exe, MAX_PATH) == 0)
    return 0xFFFFFFFF;
  _snwprintf(cmd, MAX_PATH + 32, L"\"%s\" --version", exe);
  cmd[MAX_PATH + 31] = L'\0';
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof(si));
  si.cb = sizeof(si);
  HANDLE job = limited_job();
  if (!CreateProcessAsUserW(primary, exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL,
                            NULL, &si, &pi))
  {
    if (job != NULL)
      CloseHandle(job);
    return 0xFFFFFFFF;
  }
  if (job != NULL)
    AssignProcessToJobObject(job, pi.hProcess);
  if (loader1 && !single_loader_thread(pi.hProcess))
    *level = -2;
  if (imp != NULL && SetThreadToken(&pi.hThread, imp))
  {
    // what Windows really gave the thread: 1 = identification (downgraded, useless), 2 = impersonation
    HANDLE t = NULL;
    SECURITY_IMPERSONATION_LEVEL lv;
    DWORD len = 0;
    if (OpenThreadToken(pi.hThread, TOKEN_QUERY, TRUE, &t))
    {
      if (GetTokenInformation(t, TokenImpersonationLevel, &lv, sizeof(lv), &len))
        *level = (int) lv;
      CloseHandle(t);
    }
  }
  ResumeThread(pi.hThread);
  DWORD code = 0xFFFFFFFE;
  if (WaitForSingleObject(pi.hProcess, 15000) == WAIT_TIMEOUT)
    TerminateProcess(pi.hProcess, 0xFFFFFFFE);
  GetExitCodeProcess(pi.hProcess, &code);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  if (job != NULL)
    CloseHandle(job);
  return code;
}

// Diagnostics: start "<exe> --version" with this primary + impersonation token under the debugger and print
// what happens before it dies: the DLLs it loads, exceptions, debug strings, the exit code.
static void probe_debug(HANDLE primary, HANDLE imp)
{
  wchar_t exe[MAX_PATH], cmd[MAX_PATH + 32];
  if (GetModuleFileNameW(NULL, exe, MAX_PATH) == 0)
    return;
  _snwprintf(cmd, MAX_PATH + 32, L"\"%s\" --version", exe);
  cmd[MAX_PATH + 31] = L'\0';
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof(si));
  si.cb = sizeof(si);
  if (!CreateProcessAsUserW(primary, exe, cmd, NULL, NULL, FALSE,
                            CREATE_SUSPENDED | CREATE_NO_WINDOW | DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi))
  {
    printf("debug: could not create the process (%lu)\n", GetLastError());
    return;
  }
  if (imp != NULL)
    SetThreadToken(&pi.hThread, imp);
  ResumeThread(pi.hThread);
  int events = 0;
  DEBUG_EVENT ev;
  while (events < 400 && WaitForDebugEvent(&ev, 15000))
  {
    events++;
    DWORD cont = DBG_CONTINUE;
    wchar_t name[MAX_PATH] = L"?";
    switch (ev.dwDebugEventCode)
    {
    case CREATE_PROCESS_DEBUG_EVENT:
      if (ev.u.CreateProcessInfo.hFile)
        CloseHandle(ev.u.CreateProcessInfo.hFile);
      break;
    case LOAD_DLL_DEBUG_EVENT:
      if (ev.u.LoadDll.hFile)
      {
        GetFinalPathNameByHandleW(ev.u.LoadDll.hFile, name, MAX_PATH, 0);
        CloseHandle(ev.u.LoadDll.hFile);
      }
      printf("debug: load %ls\n", name);
      break;
    case EXCEPTION_DEBUG_EVENT:
      printf("debug: exception 0x%08lx at %p (%s)\n", ev.u.Exception.ExceptionRecord.ExceptionCode,
             ev.u.Exception.ExceptionRecord.ExceptionAddress, ev.u.Exception.dwFirstChance ? "first" : "second");
      if (ev.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT)
        cont = DBG_EXCEPTION_NOT_HANDLED;
      break;
    case OUTPUT_DEBUG_STRING_EVENT:
    {
      char buf[512] = "";
      SIZE_T n = 0;
      DWORD len = ev.u.DebugString.nDebugStringLength;
      if (!ev.u.DebugString.fUnicode)
      {
        ReadProcessMemory(pi.hProcess, ev.u.DebugString.lpDebugStringData, buf, len < sizeof(buf) - 1 ? len : sizeof(buf) - 1, &n);
        buf[n] = '\0';
        printf("debug: string %s", buf);
      }
      break;
    }
    case EXIT_PROCESS_DEBUG_EVENT:
      printf("debug: exit 0x%08lx after %d events\n", ev.u.ExitProcess.dwExitCode, events);
      ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
      goto out;
    default:
      break;
    }
    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
  }
  printf("debug: stopped after %d events\n", events);
  TerminateProcess(pi.hProcess, 1);
out:
  DebugActiveProcessStop(pi.dwProcessId);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  fflush(stdout);
}

// --docscan-confine-check: which token combinations can start a process at all. "level" = the impersonation
// level the main thread really got (1 identification = downgraded by Windows, 2 impersonation = works)
static void probe_one(const char* what, HANDLE primary, HANDLE imp, int loader1)
{
  int level = -1;
  DWORD code = primary ? probe_start(primary, imp, loader1, &level) : 0xFFFFFFFFUL;
  printf("probe: %-44s exit 0x%08lx, level %d\n", what, code, level);
}

static void probe_matrix(void)
{
  HANDLE U = NULL, I = NULL, IP = NULL;   // used by the sandbox: Users-level restricted token + initial
  HANDLE N = NULL, In = NULL;             // NULL-SID lockdown (full lockdown, does not start yet)
  HANDLE self = NULL;
  make_tokens_ex(0, 1, 1, DS_TOKEN_USERS, &U, &I, &IP);
  make_tokens_ex(0, 1, 1, DS_TOKEN_NULL, &N, &In, NULL);
  OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &self);
  printf("probe: elevated: broker=%d worker=%d initial=%d\n", self ? token_elevated(self) : -1,
         U ? token_elevated(U) : -1, I ? token_elevated(I) : -1);
  probe_one("initial as primary (control)", IP, NULL, 0);
  probe_one("Users-level + initial [sandbox]", U, I, 1);
  probe_one("Users-level, no impersonation", U, NULL, 1);
  probe_one("NULL-SID lockdown + initial", N, I, 1);
  fflush(stdout);
  if (N != NULL && I != NULL)
  {
    printf("--- NULL-SID lockdown + initial under the debugger:\n");
    probe_debug(N, I);
  }
  HANDLE hs[] = {U, I, IP, N, In, self};
  for (size_t i = 0; i < sizeof(hs) / sizeof(hs[0]); i++)
    if (hs[i] != NULL)
      CloseHandle(hs[i]);
}

static FILE* wfopen_utf8(const char* path, const wchar_t* mode)
{
  wchar_t w[4096];
  if (MultiByteToWideChar(CP_UTF8, 0, path, -1, w, 4096) == 0)
    return NULL;
  return _wfopen(w, mode);
}

static int file_stamp(const wchar_t* path, WIN32_FILE_ATTRIBUTE_DATA* fa)
{
  return GetFileAttributesExW(path, GetFileExInfoStandard, fa) != 0;
}

// carry out the worker's records (all of them complete and in order)
static void apply_records(const docscan_broker_cfg* cfg, const char* buf, size_t len,
                          const WIN32_FILE_ATTRIBUTE_DATA* before)
{
  size_t off = 0;
  while (off + 5 <= len)
  {
    char tag = buf[off];
    uint32_t n = (uint32_t) (unsigned char) buf[off + 1] | ((uint32_t) (unsigned char) buf[off + 2] << 8) |
                 ((uint32_t) (unsigned char) buf[off + 3] << 16) | ((uint32_t) (unsigned char) buf[off + 4] << 24);
    if (off + 5 + n > len)
    {
      fprintf(stderr, "error: docscan worker: truncated result\n");
      return;
    }
    const char* p = buf + off + 5;
    off += 5 + n;

    if (tag == DOCSCAN_REC_EXTRACT && cfg->extract_utf8[0])
    {
      FILE* fh = wfopen_utf8(cfg->extract_utf8, L"wb");
      if (fh != NULL)
      {
        const void* wb;  // --docscan-encrypt-store: written encrypted (yara/docscan_enc.h)
        size_t wn;
        void* tofree;
        if (docscan_enc_store_buf(p, n, &wb, &wn, &tofree) == 0)
          fwrite(wb, 1, wn, fh);
        docscan_enc_free(tofree);
        fclose(fh);
      }
    }
    else if (tag == DOCSCAN_REC_OBJECTS && cfg->objects_utf8[0])
    {
      FILE* fh = wfopen_utf8(cfg->objects_utf8, L"wb");
      if (fh != NULL)
      {
        const void* wb;  // --docscan-encrypt-store: written encrypted (yara/docscan_enc.h)
        size_t wn;
        void* tofree;
        if (docscan_enc_store_buf(p, n, &wb, &wn, &tofree) == 0)
          fwrite(wb, 1, wn, fh);
        docscan_enc_free(tofree);
        fclose(fh);
      }
    }
    else if (tag == DOCSCAN_REC_CRITICAL && cfg->critical_utf8[0])
    {
      size_t ml = strnlen(p, n);
      if (ml >= n)
        continue;
      const char* json = p + ml + 1;
      size_t jl = n - ml - 1;
      // one line, one write, appended; the reader takes the file by renaming it
      FILE* q = wfopen_utf8(cfg->critical_utf8, L"ab");
      int ok = q != NULL && fwrite(json, 1, jl, q) == jl;
      if (q != NULL && fclose(q) != 0)
        ok = 0;
      if (ok)
        fwrite(p, 1, ml, stdout);
      else
        fputs("docscan-critical: could not write the queue file - not queued\n", stderr);
      fflush(stdout);
    }
    else if (tag == DOCSCAN_REC_DISARM && n >= 2)
    {
      int kind = (unsigned char) p[0];
      size_t al = strnlen(p + 1, n - 1);
      if (1 + al >= n)
        continue;
      const char* plan = p + 1;
      const unsigned char* cured = (const unsigned char*) (p + 1 + al + 1);
      size_t cl = n - 1 - al - 1;
      char action[256] = "";
      WIN32_FILE_ATTRIBUTE_DATA now;
      // the worker saw the file as it was when it started: never replace or delete a newer version
      if ((kind == DOCSCAN_DISARM_DELETE || kind == DOCSCAN_DISARM_REPLACE) &&
          (!file_stamp(cfg->target, &now) || now.nFileSizeLow != before->nFileSizeLow ||
           now.nFileSizeHigh != before->nFileSizeHigh ||
           CompareFileTime(&now.ftLastWriteTime, &before->ftLastWriteTime) != 0))
        snprintf(action, sizeof(action), "failed:changed");
      else
        docscan_disarm_apply(cfg->target_utf8, cfg->backup_utf8[0] ? cfg->backup_utf8 : NULL, kind, cured, cl,
                             plan, action, sizeof(action));
      printf("docscan-disarm: %s -> %s\n", cfg->target_utf8, action[0] ? action : "none");
      fflush(stdout);
    }
  }
}

static int make_pipe(HANDLE* r, HANDLE* w)
{
  SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
  if (!CreatePipe(r, w, &sa, 0))
    return 0;
  SetHandleInformation(*r, HANDLE_FLAG_INHERIT, 0);  // only the write end goes to the worker
  return 1;
}

int docscan_broker_run(const docscan_broker_cfg* cfg, int* exit_code)
{
  HANDLE lockdown = NULL, initial = NULL, job = NULL;
  HANDLE out_r = NULL, out_w = NULL, err_r = NULL, err_w = NULL, res_r = NULL, res_w = NULL, nul = NULL;
  PROCESS_INFORMATION pi;
  memset(&pi, 0, sizeof(pi));
  LPPROC_THREAD_ATTRIBUTE_LIST attrs = NULL;
  wchar_t* cmd = NULL;
  int rc = EXIT_FAILURE, started = 0;
  WIN32_FILE_ATTRIBUTE_DATA before;
  memset(&before, 0, sizeof(before));
  if (cfg->target != NULL)
    file_stamp(cfg->target, &before);

  enable_privilege(L"SeIncreaseQuotaPrivilege");
  enable_privilege(L"SeAssignPrimaryTokenPrivilege");
  enable_privilege(L"SeImpersonatePrivilege");
  wchar_t secret[MAX_PATH] = L"";
  if (cfg->confine_check)
  {
    probe_matrix();  // which token combinations can start a process (diagnostics in the CI log)
    // a "private document": readable only by SYSTEM and Administrators (protected DACL)
    DWORD tl = GetTempPathW(MAX_PATH, secret);
    _snwprintf(secret + tl, MAX_PATH - tl - 1, L"docscan-probe-secret-%lu.txt", GetCurrentProcessId());
    PSECURITY_DESCRIPTOR sd = NULL;
    SECURITY_ATTRIBUTES ssa = {sizeof(ssa), NULL, FALSE};
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &sd, NULL))
      ssa.lpSecurityDescriptor = sd;
    HANDLE h = CreateFileW(secret, GENERIC_WRITE, 0, &ssa, CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE)
    {
      DWORD w;
      WriteFile(h, "secret", 6, &w, NULL);
      CloseHandle(h);
      SetEnvironmentVariableW(L"DOCSCAN_PROBE_SECRET", secret);
    }
    if (sd != NULL)
      LocalFree(sd);
  }
  if (!make_tokens(&lockdown, &initial) || (job = limited_job()) == NULL)
    goto fail;
  SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
  nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
  if (nul == INVALID_HANDLE_VALUE)
    nul = NULL;
  if (nul == NULL || !make_pipe(&out_r, &out_w) || !make_pipe(&err_r, &err_w) || !make_pipe(&res_r, &res_w))
    goto fail;

  // command line: "<this exe>" --docscan-worker=<pipe> <the original arguments>
  wchar_t exe[MAX_PATH];
  if (GetModuleFileNameW(NULL, exe, MAX_PATH) == 0)
    goto fail;
  const wchar_t* rest = GetCommandLineW();
  if (*rest == L'"')
  {
    rest++;
    while (*rest && *rest != L'"') rest++;
    if (*rest) rest++;
  }
  else
    while (*rest && *rest != L' ' && *rest != L'\t') rest++;
  size_t cl = wcslen(exe) + wcslen(rest) + 64;
  cmd = (wchar_t*) malloc(cl * sizeof(wchar_t));
  if (cmd == NULL)
    goto fail;
  _snwprintf(cmd, cl, L"\"%s\" --docscan-worker=%llu%s", exe, (unsigned long long) (uintptr_t) res_w, rest);
  cmd[cl - 1] = L'\0';

  // the worker inherits exactly these handles
  HANDLE inherit[4] = {nul, out_w, err_w, res_w};
  SIZE_T asz = 0;
  InitializeProcThreadAttributeList(NULL, 1, 0, &asz);
  attrs = (LPPROC_THREAD_ATTRIBUTE_LIST) malloc(asz);
  if (attrs == NULL || !InitializeProcThreadAttributeList(attrs, 1, 0, &asz) ||
      !UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit, sizeof(inherit), NULL, NULL))
  {
    free(attrs);
    attrs = NULL;
    goto fail;
  }
  STARTUPINFOEXW si;
  memset(&si, 0, sizeof(si));
  si.StartupInfo.cb = sizeof(si);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  si.StartupInfo.hStdInput = nul;
  si.StartupInfo.hStdOutput = out_w;
  si.StartupInfo.hStdError = err_w;
  si.lpAttributeList = attrs;
  if (!CreateProcessAsUserW(lockdown, exe, cmd, NULL, NULL, TRUE,
                            CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, NULL, NULL,
                            &si.StartupInfo, &pi))
    goto fail;
  // still suspended: into the job, one loader thread, the initial token on the main thread, then run
  if (!single_loader_thread(pi.hProcess))
    fprintf(stderr, "docscan-sandbox: could not switch the worker to one loader thread\n");
  if (!AssignProcessToJobObject(job, pi.hProcess) || !SetThreadToken(&pi.hThread, initial) ||
      ResumeThread(pi.hThread) == (DWORD) -1)
  {
    TerminateProcess(pi.hProcess, 1);
    goto fail;
  }
  started = 1;  // from here on the file is never scanned again in-process
  CloseHandle(out_w); out_w = NULL;
  CloseHandle(err_w); err_w = NULL;
  CloseHandle(res_w); res_w = NULL;
  CloseHandle(initial); initial = NULL;
  CloseHandle(lockdown); lockdown = NULL;

  // the broker needs no privileges and no child processes from now on
  docscan_confine();

  pump_t po = {out_r, GetStdHandle(STD_OUTPUT_HANDLE), 0, NULL, 0, 0};
  pump_t pe = {err_r, GetStdHandle(STD_ERROR_HANDLE), 0, NULL, 0, 0};
  pump_t pr = {res_r, NULL, 1, NULL, 0, 0};
  fflush(stdout);
  fflush(stderr);
  HANDLE th[3] = {CreateThread(NULL, 0, pump, &po, 0, NULL), CreateThread(NULL, 0, pump, &pe, 0, NULL),
                  CreateThread(NULL, 0, pump, &pr, 0, NULL)};
  long secs = cfg->timeout > 0 && cfg->timeout < 600 ? cfg->timeout + 30 : 630;
  int timed_out = WaitForSingleObject(pi.hProcess, (DWORD) secs * 1000) == WAIT_TIMEOUT;
  if (timed_out)
    TerminateJobObject(job, 1);
  WaitForSingleObject(pi.hProcess, 30000);
  for (int i = 0; i < 3; i++)
    if (th[i] != NULL)
    {
      WaitForSingleObject(th[i], 30000);
      CloseHandle(th[i]);
    }
  DWORD code = 1;
  GetExitCodeProcess(pi.hProcess, &code);

  if (timed_out)
  {
    fprintf(stderr, "error: docscan worker timed out after %ld s\n", secs);
    rc = EXIT_FAILURE;
  }
  else if (code >= 0xC0000000UL)
  {
    // the crash code is passed on as it is: tests tell a crash (NTSTATUS) from an error (1)
    fprintf(stderr, "error: docscan worker crashed (0x%08lx)\n", code);
    rc = (int) code;
  }
  else if (cfg->confine_check)
  {
    int ok = confine_lines("broker: ") && code == 0;
    printf("RESULT: %s\n", ok ? "CONFINED" : "NOT CONFINED");
    rc = ok ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  else if (pr.lost)
  {
    fprintf(stderr, "error: docscan worker: result lost (out of memory) - nothing applied\n");
    rc = EXIT_FAILURE;
  }
  else
  {
    apply_records(cfg, pr.buf, pr.len, &before);
    rc = (int) code;
  }
  free(pr.buf);
  goto done;

fail:
done:
  if (secret[0])
    DeleteFileW(secret);
  if (attrs != NULL)
  {
    DeleteProcThreadAttributeList(attrs);
    free(attrs);
  }
  free(cmd);
  HANDLE hs[] = {pi.hThread, pi.hProcess, lockdown, initial, out_r, out_w, err_r, err_w, res_r, res_w, nul, job};
  for (size_t i = 0; i < sizeof(hs) / sizeof(hs[0]); i++)
    if (hs[i] != NULL)
      CloseHandle(hs[i]);
  *exit_code = rc;
  return started;
}

#endif  // _WIN32
