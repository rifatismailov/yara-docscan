/* DocScan: інспектор LNK (ярлик Windows). Розбирає двійковий формат [MS-SHLLINK], щоб відновити ціль
   і аргументи (замість COM-об'єкта WScript.Shell, який використовувала Inspect-Lnk у doc-scan.ps1), а потім
   позначає LOLBin / URL в аргументах / ознаки обфускації.

   Структура файлу ([MS-SHLLINK] 2): ShellLinkHeader (76 байт) -> [LinkTargetIDList] -> [LinkInfo] ->
   [StringData: NAME, RELATIVE_PATH, WORKING_DIR, COMMAND_LINE_ARGUMENTS, ICON_LOCATION] -> ExtraData.
   Які необов'язкові частини присутні, визначають LinkFlags у заголовку. ExtraData не читається.

   Звідки ціль: локальний шлях із LinkInfo (Unicode, якщо є, інакше ANSI) -> мережевий шлях
   \\host\share + суфікс -> RelativePath -> шлях, складений з елементів IDList.

   Хто викликає: docscan.c (файл .lnk) та inspect_ooxml.c (LNK, вбудований в OLE-об'єкт документа).
   Результат: r->lnk_target, r->lnk_args (до 512 байт, UTF-8), r->lnk_lolbin, r->lnk_url_args, r->lnk_obfuscated.

   Безпека: вхід недовірений; всі читання через rd16/rd32 (0 за межами буфера) або з явною перевіркою меж;
   рядки обрізаються за розміром вихідного буфера й завжди закінчуються NUL. */

#include "inspect.h"
#include "search.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// LinkFlags ([MS-SHLLINK] 2.1.1) — які необов'язкові структури йдуть після заголовка.
#define LNK_HAS_IDLIST    0x01  // HasLinkTargetIDList
#define LNK_HAS_LINKINFO  0x02  // HasLinkInfo
#define LNK_HAS_NAME      0x04  // HasName
#define LNK_HAS_RELPATH   0x08  // HasRelativePath
#define LNK_HAS_WORKDIR   0x10  // HasWorkingDir
#define LNK_HAS_ARGS      0x20  // HasArguments
#define LNK_IS_UNICODE    0x80  // IsUnicode: рядки StringData у UTF-16LE

// Little-endian u16 зі зміщення o; 0 за межами буфера.
static uint16_t rd16(const uint8_t* d, size_t n, size_t o)
{
  return (o + 2 <= n) ? (uint16_t) (d[o] | (d[o + 1] << 8)) : 0;
}

// Little-endian u32 зі зміщення o; 0 за межами буфера.
static uint32_t rd32(const uint8_t* d, size_t n, size_t o)
{
  if (o + 4 > n)
    return 0;
  return (uint32_t) d[o] | ((uint32_t) d[o + 1] << 8) |
         ((uint32_t) d[o + 2] << 16) | ((uint32_t) d[o + 3] << 24);
}

// Переносне порівняння цілих рядків без урахування регістру ASCII (у MSVC немає strcasecmp).
static int ci_streq(const char* a, const char* b)
{
  while (
    *a
    && *b
  )
  {
    char x = *a++, y = *b++;
    if (
      x >= 'A'
      && x <= 'Z'
    )
      x += 32;
    if (
      y >= 'A'
      && y <= 'Z'
    )
      y += 32;
    if (x != y)
      return 0;
  }
  return *a == 0 && *b == 0;
}

// 1, якщо будь-який рядок зі списку list (закінчується NULL) є в a[0..al) без урахування регістру.
// Перевіряє по черзі й зупиняється на першому збігу (як ланцюжок ||).
static int contains_any_ci(const uint8_t* a, size_t al, const char* const* list)
{
  for (int i = 0; list[i] != NULL; i++)
  {
    if (docscan_contains_ci(a, al, list[i]))
      return 1;
  }
  return 0;
}

// Пробільний символ аргументів: пробіл, табуляція, CR, LF.
static int is_ws(char c)
{
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static size_t put_utf8(char* out, size_t j, size_t out_sz, uint32_t cp);

// Скопіювати ANSI-рядок, що закінчується NUL, зі зміщення off в out. Кодова сторінка
// невідома (CP1252, CP1251...), тож байти >= 0x80 стають U+0080..U+00FF: результат
// завжди коректний UTF-8 (споживачі JSON відкидають сирі ANSI-байти).
static void cpy_ansi(
    const uint8_t* d,
    size_t n,
    size_t off,
    char* out,
    size_t out_sz)
{
  size_t j = 0;
  for (size_t i = 0; off + i < n && d[off + i] != 0; i++)
    j = put_utf8(out, j, out_sz, d[off + i]);
  out[j] = '\0';
}

// Дописати кодову точку cp до out[j] як UTF-8 (1-4 байти). Якщо разом з місцем для NUL не вміщається —
// нічого не пише. Повертає нову довжину.
static size_t put_utf8(char* out, size_t j, size_t out_sz, uint32_t cp)
{
  uint8_t b[4];
  size_t k;
  if (cp < 0x80) { b[0] = (uint8_t) cp; k = 1; }
  else if (cp < 0x800) { b[0] = 0xC0 | (cp >> 6); b[1] = 0x80 | (cp & 0x3F); k = 2; }
  else if (cp < 0x10000) { b[0] = 0xE0 | (cp >> 12); b[1] = 0x80 | ((cp >> 6) & 0x3F); b[2] = 0x80 | (cp & 0x3F); k = 3; }
  else { b[0] = 0xF0 | (cp >> 18); b[1] = 0x80 | ((cp >> 12) & 0x3F); b[2] = 0x80 | ((cp >> 6) & 0x3F); b[3] = 0x80 | (cp & 0x3F); k = 4; }
  if (j + k + 1 > out_sz)
    return j;
  for (size_t i = 0; i < k; i++)
    out[j++] = (char) b[i];
  return j;
}

// Декодувати `count` одиниць UTF-16LE зі зміщення off (або до NUL, якщо count == SIZE_MAX)
// в UTF-8, щоб кириличні шляхи / аргументи збереглися. Сурогатні пари обробляються;
// одиничний сурогат стає U+FFFD.
static void cpy_utf16(
    const uint8_t* d,
    size_t n,
    size_t off,
    size_t count,
    char* out,
    size_t out_sz)
{
  size_t j = 0;
  for (size_t i = 0; i < count && off + 2 * i + 1 < n; i++)
  {
    uint32_t u = rd16(d, n, off + 2 * i);
    if (
      count == (size_t) -1
      && u == 0
    )
      break;
    // старший сурогат (D800-DBFF) + молодший (DC00-DFFF) -> кодова точка U+10000..U+10FFFF
    if (
      u >= 0xD800
      && u <= 0xDBFF
      && i + 1 < count
    )
    {
      uint32_t lo = rd16(d, n, off + 2 * (i + 1));
      if (
        lo >= 0xDC00
        && lo <= 0xDFFF
      )
      {
        u = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00);
        i++;
      }
    }
    if (
      u >= 0xD800
      && u <= 0xDFFF
    )
      u = 0xFFFD;  // одиничний сурогат: не кодується як коректний UTF-8
    j = put_utf8(out, j, out_sz, u);
  }
  out[j] = '\0';
}

// Скопіювати запис StringData ([MS-SHLLINK] 2.4: CountCharacters u16 + символи) зі зміщення off в out
// (UTF-16 декодується в UTF-8, ANSI — байти >= 0x80 як U+0080..U+00FF). out == NULL — лише пропустити запис.
// Повертає кількість байтів, які займає запис (за заявленою довжиною, навіть якщо файл коротший).
static size_t cpy_stringdata(
    const uint8_t* d,
    size_t n,
    size_t off,
    int unicode,
    char* out,
    size_t out_sz)
{
  uint16_t count = rd16(d, n, off);
  size_t charsz = unicode ? 2 : 1;
  size_t base = off + 2;

  if (
    out != NULL
    && unicode
  )
  {
    cpy_utf16(d, n, base, count, out, out_sz);
  }
  else if (out != NULL)
  {
    size_t j = 0;
    for (size_t i = 0; i < count && base + i < n; i++)
      j = put_utf8(out, j, out_sz, d[base + i]);
    out[j] = '\0';
  }

  return 2 + (size_t) count * charsz;
}

// Довге ім'я всередині блоку розширення 0xBEEF0004 (ext = початок блоку: u16 розмір, u16 версія,
// u32 сигнатура). Зміщення імені залежить від версії блоку: v9 0x2E, v8 0x2A, v7 0x26, v3 0x14;
// старіші версії — імені немає (out = "").
static void beef0004_name(
    const uint8_t* d,
    size_t ext,
    size_t to,
    char* out,
    size_t out_sz)
{
  out[0] = '\0';
  uint16_t ver = rd16(d, to, ext + 2);
  size_t off = ver >= 9 ? 0x2E : ver >= 8 ? 0x2A : ver >= 7 ? 0x26 : ver >= 3 ? 0x14 : 0;
  if (
    off == 0
    || ext + off + 2 > to
  )
    return;
  cpy_utf16(d, to, ext + off, (size_t) -1, out, out_sz);
}

// Імена елементів оболонки (shell items) мають бути друкованими й непорожніми; інакше ми розібрали щось не те.
static int printable(const char* s)
{
  for (const unsigned char* p = (const unsigned char*) s; *p; p++)
    if (*p < 0x20)
      return 0;
  return s[0] != '\0';
}

// Відновити шлях із LinkTargetIDList: елемент тому ("C:\") + елементи файлів
// (довге ім'я з розширення 0xBEEF0004, інакше коротке ім'я 8.3).
// Використовується, коли LNK не має ані LinkInfo, ані RelativePath.
// Елемент ItemID: u16 розмір (разом із цим полем) + дані; перший байт даних — тип елемента.
// Не більше 64 елементів; новий елемент тому починає шлях заново.
static void idlist_path(
    const uint8_t* d,
    size_t start,
    size_t end,
    char* out,
    size_t out_sz)
{
  static const uint8_t ext_sig[4] = {0x04, 0x00, 0xEF, 0xBE};  // 0xBEEF0004 little-endian
  size_t j = 0;
  out[0] = '\0';

  for (int items = 0; start + 2 <= end && items < 64; items++)
  {
    size_t isz = rd16(d, end, start);
    if (
      isz < 3
      || start + isz > end
    )
      break;
    uint8_t type = d[start + 2];
    char name[256] = "";

    // тип 0x2X — "Мій комп'ютер" / том; ім'я тому "C:\" як ANSI з +3, друга його літера — ':'
    if (
      (type & 0x70) == 0x20
      && isz >= 6
      && d[start + 4] == ':'
      && (
        (d[start + 3] | 0x20) >= 'a'
        && (d[start + 3] | 0x20) <= 'z'
      )
    )  // том: "C:\"
    {
      cpy_ansi(d, start + isz, start + 3, name, sizeof(name));
      j = 0;
      out[0] = '\0';
    }
    // тип 0x3X — файл або каталог: розмір файлу u32 (+4), дата/час (+8), атрибути (+12), коротке ім'я з +14
    else if (
      (type & 0x70) == 0x30
      && isz > 14
    )
    {
      const uint8_t* sig = docscan_memmem(d + start + 14, isz - 14, ext_sig, 4);
      if (
        sig != NULL
        && (size_t) (sig - d) >= start + 4
      )
        beef0004_name(d, (size_t) (sig - d) - 4, start + isz, name, sizeof(name));
      if (!printable(name))
      {
        // біт 0x04 у типі — коротке ім'я записане в UTF-16
        if (type & 0x04)
          cpy_utf16(d, start + isz, start + 14, (size_t) -1, name, sizeof(name));
        else
          cpy_ansi(d, start + isz, start + 14, name, sizeof(name));
      }
      if (!printable(name))
        name[0] = '\0';
    }

    // дописати ім'я до шляху, вставивши '\' між частинами (обрізається за out_sz)
    if (name[0] != '\0')
    {
      if (
        j > 0
        && out[j - 1] != '\\'
        && j + 1 < out_sz
      )
        out[j++] = '\\';
      for (const char* c = name; *c && j + 1 < out_sz; c++)
        out[j++] = *c;
      out[j] = '\0';
    }
    start += isz;
  }
}

void docscan_inspect_lnk(const uint8_t* d, size_t n, docscan_result_t* r)
{
  if (
    n < 76
    || rd32(d, n, 0) != 0x4C
  )  // HeaderSize має бути 0x4C (76 байт)
    return;

  uint32_t flags = rd32(d, n, 0x14);  // LinkFlags
  int hasIDList = flags & LNK_HAS_IDLIST;
  int hasLinkInfo = flags & LNK_HAS_LINKINFO;
  int hasName = flags & LNK_HAS_NAME;
  int hasRelPath = flags & LNK_HAS_RELPATH;
  int hasWorkDir = flags & LNK_HAS_WORKDIR;
  int hasArgs = flags & LNK_HAS_ARGS;
  int isUnicode = (flags & LNK_IS_UNICODE) ? 1 : 0;

  size_t pos = 76;  // одразу після ShellLinkHeader

  // LinkTargetIDList: u16 IDListSize, потім сам список ItemID.
  size_t idStart = 0, idEnd = 0;
  if (hasIDList)
  {
    idStart = pos + 2;
    idEnd = idStart + rd16(d, n, pos);  // IDListSize
    if (idEnd > n)
      idEnd = n;
    pos = idStart + rd16(d, n, pos);
  }

  // LinkInfo ([MS-SHLLINK] 2.3): усі зміщення всередині — відносно початку LinkInfo (pos).
  char target[512] = "";
  if (
    hasLinkInfo
    && pos + 28 <= n
  )
  {
    uint32_t liSize = rd32(d, n, pos);
    uint32_t liHdr = rd32(d, n, pos + 4);     // LinkInfoHeaderSize
    uint32_t lbpOff = rd32(d, n, pos + 16);   // LocalBasePathOffset
    uint32_t cnrlOff = rd32(d, n, pos + 20);  // CommonNetworkRelativeLinkOffset
    uint32_t sufOff = rd32(d, n, pos + 24);   // CommonPathSuffixOffset

    // Локальний шлях Unicode (LocalBasePathOffsetUnicode у +28, є лише при заголовку >= 0x24) зберігає
    // кирилицю; інакше — ANSI.
    if (
      liHdr >= 0x24
      && pos + 32 <= n
      && rd32(d, n, pos + 28) != 0
    )
      cpy_utf16(d, n, pos + rd32(d, n, pos + 28), (size_t) -1, target, sizeof(target));
    if (
      target[0] == '\0'
      && lbpOff != 0
    )
      cpy_ansi(d, n, pos + lbpOff, target, sizeof(target));

    // Ціль у мережевій папці: \\host\share + CommonPathSuffix.
    // CommonNetworkRelativeLink: u32 розмір, u32 прапорці, u32 NetNameOffset (+8, відносно його початку).
    if (
      target[0] == '\0'
      && cnrlOff != 0
      && pos + cnrlOff + 12 <= n
    )
    {
      size_t cnrl = pos + cnrlOff;
      char net[256] = "", suf[256] = "";
      uint32_t netNameOff = rd32(d, n, cnrl + 8);
      if (netNameOff != 0)
        cpy_ansi(d, n, cnrl + netNameOff, net, sizeof(net));
      if (sufOff != 0)
        cpy_ansi(d, n, pos + sufOff, suf, sizeof(suf));
      snprintf(target, sizeof(target), "%s%s%s", net,
               (suf[0] && net[0] && net[strlen(net) - 1] != '\\') ? "\\" : "", suf);
    }
    pos += liSize;
  }

  // аргументи повністю: відомий трюк доповнює їх сотнями пробілів / переносів рядка, щоб команда опинилась
  // за межами того, що показує сканер (або вікно властивостей ярлика) - перевірки нижче читають усе
  static const size_t ARGS_MAX = 16384;
  char* args = (char*) calloc(1, ARGS_MAX);
  if (args == NULL)
    return;
  // StringData йдуть строго в цьому порядку; непотрібні (NAME, WORKING_DIR) лише пропускаються.
  if (hasName)
    pos += cpy_stringdata(d, n, pos, isUnicode, NULL, 0);
  char relpath[512] = "";
  if (hasRelPath)
    pos += cpy_stringdata(d, n, pos, isUnicode, relpath, sizeof(relpath));
  if (hasWorkDir)
    pos += cpy_stringdata(d, n, pos, isUnicode, NULL, 0);
  if (hasArgs)
    pos += cpy_stringdata(d, n, pos, isUnicode, args, ARGS_MAX);

  // Немає шляху з LinkInfo (підроблені LNK часто мають лише RelativePath).
  if (target[0] == '\0')
    snprintf(target, sizeof(target), "%s", relpath);
  if (
    target[0] == '\0'
    && idEnd > idStart
  )
    idlist_path(d, idStart, idEnd, target, sizeof(target));

  snprintf(r->lnk_target, sizeof(r->lnk_target), "%s", target);
  // доказ: послідовності пробільних символів стиснуті до одного пробілу, щоб доповнена команда була видна
  // в 512 байтах; пробіли на початку й у кінці відкидаються
  {
    size_t k = 0;
    for (const char* c = args; *c && k + 1 < sizeof(r->lnk_args); c++)
    {
      int ws = is_ws(*c);
      if (
        !ws
        || (
          k > 0
          && r->lnk_args[k - 1] != ' '
        )
      )
        r->lnk_args[k++] = ws ? ' ' : *c;
    }
    while (
      k > 0
      && r->lnk_args[k - 1] == ' '
    )
      k--;
    r->lnk_args[k] = '\0';
  }

  // LOLBin: кінцеве ім'я (після останнього '\' або '/') шляху цілі.
  const char* leaf = target;
  for (const char* p = target; *p; p++)
    if (
      *p == '\\'
      || *p == '/'
    )
      leaf = p + 1;

  static const char* lolbins[] = {
      "cmd.exe",      "powershell.exe", "pwsh.exe",    "mshta.exe",
      "rundll32.exe", "wscript.exe",    "cscript.exe", "regsvr32.exe",
      "certutil.exe", "bitsadmin.exe",  "msiexec.exe", "forfiles.exe",
      "conhost.exe",  NULL};
  for (int i = 0; lolbins[i] != NULL; i++)
  {
    if (ci_streq(leaf, lolbins[i]))
    {
      r->lnk_lolbin = 1;
      break;
    }
  }

  // URL / UNC-шлях в аргументах ("\\\\" у C-рядку — це два зворотні слеші, початок \\host).
  const uint8_t* a = (const uint8_t*) args;
  size_t al = strlen(args);
  static const char* const url_marks[] = {"http://", "https://", "ftp://", "\\\\", "www.", NULL};
  if (contains_any_ci(a, al, url_marks))
    r->lnk_url_args = 1;

  // Ознаки обфускації / завантажувача (download cradle).
  static const char* obf[] = {
      "-enc",          "-encodedcommand",    "frombase64string",
      "-w hidden",     "-windowstyle hidden", "iex",
      "invoke-expression", "downloadstring",  NULL};
  if (contains_any_ci(a, al, obf))
    r->lnk_obfuscated = 1;
  free(args);
}
