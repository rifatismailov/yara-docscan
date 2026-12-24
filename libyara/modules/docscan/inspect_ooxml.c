/* DocScan: інспектор OOXML. Повторює Inspect-Ooxml зі старої реалізації на PowerShell (doc-scan.ps1).

   OOXML (docx/xlsx/pptx) — це ZIP. Ми проходимо його записи і, залежно від шляху:
     *.rels                         -> зовнішні зв'язки (rels.c)
     word/vbaProject.bin            -> є макроси
     word/document.xml, headers...  -> DDEAUTO / DDE
     word/embeddings/oleObject*.bin -> вкладений LNK / PE, OLE Package, Equation (oleobj.c)
     <part>/activeX/activeXN.xml    -> CLSID елемента керування ActiveX
     *.rels зв'язок aFChunk         -> altChunk (вкладений документ RTF/HTML/MHT)
     xl/macrosheets/<sheet>         -> аркуші макросів Excel 4.0 (XLM)

   Крім того, тут живуть:
     - спільні функції DDE (docscan_add_dde, docscan_dde_instruction) — їх викликають також
       інспектори RTF та OLE (inspect_rtf.c, oleobj.c);
     - розбір архівів: звичайний ZIP (не Office / OpenDocument) і образ ISO 9660, а також спільні
       функції docscan_archive_* для inspect_rar7z.c.
   Хто викликає: docscan.c (файл верхнього рівня), inspect_ole.c (OOXML усередині OLE Package),
   а також самі функції архівів (документи всередині архівів).

   Безпека: усі дані недовірені. Кожен запис ZIP розпаковується не більше ніж до DOCSCAN_ZIP_MAX_ENTRY,
   архіви мають загальний бюджет байтів (DOCSCAN_ARCHIVE_BUDGET) і глибину (DOCSCAN_ARCHIVE_LEVELS),
   усі масиви фактів у docscan_result_t мають стелі (DOCSCAN_MAX_*), рядки копіюються з обмеженням
   розміру буфера.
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

// strncasecmp, якого немає в MSVC: порівнює не більше n символів без урахування регістру,
// зупиняється на першій різниці або NUL. Повертає різницю (як strncmp), 0 — збіг.
static int strncasecmp_portable(const char* a, const char* b, size_t n)
{
  for (size_t i = 0; i < n; i++)
  {
    int ca = tolower((unsigned char) a[i]), cb = tolower((unsigned char) b[i]);
    if (
      ca != cb
      || ca == 0
    )
      return ca - cb;
  }
  return 0;
}

// Чи закінчується рядок s на suffix (з урахуванням регістру).
static int ends_with(const char* s, const char* suffix)
{
  size_t ls = strlen(s), lx = strlen(suffix);
  return ls >= lx && strcmp(s + ls - lx, suffix) == 0;
}

// Частини з текстом документа, де шукаємо DDE:
// word/document.xml, word/headerN.xml, word/footerN.xml, xl/worksheets/sheetN.xml, xl/workbook.xml
static int is_body_xml(const char* name)
{
  if (strstr(name, "word/document.xml"))
    return 1;
  if (
    (
      strstr(name, "word/header")
      || strstr(name, "word/footer")
    )
    && ends_with(name, ".xml")
  )
    return 1;
  if (
    strstr(name, "xl/worksheets/sheet")
    && ends_with(name, ".xml")
  )
    return 1;
  if (ends_with(name, "xl/workbook.xml"))
    return 1;
  return 0;
}

// Частини, на які зазвичай вказує altChunk (word/afchunk.mht, word/afchunk1.rtf ...): файл прямо в
// word/ (не в підкаталозі), в імені якого є "afchunk"/"aFChunk" або який має розширення RTF / MHT / HTML.
// Окрема оптимізація тут не потрібна: функція викликається раз на запис ZIP і лише для тих записів,
// які не підійшли під жодну з попередніх гілок у docscan_inspect_ooxml; рядки — короткі імена частин,
// а найдешевша перевірка (префікс "word/") відсіює майже все одразу.
static int is_altchunk_part(const char* name)
{
  static const char* const altchunk_exts[] = {".rtf", ".mht", ".mhtml", ".htm", ".html"};

  if (
    strncmp(name, "word/", 5) != 0
    || strchr(name + 5, '/') != NULL
  )
    return 0;
  if (
    strstr(name, "afchunk") != NULL
    || strstr(name, "aFChunk") != NULL
  )
    return 1;
  for (size_t k = 0; k < sizeof(altchunk_exts) / sizeof(altchunk_exts[0]); k++)
    if (ends_with(name, altchunk_exts[k]))
      return 1;
  return 0;
}

// Вкладений OLE-об'єкт: .../embeddings/oleObjectN.bin.
static int is_embedded_ole(const char* name)
{
  return strstr(name, "embeddings/oleObject") != NULL && ends_with(name, ".bin");
}

// Ім'я, що позначає пакет документа: [Content_Types].xml — Office (OPC), mimetype — OpenDocument.
// ZIP без жодного з них — звичайний архів.
static int is_package_marker(const char* name)
{
  return strcmp(name, "[Content_Types].xml") == 0 || strcmp(name, "mimetype") == 0;
}

// Мала латинська літера для ASCII (A-Z -> a-z), решта байтів без змін. Не tolower(): та залежить від локалі.
static int lower(uint8_t c)
{
  return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

// Вид поля DDE за початком інструкції (див. dde_kind).
enum
{
  DDE_NONE = 0,  // не DDE
  DDE_LINK = 1,  // "DDE ..." — звичайне посилання DDE: дані з іншої програми, оновлюються за згодою користувача
  DDE_AUTO = 2,  // "DDEAUTO ..." — Word виконує його сам під час відкриття документа (найнебезпечніше)
};

// Чи починається інструкція поля s (n байтів) з "DDEAUTO" або "DDE " — без урахування регістру
// ("ddeauto", "DdE " теж: Word їх приймає). Досить 4 байтів: "DDEA" — це вже DDEAUTO,
// "DDE " — DDE з параметрами; "DDEX..." чи просто "DDE" в кінці — ні.
static int dde_kind(const uint8_t* s, size_t n)
{
  if (
    n < 4
    || lower(s[0]) != 'd'
    || lower(s[1]) != 'd'
    || lower(s[2]) != 'e'
  )
    return DDE_NONE;
  if (lower(s[3]) == 'a')
    return DDE_AUTO;
  if (s[3] == ' ')
    return DDE_LINK;
  return DDE_NONE;
}

// Сирий факт для правил: КОЖНА інструкція поля "DDE..." (DDEAUTO або "DDE ") потрапляє в dde[], а вже правила
// вирішують, які команди небезпечні. Де інструкція закінчується, залежить від того, де вона стоїть:
//   <w:fldSimple w:instr=" DDE ... "/>          в атрибуті — до '"'
//   <w:instrText> DDE "a" "b" </w:instrText>     у тексті — до '<' (лапки всередині дозволені)
static void record_dde(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  for (size_t i = 0; i + 4 <= n && r->n_dde < DOCSCAN_MAX_DDE; i++)
  {
    if (dde_kind(xml + i, n - i) == DDE_NONE)
      continue;

    size_t p = i;
    while (
      p > 0
      && xml[p - 1] == ' '
    )
      p--;
    int in_attr = (p > 0 && xml[p - 1] == '"');

    char* out = r->dde[r->n_dde++];
    size_t k = 0;
    while (
      i < n
      && xml[i] != '<'
      && !(
        in_attr
        && xml[i] == '"'
      )
      && k + 1 < 512
    )
      out[k++] = (char) xml[i++];
    out[k] = '\0';

    // доказ (evidence): перша інструкція DDE будь-якого виду (DDEAUTO чи звичайне DDE)
    if (r->dde_command[0] == '\0')
      snprintf(r->dde_command, sizeof(r->dde_command), "%s", out);
  }
}

// Додати інструкцію в dde[] (без пробілів на початку, без повторів); першу також записує в dde_command.
// Понад DOCSCAN_MAX_DDE — мовчки ігнорується. Використовують також інспектори RTF та OLE.
void docscan_add_dde(docscan_result_t* r, const char* s)
{
  while (*s == ' ')
    s++;
  if (
    *s == '\0'
    || r->n_dde >= DOCSCAN_MAX_DDE
  )
    return;
  for (int i = 0; i < r->n_dde; i++)
    if (strcmp(r->dde[i], s) == 0)
      return;
  snprintf(r->dde[r->n_dde++], sizeof(r->dde[0]), "%s", s);
  if (r->dde_command[0] == '\0')
    snprintf(r->dde_command, sizeof(r->dde_command), "%s", s);
}

// Довжина тегу, що починається в x (до його '>', не включно); '>' шукаємо лише в межах 4 КБ: тег короткий,
// і тисячі тегів без '>' не повинні кожен проглядати весь решту частини. Без '>' — повертає ліміт.
static size_t tag_len(const uint8_t* x, size_t n)
{
  size_t lim = n < 4096 ? n : 4096;
  const uint8_t* gt = (const uint8_t*) memchr(x, '>', lim);
  return gt ? (size_t) (gt - x) : lim;
}

// Чи згадує інструкція відомий інтерпретатор команд (cmd, powershell, mshta, rundll32), без урахування регістру.
static int runs_interpreter(const char* ins, size_t n)
{
  static const char* const interpreters[] = {"cmd", "powershell", "mshta", "rundll32"};
  for (size_t i = 0; i < sizeof(interpreters) / sizeof(interpreters[0]); i++)
    if (docscan_contains_ci((const uint8_t*) ins, n, interpreters[i]))
      return 1;
  return 0;
}

// Інструкція поля зі старого документа (RTF \fldinst, коди полів .doc, SUPBOOK у .xls): пробільні символи
// (табуляція, CR, LF) стають пробілами, повтори пробілів стискаються, по краях — обрізаються (не довше
// 511 символів). Інструкція, що починається з DDEAUTO / "DDE ", іде в dde[] і ставить dde_auto, або dde_link,
// якщо вона запускає відомий інтерпретатор команд.
void docscan_dde_instruction(docscan_result_t* r, const char* raw)
{
  char ins[512];
  size_t k = 0;
  for (const char* s = raw; *s && k + 1 < sizeof(ins); s++)
  {
    char c = (*s == '\t' || *s == '\r' || *s == '\n') ? ' ' : *s;
    if (
      c != ' '
      || (
        k > 0
        && ins[k - 1] != ' '
      )
    )  // пробіл — лише один і не на початку
      ins[k++] = c;
  }
  while (
    k > 0
    && ins[k - 1] == ' '
  )
    k--;
  ins[k] = '\0';

  int kind = dde_kind((const uint8_t*) ins, k);
  if (kind == DDE_NONE)
    return;  // інше поле (HYPERLINK, PAGE ...) — не наша справа

  docscan_add_dde(r, ins);
  if (kind == DDE_AUTO)
    r->dde_auto = 1;  // виконується саме під час відкриття
  else if (runs_interpreter(ins, k))
    r->dde_link = 1;  // звичайне DDE, але запускає командний інтерпретатор
}

// Чи починається рядок t (з NUL у кінці) з "dde" у будь-якому регістрі. Свідомо слабше за dde_kind: лише
// 3 символи, тож сюди потрапляє і "DDEAUTO", і "DDE ...", і просто "DDE". За межі t не читає: на NUL
// порівняння зупиняється (&& не обчислює решту).
static int starts_with_dde(const char* t)
{
  return lower((uint8_t) t[0]) == 'd' && lower((uint8_t) t[1]) == 'd' &&
         lower((uint8_t) t[2]) == 'e';
}

// Складні поля Word (complex fields): інструкцію можна розбити на кілька
// <w:instrText> ("DDE" + "AUTO c:\...") — відомий спосіб обійти простий пошук
// рядка. Склеюємо шматки кожного поля (від fldChar begin до separate/end).
// Вкладене поле (ще один begin) починає збирання заново; інструкція — не довше 511 символів.
static void record_complex_fields(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  char instr[512];
  size_t il = 0;  // скільки символів зібрано в instr
  int open = 0;   // 1 — всередині поля (після begin, до separate/end)

  for (size_t i = 0; i < n; i++)
  {
    if (xml[i] != '<')
      continue;

    if (
      n - i > 10
      && memcmp(xml + i, "<w:fldChar", 10) == 0
    )
    {
      size_t tag = tag_len(xml + i, n - i);
      int begin = docscan_contains(xml + i, tag, "\"begin\"");
      if (begin)
      {
        open = 1;
        il = 0;
      }
      else if (
        open
        && (
          docscan_contains(xml + i, tag, "\"separate\"")
          || docscan_contains(xml + i, tag, "\"end\"")
        )
      )
      {
        instr[il] = '\0';
        const char* t = instr;
        while (*t == ' ')
          t++;
        if (starts_with_dde(t))
          docscan_add_dde(r, t);
        open = 0;
      }
    }
    else if (
      open
      && n - i > 12
      && memcmp(xml + i, "<w:instrText", 12) == 0
    )
    {
      // текст після '>' тегу <w:instrText ...> до наступного '<' дописуємо в instr
      size_t c = i + tag_len(xml + i, n - i) + 1;
      while (
        c < n
        && xml[c] != '<'
        && il + 1 < sizeof(instr)
      )
        instr[il++] = (char) xml[c++];
      i = c - 1;  // далі цикл продовжить з '<' (i++), на якому зупинилися
    }
  }
}

// Формула DDE в Excel: service|'topic'!item, напр.  cmd|' /c calc'!A0
// Ознака: перед останнім '!' є '|', а перед '|' — символ імені служби (літера, цифра, '_' або '.').
static int is_dde_formula(const uint8_t* f, size_t len)
{
  size_t bang = len;  // позиція після останнього '!': '|' перед ним має item після себе
  while (
    bang > 0
    && f[bang - 1] != '!'
  )
    bang--;
  for (size_t p = 1; p + 1 < bang; p++)
    if (
      f[p] == '|'
      && (
        isalnum(f[p - 1])
        || f[p - 1] == '_'
        || f[p - 1] == '.'
      )
    )
      return 1;
  return 0;
}

// xl/worksheets/sheetN.xml: кожна <f>..</f> з формулою DDE -> dde[] (як "DDE <формула>").
static void record_excel_formulas(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  for (size_t i = 0; i + 3 < n && r->n_dde < DOCSCAN_MAX_DDE; i++)
  {
    // тег <f> або <f ...> (не <fill>, <font> ...)
    if (
      xml[i] != '<'
      || xml[i + 1] != 'f'
      || (
        xml[i + 2] != '>'
        && xml[i + 2] != ' '
      )
    )
      continue;
    const uint8_t* gt = docscan_memmem(xml + i, n - i, ">", 1);
    if (
      gt == NULL
      || gt[-1] == '/'
    )  // <f .../> — порожня формула
      continue;
    size_t c0 = (size_t) (gt - xml) + 1;  // початок тексту формули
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
    i = (size_t) (end - xml);  // продовжуємо після </f>
  }
}

// xl/externalLinks/externalLinkN.xml: <ddeLink ddeService=".." ddeTopic=".."> -> dde[] як
// "DDE <service> <topic>". Лише перший ddeLink у частині; відсутній атрибут дає порожній рядок.
static void record_excel_ddelink(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  const uint8_t* at = docscan_memmem(xml, n, "<ddeLink", 8);
  if (at == NULL)
    return;
  const uint8_t* gt = docscan_memmem(at, n - (size_t) (at - xml), ">", 1);
  size_t tl = gt ? (size_t) (gt - at) : n - (size_t) (at - xml);  // довжина тегу (без '>' — до кінця)
  char svc[200] = "", topic[300] = "";
  // два атрибути, що читаються однаково: ім'я -> буфер і його розмір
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
    while (
      v < at + tl
      && *v != '"'
      && k + 1 < szs[a]
    )
      outs[a][k++] = (char) *v++;
    outs[a][k] = '\0';
  }
  char buf[512];
  snprintf(buf, sizeof(buf), "DDE %s %s", svc, topic);
  docscan_add_dde(r, buf);
}

// Пошук DDE у розпакованій частині з текстом документа (is_body_xml): сирі інструкції в dde[]
// (record_dde, record_complex_fields) і прапорці dde_auto / dde_link для всієї частини.
static void scan_dde(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  record_dde(xml, n, r);
  record_complex_fields(xml, n, r);

  if (docscan_contains_ci(xml, n, "DDEAUTO"))
  {
    r->dde_auto = 1;

    // Короткий доказ, що починається з DDEAUTO (до '<'), якщо доказу ще немає.
    // Пошук тут з урахуванням регістру: "ddeauto" доказу не дасть (але його зазвичай уже записав record_dde).
    if (r->dde_command[0] == '\0')
    {
      const uint8_t* at = docscan_memmem(xml, n, "DDEAUTO", 7);
      if (at != NULL)
      {
        size_t avail = n - (size_t) (at - xml);
        size_t i = 0;
        while (
          i < avail
          && at[i] != '<'
          && i + 1 < sizeof(r->dde_command)
        )
        {
          r->dde_command[i] = (char) at[i];
          i++;
        }
        r->dde_command[i] = '\0';
      }
    }
  }
  else if (
    docscan_contains_ci(xml, n, "DDE ")  // команда "DDE ", а не "hi(dde)n"
    && runs_interpreter((const char*) xml, n)
  )  // і десь у частині — cmd / powershell / mshta / rundll32
  {
    r->dde_link = 1;
  }
}

// <Relationship ... Type=".../aFChunk" Target="afchunk.rtf"/> -> altchunks[] (target, порожній без Target).
static void record_altchunks(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  size_t i = 0;
  while (
    i < n
    && r->n_altchunks < DOCSCAN_MAX_ALTCHUNK
  )
  {
    const uint8_t* at = docscan_memmem(xml + i, n - i, "<Relationship ", 14);
    if (at == NULL)
      break;
    size_t s0 = (size_t) (at - xml);
    const uint8_t* gt = docscan_memmem(at, n - s0, ">", 1);
    size_t tl = gt ? (size_t) (gt - at) : n - s0;  // довжина тегу (без '>' — до кінця)
    if (docscan_contains(at, tl, "/aFChunk\""))
    {
      char tgt[256] = "";
      const uint8_t* v = docscan_memmem(at, tl, "Target=\"", 8);
      if (v != NULL)
      {
        v += 8;  // strlen("Target=\"")
        size_t k = 0;
        while (
          v < at + tl
          && *v != '"'
          && k + 1 < sizeof(tgt)
        )
          tgt[k++] = (char) *v++;
        tgt[k] = '\0';
      }
      snprintf(r->altchunks[r->n_altchunks++], sizeof(r->altchunks[0]), "%s", tgt);
    }
    i = s0 + tl + 1;  // далі — після '>' цього тегу
  }
}

// word/activeX/activeX1.xml: <ax:ocx ax:classid="{8856F961-...}" ...> -> activex[] (без classid — "ocx").
static void record_activex_xml(const uint8_t* xml, size_t n, docscan_result_t* r)
{
  const uint8_t* v = docscan_memmem(xml, n, "classid=\"", 9);
  char id[64] = "ocx";
  if (v != NULL)
  {
    v += 9;  // strlen("classid=\"")
    size_t k = 0;
    while (
      v < xml + n
      && *v != '"'
      && k + 1 < sizeof(id)
    )
      id[k++] = (char) *v++;
    id[k] = '\0';
  }
  docscan_add_activex(r, id);
}

// Шукає у вкладеному OLE-об'єкті підпис LNK або вкладений PE (MZ..PE).
// Ставить факти цього об'єкта в *e і старі (загальні) прапорці в *r.
static void scan_embedded_ole(
    const uint8_t* d,
    size_t n,
    docscan_embedded_t* e,
    docscan_result_t* r)
{
  // Початок ShellLinkHeader: HeaderSize = 0x4C (4 байти) + LinkCLSID {00021401-0000-0000-C000-000000000046}
  static const uint8_t lnk_sig[20] = {
      0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00,
      0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46};

  const uint8_t* lp = docscan_memmem(d, n, lnk_sig, sizeof(lnk_sig));
  if (lp != NULL)
  {
    r->embedded_lnk = 1;
    e->is_lnk = 1;
    docscan_inspect_lnk(lp, (size_t) (d + n - lp), r);  // розбір: ціль і аргументи ярлика
  }

  // "MZ" ... e_lfanew -> "PE\0\0". Заголовок DOS має 0x40 байтів; у ньому за зміщенням 0x3C — e_lfanew
  // (4 байти LE, зміщення заголовка PE від "MZ"). Правдоподібний e_lfanew — у межах (0, 0x1000).
  for (size_t i = 0; i + 0x40 < n; i++)
  {
    if (
      d[i] == 0x4D
      && d[i + 1] == 0x5A
    )  // "MZ"
    {
      uint32_t off = (uint32_t) d[i + 0x3C] | ((uint32_t) d[i + 0x3D] << 8) |
                     ((uint32_t) d[i + 0x3E] << 16) |
                     ((uint32_t) d[i + 0x3F] << 24);
      size_t p = i + off;
      if (
        off > 0
        && off < 0x1000
        && p + 4 < n
        && d[p] == 'P'
        && d[p + 1] == 'E'
        && d[p + 2] == 0
        && d[p + 3] == 0
      )
      {
        r->embedded_pe = 1;
        e->is_pe = 1;
        break;
      }
    }
  }
}

// Розширення файлів в архіві, які розбираються як документи (за магічними байтами, а не лише за
// іменем: перейменований файл однаково розбирається за тим, чим він є насправді). Регістр не важить;
// ім'я, що складається лише з розширення (".doc"), не підходить. Повертає 1 — документ.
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
    if (
      ln > le
      && strncasecmp_portable(name + ln - le, ext[k], le) == 0
    )
      return 1;
  }
  return 0;
}

// ---- архіви: звичайний ZIP (не Office / OpenDocument) і образ диска ISO 9660 (RAR / 7z: inspect_rar7z.c) ----
// Кожен запис іде у факти (archive_entries, зі шляхом усередині: "inner.zip/a.lnk"); документи
// розбираються тими самими інспекторами, що й окремий файл; кожен інший файл іде на другий прохід
// сканування як частина "archive:<path>" (правила постачальників бачать його справжні байти — exe чи
// майнер, запакований туди); звичайний ZIP усередині теж відкривається, аж до DOCSCAN_ARCHIVE_LEVELS.
// Обмеження: DOCSCAN_MAX_ARCHIVE_DOCS документів, кожен запис <= DOCSCAN_ZIP_MAX_ENTRY, усі разом
// <= DOCSCAN_ARCHIVE_BUDGET байтів — ZIP-бомба не зробить сканування дорогим.

// Записати запис архіву у факти (archive_entries). enc — 1, якщо запис зашифрований (рахується завжди,
// навіть коли список уже повний); понад DOCSCAN_MAX_ARCHIVE — лише archive_truncated.
// 1, якщо ім'я запису (без префікса вкладення) виходить за теку архіву: сегмент "..", абсолютний шлях
// ("/x", "\\x"), диск ("C:x"). Розпаковувач, що довіряє іменам, записав би такий файл поза текою (zip slip).
static int archive_name_escapes(const char* name)
{
  // name -- з префіксом вкладення ("outer.zip/inner"): перевіряються всі сегменти; абсолютне ім'я вкладеного
  // архіву дає порожній сегмент посередині ("outer.zip//etc/x")
  const char* last = name;
  if (name[0] == '/' || name[0] == '\\')
    return 1;
  for (const char* p = name;; p++)
  {
    if (*p == '/' || *p == '\\' || *p == '\0')
    {
      size_t l = (size_t) (p - last);
      if (l == 0 && *p != '\0')
        return 1;
      if (l == 2 && last[0] == '.' && last[1] == '.')
        return 1;
      if (l >= 2 && last[1] == ':' && ((last[0] | 0x20) >= 'a' && (last[0] | 0x20) <= 'z'))
        return 1;
      if (*p == '\0')
        return 0;
      last = p + 1;
    }
  }
}

void docscan_archive_list(docscan_result_t* r, const char* name, uint64_t size, int enc)
{
  r->archive_encrypted += enc;
  r->archive_path_traversal += archive_name_escapes(name);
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

// Документ усередині архіву: розбирається за магічними байтами (перейменований файл однаково
// розбирається за тим, чим він є). Розібраний документ (до DOCSCAN_MAX_ARCHIVE_DOCS) іде в archive_docs.
void docscan_archive_document(docscan_result_t* r, const char* name, const uint8_t* d, size_t n)
{
  int saved = r->archive_depth;
  r->archive_depth = 1;  // OOXML усередині розбирається як Office, а не як архів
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
  if (
    inspected
    && r->n_archive_docs < DOCSCAN_MAX_ARCHIVE_DOCS
  )
    snprintf(r->archive_docs[r->n_archive_docs++], sizeof(r->archive_docs[0]), "%s", name);
}

// 1, якщо серед перших count записів ZIP є маркер пакета документа (див. is_package_marker):
// тоді це Office / OpenDocument, а не звичайний архів.
static int zip_is_office(docscan_zip* z, int count)
{
  for (int i = 0; i < count; i++)
  {
    char name[256];
    if (
      docscan_zip_entry_name(z, i, name, sizeof(name)) == 0
      && is_package_marker(name)
    )
      return 1;
  }
  return 0;
}

static void inspect_archive(docscan_zip* z, int count, docscan_result_t* r, const char* prefix, int level,
                            size_t* budget);

// Файл в архіві, що не є документом: звичайний ZIP, RAR чи 7z усередині відкривається (якщо дозволяє
// глибина: level + 1 < DOCSCAN_ARCHIVE_LEVELS), а все інше (і ZIP-документ Office) -> частина
// "archive:<path>" для другого проходу. budget — спільний залишок байтів архіву верхнього рівня.
void docscan_archive_other(docscan_result_t* r, const char* path, const uint8_t* d, size_t n, int level,
                           size_t* budget)
{
  docscan_type_t t = docscan_detect_magic(d, n);
  // глибше DOCSCAN_ARCHIVE_LEVELS архів не відкривається (лише частина для правил постачальників): це видно
  if (level + 1 >= DOCSCAN_ARCHIVE_LEVELS)
  {
    if (t == DOCSCAN_TYPE_RAR || t == DOCSCAN_TYPE_7Z)
      r->archive_skipped++;
    else if (t == DOCSCAN_TYPE_OOXML)
    {
      docscan_zip* z = docscan_zip_open(d, n);
      if (z != NULL)
      {
        if (!zip_is_office(z, docscan_zip_count(z)))
          r->archive_skipped++;
        docscan_zip_close(z);
      }
    }
  }
  if (
    level + 1 < DOCSCAN_ARCHIVE_LEVELS
    && (
      t == DOCSCAN_TYPE_RAR
      || t == DOCSCAN_TYPE_7Z
    )
  )
  {
    char pre[300];
    snprintf(pre, sizeof(pre), "%s/", path);
    docscan_rar7z_open(r, pre, d, n, level + 1, budget);
    return;
  }
  if (
    level + 1 < DOCSCAN_ARCHIVE_LEVELS
    && t == DOCSCAN_TYPE_OOXML
  )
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

// Звичайний ZIP (вже відкритий z з count записів): усі записи -> факти (шляхи з prefix), далі два
// проходи по вмісту: 0 — документи (docscan_archive_doc_name), 1 — решта файлів. Каталоги, зашифровані
// й порожні записи пропускаються; кожен розпакований запис зменшує *budget.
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
  // спершу документи (вони найважливіші в межах бюджету), потім усі інші файли
  for (int pass = 0; pass < 2; pass++)
  {
    for (int i = 0; i < count; i++)
    {
      char name[256], path[300];
      // пропускаємо: нечитабельне ім'я, зашифрований запис, порожнє ім'я, каталог ("dir/"),
      // і файл не того проходу (документ — лише в проході 0, решта — лише в проході 1)
      if (
        docscan_zip_entry_name(z, i, name, sizeof(name)) != 0
        || docscan_zip_entry_encrypted(z, i)
        || name[0] == '\0'
        || name[strlen(name) - 1] == '/'
        || docscan_archive_doc_name(name) != (pass == 0)
      )
        continue;
      uint64_t sz = docscan_zip_entry_size(z, i);
      if (sz == 0)
        continue;
      // не перевіряється через ліміт -> archive_skipped (рахуються всі такі записи, нічого не розпаковується)
      if (
        (pass == 0 && r->n_archive_docs >= DOCSCAN_MAX_ARCHIVE_DOCS)
        || (pass == 1 && r->parts_bytes >= DOCSCAN_PARTS_BUDGET)
        || *budget == 0
        || sz > DOCSCAN_ZIP_MAX_ENTRY
        || sz > *budget
      )
      {
        r->archive_skipped++;
        continue;
      }
      size_t n = 0;
      uint8_t* d = docscan_zip_extract(z, i, &n);
      if (d == NULL)
      {
        r->archive_skipped++;
        continue;
      }
      *budget -= n < *budget ? n : *budget;  // віднімаємо без переходу через нуль
      snprintf(path, sizeof(path), "%s%s", prefix, name);
      if (pass == 0)
        docscan_archive_document(r, path, d, n);
      else
        docscan_archive_other(r, path, d, n, level, budget);
      docscan_zip_free(d);
    }
  }
}

// ---- образ ISO 9660 (.iso, часто .img): основний дескриптор тому в секторі 16, Joliet (імена в UTF-16),
// якщо він є; каталоги обходяться (з обмеженнями), файли обробляються як записи архіву. Дані в образі
// зберігаються як є (без стиснення), тож файл — це просто шматок образу.

#define ISO_MAX_FILES 4096
#define ISO_MAX_DIRS  1024

// Структури ISO 9660 (ECMA-119): зміщення полів у байтах. Числа в образі записані двічі (LE, потім BE);
// читаємо LE-половину.
enum
{
  // дескриптор тому (сектор 16 і далі; байт 0 — тип, байти 1..5 — "CD001")
  ISO_VD_PRIMARY = 1,        // тип: основний дескриптор
  ISO_VD_SUPPLEMENTARY = 2,  // тип: додатковий (Joliet)
  ISO_VD_END = 255,          // тип: кінець списку дескрипторів
  ISO_VD_ESCAPES = 88,       // escape-послідовності набору символів (Joliet: "%/@", "%/C", "%/E")
  ISO_VD_ROOT_DR = 156,      // запис каталогу кореневого каталогу (34 байти)

  // запис каталогу (directory record); байт 0 — довжина запису
  ISO_DR_LBA = 2,            // 4 байти LE: номер першого сектора (extent)
  ISO_DR_LEN = 10,           // 4 байти LE: довжина даних
  ISO_DR_FLAGS = 25,         // прапорці файлу
  ISO_DR_NAME_LEN = 32,      // довжина імені
  ISO_DR_NAME = 33,          // ім'я
  ISO_DR_MIN = 34,           // найкоротший запис: 33 байти + ім'я щонайменше з 1 байта
  ISO_FLAG_DIRECTORY = 2,    // біт у ISO_DR_FLAGS: це каталог
};

// 32-бітне little-endian число.
static uint32_t iso_le32(const uint8_t* d)
{
  return (uint32_t) d[0] | (uint32_t) d[1] << 8 | (uint32_t) d[2] << 16 | (uint32_t) d[3] << 24;
}

// Ім'я із запису каталогу -> UTF-8 в out (sz байтів) (Joliet: UTF-16BE; символ BMP -> 1..3 байти UTF-8,
// сурогатні пари окремо не обробляються), версія ";1" відрізається, а в не-Joliet — і крапка в кінці.
static void iso_name(const uint8_t* s, size_t n, int joliet, char* out, size_t sz)
{
  size_t k = 0;
  if (joliet)
  {
    // k + 4 < sz: місце для найдовшого (3 байти) символу і NUL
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
  if (
    k > 0
    && out[strlen(out) - 1] == '.'
    && !joliet
  )
    out[strlen(out) - 1] = '\0';  // "NAME." — файл без розширення
}

// Файл або каталог образу: повний шлях усередині, перший сектор і довжина.
typedef struct
{
  char path[300];
  uint32_t lba, len;
} iso_file;

// Розбір образу ISO 9660: знайти кореневий каталог, обійти дерево каталогів (не більше ISO_MAX_DIRS
// каталогів і ISO_MAX_FILES файлів), записати всі файли у факти, далі — два проходи, як у ZIP:
// документи, потім решта (у межах DOCSCAN_ARCHIVE_BUDGET).
void docscan_inspect_iso(const uint8_t* data, size_t size, docscan_result_t* r)
{
  const size_t bs = 2048;  // розмір сектора ISO 9660
  uint32_t root_lba = 0, root_len = 0;
  int joliet = 0;
  // дескриптори тому з сектора 16: 1 — основний, 2 — додатковий (Joliet: escape %/@ %/C %/E), 255 — кінець.
  // Дивимося не далі сектора 64. Joliet переважає: після нього основний дескриптор корінь уже не змінює.
  for (size_t sec = 16; sec < 64 && (sec + 1) * bs <= size; sec++)
  {
    const uint8_t* v = data + sec * bs;
    if (
      memcmp(v + 1, "CD001", 5) != 0
      || v[0] == ISO_VD_END
    )
      break;
    int is_joliet = v[0] == ISO_VD_SUPPLEMENTARY && v[ISO_VD_ESCAPES] == '%' && v[ISO_VD_ESCAPES + 1] == '/' &&
                    (v[ISO_VD_ESCAPES + 2] == '@' || v[ISO_VD_ESCAPES + 2] == 'C' || v[ISO_VD_ESCAPES + 2] == 'E');
    if (
      (
        v[0] == ISO_VD_PRIMARY
        && !joliet
      )
      || is_joliet
    )
    {
      root_lba = iso_le32(v + ISO_VD_ROOT_DR + ISO_DR_LBA);
      root_len = iso_le32(v + ISO_VD_ROOT_DR + ISO_DR_LEN);
      joliet = is_joliet;
    }
  }
  if (root_len == 0)
    return;
  r->is_archive = 1;

  iso_file* files = (iso_file*) calloc(ISO_MAX_FILES, sizeof(iso_file));
  iso_file* dirs = (iso_file*) calloc(ISO_MAX_DIRS, sizeof(iso_file));
  int nf = 0, nd = 0;
  if (
    files == NULL
    || dirs == NULL
  )
  {
    free(files);
    free(dirs);
    return;
  }
  // обхід у ширину: dirs — черга каталогів (корінь — перший, з порожнім шляхом завдяки calloc)
  dirs[nd].lba = root_lba;
  dirs[nd++].len = root_len;
  for (int di = 0; di < nd && nf < ISO_MAX_FILES; di++)
  {
    iso_file dir = dirs[di];
    uint64_t off = (uint64_t) dir.lba * bs;
    if (off >= size)
      continue;
    size_t end = off + dir.len <= size ? (size_t) (off + dir.len) : size;  // кінець каталогу, обрізаний до файлу
    size_t p = (size_t) off;
    while (
      p < end
      && nf < ISO_MAX_FILES
    )
    {
      uint8_t rl = data[p];  // довжина запису каталогу
      if (rl == 0)  // записи не перетинають межу сектора: решта цього сектора — заповнення
      {
        p = (p / bs + 1) * bs;
        continue;
      }
      if (
        rl < ISO_DR_MIN
        || p + rl > end
      )
        break;
      const uint8_t* rec = data + p;
      uint8_t nl = rec[ISO_DR_NAME_LEN];
      // ім'я вміщається в запис і це не "." / ".." (у ISO вони записані як один байт 0 / 1)
      if (
        ISO_DR_NAME + (size_t) nl <= rl
        && !(
          nl == 1
          && (
            rec[ISO_DR_NAME] == 0
            || rec[ISO_DR_NAME] == 1
          )
        )
      )
      {
        char nm[256];
        iso_name(rec + ISO_DR_NAME, nl, joliet, nm, sizeof(nm));
        iso_file f;
        snprintf(f.path, sizeof(f.path), "%s%s%s", dir.path, dir.path[0] ? "/" : "", nm);
        f.lba = iso_le32(rec + ISO_DR_LBA);
        f.len = iso_le32(rec + ISO_DR_LEN);
        if (rec[ISO_DR_FLAGS] & ISO_FLAG_DIRECTORY)
        {
          int seen = 0;  // каталог, що вказує назад на вже відомий, вдруге не обходиться (захист від циклів)
          for (int k = 0; k < nd && !seen; k++)
            seen = dirs[k].lba == f.lba;
          if (
            !seen
            && nd < ISO_MAX_DIRS
            && strlen(dir.path) < 200
          )  // і обмеження глибини через довжину шляху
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

  // ті самі два проходи, що й в inspect_archive: 0 — документи, 1 — решта файлів
  size_t budget = DOCSCAN_ARCHIVE_BUDGET;
  for (int pass = 0; pass < 2; pass++)
  {
    for (int i = 0; i < nf && budget > 0; i++)
    {
      iso_file* f = &files[i];
      uint64_t off = (uint64_t) f->lba * bs;
      if (
        docscan_archive_doc_name(f->path) != (pass == 0)
        || f->len == 0
        || off >= size
        || f->len > DOCSCAN_ZIP_MAX_ENTRY
        || f->len > budget
      )
        continue;
      if (
        pass == 0
        && r->n_archive_docs >= DOCSCAN_MAX_ARCHIVE_DOCS
      )
        continue;
      if (
        pass == 1
        && r->parts_bytes >= DOCSCAN_PARTS_BUDGET
      )
        break;
      size_t n = off + f->len <= size ? f->len : (size_t) (size - off);  // файл, обрізаний до кінця образу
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

// Зворотний виклик для docscan_zip_central_names: імена з нечитабельного ZIP -> archive_entries.
// Біт 2 в archive_truncated тут — тимчасова позначка "трапився маркер пакета документа"; її знімає
// docscan_inspect_ooxml одразу після обходу. Біт 1 — справжній archive_truncated.
static void central_name(const char* name, int encrypted, uint64_t size, void* ud)
{
  docscan_result_t* r = (docscan_result_t*) ud;
  r->archive_encrypted += encrypted;
  if (is_package_marker(name))
    r->archive_truncated |= 2;  // позначає пакет Office / OpenDocument (див. нижче)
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

// Розбір файлу "PK": пакет Office / OpenDocument (по частинах, див. заголовок файлу) або, на верхньому
// рівні (archive_depth == 0), звичайний ZIP-архів (inspect_archive). Нечитабельний ZIP — лише імена.
void docscan_inspect_ooxml(const uint8_t* data, size_t size, docscan_result_t* r)
{
  docscan_zip* z = docscan_zip_open(data, size);

  if (z == NULL)
  {
    // Файл "PK", який miniz відкидає (пошкоджений — інколи навмисно, щоб пройти повз сканери, хоча
    // Windows його все одно показує). Вміст не розбирається; імена читаються прямо з центрального
    // каталогу, тож правила за іменами (ярлик / скрипт усередині) все одно працюють.
    if (r->archive_depth == 0)
    {
      r->zip_unreadable = 1;
      if (docscan_zip_central_names(data, size, central_name, r) > 0)
      {
        int office = (r->archive_truncated & 2) != 0;
        r->archive_truncated &= 1;  // зняти тимчасову позначку (див. central_name)
        if (office)  // пошкоджений файл Office / OpenDocument, а не архів: імена не показуємо
          r->n_archive_entries = 0, r->archive_encrypted = 0;
        else
          r->is_archive = 1;
      }
    }
    return;
  }

  int count = docscan_zip_count(z);

  // Office ([Content_Types].xml) або OpenDocument (mimetype) — документ; будь-що інше на верхньому
  // рівні — звичайний архів
  if (r->archive_depth == 0)
  {
    int office = zip_is_office(z, count);
    if (!office)
    {
      size_t budget = DOCSCAN_ARCHIVE_BUDGET;
      inspect_archive(z, count, r, "", 0, &budget);
      docscan_zip_close(z);
      return;
    }
  }

  // Частини пакета: перша гілка, що підійшла за іменем, вирішує, що з частиною робити.
  for (int i = 0; i < count; i++)
  {
    char name[512];

    if (docscan_zip_entry_name(z, i, name, sizeof(name)) != 0)
      continue;

    // Сирий факт: кожна частина пакета.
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
        docscan_scan_vba_container(c, sz, r);  // розпакувати VBA -> підозрілий?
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
        // текст документа НЕ передається на другий прохід: правила на скрипти спрацьовують на
        // документах, які лише описують атаки (DDE в тексті розібрано вище)
        docscan_zip_free(c);
      }
    }
    else if (
      strstr(name, "xl/externalLinks/externalLink")
      && ends_with(name, ".xml")
    )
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
      // понад DOCSCAN_MAX_EMBEDDED факти пишуться в тимчасову структуру (загальні прапорці в *r — все одно)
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
    else if (
      strstr(name, "xl/macrosheets/")
      && !strstr(name, "/_rels/")
      && (
        ends_with(name, ".xml")
        || ends_with(name, ".bin")
      )
    )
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
    else if (
      strstr(name, "/embeddings/")
      || is_altchunk_part(name)
    )
    {
      // будь-який інший вкладений файл (docx/xlsx/pdf/bin усередині пакета) і документи,
      // імпортовані через altChunk (afchunk.rtf / .mht / .htm)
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
