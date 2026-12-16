/* DocScan: факти про об'єкти всередині CFB (OLE compound file, "складений файл" Microsoft).
   Сюди потрапляє або вкладення OOXML (word/embeddings/oleObject1.bin тощо), або цілий старий файл
   Office 97-2003 (.doc / .xls / .ppt). Обходимо всі іменовані потоки (docscan_cfb_foreach_named_stream)
   і за іменем потоку вирішуємо, що з ним робити:
     "\x01Ole10Native"  -> OLE Package: ім'я та вміст файлу, який несе об'єкт (вміст іде на повторне сканування)
     "Equation Native"  -> об'єкт Equation Editor 3.0 (родина CVE-2017-11882 / CVE-2018-0802)
     "\x03OCXNAME"      -> елемент керування ActiveX
     "Workbook"/"Book"  -> BIFF8: записи BOUNDSHEET типу "macro sheet" (макроси Excel 4.0, XLM), їхні формули
                          як текст, імена Auto_Open..., DDE-посилання (SUPBOOK); .xls, зашифрований паролем
                          за замовчуванням "VelvetSweatshop", спершу розшифровується
     "WordDocument"     -> коди полів Word 97-2003 (DDE / DDEAUTO)
   Викликають: inspect_ooxml.c (для кожного embeddings/oleObject*.bin) та розбір старих OLE-документів.
   Лише факти: що вони означають, вирішує docscan-policy.yar. Кожне читання перевіряє межі буфера, бо вхід
   ворожий; всі масиви результату мають фіксовані ліміти (DOCSCAN_MAX_*), надлишок мовчки відкидається. */

#include "inspect.h"
#include "search.h"
#include "cfb.h"
#include "crypt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// Контекст для колбека on_stream: звідки об'єкт (для імен частин "source!stream") і куди писати факти.
typedef struct
{
  const char* source;
  docscan_result_t* r;
} ole_ctx;

// Додає ідентифікатор ActiveX (CLSID / "ocx") у r->activex без повторів; понад DOCSCAN_MAX_ACTIVEX
// мовчки відкидає.
void docscan_add_activex(docscan_result_t* r, const char* id)
{
  for (int i = 0; i < r->n_activex; i++)
    if (strcmp(r->activex[i], id) == 0)
      return;
  if (r->n_activex < DOCSCAN_MAX_ACTIVEX)
    snprintf(r->activex[r->n_activex++], sizeof(r->activex[0]), "%s", id);
}

// Копіює ANSI-рядок, що закінчується NUL, з d[*p..n) в out (не більше out_sz-1 символів, решта
// пропускається; недрукований байт стає '?'). *p після виклику стоїть за NUL.
// Повертає 0, або -1, якщо NUL так і не знайшовся до кінця буфера (out все одно заповнений і закритий '\0').
static int take_cstr(const uint8_t* d, size_t n, size_t* p, char* out, size_t out_sz)
{
  size_t k = 0;
  while (
    *p < n
    && d[*p] != 0
  )
  {
    if (k + 1 < out_sz)
      out[k++] = (d[*p] >= 0x20 && d[*p] < 0x7F) ? (char) d[*p] : '?';
    (*p)++;
  }
  out[k] = '\0';
  if (*p >= n)
    return -1;
  (*p)++;  // пропустити сам NUL
  return 0;
}

// Додає копію d[0..n) як "частину" для другого проходу сканування (правила YARA бачать її окремо).
// Ліміти: не більше DOCSCAN_MAX_PARTS частин, кожна обрізається до DOCSCAN_PART_MAX, а сума всіх -- до
// DOCSCAN_PARTS_BUDGET; будь-яке обрізання чи відмова ставить r->parts_truncated = 1. Пам'ять частини
// належить r (звільняється разом із результатом). Порожні дані ігноруються; збій malloc -- мовчки.
void docscan_add_part(docscan_result_t* r, const char* name, const uint8_t* d, size_t n)
{
  if (
    d == NULL
    || n == 0
  )
    return;
  if (
    r->n_parts >= DOCSCAN_MAX_PARTS
    || r->parts_bytes >= DOCSCAN_PARTS_BUDGET
  )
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

// u32 little-endian за зміщенням o; 0, якщо 4 байти не вміщаються в n.
static uint32_t rd32(const uint8_t* d, size_t n, size_t o)
{
  return o + 4 <= n ? (uint32_t) d[o] | ((uint32_t) d[o + 1] << 8) |
                          ((uint32_t) d[o + 2] << 16) | ((uint32_t) d[o + 3] << 24)
                    : 0;
}

// Розбирає потік Ole10Native (OLE Package) і записує в r->packages ім'я файлу, який несе об'єкт, та
// додає сам файл як частину "source!name" для другого проходу.
// Розкладка (так, як її читає OleNativeStream з oletools; офіційно не задокументована):
//   [u32 size] u16 flags, label\0, src_path\0, u32 unknown, u32 unknown,
//   temp_path\0, u32 data_size, data
// has_size_prefix: 1 -- потік починається з u32 загального розміру (так у CFB), 0 -- без нього
// (наприклад, коли ці байти вже вирізані з RTF \objdata). Без label ім'ям стає базове ім'я src_path.
// data_size 0 або більший за залишок буфера замінюється залишком (зловмисник може збрехати розміром).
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
    // немає label: беремо базове ім'я з початкового шляху (усе після останнього '\' або '/')
    name = path;
    for (const char* c = path; *c; c++)
      if (
        *c == '\\'
        || *c == '/'
      )
        name = c + 1;
  }
  docscan_package_t* pk = NULL;
  if (r->n_packages < DOCSCAN_MAX_PACKAGES)
  {
    pk = &r->packages[r->n_packages++];
    snprintf(pk->name, sizeof(pk->name), "%s", name);
    snprintf(pk->source, sizeof(pk->source), "%s", source ? source : "");
    snprintf(pk->path, sizeof(pk->path), "%s", path);
    pk->size = 0;
  }

  // сам файл, який несе пакет -> на другий прохід сканування
  char tmp[256];
  p += 8;  // два u32 невідомого призначення
  if (
    p < n
    && take_cstr(d, n, &p, tmp, sizeof(tmp)) == 0
  )  // tmp: temp_path, далі не потрібен
  {
    uint32_t ds = rd32(d, n, p);
    p += 4;
    if (p < n)
    {
      size_t avail = n - p;
      if (
        ds == 0
        || ds > avail
      )
        ds = (uint32_t) avail;
      if (pk != NULL)
        pk->size = ds;
      char pn[256];
      snprintf(pn, sizeof(pn), "%s!%s", source ? source : "", name);
      docscan_add_part(r, pn, d + p, ds);
    }
  }
}

// ---- DDE у старих файлах Office ----
// Word 97-2003: коди полів лежать у тексті потоку WordDocument між 0x13 (початок поля) і 0x14
// (роздільник) / 0x15 (кінець); шматок тексту буває 8-бітним або UTF-16LE, тому шукаємо обидва варіанти.
// Excel 97-2003: DDE-посилання (=cmd|'/c ...'!A0) -- це запис SUPBOOK, чий віртуальний шлях має вигляд
// "server" 0x03 "topic" (так його читає msodde з oletools). Кожна інструкція, що починається з DDE,
// потрапляє в r->dde[] (через docscan_dde_instruction).

// Спеціальні символи полів у тексті Word ([MS-DOC] 2.8.25 PlcFld: fldch).
enum
{
  WORD_FIELD_BEGIN = 0x13,  // початок поля, далі інструкція ("DDEAUTO c:\\...")
  WORD_FIELD_SEP = 0x14,    // роздільник: інструкція скінчилась, далі показуваний результат
  WORD_FIELD_END = 0x15     // кінець поля
};

// Шукає в потоці WordDocument інструкції полів і передає кожну в docscan_dde_instruction (вона сама
// відсіює не-DDE). Два проходи: 8-бітний текст (крок 1) і UTF-16LE (крок 2, старший байт має бути 0).
// Інструкція обрізається до 511 символів; поле зараховується, лише якщо за інструкцією справді стоїть
// роздільник або кінець поля -- інакше це випадкові байти, схожі на 0x13.
// Зупиняється, коли r->dde[] заповнений (DOCSCAN_MAX_DDE).
static void scan_word_fields(const uint8_t* d, size_t n, docscan_result_t* r)
{
  for (int wide = 0; wide < 2; wide++)
  {
    size_t step = wide ? 2 : 1;
    for (size_t i = 0; i + step * 4 < n && r->n_dde < DOCSCAN_MAX_DDE; i++)
    {
      if (
        d[i] != WORD_FIELD_BEGIN
        || (
          wide
          && d[i + 1] != 0
        )
      )
        continue;
      char raw[512];
      size_t k = 0;
      size_t j = i + step;
      for (; j + step <= n && k + 1 < sizeof(raw); j += step)
      {
        uint32_t c = wide ? (uint32_t) (d[j] | d[j + 1] << 8) : d[j];
        if (
          c == WORD_FIELD_BEGIN
          || c == WORD_FIELD_SEP
          || c == WORD_FIELD_END
        )
          break;  // вкладене поле або кінець інструкції
        raw[k++] = c >= 0x20 && c < 0x7F ? (char) c : (c == '\t' || c == '\r' ? ' ' : '?');
      }
      raw[k] = '\0';
      // інструкція закінчується міткою поля -- тоді це справжнє поле, а не байти, які на нього схожі
      if (
        j + step <= n
        && (
          d[j] == WORD_FIELD_SEP
          || d[j] == WORD_FIELD_END
        )
        && (
          !wide
          || d[j + 1] == 0
        )
      )
        docscan_dde_instruction(r, raw);
    }
  }
}

// Читає XLUnicodeStringNoCch з d[p] ([MS-XLS] 2.5.296): байт прапорців (біт 0 fHighByte: UTF-16LE),
// далі cch символів -> майже-ASCII рядок у out (не більше sz-1 символів). 0x03 (роздільник server/topic
// у SUPBOOK) стає пробілом, інший недрукований символ -- '?'. end -- межа запису: далі не читаємо.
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

// ---- Книга Excel 97-2003 (BIFF8) ----
// Глобальна частина (до її EOF): BOUNDSHEET (0x0085: u32 позиція BOF аркуша в потоці, u8 стан 0 видимий /
// 1 прихований / 2 дуже прихований, u8 тип 1 = аркуш макросів Excel 4.0, ім'я), NAME (0x0018: визначені
// імена; вбудоване 0x01 = Auto_Open ...), SUPBOOK (DDE-посилання, див. вище). Для кожного аркуша макросів:
// його записи FORMULA (0x0006), розкодовані з токенів розібраного виразу (RPN, зворотний польський запис) у
// текст "R1C1: =EXEC("calc")" -> r->xlm_text (звіт про об'єкти, політика). Лише для показу: на невідомому
// токені формула закінчується "…".

#define XLM_MAX_SHEETS 64                   // скільки аркушів макросів розкодовуємо (рахуються всі)
#define XLM_MAX_NAMES  512                  // скільки записів NAME запам'ятовуємо
#define XLM_TEXT_MAX   (1u * 1024 * 1024)   // межа r->xlm_text, байтів
#define XLM_STACK      64                   // глибина стека розкодування формули
#define XLM_ITEM       1024                 // розмір одного елемента стека (текст підвиразу)

// Типи записів BIFF8 ([MS-XLS] 2.3 Record Enumeration), з якими працює цей файл.
enum
{
  BIFF_FORMULA = 0x0006,       // формула клітинки
  BIFF_EOF = 0x000A,           // кінець підпотоку (глобальна частина / аркуш)
  BIFF_NAME = 0x0018,          // визначене ім'я (Lbl)
  BIFF_FILEPASS = 0x002F,      // книга зашифрована: параметри шифрування
  BIFF_BOUNDSHEET = 0x0085,    // аркуш: позиція, стан, тип, ім'я (BoundSheet8)
  BIFF_INTERFACEHDR = 0x00E1,  // нижче -- записи, які ніколи не шифруються ([MS-XLS] 2.2.10)
  BIFF_RRDHEAD = 0x0138,
  BIFF_USREXCL = 0x0194,
  BIFF_FILELOCK = 0x0195,
  BIFF_RRDINFO = 0x0196,
  BIFF_SUPBOOK = 0x01AE,       // зовнішня книга / DDE-джерело
  BIFF_BOF = 0x0809            // початок підпотоку
};

#define BIFF_DT_MACRO 0x01  // BoundSheet8.dt: аркуш макросів Excel 4.0 (XLM)

// Аркуш макросів із BOUNDSHEET: позиція його BOF у потоці, стан видимості (0..2) та ім'я.
typedef struct
{
  uint32_t pos;
  uint8_t state;
  char name[96];
} xlm_sheet;

// Що потрібно декодеру формул поза самим виразом: таблиця визначених імен.
typedef struct
{
  char (*names)[64];  // визначені імена; у токенах (ptgName) нумерація з 1
  int n_names;
} xlm_ctx;

// u16 little-endian за зміщенням o. Межі НЕ перевіряє -- це робить той, хто викликає.
static uint16_t rd16(const uint8_t* d, size_t o)
{
  return (uint16_t) (d[o] | d[o + 1] << 8);
}

// Дописує рядок s у r->xlm_text (буфер, що росте через realloc). Якщо загальна довжина перевищила б
// XLM_TEXT_MAX або realloc не вдався -- рядок мовчки пропускається цілком (не обрізається).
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

// Функції (ідентифікатори з Ftab, [MS-XLS] 2.5.198.17), які найчастіше трапляються в макросах XLM: ім'я
// та фіксована кількість аргументів (-1: змінна). Будь-яка інша показується як FUNC_<id>.
typedef struct
{
  int id;
  const char* name;
  int argc;
} xlm_fn;

// Пошук функції в таблиці за id; NULL -- немає в таблиці. Лінійний пошук: таблиця мала.
static const xlm_fn* xlm_func(int id)
{
  static const xlm_fn f[] = {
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
      {219, "ADDRESS", -1}, {247, "REGISTER.ID", -1}, {255, "", -1}};  // 255: виклик функції користувача (ім'я -- аргумент)
  for (size_t i = 0; i < sizeof(f) / sizeof(f[0]); i++)
    if (f[i].id == id)
      return &f[i];
  return NULL;
}

// Форматує посилання на клітинку в нотації R1C1. rw -- рядок, col -- стовпець (u16 з прапорцями в бітах
// 14/15). rel_base != 0 (токени RefN / AreaN, спільні формули): rw і молодший байт col -- знакові
// зміщення від клітинки формули -> "R[-1]C[2]"; інакше абсолютне "R5C3" (з 1).
static void xlm_cell(char* out, size_t sz, uint16_t rw, uint16_t col, int rel_base)
{
  int c = col & 0x3FFF;  // біти 14 / 15: відносний стовпець / рядок -- однаково показуємо як абсолютні R1C1
  if (rel_base)  // RefN / AreaN: зміщення від клітинки формули
    snprintf(out, sz, "R[%d]C[%d]", (int) (int16_t) rw, (int) (int8_t) (c & 0xFF));
  else
    snprintf(out, sz, "R%uC%d", (unsigned) rw + 1, c + 1);
}

// Розкодовує розібраний вираз rgce[cce] ([MS-XLS] 2.5.198 Ptg) в інфіксний текст у out (osz байтів).
// Токени йдуть у зворотному польському записі, тому тримаємо стек текстових підвиразів:
// операнд -> PUSH, оператор / функція знімає свої аргументи і кладе результат.
// st -- робочий стек (XLM_STACK елементів по XLM_ITEM, виділяє викликач і перевикористовує між формулами).
// Біт 0x20/0x40 у номері токена операнда -- лише клас (ref / value / array): base зводить усі три до 0x2X.
// На невідомому токені або нестачі даних (bad) розбір зупиняється, а до тексту додається " …".
// Байт-зсуви "i += N" для токенів, які ми лише пропускаємо, -- розміри їхніх тіл зі специфікації.
static void xlm_decode(const xlm_ctx* x, char (*st)[XLM_ITEM], const uint8_t* e, size_t n, char* out, size_t osz)
{
  int sp = 0, bad = 0;
  // покласти відформатований текст на стек; переповнення стека = формула незвична, далі не розбираємо
#define PUSH(...) do { if (sp < XLM_STACK) snprintf(st[sp++], XLM_ITEM, __VA_ARGS__); else bad = 1; } while (0)
  size_t i = 0;
  while (
    i < n
    && !bad
  )
  {
    uint8_t t = e[i++];
    uint8_t base = t >= 0x20 ? (uint8_t) ((t & 0x1F) | 0x20) : t;  // 0x44 (ptgRefV) -> 0x24 (ptgRef) тощо
    char a[24], b[24];
    if (
      t >= 0x03
      && t <= 0x11
    )  // бінарні оператори ptgAdd..ptgRange: беремо два верхні елементи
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
    case 0x01: case 0x02: i += 4; PUSH("<shared>"); continue;  // ptgExp / ptgTbl: посилання на спільну формулу
    case 0x12: case 0x13: case 0x14:  // унарні +, -, % (ptgUplus, ptgUminus, ptgPercent)
      if (sp < 1) { bad = 1; break; }
      {
        char tmp[XLM_ITEM];
        snprintf(tmp, sizeof(tmp), t == 0x14 ? "%s%%" : (t == 0x12 ? "+%s" : "-%s"), st[sp - 1]);
        snprintf(st[sp - 1], XLM_ITEM, "%s", tmp);
      }
      continue;
    case 0x15:  // ptgParen: дужки навколо верхнього елемента
      if (sp < 1) { bad = 1; break; }
      {
        char tmp[XLM_ITEM];
        snprintf(tmp, sizeof(tmp), "(%s)", st[sp - 1]);
        snprintf(st[sp - 1], XLM_ITEM, "%s", tmp);
      }
      continue;
    case 0x16: PUSH("%s", ""); continue;  // ptgMissArg: пропущений аргумент
    case 0x17:  // ptgStr: cch u8, прапорці u8 (біт 0: UTF-16), символи
    {
      if (i + 2 > n) { bad = 1; break; }
      size_t cch = e[i];
      int wide = e[i + 1] & 1;
      i += 2;
      char sbuf[XLM_ITEM - 4];  // -4: місце для лапок і NUL у PUSH("\"%s\"")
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
    case 0x19:  // ptgAttr: SUM з одним аргументом, таблиця переходів CHOOSE, пробіли...
    {
      if (i + 3 > n) { bad = 1; break; }
      uint8_t g = e[i];        // прапорці виду атрибута
      uint16_t w = rd16(e, i + 1);
      i += 3;
      if (g & 0x04)            // tAttrChoose: далі (w + 1) зміщень u16 -- пропускаємо
        i += ((size_t) w + 1) * 2;
      if (
        (g & 0x10)
        && sp >= 1
      )  // tAttrSum: SUM(верхній елемент)
      {
        char tmp[XLM_ITEM];
        snprintf(tmp, sizeof(tmp), "SUM(%s)", st[sp - 1]);
        snprintf(st[sp - 1], XLM_ITEM, "%s", tmp);
      }
      continue;
    }
    case 0x1C: if (i + 1 > n) { bad = 1; break; } PUSH("#ERR%u", e[i]); i += 1; continue;  // ptgErr: код помилки u8
    case 0x1D: if (i + 1 > n) { bad = 1; break; } PUSH("%s", e[i] ? "TRUE" : "FALSE"); i += 1; continue;  // ptgBool
    case 0x1E: if (i + 2 > n) { bad = 1; break; } PUSH("%u", rd16(e, i)); i += 2; continue;  // ptgInt: u16
    case 0x1F:  // ptgNum: IEEE double, 8 байтів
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
    // сюди доходимо лише з "break" вище (помилка) або для токенів-операндів 0x20 і вище
    if (
      bad
      || t < 0x20
    )
    {
      bad = 1;
      break;
    }
    switch (base)
    {
    case 0x20: i += 7; PUSH("{array}"); break;  // ptgArray: 7 байтів, самі значення -- у кінці формули
    case 0x21:  // ptgFunc: функція з фіксованою кількістю аргументів
    case 0x22:  // ptgFuncVar: функція / команда зі змінною кількістю аргументів
    {
      int argc;
      uint16_t id;
      if (base == 0x21)
      {
        if (i + 2 > n) { bad = 1; break; }
        id = rd16(e, i);
        i += 2;
        const xlm_fn* fn = xlm_func(id);
        argc = fn != NULL ? fn->argc : -1;
        if (argc < 0)
          argc = sp > 0 ? 1 : 0;  // немає в таблиці: показуємо з одним аргументом
      }
      else
      {
        if (i + 3 > n) { bad = 1; break; }
        argc = e[i] & 0x7F;  // cparams: 7 біт
        id = rd16(e, i + 1);
        i += 3;
      }
      int cmd = (id & 0x8000) != 0;  // біт 15: команда макросу (Cetab), а не функція (Ftab)
      id &= 0x7FFF;
      if (argc > sp)
        argc = sp;
      char call[XLM_ITEM];
      const xlm_fn* known = cmd ? NULL : xlm_func(id);
      const char* nm = known != NULL ? known->name : NULL;
      char fn[24];
      if (nm == NULL)
        snprintf(fn, sizeof(fn), cmd ? "CMD_%u" : "FUNC_%u", id);
      // "NAME(" + аргументи через кому + ")"; l може перевищити sizeof(call) (snprintf повертає бажану
      // довжину) -- тоді далі нічого не дописуємо
      size_t l = (size_t) snprintf(call, sizeof(call), "%s(", nm ? nm : fn);
      for (int k = sp - argc; k < sp && l < sizeof(call); k++)
        l += (size_t) snprintf(call + l, sizeof(call) - l, "%s%s", k > sp - argc ? "," : "", st[k]);
      if (l < sizeof(call))
        snprintf(call + l, sizeof(call) - l, ")");
      sp -= argc;
      PUSH("%s", call);
      break;
    }
    case 0x23:  // ptgName: визначене ім'я, u32 індекс (з 1)
    {
      if (i + 4 > n) { bad = 1; break; }
      uint32_t ix = (uint32_t) rd16(e, i) | (uint32_t) rd16(e, i + 2) << 16;
      i += 4;
      if (
        ix >= 1
        && (int) ix <= x->n_names
        && x->names[ix - 1][0]
      )
        PUSH("%s", x->names[ix - 1]);
      else
        PUSH("NAME_%u", ix);
      break;
    }
    case 0x24: case 0x2C:  // ptgRef / ptgRefN: посилання на клітинку (абсолютне / відносно формули)
      if (i + 4 > n) { bad = 1; break; }
      xlm_cell(a, sizeof(a), rd16(e, i), rd16(e, i + 2), base == 0x2C);
      i += 4;
      PUSH("%s", a);
      break;
    case 0x25: case 0x2D:  // ptgArea / ptgAreaN: діапазон rwFirst, rwLast, colFirst, colLast
      if (i + 8 > n) { bad = 1; break; }
      xlm_cell(a, sizeof(a), rd16(e, i), rd16(e, i + 4), base == 0x2D);
      xlm_cell(b, sizeof(b), rd16(e, i + 2), rd16(e, i + 6), base == 0x2D);
      i += 8;
      PUSH("%s:%s", a, b);
      break;
    case 0x26: case 0x27: case 0x28: i += 6; break;  // ptgMemArea / MemErr / MemNoMem: далі йде сам вираз
    case 0x29: i += 2; break;                         // ptgMemFunc: u16 cce
    case 0x2A: i += 4; PUSH("#REF!"); break;          // ptgRefErr
    case 0x2B: i += 8; PUSH("#REF!"); break;          // ptgAreaErr
    case 0x39:  // ptgNameX: зовнішнє ім'я (ixti u16, nameindex u32)
      if (i + 6 > n) { bad = 1; break; }
      PUSH("EXTNAME_%u", rd16(e, i + 2));
      i += 6;
      break;
    case 0x3A:  // ptgRef3d: ixti u16, rw, col
      if (i + 6 > n) { bad = 1; break; }
      xlm_cell(a, sizeof(a), rd16(e, i + 2), rd16(e, i + 4), 0);
      PUSH("[%u]!%s", rd16(e, i), a);
      i += 6;
      break;
    case 0x3B:  // ptgArea3d: ixti u16, rwFirst, rwLast, colFirst, colLast
      if (i + 10 > n) { bad = 1; break; }
      xlm_cell(a, sizeof(a), rd16(e, i + 2), rd16(e, i + 6), 0);
      xlm_cell(b, sizeof(b), rd16(e, i + 4), rd16(e, i + 8), 0);
      PUSH("[%u]!%s:%s", rd16(e, i), a, b);
      i += 10;
      break;
    case 0x3C: i += 6; PUSH("#REF!"); break;   // ptgRefErr3d
    case 0x3D: i += 10; PUSH("#REF!"); break;  // ptgAreaErr3d
    default: bad = 1;
    }
  }
#undef PUSH
  size_t l = 0;
  out[0] = '\0';
  for (int k = 0; k < sp && l < osz; k++)  // зазвичай один елемент; більше -- незвичний вираз, показуємо як є
    l += (size_t) snprintf(out + l, osz - l, "%s%s", k ? " " : "", st[k]);
  if (
    bad
    && l < osz
  )
    snprintf(out + l, osz - l, "%s…", l ? " " : "");
}

// Чи це ім'я автозапуску: починається з "auto_" без урахування регістру (Auto_Open, auTo_oPen, Auto_Close
// ...). name закінчується NUL, тож коротке ім'я зупиняє порівняння на NUL ('\0' | 32 не дорівнює жодній літері).
static int is_auto_name(const char* name)
{
  return (name[0] | 32) == 'a' && (name[1] | 32) == 'u' && (name[2] | 32) == 't' && (name[3] | 32) == 'o' &&
         name[4] == '_';
}

// Розбирає потік Workbook (BIFF8): спершу глобальну частину (BOUNDSHEET, NAME, SUPBOOK до першого EOF),
// потім для кожного аркуша макросів -- його формули. Результат: r->xlm_macrosheets (лічильник аркушів
// макросів, навіть понад XLM_MAX_SHEETS), r->xlm_text (імена автозапуску + формули), DDE з SUPBOOK у r->dde.
// Ліміти проти зациклення / бомб: 100000 записів у глобальній частині, 200000 на аркуш, XLM_TEXT_MAX тексту.
// Збій calloc / malloc -- відповідну частину просто пропускаємо.
static void scan_biff(const uint8_t* d, size_t n, docscan_result_t* r)
{
  xlm_sheet sheets[XLM_MAX_SHEETS];
  int ns = 0;
  xlm_ctx x = {NULL, 0};
  x.names = (char (*)[64]) calloc(XLM_MAX_NAMES, 64);
  size_t p = 0;
  int records = 0;
  // заголовок кожного запису: type u16, len u16, далі тіло з len байтів
  while (
    p + 4 <= n
    && records++ < 100000
  )
  {
    uint16_t type = rd16(d, p);
    uint16_t len = rd16(d, p + 2);
    size_t body = p + 4;
    if (body + len > n)
      break;
    if (
      type == BIFF_EOF
      && records > 1
    )
      break;  // кінець глобальної частини
    // BOUNDSHEET: lbPlyPos u32, hsState u8, dt u8, ім'я (ShortXLUnicodeString: cch u8, прапорці u8, символи)
    if (
      type == BIFF_BOUNDSHEET
      && len >= 6
      && d[body + 5] == BIFF_DT_MACRO
    )
    {
      r->xlm_macrosheets++;
      if (ns < XLM_MAX_SHEETS)
      {
        sheets[ns].pos = (uint32_t) rd16(d, body) | (uint32_t) rd16(d, body + 2) << 16;
        sheets[ns].state = d[body + 4] & 3;  // hsState: 2 молодші біти
        sheets[ns].name[0] = '\0';
        if (len >= 8)
          biff_str(d, body + len, body + 7, d[body + 6], sheets[ns].name, sizeof(sheets[0].name));
        ns++;
      }
    }
    // NAME: grbit u16, chKey u8, cch u8, cce u16, ще 8 байтів, далі ім'я (байт прапорців + символи) з body+14
    if (
      type == BIFF_NAME
      && len >= 15
      && x.names != NULL
      && x.n_names < XLM_MAX_NAMES
    )
    {
      uint16_t grbit = rd16(d, body);
      uint8_t cch = d[body + 3];
      char* nm = x.names[x.n_names++];
      if (grbit & 0x20)  // fBuiltin: вбудоване ім'я -- один символ-код
      {
        static const char* builtin[] = {"Consolidate_Area", "Auto_Open", "Auto_Close", "Extract", "Database",
                                        "Criteria", "Print_Area", "Print_Titles", "Recorder", "Data_Form",
                                        "Auto_Activate", "Auto_Deactivate", "Sheet_Title", "_FilterDatabase"};
        uint8_t code = d[body + 15];  // одразу після байта прапорців
        snprintf(nm, 64, "%s", code < sizeof(builtin) / sizeof(builtin[0]) ? builtin[code] : "?");
      }
      else
        biff_str(d, body + len, body + 14, cch, nm, 64);
    }
    // SUPBOOK: ctab u16, cch u16, віртуальний шлях; DDE-джерело має вигляд "server" 0x03 "topic"
    if (
      type == BIFF_SUPBOOK
      && len >= 5
    )
    {
      uint16_t cch = rd16(d, body + 2);
      // 0x0401 -- ця сама книга, 0x3A01 -- надбудова (add-in): це не зовнішні посилання
      if (
        cch != 0x0401
        && cch != 0x3A01
        && cch > 0
        && memchr(d + body + 4, 0x03, len - 4) != NULL
      )  // 8-біт чи UTF-16: байт 0x03 буде в обох
      {
        char vp[512], ins[520];
        biff_str(d, body + len, body + 4, cch, vp, sizeof(vp));
        snprintf(ins, sizeof(ins), "DDE %s", vp);
        docscan_dde_instruction(r, ins);
      }
    }
    p = body + len;
  }

  // спочатку імена автозапуску, потім формули кожного аркуша макросів
  for (int k = 0; k < x.n_names; k++)
    if (is_auto_name(x.names[k]))
    {
      char line[128];
      snprintf(line, sizeof(line), "name: %s\n", x.names[k]);
      xlm_append(r, line);
    }
  char* f = (char*) malloc(8192);  // текст однієї формули (osz для xlm_decode)
  char (*st)[XLM_ITEM] = (char (*)[XLM_ITEM]) malloc((size_t) XLM_STACK * XLM_ITEM);
  for (int s = 0; s < ns && f != NULL && st != NULL; s++)
  {
    static const char* states[] = {"", " (hidden)", " (very hidden)", ""};  // індекс -- hsState (0..3)
    char head[200];
    snprintf(head, sizeof(head), "sheet: %s%s\n", sheets[s].name[0] ? sheets[s].name : "?", states[sheets[s].state]);
    xlm_append(r, head);
    size_t q = sheets[s].pos;  // позиція BOF аркуша з BOUNDSHEET (недовірена: межі перевіряє цикл)
    int recs = 0;
    while (
      q + 4 <= n
      && recs++ < 200000
      && r->xlm_len < XLM_TEXT_MAX
    )
    {
      uint16_t type = rd16(d, q);
      uint16_t len = rd16(d, q + 2);
      size_t body = q + 4;
      if (
        body + len > n
        || (
          type == BIFF_EOF
          && recs > 1
        )
      )
        break;
      // FORMULA: rw u16, col u16, ixfe u16, значення 8, grbit u16, chn u32, cce u16, rgce (з body+22)
      if (
        type == BIFF_FORMULA
        && len >= 22
      )
      {
        uint16_t cce = rd16(d, body + 20);
        if (22 + (size_t) cce <= len)
        {
          char cell[24], line[8300];  // 8300 > 24 + 8192 + ": =\n"
          xlm_cell(cell, sizeof(cell), rd16(d, body), rd16(d, body + 2), 0);
          xlm_decode(&x, st, d + body + 22, cce, f, 8192);
          snprintf(line, sizeof(line), "%s: =%s\n", cell, f);
          xlm_append(r, line);
        }
      }
      q = body + len;
    }
  }
  free(st);
  free(f);
  free(x.names);
}

// ---- .xls, зашифрований паролем Excel за замовчуванням "VelvetSweatshop" ----
// Excel відкриває такий файл, НЕ питаючи пароля, тож для користувача це звичайна книга -- і відомий спосіб
// сховати від сканерів DDE / макроси Excel 4.0. FILEPASS (0x002F) wEncryptionType 1 = RC4: версія 1.1 (MD5,
// MS-OFFCRYPTO 2.3.6) або 2-4.2 CryptoAPI (SHA-1, 2.3.5). Після FILEPASS тіло кожного запису зашифроване
// ключовим потоком, що відповідає його зміщенню в потоці (новий ключ кожні 1024 байти), крім BOF / FILEPASS /
// UsrExcl / FileLock / InterfaceHdr / RRDInfo / RRDHead і поля позиції в BOUNDSHEET. Якщо пароль підійшов,
// розшифрована копія Workbook читається як незашифрована, і r->decrypted = 1.

#if DOCSCAN_CRYPTO
// Стан RC4 для розшифрування потоку Workbook: ключ блоку виводиться з base і номера блоку (по 1024 байти).
typedef struct
{
  int capi;              // 1 CryptoAPI (SHA-1), 0 RC4 1.1 (MD5)
  uint8_t base[20];      // H0 (CryptoAPI) / H1[0:5] (MD5)
  size_t klen;           // довжина ключа CryptoAPI (байтів)
  uint8_t s[256];        // стан RC4 поточного блоку
  uint32_t si, sj;       // індекси i / j генератора RC4
  int64_t block;         // поточний блок (-1 -- ще жодного)
  uint64_t pos;          // зміщення в потоці, якому відповідає стан
} xls_rc4;

// Ключ RC4 для блоку block у key (до 16 байтів), його довжина в *kl.
// CryptoAPI ([MS-OFFCRYPTO] 2.3.5.2): SHA-1(H0 + block u32 LE), перші klen байтів; 40-бітний ключ
// доповнюється нулями до 16 байтів. RC4 1.1 (2.3.6.2): MD5(H1[0:5] + block u32 LE), усі 16 байтів.
static void xls_key(const xls_rc4* x, uint32_t block, uint8_t* key, size_t* kl)
{
  uint8_t b4[4] = {(uint8_t) block, (uint8_t) (block >> 8), (uint8_t) (block >> 16), (uint8_t) (block >> 24)};
  uint8_t h[20];
  if (x->capi)
  {
    ds_digest(EVP_sha1(), h, x->base, 20, b4, 4, NULL, 0, NULL, 0);
    memset(key, 0, 16);
    memcpy(key, h, x->klen);
    *kl = x->klen == 5 ? 16 : x->klen;  // 40 біт: 5 байтів ключа + 11 нульових байтів
  }
  else
  {
    ds_digest(EVP_md5(), h, x->base, 5, b4, 4, NULL, 0, NULL, 0);
    memcpy(key, h, 16);
    *kl = 16;
  }
}

// Ініціалізує RC4 (KSA) ключем блоку block; стан після цього відповідає зміщенню block * 1024 у потоці.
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

// Наступний байт ключового потоку RC4 (PRGA); зсуває x->pos на 1.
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

// XOR d[0..n) з ключовим потоком для зміщень потоку pos..pos+n. Перехід в інший блок (або назад) --
// новий ключ; пропущені байти (незашифровані записи / заголовки між ними) генератор прокручує вхолосту.
static void xls_xor(xls_rc4* x, uint64_t pos, uint8_t* d, size_t n)
{
  for (size_t k = 0; k < n; k++, pos++)
  {
    uint32_t block = (uint32_t) (pos / 1024);
    if (
      (int64_t) block != x->block
      || x->pos > pos
    )
      xls_rekey(x, block);
    while (x->pos < pos)
      xls_next(x);
    d[k] ^= xls_next(x);
  }
}

// Готує ключ з тіла FILEPASS (fp, n байтів) для пароля "VelvetSweatshop" і перевіряє верифікатор.
// Повертає 1, якщо пароль підійшов (x готовий до xls_xor), 0 -- інший пароль / невідома схема / мало даних.
// Пароль хешується як UTF-16LE без NUL (15 символів = 30 байтів).
static int xls_password(const uint8_t* fp, size_t n, xls_rc4* x)
{
  static const char* pw = "VelvetSweatshop";
  uint8_t pw16[30];
  for (int i = 0; i < 15; i++)
    pw16[i * 2] = (uint8_t) pw[i], pw16[i * 2 + 1] = 0;
  if (
    n < 6
    || rd16(fp, 0) != 1
  )  // wEncryptionType 1 = RC4 (0 = XOR-обфускація: не підтримуємо)
    return 0;
  uint16_t major = rd16(fp, 2), minor = rd16(fp, 4);
  memset(x, 0, sizeof(*x));
  x->block = -1;
  uint8_t ver[16], vh[20], h[20];
  if (
    major == 1
    && minor == 1
    && n >= 6 + 48
  )  // RC4 1.1: сіль 16, верифікатор 16, хеш верифікатора 16 (MD5)
  {
    const uint8_t* salt = fp + 6;
    // H0 = MD5(пароль); H1 = MD5(16 разів по (H0[0:5] + сіль)) -- [MS-OFFCRYPTO] 2.3.6.2
    uint8_t h0[16], buf[16 * 21];
    ds_digest(EVP_md5(), h0, pw16, 30, NULL, 0, NULL, 0, NULL, 0);
    for (int i = 0; i < 16; i++)
    {
      memcpy(buf + i * 21, h0, 5);
      memcpy(buf + i * 21 + 5, salt, 16);
    }
    ds_digest(EVP_md5(), h, buf, sizeof(buf), NULL, 0, NULL, 0, NULL, 0);
    memcpy(x->base, h, 5);
    memcpy(ver, fp + 22, 16);  // EncryptedVerifier
    memcpy(vh, fp + 38, 16);   // EncryptedVerifierHash
    // верифікатор і його хеш зашифровані одним потоком блоку 0, підряд
    xls_rekey(x, 0);
    for (int i = 0; i < 16; i++) ver[i] ^= xls_next(x);
    for (int i = 0; i < 16; i++) vh[i] ^= xls_next(x);
    ds_digest(EVP_md5(), h, ver, 16, NULL, 0, NULL, 0, NULL, 0);
    return memcmp(h, vh, 16) == 0;
  }
  if (
    major >= 2
    && major <= 4
    && minor == 2
    && n >= 14
  )  // CryptoAPI: прапорці, розмір заголовка, заголовок, верифікатор
  {
    uint32_t hs = (uint32_t) rd16(fp, 10) | (uint32_t) rd16(fp, 12) << 16;  // EncryptionHeaderSize
    size_t hp = 14;  // початок EncryptionHeader
    if (
      hs < 32
      || hp + hs + 4 + 16 + 16 + 4 + 20 > n
    )
      return 0;
    // EncryptionHeader: Flags, SizeExtra, AlgID, AlgIDHash, KeySize (біти) -- KeySize за зміщенням 16
    uint32_t ksize = (uint32_t) rd16(fp, hp + 16) | (uint32_t) rd16(fp, hp + 18) << 16;  // біти
    if (ksize == 0)
      ksize = 40;  // 0 за специфікацією означає 40 біт
    x->capi = 1;
    x->klen = ksize / 8 > 16 ? 16 : ksize / 8;
    size_t vp = hp + hs;  // EncryptionVerifier: розмір солі u32, сіль 16, верифікатор 16, розмір хешу u32, хеш 20
    const uint8_t* salt = fp + vp + 4;
    ds_digest(EVP_sha1(), x->base, salt, 16, pw16, 30, NULL, 0, NULL, 0);  // H0 = SHA-1(сіль + пароль)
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

// Записи BIFF, тіло яких НЕ шифрується навіть після FILEPASS ([MS-XLS] 2.2.10 Encryption): BOF, FILEPASS,
// UsrExcl, FileLock, InterfaceHdr, RRDInfo, RRDHead. (Поле позиції в BOUNDSHEET -- окремий випадок.)
static int xls_rec_in_clear(uint16_t type)
{
  return type == BIFF_BOF || type == BIFF_FILEPASS || type == BIFF_USREXCL || type == BIFF_FILELOCK ||
         type == BIFF_INTERFACEHDR || type == BIFF_RRDINFO || type == BIFF_RRDHEAD;
}
#endif

// Копія потоку Workbook, розшифрована паролем за замовчуванням (malloc, звільняє викликач), або NULL
// (не зашифрований / інший пароль / збій пам'яті / збірка без DOCSCAN_CRYPTO). Записи до FILEPASS і
// заголовки записів лишаються як є; розшифровується лише тіло записів після FILEPASS.
static uint8_t* xls_decrypt(const uint8_t* d, size_t n)
{
#if DOCSCAN_CRYPTO
  xls_rc4 x;
  uint8_t* out = NULL;
  int on = 0;  // 1 -- FILEPASS уже пройдено, далі все зашифроване
  for (size_t p = 0; p + 4 <= n;)
  {
    uint16_t type = rd16(d, p), len = rd16(d, p + 2);
    size_t body = p + 4;
    if (body + len > n)
      break;
    if (
      !on
      && type == BIFF_FILEPASS
    )
    {
      if (!xls_password(d + body, len, &x))
        return NULL;
      out = (uint8_t*) malloc(n);
      if (out == NULL)
        return NULL;
      memcpy(out, d, n);
      on = 1;
    }
    else if (
      on
      && !xls_rec_in_clear(type)
    )
    {
      size_t skip = type == BIFF_BOUNDSHEET && len >= 4 ? 4 : 0;  // BOUNDSHEET: позиція в потоці лишається відкритою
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

// Колбек docscan_cfb_foreach_named_stream: викликається для кожного потоку CFB і за його іменем збирає
// факти (див. шапку файлу). Імена частин для другого проходу: "<source>!<ім'я потоку>". Завжди 0 (обхід
// продовжується).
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
  else if (
    strcmp(name, "CONTENTS") == 0
    || strcmp(name, "Package") == 0
  )
  {
    // сирий вміст об'єкта (наприклад, вкладений файл, збережений як "Package")
    snprintf(pn, sizeof(pn), "%s!%s", c->source, name);
    docscan_add_part(c->r, pn, data, size);
  }
  else if (strcmp(name, "\x03OCXNAME") == 0)
    docscan_add_activex(c->r, "ocx");
  else if (
    strcmp(name, "Workbook") == 0
    || strcmp(name, "Book") == 0
  )  // "Book" -- BIFF5 (Excel 5/95)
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

// Точка входу: обходить усі іменовані потоки CFB data[0..size) і записує факти в r.
// source -- звідки об'єкт (ім'я частини, наприклад "word/embeddings/oleObject1.bin"), для імен частин.
void docscan_scan_ole_objects(
    const uint8_t* data,
    size_t size,
    const char* source,
    docscan_result_t* r)
{
  ole_ctx c = {source, r};
  docscan_cfb_foreach_named_stream(data, size, on_stream, &c);
}
