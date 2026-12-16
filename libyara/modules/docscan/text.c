/* DocScan: витягування повного тексту документа для режиму
   "критична інформація" (critical-information mode).
   Публічний інтерфейс описано в <yara/docscan_critical.h>.

   ЩО РОБИТЬ ФАЙЛ
   Перетворює документ (байти файлу) на один рядок простого тексту UTF-8
   плюс кілька властивостей документа (автор, хто змінював, назва, дати
   створення/зміни), щоб далі по тексту шукати критичну інформацію.

   ФОРМАТИ
   - docx/xlsx/pptx та odt/ods/odp: ZIP-контейнер (miniz через zip.c) +
     невеликий обхідник XML, що збирає символьні дані потрібних елементів;
   - doc/xls/ppt: потоки CFB (OLE2, через cfb.c) - piece table Word
     ([MS-DOC]), таблиця рядків SST Excel ([MS-XLS], BIFF8), текстові
     атоми PowerPoint ([MS-PPT]);
   - rtf: власний розбирач керівних слів (control words);
   - txt/csv: BOM (UTF-8 / UTF-16LE / UTF-16BE), інакше валідний UTF-8,
     інакше Windows-1251.
   Властивості документа: docProps/core.xml (OOXML), meta.xml (ODF),
   потік OLE SummaryInformation ([MS-OLEPS]) для doc/xls/ppt.

   ХТО ВИКЛИКАЄ
   Точка входу - docscan_text_extract() (кінець файлу); її викликає CLI
   (cli/yara.c, режим docscan-critical). Тип визначається за сигнатурою
   (docscan_detect_magic), а не за розширенням; розширення важить лише
   для txt/csv. Результат завжди проходить через finalize(): валідний
   UTF-8, без NUL, переноси рядків як \n, обрізані пробіли з країв.

   ОБМЕЖЕННЯ ТА БЕЗПЕКА
   Кожен вхідний байт вважається ворожим: усі читання перевіряють межі
   (rd16/rd32 повертають 0 за межами буфера), усі цикли мають верхню межу
   ітерацій, вихід обмежено DOCSCAN_TEXT_MAX (після цього решта тексту
   мовчки ігнорується), окремий потік CFB - MAX_STREAM, глибина вкладеності
   (RTF, записи PowerPoint, поля Word) теж обмежена. Пошкоджений файл
   дає код DOCSCAN_TEXT_BROKEN або частковий текст, але ніколи не читання
   за межами буфера. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <yara/docscan_critical.h>

#include "cfb.h"
#include "dynbuf.h"
#include "magic.h"
#include "zip.h"

// Найбільший розмір одного потоку CFB (WordDocument, Workbook, ...), який
// ми погоджуємось прочитати в пам'ять: 64 МіБ. Більші потоки cfb.c не
// віддає - захист від "бомб" з величезним заявленим розміром.
#define MAX_STREAM (64u * 1024 * 1024)

// ---------------------------------------------------------------- output --

// Накопичувач вихідного тексту. Після переповнення (full) або нестачі
// пам'яті (oom) усі подальші записи мовчки ігноруються.
typedef struct
{
  docscan_buf b;
  int full;  // досягнуто DOCSCAN_TEXT_MAX: решту ігноруємо
  int oom;   // docscan_buf_push не зміг виділити пам'ять
} tout;

// Дописує n байтів s у вихід. Якщо все не вміщається в DOCSCAN_TEXT_MAX,
// дописує лише те, що вміщається, не розриваючи послідовність UTF-8, і
// ставить full. Помилка виділення пам'яті ставить oom.
static void put_bytes(tout* o, const char* s, size_t n)
{
  if (
    o->full
    || o->oom
  )
    return;
  if (o->b.len + n > DOCSCAN_TEXT_MAX)
  {
    // беремо те, що вміщається (ніколи не розрізаючи послідовність UTF-8),
    // решту ігноруємо. s[k] існує, бо k = вільне місце < n; відступаємо
    // назад, поки s[k] - байт продовження (10xxxxxx), тобто зупиняємося
    // на початку символу, який уже не вміщається
    size_t k = DOCSCAN_TEXT_MAX - o->b.len;
    while (
      k > 0
      && ((uint8_t) s[k] & 0xC0) == 0x80
    )
      k--;
    if (
      k > 0
      && docscan_buf_push(&o->b, (const uint8_t*) s, k)
    )
      o->oom = 1;
    o->full = 1;
    return;
  }
  if (docscan_buf_push(&o->b, (const uint8_t*) s, n))
    o->oom = 1;
}

// Дописує один символ Unicode c у вихід як UTF-8 (1..4 байти). NUL (0)
// відкидається; некоректні значення (> U+10FFFF або сурогати
// U+D800..U+DFFF) замінюються на U+FFFD.
static void put_cp(tout* o, uint32_t c)
{
  char u[4];
  if (c == 0)
    return;
  if (
    c > 0x10FFFF
    || (
      c >= 0xD800
      && c <= 0xDFFF
    )
  )
    c = 0xFFFD;
  if (c < 0x80)
  {
    u[0] = (char) c;
    put_bytes(o, u, 1);
  }
  else if (c < 0x800)
  {
    u[0] = (char) (0xC0 | (c >> 6));
    u[1] = (char) (0x80 | (c & 0x3F));
    put_bytes(o, u, 2);
  }
  else if (c < 0x10000)
  {
    u[0] = (char) (0xE0 | (c >> 12));
    u[1] = (char) (0x80 | ((c >> 6) & 0x3F));
    u[2] = (char) (0x80 | (c & 0x3F));
    put_bytes(o, u, 3);
  }
  else
  {
    u[0] = (char) (0xF0 | (c >> 18));
    u[1] = (char) (0x80 | ((c >> 12) & 0x3F));
    u[2] = (char) (0x80 | ((c >> 6) & 0x3F));
    u[3] = (char) (0x80 | (c & 0x3F));
    put_bytes(o, u, 4);
  }
}

// Дописує перенос рядка.
static void put_nl(tout* o)
{
  put_bytes(o, "\n", 1);
}

// Фільтр символів для put_utf16le: перетворює застарілі керівні символи
// Office (Word / PowerPoint). Отримує символ c та свій стан st, може сам
// щось дописати в o; повертає 1, якщо c треба вивести як є, 0 - якщо ні.
typedef int (*cp_filter)(uint32_t c, void* st, tout* o);

// Кодові одиниці UTF-16LE (nunits штук, тобто 2*nunits байтів від p) ->
// вихід; сурогатні пари склеюються в один символ. Якщо f не NULL, кожен
// символ спершу проходить через фільтр f зі станом st. Викликач гарантує,
// що 2*nunits байтів доступні. Високий сурогат без пари (або в самому
// кінці) іде далі як є, і put_cp замінює його на U+FFFD.
static void put_utf16le(
    tout* o,
    const uint8_t* p,
    size_t nunits,
    cp_filter f,
    void* st)
{
  for (size_t i = 0; i < nunits && !o->full; i++)
  {
    uint32_t c = (uint32_t) p[2 * i] | ((uint32_t) p[2 * i + 1] << 8);
    if (
      c >= 0xD800
      && c <= 0xDBFF
      && i + 1 < nunits
    )
    {
      uint32_t d = (uint32_t) p[2 * i + 2] | ((uint32_t) p[2 * i + 3] << 8);
      if (
        d >= 0xDC00
        && d <= 0xDFFF
      )
      {
        c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00);
        i++;
      }
    }
    if (
      f == NULL
      || f(c, st, o)
    )
      put_cp(o, c);
  }
}

// ------------------------------------------------------------ code pages --

// Windows-1251 (кирилиця): байти 0x80..0xFF -> Unicode. 0x98 не визначено
// (U+FFFD).
static const uint16_t cp1251_hi[128] = {
    0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021, 0x20AC,
    0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F, 0x0452, 0x2018,
    0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0xFFFD, 0x2122, 0x0459,
    0x203A, 0x045A, 0x045C, 0x045B, 0x045F, 0x00A0, 0x040E, 0x045E, 0x0408,
    0x00A4, 0x0490, 0x00A6, 0x00A7, 0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC,
    0x00AD, 0x00AE, 0x0407, 0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5,
    0x00B6, 0x00B7, 0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455,
    0x0457, 0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417,
    0x0418, 0x0419, 0x041A, 0x041B, 0x041C, 0x041D, 0x041E, 0x041F, 0x0420,
    0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427, 0x0428, 0x0429,
    0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F, 0x0430, 0x0431, 0x0432,
    0x0433, 0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043A, 0x043B,
    0x043C, 0x043D, 0x043E, 0x043F, 0x0440, 0x0441, 0x0442, 0x0443, 0x0444,
    0x0445, 0x0446, 0x0447, 0x0448, 0x0449, 0x044A, 0x044B, 0x044C, 0x044D,
    0x044E, 0x044F};

// Windows-1252: лише діапазон 0x80..0x9F відрізняється від Latin-1;
// невизначені байти (0x81, 0x8D, 0x8F, 0x90, 0x9D) -> U+FFFD.
static const uint16_t cp1252_80[32] = {
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD,
    0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178};

// Один байт -> символ Unicode у Windows-1251 (cp=1251) або Windows-1252
// (будь-яке інше значення cp).
static uint32_t cp_byte(uint8_t b, int cp)
{
  if (b < 0x80)
    return b;
  if (cp == 1251)
    return cp1251_hi[b - 0x80];
  if (b < 0xA0)
    return cp1252_80[b - 0x80];
  return b;  // діапазон Latin-1: байт збігається з кодом символу
}

// ----------------------------------------------------------- UTF-8 check --

// Довжина валідної послідовності UTF-8 за адресою p (1..4), або 0, якщо
// вона невалідна. n - скільки байтів доступно (n >= 1). Відкидає
// "надлишкові" (overlong) форми, сурогати та значення > U+10FFFF, а також
// послідовність, обрізану кінцем буфера. Декодований символ - у *cp.
static int utf8_seq(const uint8_t* p, size_t n, uint32_t* cp)
{
  uint8_t c = p[0];
  if (c < 0x80)
  {
    *cp = c;
    return 1;
  }
  // len - довжина за першим байтом, v - його корисні біти, min - найменше
  // значення, яке законно кодувати такою довжиною (менше = overlong)
  int len;
  uint32_t v, min;
  if ((c & 0xE0) == 0xC0)
  {
    len = 2;
    v = c & 0x1F;
    min = 0x80;
  }
  else if ((c & 0xF0) == 0xE0)
  {
    len = 3;
    v = c & 0x0F;
    min = 0x800;
  }
  else if ((c & 0xF8) == 0xF0)
  {
    len = 4;
    v = c & 0x07;
    min = 0x10000;
  }
  else
    return 0;
  if ((size_t) len > n)
    return 0;
  for (int i = 1; i < len; i++)
  {
    if ((p[i] & 0xC0) != 0x80)
      return 0;
    v = (v << 6) | (p[i] & 0x3F);
  }
  if (
    v < min
    || v > 0x10FFFF
    || (
      v >= 0xD800
      && v <= 0xDFFF
    )
  )
    return 0;
  *cp = v;
  return len;
}

// 1, якщо весь буфер p[0..n) - валідний UTF-8.
static int is_valid_utf8(const uint8_t* p, size_t n)
{
  size_t i = 0;
  uint32_t c;
  while (i < n)
  {
    int l = utf8_seq(p + i, n - i, &c);
    if (l == 0)
      return 0;
    i += (size_t) l;
  }
  return 1;
}

// Те саме, що Python str.isspace(), для потрібних нам символів (щоб
// результат збігався з еталонною Python-реалізацією strip()).
static int py_space(uint32_t c)
{
  return (c >= 0x09 && c <= 0x0D) || (c >= 0x1C && c <= 0x20) || c == 0x85 ||
         c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) ||
         c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F ||
         c == 0x3000;
}

// Єдина нормалізована форма тексту: валідний UTF-8 (погані байти ->
// U+FFFD), без NUL, \r\n та \r -> \n, пробіли з обох країв обрізано
// (як Python strip()). Результат - нова копія в t->text / t->len; raw не
// змінюється і не звільняється (це робить викликач).
// Повертає DOCSCAN_TEXT_OK, DOCSCAN_TEXT_EMPTY (після обрізання нічого не
// лишилось) або DOCSCAN_TEXT_NOMEM.
static int finalize(docscan_text_t* t, docscan_buf* raw)
{
  tout o = {{0}, 0, 0};
  const uint8_t* p = raw->p;
  size_t n = raw->len, i = 0;
  while (i < n)
  {
    uint32_t c;
    int l = utf8_seq(p + i, n - i, &c);
    if (l == 0)
    {
      put_cp(&o, 0xFFFD);
      i++;
      continue;
    }
    i += (size_t) l;
    if (c == '\r')
    {
      if (
        i < n
        && p[i] == '\n'
      )
        continue;  // \r\n -> \n буде виведено наступною ітерацією
      c = '\n';
    }
    put_cp(&o, c);  // put_cp відкидає NUL
  }
  if (o.oom)
  {
    docscan_buf_free(&o.b);
    return DOCSCAN_TEXT_NOMEM;
  }

  // strip: пропускаємо Python-пробіли на початку та в кінці. Тут o.b уже
  // гарантовано валідний UTF-8, тож l == 0 буває лише в теорії.
  size_t s = 0, e = o.b.len;
  while (s < e)
  {
    uint32_t c;
    int l = utf8_seq(o.b.p + s, e - s, &c);
    if (
      l == 0
      || !py_space(c)
    )
      break;
    s += (size_t) l;
  }
  while (e > s)
  {
    // з кінця: відступаємо через байти продовження (10xxxxxx) до
    // першого байта останнього символу
    size_t k = e - 1;
    while (
      k > s
      && (o.b.p[k] & 0xC0) == 0x80
    )
      k--;
    uint32_t c;
    int l = utf8_seq(o.b.p + k, e - k, &c);
    if (
      l == 0
      || !py_space(c)
    )
      break;
    e = k;
  }
  if (e == s)
  {
    docscan_buf_free(&o.b);
    return DOCSCAN_TEXT_EMPTY;
  }
  t->text = (char*) malloc(e - s + 1);
  if (t->text == NULL)
  {
    docscan_buf_free(&o.b);
    return DOCSCAN_TEXT_NOMEM;
  }
  memcpy(t->text, o.b.p + s, e - s);
  t->text[e - s] = '\0';
  t->len = e - s;
  docscan_buf_free(&o.b);
  return DOCSCAN_TEXT_OK;
}

// --------------------------------------------------------------- helpers --

// u16 little-endian за зсувом o у буфері d[0..n); 0, якщо за межами.
static uint16_t rd16(const uint8_t* d, size_t n, size_t o)
{
  return (o + 2 <= n) ? (uint16_t) (d[o] | (d[o + 1] << 8)) : 0;
}

// u32 little-endian за зсувом o у буфері d[0..n); 0, якщо за межами.
static uint32_t rd32(const uint8_t* d, size_t n, size_t o)
{
  if (o + 4 > n)
    return 0;
  return (uint32_t) d[o] | ((uint32_t) d[o + 1] << 8) |
         ((uint32_t) d[o + 2] << 16) | ((uint32_t) d[o + 3] << 24);
}

// 1 для пробільних символів, які обрізає copy_meta: пробіл, \t, \n, \r.
static int meta_space(char c)
{
  return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

// Копіює значення властивості документа (автор, назва, ...) src[0..n) у
// поле dst розміром dsz (dsz >= 1): обрізає пробіли з країв, бере не
// більше dsz-1 байтів, не розрізаючи послідовність UTF-8, замінює NUL,
// \n, \r, \t на пробіл (значення має бути одним рядком), завершує NUL.
static void copy_meta(char* dst, size_t dsz, const char* src, size_t n)
{
  // обрізаємо пробіли; лишаємо не більше dsz-1 байтів, не розриваючи UTF-8
  while (
    n
    && meta_space(*src)
  )
  {
    src++;
    n--;
  }
  while (
    n
    && meta_space(src[n - 1])
  )
    n--;
  if (n >= dsz)
  {
    // src[n] - перший байт, що не влазить; якщо це байт продовження
    // (10xxxxxx), відступаємо до початку цього символу
    n = dsz - 1;
    while (
      n
      && ((uint8_t) src[n] & 0xC0) == 0x80
    )
      n--;
  }
  for (size_t i = 0; i < n; i++)
    dst[i] = (src[i] == '\0' || src[i] == '\n' || src[i] == '\r' || src[i] == '\t') ? ' ' : src[i];
  dst[n] = '\0';
}

// Дні від 1970-01-01 -> календарна дата (алгоритм days_from_civil /
// civil_from_days Говарда Хіннанта). Магічні числа з алгоритму: 719468 -
// зсув епохи на 0000-03-01 (рік починається з березня, тож 29 лютого
// стоїть у кінці року), 146097 - днів у 400-річній "ері", 1460 / 36524 /
// 146096 - поправки на високосні роки всередині ери, 153 і 5 - формула
// довжин місяців від березня.
static void civil(int64_t z, int* y, int* m, int* d)
{
  z += 719468;
  int64_t era = (z >= 0 ? z : z - 146096) / 146097;
  int64_t doe = z - era * 146097;
  int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
  int64_t yy = yoe + era * 400;
  int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
  int64_t mp = (5 * doy + 2) / 153;
  *d = (int) (doy - (153 * mp + 2) / 5 + 1);
  *m = (int) (mp < 10 ? mp + 3 : mp - 9);
  *y = (int) (yy + (*m <= 2));
}

// Windows FILETIME (інтервали по 100 нс від 1601-01-01 UTC) ->
// "YYYY-MM-DDTHH:MM:SSZ" у out. 0 або дата поза 1970..3000 -> порожній
// рядок (вважаємо сміттям).
static void filetime_iso(uint64_t ft, char* out, size_t osz)
{
  out[0] = '\0';
  if (ft == 0)
    return;
  // 10^7 інтервалів по 100 нс = 1 с; 11644473600 с - від 1601-01-01 до
  // 1970-01-01; 32503680000 с - це 3000-01-01
  int64_t secs = (int64_t) (ft / 10000000ULL) - 11644473600LL;
  if (
    secs < 0
    || secs > 32503680000LL
  )  // до 1970 / після 3000: сміття
    return;
  int y, m, d;
  civil(secs / 86400, &y, &m, &d);
  int64_t r = secs % 86400;
  snprintf(out, osz, "%04d-%02d-%02dT%02d:%02d:%02dZ", y, m, d, (int) (r / 3600),
           (int) (r / 60 % 60), (int) (r % 60));
}

// ------------------------------------------------------------ XML walker --

// Що брати з однієї XML-частини. Імена тегів порівнюються БЕЗ префікса
// простору імен (w:t, a:t і t - усі це "t"). Кожен список - масив рядків,
// що закінчується NULL.
typedef struct
{
  const char* const* text;   // збирати символьні дані всередині цих елементів; NULL = всередині `para`
  const char* const* para;   // '\n' після елемента
  const char* const* tab;    // '\t' на місці елемента
  const char* const* br;     // '\n' на місці елемента
  const char* const* skip;   // ігнорувати все всередині
  int odf_space;             // ODF <text:s text:c="N"/> -> N пробілів
  int collapse;              // ODF: послідовності XML-пробілів у тексті -> один пробіл
} xml_profile;

// 1, якщо name (довжиною nl, не обов'язково з NUL) є в NULL-термінованому
// списку list; list == NULL -> 0.
static int name_in(const char* name, size_t nl, const char* const* list)
{
  if (list == NULL)
    return 0;
  for (; *list; list++)
    if (
      strlen(*list) == nl
      && memcmp(*list, name, nl) == 0
    )
      return 1;
  return 0;
}

// Сутність XML за адресою p (p[0] == '&'): &lt; &gt; &amp; &quot; &apos;
// &#N; &#xH; -> символ у *cp; повертає кількість спожитих байтів разом з
// '&' та ';', або 0, якщо це не відома сутність (тоді '&' виводиться як
// звичайний символ). Значення > U+10FFFF відкидається.
static size_t xml_entity(const uint8_t* p, size_t n, uint32_t* cp)
{
  // ';' шукаємо не далі 11 байтів від '&': найдовша підтримувана форма
  // "&#x10FFFF;" вміщається, а довгий хвіст без ';' не сканується
  size_t e = 1;
  while (
    e < n
    && e < 12
    && p[e] != ';'
  )
    e++;
  if (
    e >= n
    || p[e] != ';'
  )
    return 0;
  const char* s = (const char*) p + 1;
  size_t l = e - 1;
  if (
    l == 2
    && memcmp(s, "lt", 2) == 0
  )
    *cp = '<';
  else if (
    l == 2
    && memcmp(s, "gt", 2) == 0
  )
    *cp = '>';
  else if (
    l == 3
    && memcmp(s, "amp", 3) == 0
  )
    *cp = '&';
  else if (
    l == 4
    && memcmp(s, "quot", 4) == 0
  )
    *cp = '"';
  else if (
    l == 4
    && memcmp(s, "apos", 4) == 0
  )
    *cp = '\'';
  else if (
    l >= 2
    && s[0] == '#'
  )
  {
    uint32_t v = 0;
    size_t k = 1;
    int hex = (s[1] == 'x' || s[1] == 'X');
    if (hex)
      k = 2;
    if (k >= l)
      return 0;
    for (; k < l; k++)
    {
      char ch = s[k];
      int dgt;
      if (
        ch >= '0'
        && ch <= '9'
      )
        dgt = ch - '0';
      else if (
        hex
        && ch >= 'a'
        && ch <= 'f'
      )
        dgt = ch - 'a' + 10;
      else if (
        hex
        && ch >= 'A'
        && ch <= 'F'
      )
        dgt = ch - 'A' + 10;
      else
        return 0;
      v = v * (hex ? 16 : 10) + (uint32_t) dgt;
      if (v > 0x10FFFF)
        return 0;
    }
    *cp = v;
  }
  else
    return 0;
  return e + 1;
}

// Символьні дані XML p[0..n) -> вихід: розкриває сутності, невалідний
// UTF-8 -> U+FFFD (по одному байту). Якщо collapse, кожна послідовність
// XML-пробілів (пробіл, \t, \n, \r) стає одним пробілом; *last_space
// зберігає стан "останнім виведено такий пробіл" між викликами.
static void xml_chars(tout* o, const uint8_t* p, size_t n, int collapse, int* last_space)
{
  size_t i = 0;
  while (
    i < n
    && !o->full
  )
  {
    uint32_t c;
    size_t used = 1;
    if (
      p[i] == '&'
      && (used = xml_entity(p + i, n - i, &c)) != 0
    )
    {
      // сутність розкрито: c і used уже заповнені
    }
    else
    {
      int l = utf8_seq(p + i, n - i, &c);
      if (l == 0)
      {
        c = 0xFFFD;
        l = 1;
      }
      used = (size_t) l;
    }
    i += used;
    if (
      collapse
      && (
        c == ' '
        || c == '\t'
        || c == '\n'
        || c == '\r'
      )
    )
    {
      if (!*last_space)
        put_cp(o, ' ');
      *last_space = 1;
      continue;
    }
    *last_space = 0;
    put_cp(o, c);
  }
}

// Атрибут ODF text:c="N" елемента <text:s> (N пробілів підряд). a[0..n) -
// текст атрибутів тегу. Повертає N у межах 1..1000 (верхня межа - щоб
// ворожий файл не "роздув" вихід); без атрибута або з N = 0 -> 1.
static int odf_count(const uint8_t* a, size_t n)
{
  for (size_t i = 0; i + 3 < n; i++)
  {
    // шукаємо c=" або c=' як окреме ім'я атрибута (після пробілу або
    // після префікса "text:")
    if (
      (
        i == 0
        || a[i - 1] == ' '
        || a[i - 1] == ':'
      )
      && a[i] == 'c'
      && a[i + 1] == '='
      && (
        a[i + 2] == '"'
        || a[i + 2] == '\''
      )
    )
    {
      int v = 0;
      for (size_t k = i + 3; k < n && a[k] >= '0' && a[k] <= '9'; k++)
      {
        v = v * 10 + (a[k] - '0');
        if (v > 1000)
          return 1000;
      }
      return v > 0 ? v : 1;
    }
  }
  return 1;
}

// Чи збирати зараз символьні дані: не всередині skip-елемента і всередині
// text-елемента (або, якщо профіль не має списку text, всередині para).
static int xml_collecting(
    const xml_profile* pr,
    int skip_depth,
    int text_depth,
    int para_depth)
{
  return skip_depth == 0 && (pr->text ? text_depth > 0 : para_depth > 0);
}

// Локальне ім'я тегу x[ns..ne): частина після останньої ':' (префікс
// простору імен відкидається). Довжина - у *nl.
static const char* xml_local_name(
    const uint8_t* x,
    size_t ns,
    size_t ne,
    size_t* nl)
{
  const char* name = (const char*) x + ns;
  *nl = ne - ns;
  for (size_t c = ns; c < ne; c++)
    if (x[c] == ':')
    {
      name = (const char*) x + c + 1;
      *nl = ne - c - 1;
    }
  return name;
}

// Простий потоковий обхідник XML-частини x[0..n) за профілем pr: збирає
// текст потрібних елементів у o, додає \n / \t для абзаців, табуляцій і
// розривів. Це НЕ повний XML-розбирач: без DTD, без перевірки парності
// тегів; глибини - лише лічильники, що не опускаються нижче 0. Коментарі,
// <?...?> та <!...> пропускаються; CDATA береться буквально. Тег без '>'
// до кінця буфера завершує обробку (решта - обрізаний файл).
static void xml_text(tout* o, const uint8_t* x, size_t n, const xml_profile* pr)
{
  size_t i = 0;
  int text_depth = 0, para_depth = 0, skip_depth = 0, last_space = 0;

  while (
    i < n
    && !o->full
  )
  {
    if (x[i] != '<')
    {
      // символьні дані до наступного '<'
      size_t j = i;
      while (
        j < n
        && x[j] != '<'
      )
        j++;
      if (xml_collecting(pr, skip_depth, text_depth, para_depth))
        xml_chars(o, x + i, j - i, pr->collapse, &last_space);
      i = j;
      continue;
    }
    // розмітка
    if (
      i + 4 <= n
      && memcmp(x + i, "<!--", 4) == 0
    )
    {
      // коментар: до "-->"; незакритий коментар поглинає решту частини
      const uint8_t* e = NULL;
      for (size_t k = i + 4; k + 3 <= n; k++)
        if (
          x[k] == '-'
          && x[k + 1] == '-'
          && x[k + 2] == '>'
        )
        {
          e = x + k;
          break;
        }
      i = e ? (size_t) (e - x) + 3 : n;
      continue;
    }
    if (
      i + 9 <= n
      && memcmp(x + i, "<![CDATA[", 9) == 0
    )
    {
      // CDATA до "]]>"; без кінця - до кінця буфера (тоді i стане n + 3,
      // і умова циклу i < n його завершить)
      size_t k = i + 9, end = n;
      for (; k + 3 <= n; k++)
        if (
          x[k] == ']'
          && x[k + 1] == ']'
          && x[k + 2] == '>'
        )
        {
          end = k;
          break;
        }
      if (xml_collecting(pr, skip_depth, text_depth, para_depth))
      {
        // CDATA - буквальний текст: сутності не розкриваються
        for (size_t q = i + 9; q < end && !o->full;)
        {
          uint32_t c;
          int l = utf8_seq(x + q, end - q, &c);
          if (l == 0)
          {
            c = 0xFFFD;
            l = 1;
          }
          put_cp(o, c);
          q += (size_t) l;
        }
      }
      i = end + 3;
      continue;
    }
    // шукаємо кінець тегу з урахуванням значень атрибутів у лапках ('>'
    // всередині "..." чи '...' кінцем не є); q - відкрита лапка або 0
    size_t k = i + 1;
    uint8_t q = 0;
    for (; k < n; k++)
    {
      if (q)
      {
        if (x[k] == q)
          q = 0;
      }
      else if (
        x[k] == '"'
        || x[k] == '\''
      )
        q = x[k];
      else if (x[k] == '>')
        break;
    }
    if (k >= n)
      break;  // тег не закрито до кінця буфера: обрізаний файл
    size_t tag_end = k;  // індекс '>'
    // x[i + 1] існує: i < tag_end < n
    if (
      x[i + 1] == '?'
      || x[i + 1] == '!'
    )
    {
      i = tag_end + 1;  // <?xml ...?>, <!DOCTYPE ...>: пропускаємо
      continue;
    }
    int closing = x[i + 1] == '/';
    // ім'я тегу: x[ns..ne), до першого пробілу, '/' або '>'
    size_t ns = i + 1 + (closing ? 1 : 0), ne = ns;
    while (
      ne < tag_end
      && x[ne] != ' '
      && x[ne] != '\t'
      && x[ne] != '\n'
      && x[ne] != '\r'
      && x[ne] != '/'
      && x[ne] != '>'
    )
      ne++;
    int selfclose = !closing && tag_end > i && x[tag_end - 1] == '/';
    // локальне ім'я (після префікса)
    size_t nl;
    const char* name = xml_local_name(x, ns, ne, &nl);

    // skip-елементи враховуються завжди (навіть вкладені в інший skip),
    // щоб правильно знайти кінець зовнішнього; решта - лише поза skip
    if (name_in(name, nl, pr->skip))
    {
      if (closing)
      {
        if (skip_depth > 0)
          skip_depth--;
      }
      else if (!selfclose)
        skip_depth++;
    }
    else if (skip_depth == 0)
    {
      if (!closing)
      {
        if (
          pr->text
          && name_in(name, nl, pr->text)
          && !selfclose
        )
          text_depth++;
        if (name_in(name, nl, pr->para))
        {
          if (selfclose)
            put_nl(o);
          else
            para_depth++;
          last_space = 0;
        }
        if (name_in(name, nl, pr->tab))
          put_bytes(o, "\t", 1);
        if (name_in(name, nl, pr->br))
          put_nl(o);
        if (
          pr->odf_space
          && nl == 1
          && name[0] == 's'
        )
        {
          // ODF <text:s/>: атрибути - від кінця імені до '>'
          int cnt = odf_count(x + ne, tag_end - ne);
          for (int s = 0; s < cnt; s++) put_bytes(o, " ", 1);
        }
      }
      else
      {
        if (
          pr->text
          && name_in(name, nl, pr->text)
          && text_depth > 0
        )
          text_depth--;
        if (name_in(name, nl, pr->para))
        {
          if (para_depth > 0)
            para_depth--;
          put_nl(o);
          last_space = 0;
        }
      }
    }
    i = tag_end + 1;
  }
}

// Текст першого елемента з локальним ім'ям local (для docProps/core.xml,
// meta.xml) -> out (розмір osz) через copy_meta. Береться лише текст до
// першого вкладеного '<'. Не знайдено, порожній елемент <x/> або тег без
// '>' -> out = "".
static void xml_first(const uint8_t* x, size_t n, const char* local, char* out, size_t osz)
{
  size_t ll = strlen(local);
  out[0] = '\0';
  for (size_t i = 0; i + 1 < n; i++)
  {
    // лише відкривальні теги: не </...>, <?...?>, <!...>
    if (
      x[i] != '<'
      || x[i + 1] == '/'
      || x[i + 1] == '?'
      || x[i + 1] == '!'
    )
      continue;
    size_t ns = i + 1, ne = ns;
    while (
      ne < n
      && x[ne] != ' '
      && x[ne] != '>'
      && x[ne] != '/'
      && x[ne] != '\t'
      && x[ne] != '\n'
      && x[ne] != '\r'
    )
      ne++;
    size_t nl;
    const char* name = xml_local_name(x, ns, ne, &nl);
    if (
      nl != ll
      || memcmp(name, local, ll) != 0
    )
      continue;
    size_t gt = ne;
    while (
      gt < n
      && x[gt] != '>'
    )
      gt++;
    // x[gt - 1] існує: gt >= ne >= i + 1
    if (
      gt >= n
      || x[gt - 1] == '/'
    )
      return;
    size_t s = gt + 1, e = s;
    while (
      e < n
      && x[e] != '<'
    )
      e++;
    tout o = {{0}, 0, 0};
    int ls = 0;
    xml_chars(&o, x + s, e - s, 0, &ls);
    if (o.b.p != NULL)
      copy_meta(out, osz, (const char*) o.b.p, o.b.len);
    docscan_buf_free(&o.b);
    return;
  }
}

// ISO-дата з XML (W3CDTF, напр. "2024-05-01T10:20:30.5+02:00"): лишаємо
// "YYYY-MM-DDTHH:MM:SS", відкидаємо дробові секунди і часовий пояс (сам
// зсув НЕ застосовується), дописуємо Z. Лише дата -> "T00:00:00Z"; без
// секунд -> ":00". Інші форми -> out = "".
static void iso_date(const char* in, char* out, size_t osz)
{
  out[0] = '\0';
  size_t l = strlen(in);
  if (
    l < 10
    || in[4] != '-'
    || in[7] != '-'
  )
    return;
  char tmp[32];
  size_t k = 0;
  // 19 = strlen("YYYY-MM-DDTHH:MM:SS"); '-' після позиції 10 - це вже
  // від'ємний часовий пояс, а не роздільник дати
  for (size_t i = 0; i < l && k < 19; i++)
  {
    if (
      in[i] == '.'
      || in[i] == 'Z'
      || in[i] == '+'
      || (
        in[i] == '-'
        && i > 10
      )
    )
      break;
    tmp[k++] = in[i];
  }
  tmp[k] = '\0';
  if (k == 10)  // лише дата
    snprintf(out, osz, "%sT00:00:00Z", tmp);
  else if (k >= 16)  // 16 = "YYYY-MM-DDTHH:MM", без секунд
    snprintf(out, osz, "%s%sZ", tmp, k == 16 ? ":00" : "");
}

// ------------------------------------------------------------------- zip --

// Найбільше частин однієї серії (слайдів, аркушів, колонтитулів), які
// zip_parts обробляє з одного документа.
#define ZIP_MAX_PARTS 2048

// Запис ZIP для сортування: індекс у архіві, номер з імені, саме ім'я.
typedef struct
{
  int idx;
  long num;
  char name[128];
} zent;

// qsort-порівняння: за номером, при рівних номерах - за іменем.
static int zent_cmp(const void* a, const void* b)
{
  const zent* x = (const zent*) a;
  const zent* y = (const zent*) b;
  if (x->num != y->num)
    return x->num < y->num ? -1 : 1;
  return strcmp(x->name, y->name);
}

// Записи з іменем <prefix><цифри, можливо жодної><suffix>, відсортовані
// за числом (slide2 перед slide10). Не більше max записів у out; повертає
// їхню кількість. Число обмежено ~10^9, щоб не переповнити long.
static int zip_list(docscan_zip* z, const char* prefix, const char* suffix, zent* out, int max)
{
  int cnt = 0, total = docscan_zip_count(z);
  size_t pl = strlen(prefix), sl = strlen(suffix);
  for (int i = 0; i < total && cnt < max; i++)
  {
    char nm[256];
    if (docscan_zip_entry_name(z, i, nm, sizeof(nm)))
      continue;
    size_t l = strlen(nm);
    if (
      l < pl + sl
      || strncmp(nm, prefix, pl) != 0
      || strcmp(nm + l - sl, suffix) != 0
    )
      continue;
    long num = 0;
    size_t k = pl;
    for (; k < l - sl; k++)
    {
      if (
        nm[k] < '0'
        || nm[k] > '9'
      )
        break;
      if (num < 100000000)
        num = num * 10 + (nm[k] - '0');
    }
    if (k != l - sl)
      continue;  // між префіксом і суфіксом є щось інше, ніж цифри
    out[cnt].idx = i;
    out[cnt].num = num;
    snprintf(out[cnt].name, sizeof(out[cnt].name), "%s", nm);
    cnt++;
  }
  qsort(out, (size_t) cnt, sizeof(zent), zent_cmp);
  return cnt;
}

// Індекс запису з точним іменем name, або -1.
static int zip_find(docscan_zip* z, const char* name)
{
  int total = docscan_zip_count(z);
  for (int i = 0; i < total; i++)
  {
    char nm[256];
    if (
      docscan_zip_entry_name(z, i, nm, sizeof(nm)) == 0
      && strcmp(nm, name) == 0
    )
      return i;
  }
  return -1;
}

// Розпаковує запис idx (idx < 0 - запису немає, нічого не робимо) і
// виводить його текст за профілем pr. Помилку розпакування (пошкоджений
// запис) тихо пропускаємо.
static void zip_part(tout* o, docscan_zip* z, int idx, const xml_profile* pr)
{
  size_t n = 0;
  uint8_t* x = idx >= 0 ? docscan_zip_extract(z, idx, &n) : NULL;
  if (x == NULL)
    return;
  xml_text(o, x, n, pr);
  if (
    o->b.len
    && o->b.p[o->b.len - 1] != '\n'
  )
    put_nl(o);  // частини розділено переносом, але без порожнього рядка
  docscan_zip_free(x);
}

// Усі частини серії prefix<N>suffix за зростанням N (див. zip_list).
// Таблицю записів виділяємо в купі: ZIP_MAX_PARTS * sizeof(zent) ~ 290 КБ
// завеликі для стека.
static void zip_parts(tout* o, docscan_zip* z, const char* prefix, const char* suffix, const xml_profile* pr)
{
  zent* e = (zent*) malloc(sizeof(zent) * ZIP_MAX_PARTS);
  if (e == NULL)
  {
    o->oom = 1;
    return;
  }
  int cnt = zip_list(z, prefix, suffix, e, ZIP_MAX_PARTS);
  for (int i = 0; i < cnt && !o->full; i++) zip_part(o, z, e[i].idx, pr);
  free(e);
}

// Списки локальних імен для профілів (див. xml_profile).
// OOXML: w:t / a:t - текст, w:p / a:p - абзац, w:tab - табуляція,
// w:br / w:cr / a:br - розрив рядка.
static const char* const T_TEXT[] = {"t", NULL};
static const char* const T_PARA_W[] = {"p", NULL};
static const char* const T_TAB[] = {"tab", NULL};
static const char* const T_BR_W[] = {"br", "cr", NULL};
// mc:Fallback повторює текст mc:Choice; w:tabs містить визначення
// позицій табуляції <w:tab/> (це не символи табуляції); w:delText /
// instrText і так не "t".
static const char* const T_SKIP_W[] = {"Fallback", "tabs", NULL};
// SpreadsheetML: si - рядок у sharedStrings.xml, is - inline-рядок
// клітинки; rPh - фонетична підказка (східноазійські мови), не текст.
static const char* const T_PARA_X[] = {"si", "is", NULL};
static const char* const T_SKIP_X[] = {"rPh", NULL};
// ODF: text:p / text:h - абзац / заголовок, text:tab, text:line-break;
// text:tracked-changes - видалений текст історії змін.
static const char* const T_PARA_O[] = {"p", "h", NULL};
static const char* const T_TAB_O[] = {"tab", NULL};
static const char* const T_BR_O[] = {"line-break", NULL};
static const char* const T_SKIP_O[] = {"tracked-changes", NULL};

// Порядок полів: text, para, tab, br, skip, odf_space, collapse.
static const xml_profile P_WORD = {T_TEXT, T_PARA_W, T_TAB, T_BR_W, T_SKIP_W, 0, 0};
static const xml_profile P_XLSX = {T_TEXT, T_PARA_X, NULL, NULL, T_SKIP_X, 0, 0};
static const xml_profile P_PPTX = {T_TEXT, T_PARA_W, T_TAB, T_BR_W, T_SKIP_W, 0, 0};
static const xml_profile P_ODF = {NULL, T_PARA_O, T_TAB_O, T_BR_O, T_SKIP_O, 1, 1};

// Властивості OOXML з docProps/core.xml (dc:creator, cp:lastModifiedBy,
// dc:title, dcterms:created, dcterms:modified) -> поля t. Немає частини -
// поля лишаються порожніми.
static void ooxml_core(docscan_zip* z, docscan_text_t* t)
{
  int i = zip_find(z, "docProps/core.xml");
  size_t n = 0;
  uint8_t* x = i >= 0 ? docscan_zip_extract(z, i, &n) : NULL;
  if (x == NULL)
    return;
  char tmp[64];
  xml_first(x, n, "creator", t->author, sizeof(t->author));
  xml_first(x, n, "lastModifiedBy", t->last_modified_by, sizeof(t->last_modified_by));
  xml_first(x, n, "title", t->title, sizeof(t->title));
  xml_first(x, n, "created", tmp, sizeof(tmp));
  iso_date(tmp, t->created_at, sizeof(t->created_at));
  xml_first(x, n, "modified", tmp, sizeof(tmp));
  iso_date(tmp, t->modified_at, sizeof(t->modified_at));
  docscan_zip_free(x);
}

// Властивості ODF з meta.xml: meta:initial-creator -> автор, dc:creator
// (останній, хто змінював) -> last_modified_by, dc:title,
// meta:creation-date, dc:date -> дати.
static void odf_meta(docscan_zip* z, docscan_text_t* t)
{
  int i = zip_find(z, "meta.xml");
  size_t n = 0;
  uint8_t* x = i >= 0 ? docscan_zip_extract(z, i, &n) : NULL;
  if (x == NULL)
    return;
  char tmp[64];
  xml_first(x, n, "initial-creator", t->author, sizeof(t->author));
  xml_first(x, n, "creator", t->last_modified_by, sizeof(t->last_modified_by));
  xml_first(x, n, "title", t->title, sizeof(t->title));
  xml_first(x, n, "creation-date", tmp, sizeof(tmp));
  iso_date(tmp, t->created_at, sizeof(t->created_at));
  xml_first(x, n, "date", tmp, sizeof(tmp));
  iso_date(tmp, t->modified_at, sizeof(t->modified_at));
  docscan_zip_free(x);
}

// ZIP-документ: тип визначається за ключовою частиною (word/document.xml,
// xl/workbook.xml, ppt/presentation.xml, content.xml), а не за
// розширенням. Порядок частин у виході фіксований (для docx: колонтитули
// header, тіло, виноски, кінцеві виноски, footer, коментарі).
// Повертає DOCSCAN_TEXT_OK, DOCSCAN_TEXT_BROKEN (не ZIP) або
// DOCSCAN_TEXT_UNSUPPORTED (інший ZIP: xlsb, звичайний архів, ODF-креслення...).
static int extract_zip(const uint8_t* data, size_t size, docscan_text_t* t, tout* o)
{
  docscan_zip* z = docscan_zip_open(data, size);
  if (z == NULL)
    return DOCSCAN_TEXT_BROKEN;
  int rc = DOCSCAN_TEXT_OK;

  if (zip_find(z, "word/document.xml") >= 0)
  {
    snprintf(t->kind, sizeof(t->kind), "docx");
    zip_parts(o, z, "word/header", ".xml", &P_WORD);
    zip_part(o, z, zip_find(z, "word/document.xml"), &P_WORD);
    zip_part(o, z, zip_find(z, "word/footnotes.xml"), &P_WORD);
    zip_part(o, z, zip_find(z, "word/endnotes.xml"), &P_WORD);
    zip_parts(o, z, "word/footer", ".xml", &P_WORD);
    zip_part(o, z, zip_find(z, "word/comments.xml"), &P_WORD);
    ooxml_core(z, t);
  }
  else if (zip_find(z, "xl/workbook.xml") >= 0)
  {
    snprintf(t->kind, sizeof(t->kind), "xlsx");
    zip_part(o, z, zip_find(z, "xl/sharedStrings.xml"), &P_XLSX);
    zip_parts(o, z, "xl/worksheets/sheet", ".xml", &P_XLSX);  // inline-рядки
    ooxml_core(z, t);
  }
  else if (zip_find(z, "ppt/presentation.xml") >= 0)
  {
    snprintf(t->kind, sizeof(t->kind), "pptx");
    zip_parts(o, z, "ppt/slides/slide", ".xml", &P_PPTX);
    zip_parts(o, z, "ppt/notesSlides/notesSlide", ".xml", &P_PPTX);
    ooxml_core(z, t);
  }
  else if (zip_find(z, "content.xml") >= 0)
  {
    // OpenDocument: тип - у записі "mimetype" (напр.
    // "application/vnd.oasis.opendocument.spreadsheet"); перевіряємо його
    // кінець. Без запису mimetype вважаємо odt.
    const char* k = "odt";
    int mi = zip_find(z, "mimetype");
    size_t mn = 0;
    uint8_t* m = mi >= 0 ? docscan_zip_extract(z, mi, &mn) : NULL;
    if (m != NULL)
    {
      if (
        mn >= 11
        && memcmp(m + mn - 11, "spreadsheet", 11) == 0
      )
        k = "ods";
      else if (
        mn >= 12
        && memcmp(m + mn - 12, "presentation", 12) == 0
      )
        k = "odp";
      else if (!(mn >= 4 && memcmp(m + mn - 4, "text", 4) == 0))
        k = NULL;
      docscan_zip_free(m);
    }
    if (k == NULL)
      rc = DOCSCAN_TEXT_UNSUPPORTED;  // інший ODF (креслення, формула, ...)
    else
    {
      snprintf(t->kind, sizeof(t->kind), "%s", k);
      zip_part(o, z, zip_find(z, "content.xml"), &P_ODF);
      odf_meta(z, t);
    }
  }
  else
    rc = DOCSCAN_TEXT_UNSUPPORTED;  // звичайний zip, xlsb, ...

  docscan_zip_close(z);
  return rc;
}

// ------------------------------------------------------------------- RTF --

// Призначення (destinations) та керівні слова RTF, вміст групи яких не є
// текстом документа: таблиці шрифтів/кольорів/стилів, картинки, вбудовані
// об'єкти, інструкції полів (fldinst), закладки, службові дані тощо.
// Керівне слово з цього списку позначає всю поточну групу як skip.
static const char* const RTF_SKIP[] = {
    "fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "objdata",
    "themedata", "colorschememapping", "latentstyles", "datastore", "xmlnstbl",
    "rsidtbl", "generator", "listtable", "listoverridetable", "revtbl",
    "filetbl", "mmathPr", "shppict", "nonshppict", "blipuid", "fldinst",
    "datafield", "docvar", "userprops", "protusertbl", "bkmkstart", "bkmkend",
    "pgdsctbl", "fchars", "lchars", "aftnsep", "ftnsep", "ftnsepc", "aftnsepc",
    "listtext", "pntext", "pntxta", "pntxtb", "wgrffmtfilter", "sp", "sv",
    "atnid", "atnauthor", "xe", "tc", "template", "passwordhash", NULL};

// Що збирати з групи {\info ...} замість основного тексту: значення - це
// індекс буфера capb[] у extract_rtf.
enum
{
  RTF_CAP_NONE = 0,
  RTF_CAP_AUTHOR = 1,    // \author -> t->author
  RTF_CAP_OPERATOR = 2,  // \operator (хто змінював) -> t->last_modified_by
  RTF_CAP_TITLE = 3      // \title -> t->title
};

// Стан однієї групи {...} RTF; нова група успадковує стан батьківської.
typedef struct
{
  uint8_t skip;  // текст групи не виводити
  uint8_t cap;   // RTF_CAP_*: куди збирати текст групи
  int uc;        // \ucN: скільки запасних символів іде після \u
} rtf_grp;

// Кодова сторінка для байтів RTF (\'hh та звичайних): 1251, якщо
// документ оголосив \ansicpg1251, або не оголосив жодної (\ansicpg
// відсутнє) і має шрифт з \fcharset204 (кирилиця); інакше 1252.
static int rtf_codepage(int cp, int saw204)
{
  return (cp == 1251 || (cp == 0 && saw204)) ? 1251 : 1252;
}

// RTF -> текст. Однопрохідний розбирач: стек груп (до 256 рівнів),
// керівні слова, \'hh, \uN з запасними символами (\ucN), \bin (бінарні
// дані пропускаються). Текст з \author / \operator / \title збирається в
// окремі буфери і стає властивостями документа. Пошкоджений RTF не дає
// помилки: просто береться те, що вдалось розібрати. Завжди повертає
// DOCSCAN_TEXT_OK (нестача пам'яті видно в o->oom).
static int extract_rtf(const uint8_t* d, size_t n, docscan_text_t* t, tout* o)
{
  rtf_grp st[256];
  int sp = 0;  // індекс поточної групи в st
  st[0].skip = 0;
  st[0].cap = RTF_CAP_NONE;
  st[0].uc = 1;  // типове значення \uc за специфікацією RTF
  // cp - з \ansicpg (0 = не задано); pending - скільки запасних
  // символів після \u ще треба пропустити
  int cp = 0, saw204 = 0, pending = 0;
  uint32_t hi = 0;  // перша половина сурогатної пари з \u
  // буфери для RTF_CAP_*; capb[0] (RTF_CAP_NONE) не використовується
  tout capb[4] = {{{0}, 0, 0}, {{0}, 0, 0}, {{0}, 0, 0}, {{0}, 0, 0}};
  size_t i = 0;
  snprintf(t->kind, sizeof(t->kind), "rtf");

  // Вивести символ c туди, куди веде поточна група: у буфер властивості
  // (cap), у основний текст, або нікуди (skip). cap має пріоритет над
  // skip, бо {\info ...} позначено skip, а {\author ...} лежить усередині.
#define RTF_EMIT(c)                                     \
  do                                                    \
  {                                                     \
    if (st[sp].cap)                                     \
      put_cp(&capb[st[sp].cap], (c));                   \
    else if (!st[sp].skip)                              \
      put_cp(o, (c));                                   \
  } while (0)

  while (
    i < n
    && !o->full
  )
  {
    uint8_t c = d[i];
    if (c == '{')
    {
      if (sp < 255)
      {
        st[sp + 1] = st[sp];
        sp++;
      }
      else
        st[sp].skip = 1;  // абсурдна вкладеність: решту цієї групи відкидаємо
      i++;
      continue;
    }
    if (c == '}')
    {
      if (sp > 0)
        sp--;
      pending = 0;  // запасні символи \u не виходять за межі групи
      i++;
      continue;
    }
    if (
      c == '\r'
      || c == '\n'
    )
    {
      i++;  // сирі переноси в RTF - лише форматування файлу, не текст
      continue;
    }
    if (c != '\\')
    {
      i++;
      if (pending > 0)
      {
        pending--;  // запасний символ після \u: пропускаємо
        continue;
      }
      RTF_EMIT(cp_byte(c, rtf_codepage(cp, saw204)));
      continue;
    }
    // керівна послідовність: '\' + щонайменше один байт
    if (i + 1 >= n)
      break;
    uint8_t c1 = d[i + 1];
    if (
      c1 == '\\'
      || c1 == '{'
      || c1 == '}'
    )
    {
      // екранований символ: \\ \{ \}
      i += 2;
      if (pending > 0)
      {
        pending--;
        continue;
      }
      RTF_EMIT(c1);
      continue;
    }
    if (c1 == '\'')
    {
      // \'hh: байт у кодовій сторінці документа; d[i+2], d[i+3] - дві
      // шістнадцяткові цифри. Некоректне \' пропускається (2 байти).
      uint32_t v = 0;
      int ok = i + 3 < n;
      for (int k = 2; ok && k < 4; k++)
      {
        uint8_t h = d[i + k];
        v <<= 4;
        if (
          h >= '0'
          && h <= '9'
        )
          v |= h - '0';
        else if (
          h >= 'a'
          && h <= 'f'
        )
          v |= h - 'a' + 10;
        else if (
          h >= 'A'
          && h <= 'F'
        )
          v |= h - 'A' + 10;
        else
          ok = 0;
      }
      i += ok ? 4 : 2;
      if (!ok)
        continue;
      if (pending > 0)
      {
        pending--;
        continue;
      }
      RTF_EMIT(cp_byte((uint8_t) v, rtf_codepage(cp, saw204)));
      continue;
    }
    if (c1 == '*')
    {
      st[sp].skip = 1;  // \* - призначення, яке можна ігнорувати
      i += 2;
      continue;
    }
    if (c1 == '~')
    {
      i += 2;
      RTF_EMIT(0xA0);  // нерозривний пробіл
      continue;
    }
    if (c1 == '_')
    {
      i += 2;
      RTF_EMIT('-');  // нерозривний дефіс
      continue;
    }
    if (
      c1 == '-'
      || c1 == ':'
      || c1 == '|'
    )
    {
      // \- м'який перенос, \: підзапис покажчика, \| формула: не текст
      i += 2;
      continue;
    }
    if (
      c1 == '\r'
      || c1 == '\n'
    )
    {
      i += 2;
      RTF_EMIT('\n');  // '\' перед переносом = \par
      continue;
    }
    if (!((c1 >= 'a' && c1 <= 'z') || (c1 >= 'A' && c1 <= 'Z')))
    {
      i += 2;  // інший керівний символ: ігноруємо
      continue;
    }
    // керівне слово: літери (не більше 32), потім необов'язковий параметр
    // -?цифри, потім необов'язковий пробіл-роздільник
    size_t ws = i + 1, we = ws;
    while (
      we < n
      && we - ws < 32
      && (
        (
          d[we] >= 'a'
          && d[we] <= 'z'
        )
        || (
          d[we] >= 'A'
          && d[we] <= 'Z'
        )
      )
    )
      we++;
    char word[33];
    size_t wl = we - ws;
    memcpy(word, d + ws, wl);
    word[wl] = '\0';
    long param = 0;
    int has_param = 0, neg = 0;
    size_t k = we;
    if (
      k < n
      && d[k] == '-'
    )
    {
      neg = 1;
      k++;
    }
    // не більше 11 байтів після слова разом з '-' (тобто 10 або 11 цифр)
    while (
      k < n
      && d[k] >= '0'
      && d[k] <= '9'
      && k - we < 11
    )
    {
      param = param * 10 + (d[k] - '0');
      has_param = 1;
      k++;
    }
    if (neg)
      param = -param;
    if (
      !has_param
      && neg
    )
      k--;  // самотній '-' не належить до слова
    if (
      k < n
      && d[k] == ' '
    )
      k++;  // пробіл-роздільник належить до керівного слова
    i = k;

    if (strcmp(word, "bin") == 0)
    {
      // \binN: далі N байтів сирих бінарних даних - пропускаємо, не
      // виходячи за кінець буфера
      if (
        has_param
        && param > 0
      )
        i = ((size_t) param > n - i) ? n : i + (size_t) param;
      continue;
    }
    if (strcmp(word, "ansicpg") == 0)
    {
      cp = (int) param;
      continue;
    }
    if (strcmp(word, "fcharset") == 0)
    {
      if (param == 204)  // 204 = RUSSIAN_CHARSET (кирилиця)
        saw204 = 1;
      continue;
    }
    if (strcmp(word, "uc") == 0)
    {
      // обмежуємо 0..10, щоб ворожий \uc не "з'їв" увесь текст
      st[sp].uc = (int) (param < 0 ? 0 : (param > 10 ? 10 : param));
      continue;
    }
    if (strcmp(word, "u") == 0)
    {
      // \uN - знаковий 16-бітний параметр: від'ємні значення означають
      // символи U+8000..U+FFFF
      long v = param < 0 ? param + 65536 : param;
      pending = st[sp].uc;
      // сурогатна пара приходить як два слова \u: склеюємо їх
      if (
        v >= 0xD800
        && v <= 0xDBFF
      )
      {
        hi = (uint32_t) v;
        continue;
      }
      if (
        v >= 0xDC00
        && v <= 0xDFFF
        && hi
      )
      {
        RTF_EMIT(0x10000 + ((hi - 0xD800) << 10) + ((uint32_t) v - 0xDC00));
        hi = 0;
        continue;
      }
      hi = 0;
      RTF_EMIT((uint32_t) v);
      continue;
    }
    if (strcmp(word, "author") == 0)
    {
      st[sp].cap = RTF_CAP_AUTHOR;
      continue;
    }
    if (strcmp(word, "operator") == 0)
    {
      st[sp].cap = RTF_CAP_OPERATOR;
      continue;
    }
    if (strcmp(word, "title") == 0)
    {
      st[sp].cap = RTF_CAP_TITLE;
      continue;
    }
    if (name_in(word, wl, RTF_SKIP))
    {
      st[sp].skip = 1;
      continue;
    }
    if (
      st[sp].skip
      && !st[sp].cap
    )
      continue;
    // керівні слова, що дають символ
    if (
      !strcmp(word, "par")
      || !strcmp(word, "line")
      || !strcmp(word, "sect")
      || !strcmp(word, "page")
      || !strcmp(word, "row")
    )
      RTF_EMIT('\n');
    else if (
      !strcmp(word, "cell")
      || !strcmp(word, "tab")
    )
      RTF_EMIT('\t');
    else if (!strcmp(word, "emdash"))
      RTF_EMIT(0x2014);
    else if (!strcmp(word, "endash"))
      RTF_EMIT(0x2013);
    else if (!strcmp(word, "lquote"))
      RTF_EMIT(0x2018);
    else if (!strcmp(word, "rquote"))
      RTF_EMIT(0x2019);
    else if (!strcmp(word, "ldblquote"))
      RTF_EMIT(0x201C);
    else if (!strcmp(word, "rdblquote"))
      RTF_EMIT(0x201D);
    else if (!strcmp(word, "bullet"))
      RTF_EMIT(0x2022);
  }
#undef RTF_EMIT

  if (capb[RTF_CAP_AUTHOR].b.p)
    copy_meta(t->author, sizeof(t->author), (const char*) capb[RTF_CAP_AUTHOR].b.p,
              capb[RTF_CAP_AUTHOR].b.len);
  if (capb[RTF_CAP_OPERATOR].b.p)
    copy_meta(t->last_modified_by, sizeof(t->last_modified_by),
              (const char*) capb[RTF_CAP_OPERATOR].b.p, capb[RTF_CAP_OPERATOR].b.len);
  if (capb[RTF_CAP_TITLE].b.p)
    copy_meta(t->title, sizeof(t->title), (const char*) capb[RTF_CAP_TITLE].b.p,
              capb[RTF_CAP_TITLE].b.len);
  for (int q = 0; q < 4; q++) docscan_buf_free(&capb[q].b);
  return DOCSCAN_TEXT_OK;
}

// ------------------------------------------------ OLE SummaryInformation --

// Ідентифікатори властивостей SummaryInformation ([MS-OLEPS] 2.25.1) та
// типи значень (VARTYPE, [MS-OLEPS] 2.15), які ми читаємо.
enum
{
  PIDSI_CODEPAGE = 1,       // PID_CODEPAGE: кодова сторінка рядків набору
  PIDSI_TITLE = 2,
  PIDSI_AUTHOR = 4,
  PIDSI_LASTAUTHOR = 8,
  PIDSI_CREATE_DTM = 12,
  PIDSI_LASTSAVE_DTM = 13,
  OLE_VT_I2 = 0x0002,
  OLE_VT_LPSTR = 0x001E,
  OLE_VT_FILETIME = 0x0040
};

// Рядок VT_LPSTR за зсувом o у потоці s[0..n) -> out (через copy_meta).
// cp - кодова сторінка набору: 1200 = UTF-16LE, 65001 = UTF-8, 1251,
// інше - як 1252. Довжина понад 4096 байтів або за межами потоку -
// властивість ігнорується (out не змінюється).
static void ole_string(const uint8_t* s, size_t n, size_t o, int cp, char* out, size_t osz)
{
  // VT_LPSTR: u32 кількість байтів (разом з NUL) + байти в кодовій
  // сторінці набору властивостей
  uint32_t cnt = rd32(s, n, o);
  if (
    cnt == 0
    || cnt > 4096
    || o + 4 + cnt > n
  )
    return;
  tout b = {{0}, 0, 0};
  const uint8_t* p = s + o + 4;
  if (cp == 1200)
    put_utf16le(&b, p, cnt / 2, NULL, NULL);
  else if (cp == 65001)
    put_bytes(&b, (const char*) p, cnt);
  else
    for (uint32_t i = 0; i < cnt; i++) put_cp(&b, cp_byte(p[i], cp == 1251 ? 1251 : 1252));
  if (b.b.p)
  {
    // значення закінчується NUL усередині cnt: беремо до нього
    size_t l = strnlen((const char*) b.b.p, b.b.len);
    copy_meta(out, osz, (const char*) b.b.p, l);
  }
  docscan_buf_free(&b.b);
}

// Властивості doc/xls/ppt з потоку "\005SummaryInformation" ([MS-OLEPS]):
// назва, автор, хто змінював, дати створення / збереження. Потік
// обмежено 1 МіБ, кількість властивостей - 256. Будь-яка невідповідність
// заголовка - властивості просто не заповнюються.
static void ole_summary(const uint8_t* data, size_t size, docscan_text_t* t)
{
  size_t n = 0;
  uint8_t* s = docscan_cfb_get_stream(data, size, "\x05SummaryInformation", 1u << 20, &n);
  if (s == NULL)
    return;
  // PropertySetStream ([MS-OLEPS] 2.21): ByteOrder (2) = 0xFFFE, Version
  // (2), SystemIdentifier (4), CLSID (16), NumPropertySets (4), FMTID0
  // (16), Offset0 (4) - тобто зсув першого набору лежить за адресою 44, а
  // сам набір не може починатися раніше 48
  uint32_t off = rd32(s, n, 44);
  if (
    rd16(s, n, 0) != 0xFFFE
    || off < 48
    || off + 8 > n
  )
  {
    free(s);
    return;
  }
  // PropertySet: Size (4), NumProperties (4), потім масив пар
  // PropertyIdentifierAndOffset {PID u32, Offset u32} (8 байтів кожна);
  // зсув значення відраховується від початку набору (off). Значення
  // TypedPropertyValue: Type u16, Padding u16, далі дані (тобто +4).
  uint32_t cnt = rd32(s, n, off + 4);
  if (cnt > 256)
    cnt = 256;
  int cp = 1252;
  // прохід 1: кодова сторінка (PID 1, VT_I2) - вона може стояти після
  // рядків, тому шукаємо її окремо до читання рядків
  for (uint32_t i = 0; i < cnt; i++)
  {
    uint32_t pid = rd32(s, n, off + 8 + i * 8);
    uint32_t po = off + rd32(s, n, off + 12 + i * 8);
    if (
      pid == PIDSI_CODEPAGE
      && rd16(s, n, po) == OLE_VT_I2
    )
      cp = rd16(s, n, po + 4);
  }
  // прохід 2: рядки та дати
  for (uint32_t i = 0; i < cnt; i++)
  {
    uint32_t pid = rd32(s, n, off + 8 + i * 8);
    size_t po = (size_t) off + rd32(s, n, off + 12 + i * 8);
    uint16_t vt = rd16(s, n, po);
    if (vt == OLE_VT_LPSTR)
    {
      if (pid == PIDSI_TITLE)
        ole_string(s, n, po + 4, cp, t->title, sizeof(t->title));
      else if (pid == PIDSI_AUTHOR)
        ole_string(s, n, po + 4, cp, t->author, sizeof(t->author));
      else if (pid == PIDSI_LASTAUTHOR)
        ole_string(s, n, po + 4, cp, t->last_modified_by, sizeof(t->last_modified_by));
    }
    else if (
      vt == OLE_VT_FILETIME
      && po + 12 <= n
    )
    {
      // FILETIME: dwLowDateTime (po+4), dwHighDateTime (po+8)
      uint64_t ft = (uint64_t) rd32(s, n, po + 4) | ((uint64_t) rd32(s, n, po + 8) << 32);
      if (pid == PIDSI_CREATE_DTM)
        filetime_iso(ft, t->created_at, sizeof(t->created_at));
      else if (pid == PIDSI_LASTSAVE_DTM)
        filetime_iso(ft, t->modified_at, sizeof(t->modified_at));
    }
  }
  free(s);
}

// ------------------------------------------------------------- Word .doc --

// Поля та константи FIB (File Information Block) на початку потоку
// WordDocument, [MS-DOC] 2.5.1. Зсуви фіксовані, бо FibBase (32 байти),
// FibRgW97 (csw = 14 слів) і FibRgLw97 (cslw = 22 dword) мають у Word 97+
// незмінний розмір: FibRgFcLcb97 починається з 0x9A, а пара fcClx/lcbClx
// - її 34-й запис (індекс 33): 0x9A + 33 * 8 = 0x1A2.
enum
{
  FIB_OFF_WIDENT = 0x0000,     // wIdent, має бути 0xA5EC
  FIB_OFF_NFIB = 0x0002,       // nFib, версія формату
  FIB_OFF_FLAGS = 0x000A,      // біти fDot .. fObfuscated
  FIB_OFF_FCCLX = 0x01A2,      // fcClx: зсув CLX у потоці Table
  FIB_OFF_LCBCLX = 0x01A6,     // lcbClx: розмір CLX
  FIB_MIN_SIZE = 0x01AA,       // кінець lcbClx: менший FIB нам не годиться
  FIB_WIDENT = 0xA5EC,
  FIB_NFIB_WORD97 = 0x00C1,    // nFib Word 97; менше - Word 6/95 і старші
  FIB_F_ENCRYPTED = 0x0100,    // fEncrypted (біт 8): RC4 або XOR-шифрування
  FIB_F_WHICHTBLSTM = 0x0200   // fWhichTblStm (біт 9): 1Table замість 0Table
};

// Спеціальні символи тексту Word ([MS-DOC] 2.4.1, 2.8.25).
enum
{
  WORD_CH_CELL = 0x07,         // кінець клітинки / рядка таблиці
  WORD_CH_LINE = 0x0B,         // розрив рядка (Shift+Enter)
  WORD_CH_PAGE = 0x0C,         // розрив сторінки / розділу
  WORD_CH_PARA = 0x0D,         // кінець абзацу
  WORD_CH_FIELD_BEGIN = 0x13,  // початок поля: далі інструкція
  WORD_CH_FIELD_SEP = 0x14,    // роздільник поля: далі результат
  WORD_CH_FIELD_END = 0x15,    // кінець поля
  WORD_CH_NB_HYPHEN = 0x1E     // нерозривний дефіс
};

// Найбільша глибина вкладених полів, яку відстежуємо (in_instr[1..15]).
#define WORD_MAX_FIELD_DEPTH 15

// Стан фільтра Word між символами (і між шматками piece table).
typedef struct
{
  int field_depth;
  int in_instr[16];  // для кожного рівня поля: 1, поки ми в частині-інструкції
} word_state;

// Фільтр спеціальних символів Word (cp_filter); повертає 1, якщо c
// виводиться як є. Інструкції полів (напр. HYPERLINK "...", DDEAUTO ...)
// не потрапляють у текст - лише їхній результат. Глибина вкладеності
// обмежена 15: глибші поля ділять рівень 15 (ворожий файл не вийде за
// межі масиву).
static int word_filter(uint32_t c, void* stp, tout* o)
{
  word_state* st = (word_state*) stp;
  if (c == WORD_CH_FIELD_BEGIN)  // початок поля: далі інструкція
  {
    if (st->field_depth < WORD_MAX_FIELD_DEPTH)
      st->field_depth++;
    st->in_instr[st->field_depth] = 1;
    return 0;
  }
  if (c == WORD_CH_FIELD_SEP)  // роздільник поля: далі результат
  {
    st->in_instr[st->field_depth] = 0;
    return 0;
  }
  if (c == WORD_CH_FIELD_END)  // кінець поля
  {
    if (st->field_depth > 0)
      st->field_depth--;
    return 0;
  }
  // усередині інструкції будь-якого з відкритих полів текст не виводимо
  for (int k = 1; k <= st->field_depth; k++)
    if (st->in_instr[k])
      return 0;
  if (
    c == WORD_CH_PARA
    || c == WORD_CH_LINE
    || c == WORD_CH_PAGE
  )
  {
    put_nl(o);
    return 0;
  }
  if (c == WORD_CH_CELL)
  {
    put_bytes(o, "\t", 1);
    return 0;
  }
  if (c == WORD_CH_NB_HYPHEN)
  {
    put_bytes(o, "-", 1);
    return 0;
  }
  if (
    c < 0x20
    && c != 0x09
  )
    return 0;  // картинки, позначки виносок, м'який перенос (0x1F), ...
  return 1;
}

// Word 97+ (.doc): текст збирається за piece table з CLX у потоці
// 0Table/1Table ([MS-DOC] 2.9.38 Clx, 2.8.35 PlcPcd, 2.9.177 Pcd).
// Повертає DOCSCAN_TEXT_BROKEN (немає/пошкоджені FIB, Table або CLX),
// DOCSCAN_TEXT_UNSUPPORTED (Word 6/95 і старші), DOCSCAN_TEXT_ENCRYPTED
// або DOCSCAN_TEXT_OK. Шматки, що виходять за межі WordDocument,
// обрізаються або пропускаються.
static int extract_doc(const uint8_t* data, size_t size, docscan_text_t* t, tout* o)
{
  size_t wn = 0, tn = 0;
  uint8_t* w = docscan_cfb_get_stream(data, size, "WordDocument", MAX_STREAM, &wn);
  if (w == NULL)
    return DOCSCAN_TEXT_BROKEN;
  snprintf(t->kind, sizeof(t->kind), "doc");
  int rc = DOCSCAN_TEXT_OK;
  uint16_t flags = rd16(w, wn, FIB_OFF_FLAGS);
  if (
    rd16(w, wn, FIB_OFF_WIDENT) != FIB_WIDENT
    || wn < FIB_MIN_SIZE
  )
    rc = DOCSCAN_TEXT_BROKEN;
  else if (rd16(w, wn, FIB_OFF_NFIB) < FIB_NFIB_WORD97)
    rc = DOCSCAN_TEXT_UNSUPPORTED;  // Word 6/95 і старші: тут немає piece table
  else if (flags & FIB_F_ENCRYPTED)
    rc = DOCSCAN_TEXT_ENCRYPTED;
  if (rc != DOCSCAN_TEXT_OK)
  {
    free(w);
    return rc;
  }
  uint8_t* tb = docscan_cfb_get_stream(
      data, size, (flags & FIB_F_WHICHTBLSTM) ? "1Table" : "0Table", MAX_STREAM, &tn);
  uint32_t fcClx = rd32(w, wn, FIB_OFF_FCCLX), lcbClx = rd32(w, wn, FIB_OFF_LCBCLX);
  // сума в uint64_t, щоб fcClx + lcbClx не переповнилось; 5 байтів -
  // найменший Pcdt (тип 1 + lcb 4)
  if (
    tb == NULL
    || (uint64_t) fcClx + lcbClx > tn
    || lcbClx < 5
  )
  {
    free(w);
    free(tb);
    return DOCSCAN_TEXT_BROKEN;
  }
  // CLX: Prc* (0x01, cb u16, grpprl), потім Pcdt (0x02, lcb u32, PlcPcd).
  // Prc пропускаємо: 1 байт типу + 2 байти cb + cb байтів grpprl. Кожен
  // крок збільшує p щонайменше на 3, тож цикл скінченний.
  size_t p = fcClx, end = (size_t) fcClx + lcbClx;
  while (
    p < end
    && tb[p] == 0x01
  )
    p += 3 + rd16(tb, tn, p + 1);
  if (
    p + 5 > end
    || tb[p] != 0x02
  )
  {
    free(w);
    free(tb);
    return DOCSCAN_TEXT_BROKEN;
  }
  uint32_t lcb = rd32(tb, tn, p + 1);
  size_t plc = p + 5;
  // 16 = найменший PlcPcd з одним шматком (2 CP + 1 PCD = 4*2 + 8)
  if (
    lcb < 16
    || plc + lcb > end
  )
  {
    free(w);
    free(tb);
    return DOCSCAN_TEXT_BROKEN;
  }
  // PlcPcd: (n+1) CP (по 4 байти) + n PCD (по 8 байтів)  =>  lcb = 4 + 12n
  size_t npc = (lcb - 4) / 12;
  word_state ws;
  memset(&ws, 0, sizeof(ws));
  for (size_t k = 0; k < npc && !o->full; k++)
  {
    // шматок k охоплює символи [cp0, cp1); порожній/обернений - пропуск
    uint32_t cp0 = rd32(tb, tn, plc + k * 4), cp1 = rd32(tb, tn, plc + (k + 1) * 4);
    if (cp1 <= cp0)
      continue;
    size_t nch = cp1 - cp0;
    // Pcd: 2 байти прапорців, потім FcCompressed (u32), потім prm (2)
    uint32_t fc = rd32(tb, tn, plc + (npc + 1) * 4 + k * 8 + 2);
    if (fc & 0x40000000)  // біт fCompressed
    {
      // "стиснений": один байт на символ (Windows-1252) за адресою fc/2
      size_t at = (fc & 0x3FFFFFFF) / 2;
      if (at >= wn)
        continue;
      if (nch > wn - at)
        nch = wn - at;
      for (size_t q = 0; q < nch && !o->full; q++)
      {
        uint32_t c = cp_byte(w[at + q], 1252);
        if (word_filter(c, &ws, o))
          put_cp(o, c);
      }
    }
    else
    {
      // UTF-16LE, два байти на символ від fc; обрізаємо кінцем потоку
      size_t at = fc;
      if (at >= wn)
        continue;
      if (nch > (wn - at) / 2)
        nch = (wn - at) / 2;
      put_utf16le(o, w + at, nch, word_filter, &ws);
    }
  }
  free(w);
  free(tb);
  ole_summary(data, size, t);
  return DOCSCAN_TEXT_OK;
}

// ----------------------------------------------------------- Excel .xls --

// Типи записів BIFF8 ([MS-XLS] 2.3), які нам потрібні. Кожен запис:
// u16 тип, u16 довжина даних, далі дані (не більше 8224 байтів; довші
// структури продовжуються записами CONTINUE).
enum
{
  BIFF_FILEPASS = 0x002F,  // книга зашифрована
  BIFF_CONTINUE = 0x003C,  // продовження даних попереднього запису
  BIFF_SST = 0x00FC        // Shared String Table: усі текстові клітинки
};

// Найбільше записів верхнього рівня, які переглядаємо в Workbook.
#define BIFF_MAX_RECORDS 10000000

// Читач таблиці рядків SST крізь записи CONTINUE.
typedef struct
{
  const uint8_t* s;  // потік Workbook
  size_t n;
  size_t rec;        // зсув заголовка поточного запису
  size_t pos;        // позиція читання в потоці
  size_t rec_end;    // кінець даних поточного запису
  int ok;            // 0 - даних більше немає (далі не CONTINUE або кінець)
} biff_rd;

// Перейти до наступного запису CONTINUE; 1 - успішно, 0 - наступний
// запис не CONTINUE або виходить за потік (тоді ok = 0). Довжина запису
// обрізається кінцем потоку.
static int biff_next(biff_rd* r)
{
  size_t h = r->rec_end;
  if (
    h + 4 > r->n
    || rd16(r->s, r->n, h) != BIFF_CONTINUE
  )
  {
    r->ok = 0;
    return 0;
  }
  r->rec = h;
  r->pos = h + 4;
  r->rec_end = r->pos + rd16(r->s, r->n, h + 2);
  if (r->rec_end > r->n)
    r->rec_end = r->n;
  return 1;
}

// Гарантує, що want байтів поля фіксованої довжини доступні поспіль від
// r->pos (за потреби переходить у наступний CONTINUE, якщо поточний
// запис вичерпано повністю). 1 - доступні, 0 - ні.
static int biff_avail(biff_rd* r, size_t want)
{
  while (
    r->ok
    && r->pos + want > r->rec_end
  )
  {
    if (r->pos < r->rec_end)
      return 0;  // поле розірване між записами: для полів фіксованої довжини не очікується
    if (!biff_next(r))
      return 0;
  }
  return r->ok;
}

// Пропустити n байтів даних, переходячи через межі записів CONTINUE
// (форматування rich-text і ExtRst рядка SST).
static void biff_skip(biff_rd* r, size_t n)
{
  while (
    r->ok
    && n > 0
  )
  {
    size_t a = r->rec_end - r->pos;
    if (a == 0)
    {
      if (!biff_next(r))
        return;
      continue;
    }
    size_t k = a < n ? a : n;
    r->pos += k;
    n -= k;
  }
}

// Excel 97+ (.xls, BIFF8): текст береться лише з SST - туди Excel складає
// всі текстові значення клітинок (числа й формули не беруться). Потік
// "Book" без "Workbook" - це BIFF5 (Excel 95) -> DOCSCAN_TEXT_UNSUPPORTED.
// FILEPASS перед SST -> DOCSCAN_TEXT_ENCRYPTED. Книга без SST - не
// помилка: "порожньо" вирішить finalize().
static int extract_xls(const uint8_t* data, size_t size, docscan_text_t* t, tout* o)
{
  size_t n = 0;
  uint8_t* s = docscan_cfb_get_stream(data, size, "Workbook", MAX_STREAM, &n);
  if (s == NULL)
  {
    // free(s) до перевірки s - навмисно: важить лише, чи потік існував
    s = docscan_cfb_get_stream(data, size, "Book", MAX_STREAM, &n);
    free(s);
    return s ? DOCSCAN_TEXT_UNSUPPORTED : DOCSCAN_TEXT_BROKEN;  // BIFF5: Excel 95
  }
  snprintf(t->kind, sizeof(t->kind), "xls");
  int rc = DOCSCAN_TEXT_EMPTY, guard = 0;
  size_t h = 0;  // зсув заголовка поточного запису верхнього рівня
  while (
    h + 4 <= n
    && guard++ < BIFF_MAX_RECORDS
  )
  {
    uint16_t type = rd16(s, n, h), len = rd16(s, n, h + 2);
    if (type == BIFF_FILEPASS)
    {
      rc = DOCSCAN_TEXT_ENCRYPTED;
      break;
    }
    if (type == BIFF_SST)
    {
      biff_rd r = {s, n, h, h + 4, h + 4 + len, 1};
      if (r.rec_end > n)
        r.rec_end = n;
      // заголовок SST ([MS-XLS] 2.4.265): cstTotal u32, cstUnique u32
      if (!biff_avail(&r, 8))
        break;
      uint32_t uniq = rd32(s, n, r.pos + 4);
      r.pos += 8;
      rc = DOCSCAN_TEXT_OK;
      // далі cstUnique структур XLUnicodeRichExtendedString
      // ([MS-XLS] 2.5.293): cch u16, прапорці u8, [cRun u16], [cbExtRst
      // u32], символи, [cRun * 4 байти форматування], [ExtRst]
      for (uint32_t k = 0; k < uniq && r.ok && !o->full; k++)
      {
        if (!biff_avail(&r, 3))
          break;
        uint16_t cch = rd16(s, n, r.pos);
        uint8_t fl = s[r.pos + 2];
        r.pos += 3;
        uint16_t runs = 0;
        uint32_t ext = 0;
        if (fl & 0x08)  // fRichSt: є cRun
        {
          if (!biff_avail(&r, 2))
            break;
          runs = rd16(s, n, r.pos);
          r.pos += 2;
        }
        if (fl & 0x04)  // fExtSt: є cbExtRst
        {
          if (!biff_avail(&r, 4))
            break;
          ext = rd32(s, n, r.pos);
          r.pos += 4;
        }
        int wide = fl & 0x01;  // fHighByte: 1 - UTF-16LE, 0 - Latin-1 по байту
        size_t left = cch;
        while (
          left > 0
          && r.ok
          && !o->full
        )
        {
          if (r.pos >= r.rec_end)
          {
            // символи продовжуються в наступному записі, який починається
            // з власного прапорця "high byte" (ширина може змінитись)
            if (
              !biff_next(&r)
              || r.pos >= r.rec_end
            )
              break;
            wide = s[r.pos] & 0x01;
            r.pos++;
          }
          size_t avail = (r.rec_end - r.pos) / (wide ? 2 : 1);
          size_t k2 = avail < left ? avail : left;
          if (k2 == 0)
          {
            // лишився 1 непарний байт при wide: відкидаємо, ідемо далі
            r.pos = r.rec_end;
            continue;
          }
          if (wide)
            put_utf16le(o, s + r.pos, k2, NULL, NULL);
          else
            for (size_t q = 0; q < k2; q++) put_cp(o, s[r.pos + q]);  // Latin-1
          r.pos += k2 * (wide ? 2 : 1);
          left -= k2;
        }
        put_nl(o);
        biff_skip(&r, (size_t) runs * 4);  // FormatRun по 4 байти
        biff_skip(&r, ext);
      }
      break;  // SST у книзі один: далі не шукаємо
    }
    h += 4 + (size_t) len;
  }
  free(s);
  if (
    rc == DOCSCAN_TEXT_OK
    || rc == DOCSCAN_TEXT_EMPTY
  )
    ole_summary(data, size, t);
  return rc == DOCSCAN_TEXT_EMPTY ? DOCSCAN_TEXT_OK : rc;  // "порожньо" вирішує finalize
}

// ------------------------------------------------------ PowerPoint .ppt --

// Типи записів PowerPoint ([MS-PPT] 2.13.24 RecordType), які нам потрібні.
enum
{
  PPT_RT_MAIN_MASTER = 0x03F8,      // MainMaster: зразок слайдів
  PPT_RT_TEXT_CHARS_ATOM = 0x0FA0,  // TextCharsAtom: текст UTF-16LE
  PPT_RT_TEXT_BYTES_ATOM = 0x0FA8,  // TextBytesAtom: молодші байти UTF-16
  PPT_RT_HANDOUT = 0x0FC9           // Handout: зразок видач
};

// Найбільше записів, які ppt_records обходить за весь файл, і найбільша
// глибина вкладених контейнерів (захист від "бомб" і рекурсії).
#define PPT_MAX_RECORDS 5000000
#define PPT_MAX_DEPTH 32

// Фільтр символів PowerPoint (cp_filter): \r (0x0D) і вертикальна
// табуляція (0x0B, розрив рядка) -> \n; інші керівні, крім \t, відкидаються.
static int ppt_filter(uint32_t c, void* st, tout* o)
{
  (void) st;
  if (
    c == 0x0D
    || c == 0x0B
  )
  {
    put_nl(o);
    return 0;
  }
  return c >= 0x20 || c == 0x09;
}

// PowerPoint 97 зберігає текст заповнювачів заголовка/тіла двічі: у
// SlideListWithText документа і в малюнку слайда (OfficeArt client
// textbox). Атом, чиї байти вже траплялися, пропускається.
// PPT_SEEN - скільки хешів пам'ятаємо; після заповнення нові атоми
// виводяться завжди (дублікати можливі, текст не губиться).
#define PPT_SEEN 8192
typedef struct
{
  uint64_t h[PPT_SEEN];
  int n;
} ppt_seen;

// 1, якщо атом (тип type, байти p[0..n)) трапився вперше (і запам'ятовує
// його), 0 - якщо такий уже був. Хеш - у стилі FNV-1a 64 біти (prime
// 1099511628211) з типом, змішаним у початкове значення. Увага: тут
// 1469598103934665603, а стандартний offset basis FNV - 14695981039346656037
// (на одну цифру довший); для дедуплікації це неважливо, змінювати не
// варто, щоб не змінити вихід. Пошук лінійний: не більше PPT_SEEN порівнянь.
static int ppt_first(ppt_seen* seen, uint16_t type, const uint8_t* p, size_t n)
{
  uint64_t h = 1469598103934665603ULL ^ type;
  for (size_t i = 0; i < n; i++) h = (h ^ p[i]) * 1099511628211ULL;
  for (int i = 0; i < seen->n; i++)
    if (seen->h[i] == h)
      return 0;
  if (seen->n < PPT_SEEN)
    seen->h[seen->n++] = h;
  return 1;
}

// Рекурсивний обхід записів PowerPoint у s[from..to): контейнери
// (recVer == 0xF) обходяться вглиб до PPT_MAX_DEPTH, з текстових атомів
// береться текст. guard - спільний лічильник записів на весь файл.
// Запис, довжина якого виходить за to, обрізається до to.
static void ppt_records(
    const uint8_t* s,
    size_t from,
    size_t to,
    tout* o,
    int depth,
    int* guard,
    ppt_seen* seen)
{
  size_t p = from;
  while (
    p + 8 <= to
    && !o->full
    && (*guard)++ < PPT_MAX_RECORDS
  )
  {
    // RecordHeader ([MS-PPT] 2.3.1): recVer (4 біти) + recInstance (12
    // біт) у u16, recType u16, recLen u32; дані йдуть одразу за ним
    uint16_t verinst = rd16(s, to, p);
    uint16_t type = rd16(s, to, p + 2);
    uint32_t len = rd32(s, to, p + 4);
    size_t body = p + 8;
    if ((uint64_t) body + len > to)
      len = (uint32_t) (to - body);
    if (
      type == PPT_RT_MAIN_MASTER
      || type == PPT_RT_HANDOUT
    )
    {
      // MainMaster / Handout: "Click to edit Master title style" тощо -
      // службовий текст зразків, пропускаємо разом з усім вмістом
    }
    else if (
      (verinst & 0x0F) == 0x0F
      && depth < PPT_MAX_DEPTH
    )
      ppt_records(s, body, body + len, o, depth + 1, guard, seen);  // контейнер
    else if (
      (
        type == PPT_RT_TEXT_CHARS_ATOM
        || type == PPT_RT_TEXT_BYTES_ATOM
      )
      && !ppt_first(seen, type, s + body, len)
    )
    {
      // той самий текст ще раз (копія заповнювача). ppt_first викликається
      // лише для текстових атомів - саме він запам'ятовує атом
    }
    else if (type == PPT_RT_TEXT_CHARS_ATOM)  // TextCharsAtom: UTF-16LE
    {
      put_utf16le(o, s + body, len / 2, ppt_filter, NULL);
      put_nl(o);
    }
    else if (type == PPT_RT_TEXT_BYTES_ATOM)  // TextBytesAtom: молодші байти UTF-16
    {
      for (uint32_t q = 0; q < len; q++)
        if (ppt_filter(s[body + q], NULL, o))
          put_cp(o, s[body + q]);
      put_nl(o);
    }
    p = body + len;
  }
}

// PowerPoint 97+ (.ppt): текст з атомів потоку "PowerPoint Document".
// Таблицю ppt_seen (~64 КБ) виділяємо в купі, не на стеку.
static int extract_ppt(const uint8_t* data, size_t size, docscan_text_t* t, tout* o)
{
  size_t n = 0;
  uint8_t* s = docscan_cfb_get_stream(data, size, "PowerPoint Document", MAX_STREAM, &n);
  if (s == NULL)
    return DOCSCAN_TEXT_BROKEN;
  snprintf(t->kind, sizeof(t->kind), "ppt");
  int guard = 0;
  ppt_seen* seen = (ppt_seen*) calloc(1, sizeof(ppt_seen));
  if (seen == NULL)
  {
    free(s);
    return DOCSCAN_TEXT_NOMEM;
  }
  ppt_records(s, 0, n, o, 0, &guard, seen);
  free(seen);
  free(s);
  ole_summary(data, size, t);
  return DOCSCAN_TEXT_OK;
}

// ------------------------------------------------------------ plain text --

// txt/csv: кодування за BOM (EF BB BF - UTF-8, FF FE - UTF-16LE,
// FE FF - UTF-16BE); без BOM - UTF-8, якщо весь файл валідний UTF-8,
// інакше Windows-1251. Непарний останній байт UTF-16 відкидається.
// Невалідний UTF-8 після BOM виправить finalize() (U+FFFD).
static int extract_plain(const uint8_t* d, size_t n, docscan_text_t* t, tout* o, const char* ext)
{
  snprintf(t->kind, sizeof(t->kind), "%s", ext);
  if (
    n >= 3
    && d[0] == 0xEF
    && d[1] == 0xBB
    && d[2] == 0xBF
  )
    put_bytes(o, (const char*) d + 3, n - 3);
  else if (
    n >= 2
    && d[0] == 0xFF
    && d[1] == 0xFE
  )
    put_utf16le(o, d + 2, (n - 2) / 2, NULL, NULL);
  else if (
    n >= 2
    && d[0] == 0xFE
    && d[1] == 0xFF
  )
  {
    // UTF-16BE: міняємо байти місцями в тимчасовій LE-копії
    size_t m = (n - 2) / 2;
    uint8_t* le = (uint8_t*) malloc(m * 2 + 1);
    if (le == NULL)
      return DOCSCAN_TEXT_NOMEM;
    for (size_t i = 0; i < m; i++)
    {
      le[2 * i] = d[2 + 2 * i + 1];
      le[2 * i + 1] = d[2 + 2 * i];
    }
    put_utf16le(o, le, m, NULL, NULL);
    free(le);
  }
  else if (is_valid_utf8(d, n))
    put_bytes(o, (const char*) d, n);
  else
    for (size_t i = 0; i < n && !o->full; i++) put_cp(o, cp_byte(d[i], 1251));
  return DOCSCAN_TEXT_OK;
}

// ------------------------------------------------------------------ API --

// Публічна точка входу (див. <yara/docscan_critical.h>). Витягує текст і
// властивості data[0..size) у *out (out завжди спершу обнуляється). Тип
// визначається за сигнатурою; ext (без крапки, напр. "txt") важить лише
// для файлів без відомої сигнатури. Код повернення DOCSCAN_TEXT_*; лише
// при DOCSCAN_TEXT_OK out->text - виділений рядок (звільняти через
// docscan_text_free), інакше out->text == NULL. Властивості (автор тощо)
// можуть бути заповнені й при коді, відмінному від OK.
int docscan_text_extract(
    const uint8_t* data,
    size_t size,
    const char* ext,
    docscan_text_t* out)
{
  memset(out, 0, sizeof(*out));
  if (ext == NULL)
    ext = "";
  if (
    data == NULL
    || size == 0
  )
    return DOCSCAN_TEXT_EMPTY;

  tout o = {{0}, 0, 0};
  int rc;
  switch (docscan_detect_magic(data, size))
  {
  case DOCSCAN_TYPE_OOXML:
    rc = extract_zip(data, size, out, &o);
    break;
  case DOCSCAN_TYPE_OLE:
    // за головним потоком, а не за розширенням
    if (docscan_cfb_has_stream(data, size, "EncryptedPackage"))
      rc = DOCSCAN_TEXT_ENCRYPTED;  // docx/xlsx/pptx під паролем (обгортка CFB)
    else if (docscan_cfb_has_stream(data, size, "WordDocument"))
      rc = extract_doc(data, size, out, &o);
    else if (
      docscan_cfb_has_stream(data, size, "Workbook")
      || docscan_cfb_has_stream(data, size, "Book")
    )
      rc = extract_xls(data, size, out, &o);
    else if (docscan_cfb_has_stream(data, size, "PowerPoint Document"))
      rc = extract_ppt(data, size, out, &o);
    else
      rc = DOCSCAN_TEXT_UNSUPPORTED;  // msg, vbaProject.bin, ...
    break;
  case DOCSCAN_TYPE_RTF:
    rc = extract_rtf(data, size, out, &o);
    break;
  case DOCSCAN_TYPE_UNKNOWN:
    if (
      strcmp(ext, "txt") == 0
      || strcmp(ext, "csv") == 0
    )
      rc = extract_plain(data, size, out, &o, ext);
    else
      rc = DOCSCAN_TEXT_UNSUPPORTED;
    break;
  default:  // pdf, lnk: тексту (поки що) не підтримуємо
    rc = DOCSCAN_TEXT_UNSUPPORTED;
  }

  // нестача пам'яті будь-де під час витягування перекриває інший код
  if (o.oom)
    rc = DOCSCAN_TEXT_NOMEM;
  if (rc == DOCSCAN_TEXT_OK)
    rc = finalize(out, &o.b);
  docscan_buf_free(&o.b);
  if (rc != DOCSCAN_TEXT_OK)
  {
    free(out->text);
    out->text = NULL;
    out->len = 0;
  }
  return rc;
}

// Звільняє текст з docscan_text_extract; t == NULL допустимо, повторний
// виклик безпечний.
void docscan_text_free(docscan_text_t* t)
{
  if (t == NULL)
    return;
  free(t->text);
  t->text = NULL;
  t->len = 0;
}

// Код DOCSCAN_TEXT_* -> короткий англійський опис для повідомлень CLI
// (рядки - частина виводу, не перекладати).
const char* docscan_text_strerror(int code)
{
  switch (code)
  {
  case DOCSCAN_TEXT_OK:
    return "ok";
  case DOCSCAN_TEXT_UNSUPPORTED:
    return "format without text support";
  case DOCSCAN_TEXT_EMPTY:
    return "no text in the document";
  case DOCSCAN_TEXT_ENCRYPTED:
    return "password-protected document";
  case DOCSCAN_TEXT_BROKEN:
    return "damaged document";
  case DOCSCAN_TEXT_NOMEM:
    return "out of memory";
  }
  return "unknown";
}
