/* DocScan: інспектор RTF. Відтворює Inspect-Rtf зі старої реалізації на PowerShell (doc-scan.ps1).
   Факти: \objupdate, вбудовані об'єкти, об'єкти Equation Editor, вміст OLE Package
   (\objdata — це hex: заголовок об'єкта OLE1 + власні дані), поля DDE (\fldinst DDE / DDEAUTO).

   Хто викликає: docscan.c (файл .rtf / .doc у форматі RTF) та inspect_ooxml.c (вкладені документи, altChunk).
   Розкодовані об'єкти \objdata ідуть на другий прохід як частини "rtf:objdata[N]".

   Ліміти й безпека: не більше 64 \objdata, кожен — до 8 MB розкодованих даних (RTF_MAX_OBJ, один буфер на
   весь файл); поля DDE — до DOCSCAN_MAX_DDE інструкцій по 512 байт, а сумарний обсяг читання груп полів
   обмежено (work у scan_fields), щоб тисячі незакритих груп не читали файл тисячі разів. */

#include "inspect.h"
#include "search.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RTF_MAX_OBJ (8u * 1024 * 1024)  // найбільший розкодований \objdata

// Значення шістнадцяткової цифри (0-9, a-f, A-F) або -1.
static int hexval(uint8_t c)
{
  if (
    c >= '0'
    && c <= '9'
  )
    return c - '0';
  if (
    c >= 'a'
    && c <= 'f'
  )
    return c - 'a' + 10;
  if (
    c >= 'A'
    && c <= 'F'
  )
    return c - 'A' + 10;
  return -1;
}

// Little-endian u32 зі зміщення o; 0 за межами буфера.
static uint32_t le32(const uint8_t* d, size_t n, size_t o)
{
  return o + 4 <= n ? (uint32_t) d[o] | ((uint32_t) d[o + 1] << 8) |
                          ((uint32_t) d[o + 2] << 16) | ((uint32_t) d[o + 3] << 24)
                    : 0;
}

// Об'єкт OLE1 (розкодований \objdata, [MS-OLEDS] 2.2): OLEVersion u32, FormatID u32, ClassName
// (u32 довжина + символи), TopicName, ItemName (u32 довжина + символи), NativeDataSize u32,
// власні дані. Клас "Package" -> власні дані — це пакет (прапорці, підпис, шлях), він іде в
// docscan_record_package; клас "Equation..." рахується в r->equation_objects.
static void parse_ole1(const uint8_t* b, size_t n, docscan_result_t* r)
{
  size_t p = 8;  // після OLEVersion і FormatID
  uint32_t cl = le32(b, n, p);
  if (
    cl == 0
    || cl > 256
    || p + 4 + cl > n
  )
    return;
  const uint8_t* cls = b + p + 4;
  p += 4 + cl;
  int is_package = cl >= 7 && memcmp(cls, "Package", 7) == 0;
  if (
    cl >= 8
    && memcmp(cls, "Equation", 8) == 0
  )
    r->equation_objects++;
  if (!is_package)
    return;
  for (int k = 0; k < 2; k++)  // TopicName, ItemName
  {
    uint32_t l = le32(b, n, p);
    if (
      l > n
      || p + 4 + l > n
    )  // l > n спершу: інакше p + 4 + l могло б переповнитися
      return;
    p += 4 + l;
  }
  uint32_t ns = le32(b, n, p);
  p += 4;
  if (p >= n)
    return;
  if (ns > n - p)
    ns = (uint32_t) (n - p);  // заявлений розмір більший за наявні дані — беремо, що є
  docscan_record_package(b + p, ns, 0, "rtf", r);
}

// Розкодувати hex-послідовність після кожного \objdata і розібрати її як об'єкт OLE1.
// Пробіли й переноси між цифрами пропускаються; будь-яка дужка, '\' чи не-hex символ кінчає дані.
// Розкодовані дані (якщо їх більше 16 байт) ідуть на другий прохід як "rtf:objdata[N]".
static void scan_objdata(const uint8_t* d, size_t n, docscan_result_t* r)
{
  size_t i = 0;
  int objects = 0;
  uint8_t* buf = NULL;  // виділяється при першому \objdata, спільний для всіх
  while (
    i < n
    && objects++ < 64
  )
  {
    const uint8_t* at = docscan_memmem(d + i, n - i, "\\objdata", 8);
    if (at == NULL)
      break;
    size_t p = (size_t) (at - d) + 8;  // одразу після "\objdata"
    if (
      buf == NULL
      && (buf = (uint8_t*) malloc(RTF_MAX_OBJ)) == NULL
    )
      return;
    size_t bl = 0;
    int hi = -1;  // старша тетрада поточного байта, -1 — ще не прочитана
    for (; p < n && bl < RTF_MAX_OBJ; p++)
    {
      uint8_t c = d[p];
      if (
        c == ' '
        || c == '\r'
        || c == '\n'
        || c == '\t'
      )
        continue;
      if (
        c == '}'
        || c == '{'
        || c == '\\'
      )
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
      docscan_add_part(r, pn, buf, bl);  // розкодований об'єкт -> другий прохід
      parse_ole1(buf, bl, r);
    }
    i = p;
  }
  free(buf);
}

// ---- Поля DDE: {\field{\*\fldinst DDEAUTO c:\\windows\\system32\\cmd.exe "/k ..."}{\fldrslt ...}} ----
// Текст інструкції читається так, як його читає Word, тож звичні трюки проти простого пошуку рядка
// його не ховають: текст, розбитий на групи ({DDE}{AUTO}), керуючі слова форматування між літерами
// (\insrsid1234), hex-екранування \'xx, Unicode \uN, переноси рядка (RTF їх ігнорує). Вкладені призначення
// ({\*\datafield ...}) пропускаються. Кожна інструкція, що починається з DDE, потрапляє в r->dde[].

// Латинська літера (з них складаються імена керуючих слів RTF).
static int rtf_alpha(uint8_t c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

// Чи є керуюче слово w (довжиною wl, без '\' і числового параметра) саме словом s.
static int rtf_word_is(const uint8_t* w, size_t wl, const char* s)
{
  size_t sl = strlen(s);
  return wl == sl && memcmp(w, s, sl) == 0;
}

// кінець групи, вміст якої починається з d[i] (індекс після її '}'), з пропуском екранувань. *work: скільки байтів
// ще може прочитати сканування полів — незакрита група тягнеться до кінця файлу, і тисячі таких (вкладені
// незакриті \fldinst) читали б його тисячі разів; коли запас вичерпано, група кінчається там, де зупинилось читання.
// Прочитане (від i до кінця групи) віднімається від *work.
static size_t rtf_group_end(const uint8_t* d, size_t n, size_t i, size_t* work)
{
  size_t lim = n - i > *work ? i + *work : n, from = i;
  int depth = 1;  // ми вже всередині групи
  for (; i < lim; i++)
  {
    if (
      d[i] == '\\'
      && i + 1 < lim
    )
      i++;  // екранований символ (\{ \} \\) не змінює глибину
    else if (d[i] == '{')
      depth++;
    else if (
      d[i] == '}'
      && --depth == 0
    )
      break;
  }
  size_t end = i < lim ? i + 1 : lim;
  *work -= end - from < *work ? end - from : *work;
  return end;
}

// Дописати символ c до out[*k] (sz — розмір out разом із NUL). CR / LF / NUL пропускаються, інші керуючі
// символи стають пробілом, не-ASCII — '?'.
static void rtf_put(char* out, size_t* k, size_t sz, uint32_t c)
{
  if (
    c == '\r'
    || c == '\n'
    || c == 0
  )
    return;
  if (c < 0x20)
    c = ' ';
  if (c > 0x7F)
    c = '?';  // ключові слова інструкції та команди, що нас цікавлять, — ASCII
  if (*k + 1 < sz)
    out[(*k)++] = (char) c;
}

// текст групи інструкції поля, вміст якої починається з d[i], — в out (sz байт, завжди з NUL)
static void rtf_fldinst_text(const uint8_t* d, size_t n, size_t i, char* out, size_t sz, size_t* work)
{
  size_t k = 0;
  size_t end = rtf_group_end(d, n, i, work);
  int skip_fallback = 0;  // після \uN: наступний символ — ANSI-замінник того самого символу
  while (i < end)
  {
    uint8_t c = d[i];
    if (c == '{')
    {
      // вкладена група: {\* ...} — призначення (destination), його вміст не є текстом інструкції
      size_t j = i + 1;
      while (
        j < end
        && (
          d[j] == ' '
          || d[j] == '\r'
          || d[j] == '\n'
        )
      )
        j++;
      if (
        j + 1 < end
        && d[j] == '\\'
        && d[j + 1] == '*'
      )
      {
        i = rtf_group_end(d, end, j, work);  // {\*\destination ...}: не текст інструкції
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
      // звичайний символ тексту (або ANSI-замінник після \uN, який пропускається)
      if (
        skip_fallback
        && c != '\r'
        && c != '\n'
      )
        skip_fallback = 0;
      else
        rtf_put(out, &k, sz, c);
      i++;
      continue;
    }
    // керуючий символ / слово
    if (i + 1 >= end)
      break;
    uint8_t e = d[i + 1];
    if (
      e == '\\'
      || e == '{'
      || e == '}'
    )
    {
      // екранований символ: сам символ
      if (!skip_fallback)
        rtf_put(out, &k, sz, e);
      skip_fallback = 0;
      i += 2;
      continue;
    }
    if (
      e == '\''
      && i + 3 < end
      && hexval(d[i + 2]) >= 0
      && hexval(d[i + 3]) >= 0
    )
    {
      // \'xx: байт у шістнадцятковому вигляді
      if (!skip_fallback)
        rtf_put(out, &k, sz, (uint32_t) (hexval(d[i + 2]) * 16 + hexval(d[i + 3])));
      skip_fallback = 0;
      i += 4;
      continue;
    }
    if (!rtf_alpha(e))
    {
      if (e == '~')
        rtf_put(out, &k, sz, ' ');  // нерозривний пробіл
      i += 2;  // \* \- \_ ...
      continue;
    }
    // керуюче слово: літери, далі необов'язковий параметр (-)цифри (не більше 9 цифр) і пробіл-роздільник
    size_t w = i + 1;
    while (
      w < end
      && rtf_alpha(d[w])
    )
      w++;
    size_t wl = w - (i + 1);
    int neg = w < end && d[w] == '-';
    size_t num = neg ? w + 1 : w;
    long v = 0;
    size_t q = num;
    while (
      q < end
      && d[q] >= '0'
      && d[q] <= '9'
      && q - num < 9
    )
      v = v * 10 + (d[q++] - '0');
    int has_num = q > num;
    if (
      q < end
      && d[q] == ' '
    )
      q++;  // пробіл-роздільник належить керуючому слову
    const uint8_t* word = d + i + 1;
    if (
      rtf_word_is(word, wl, "u")
      && has_num
    )
    {
      // \uN: символ Unicode N (від'ємне N — 16-бітове значення зі знаком), далі ANSI-замінник
      rtf_put(out, &k, sz, (uint32_t) (neg ? 65536 - v : v));
      skip_fallback = 1;
    }
    else if (
      rtf_word_is(word, wl, "tab")
      || rtf_word_is(word, wl, "par")
      || rtf_word_is(word, wl, "line")
    )
      rtf_put(out, &k, sz, ' ');
    else if (
      rtf_word_is(word, wl, "bin")
      && has_num
      && v > 0
    )
      q += (size_t) v < end - q ? (size_t) v : end - q;  // \binN: N сирих байтів пропускаються
    i = q;
  }
  out[k] = '\0';
}

// Знайти кожне керуюче слово \fldinst, зібрати текст його інструкції й передати в docscan_dde_instruction
// (воно вирішує, чи це DDE / DDEAUTO, і заповнює r->dde[]).
static void scan_fields(const uint8_t* d, size_t n, docscan_result_t* r)
{
  size_t work = 4 * n + (1u << 20);  // спільний запас читання для всіх груп полів, див. rtf_group_end
  for (size_t i = 0; i + 8 < n && r->n_dde < DOCSCAN_MAX_DDE && work > 0; i++)
  {
    if (
      d[i] != '\\'
      || !docscan_rtf_control_word_at(d, n, i, "fldinst")
    )
      continue;
    size_t p = i + 8;  // після "\fldinst" (8 байт) і, можливо, пробілу-роздільника
    if (
      p < n
      && d[p] == ' '
    )
      p++;
    char raw[512];
    rtf_fldinst_text(d, n, p, raw, sizeof(raw), &work);
    docscan_dde_instruction(r, raw);
  }
}

void docscan_inspect_rtf(const uint8_t* data, size_t size, docscan_result_t* r)
{
  // \objupdate — змушує вбудований OLE-об'єкт оновитися (завантажити / запустити) під час відкриття.
  // Класичне озброєння RTF (T1203). HIGH. Рахується лише справжнє керуюче слово: "\\objupdate" — це
  // екранований текст (напр. сама специфікація RTF, що описує \objupdate).
  if (docscan_rtf_has_control_word(data, size, "objupdate"))
    r->rtf_objupdate = 1;

  // Наявність вбудованого об'єкта — лише контекст (часто й зазвичай безпечно).
  if (
    docscan_contains_ci(data, size, "\\objdata")
    || docscan_contains_ci(data, size, "\\objlink")
    || docscan_contains_ci(data, size, "\\objhtml")
  )
    r->rtf_embedded_object = 1;

  // Поля DDE (\fldinst).
  scan_fields(data, size, r);

  // Об'єкт Equation Editor 3.0: оголошений клас, або ім'я класу в hex-вигляді
  // у \objdata ("Equation" = 4571756174696f6e), коли \objclass не вказано.
  // Рахується лише раз і лише якщо parse_ole1 його ще не порахував.
  int eq_before = r->equation_objects;
  scan_objdata(data, size, r);
  if (
    r->equation_objects == eq_before
    && (
      docscan_contains_ci(data, size, "\\objclass Equation")
      || docscan_contains_ci(data, size, "4571756174696f6e")
    )
  )
    r->equation_objects++;
}
