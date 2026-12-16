/* Режим критичної інформації DocScan (--critical-rules): допоміжні функції для CLI.

   Що тут є:
     - docscan_text_normalize — "пошукова копія" тексту для критичних правил (мала літера,
       пробіли згорнуті, м'які переноси викинуті, апострофи зведені до ');
     - docscan_sha256_hex     — власна реалізація SHA-256 (FIPS 180-4), щоб не залежати від OpenSSL;
     - docscan_text_split     — поділ тексту на фрагменти (у кодових точках, точно як yara_sender_ref.py);
     - docscan_critical_json  — один рядок JSON (schema 2.0 специфікації відправника E5Search).
   Опис API — <yara/docscan_critical.h>.

   Хто викликає: cli/yara.c (режим --critical-rules) і тести.

   Обмеження й припущення:
     - чистий C, без залежності від об'єктів YARA;
     - вхідний текст — ВАЛІДНИЙ UTF-8 (його перевіряє видобування тексту, docscan_text_extract);
       декодер dec() на невалідних послідовностях не падає, але й не перевіряє їх;
     - зміщення кодових точок зберігаються як uint32_t, тож текст до 0xFFFFFFF0 байтів
       (DOCSCAN_TEXT_MAX — 16 МБ, з великим запасом). */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <yara/docscan_critical.h>

#include "dynbuf.h"

// ------------------------------------------------------- UTF-8: читання і запис --

// Декодує одну кодову точку ВАЛІДНОГО UTF-8 (видобутий текст уже перевірено) з p[*i] і
// зсуває *i на її довжину. Довжина — за старшими бітами першого байта:
//   0xxxxxxx — 1 байт (ASCII), 110xxxxx — 2, 1110xxxx — 3, інакше — 4 (11110xxx).
// Кожен наступний байт 10xxxxxx додає 6 біт. Якщо послідовність обрізана кінцем буфера (n),
// цикл зупиняється на кінці — читання за межі неможливе.
static uint32_t dec(const uint8_t* p, size_t n, size_t* i)
{
  uint8_t c = p[*i];
  uint32_t v;
  int len;
  if (c < 0x80)
  {
    (*i)++;
    return c;
  }
  if ((c & 0xE0) == 0xC0)
  {
    len = 2;
    v = c & 0x1F;
  }
  else if ((c & 0xF0) == 0xE0)
  {
    len = 3;
    v = c & 0x0F;
  }
  else
  {
    len = 4;
    v = c & 0x07;
  }
  size_t k = 1;
  for (; k < (size_t) len && *i + k < n; k++) v = (v << 6) | (p[*i + k] & 0x3F);
  *i += k;
  return v;
}

// Кодує кодову точку c в UTF-8 у буфер u (щонайменше 4 байти); повертає кількість байтів (1..4).
// Межі: < 0x80 — 1 байт, < 0x800 — 2, < 0x10000 — 3, інакше — 4.
static int enc(uint32_t c, char* u)
{
  if (c < 0x80)
  {
    u[0] = (char) c;
    return 1;
  }
  if (c < 0x800)
  {
    u[0] = (char) (0xC0 | (c >> 6));
    u[1] = (char) (0x80 | (c & 0x3F));
    return 2;
  }
  if (c < 0x10000)
  {
    u[0] = (char) (0xE0 | (c >> 12));
    u[1] = (char) (0x80 | ((c >> 6) & 0x3F));
    u[2] = (char) (0x80 | (c & 0x3F));
    return 3;
  }
  u[0] = (char) (0xF0 | (c >> 18));
  u[1] = (char) (0x80 | ((c >> 12) & 0x3F));
  u[2] = (char) (0x80 | ((c >> 6) & 0x3F));
  u[3] = (char) (0x80 | (c & 0x3F));
  return 4;
}

// Те саме, що Python str.isspace() для однієї кодової точки (еталон поділу — Python-скрипт):
//   0x09..0x0D  — \t \n \v \f \r;  0x1C..0x1F — роздільники файлів / груп / записів / одиниць;
//   0x20 — пробіл;  0x85 — NEL;  0xA0 — нерозривний пробіл;  0x1680 — пробіл огаму;
//   0x2000..0x200A — типографські пробіли (en, em, тонкий ...);  0x2028 / 0x2029 — роздільники
//   рядка / абзацу;  0x202F — вузький нерозривний;  0x205F — математичний;  0x3000 — ідеографічний.
static int py_space(uint32_t c)
{
  return (c >= 0x09 && c <= 0x0D) || (c >= 0x1C && c <= 0x20) || c == 0x85 ||
         c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) ||
         c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F ||
         c == 0x3000;
}

// ---------------------------------------------------------- пошукова копія --

// Мала літера для латиниці (ASCII, Latin-1, Latin Extended-A) і кирилиці (U+0400..U+052F);
// інші кодові точки без змін. Кожне перетворення зберігає довжину в UTF-8, крім U+0130 -> 'i'
// (коротше) — на цьому тримається межа буфера в docscan_text_normalize.
// "Пари" — блоки Unicode, де велика й мала літери стоять поруч (U+0100 Ā, U+0101 ā ...):
// там мала = велика + 1, і за парністю коду видно, яка це літера.
static uint32_t lower(uint32_t c)
{
  if (
    c >= 'A'
    && c <= 'Z'
  )
    return c + 32;
  if (c < 0xC0)
    return c;
  if (
    c <= 0xDE
    && c != 0xD7
  )  // Latin-1: À..Þ -> à..þ (0xD7 — знак множення ×, не літера)
    return c + 32;
  if (
    c >= 0x0100
    && c <= 0x017F
  )  // Latin Extended-A (пари)
  {
    // Тут пари зміщені на один: велика — непарна (Ĺ U+0139 / ĺ U+013A ..., Ź U+0179 / ź U+017A ...).
    if (
      (
        c >= 0x0139
        && c <= 0x0148
      )
      || (
        c >= 0x0179
        && c <= 0x017E
      )
    )
      return (c & 1) ? c + 1 : c;
    // Без пари: İ (U+0130) -> 'i'; ı, ĸ, ŉ, ſ — уже малі, лишаються як є.
    if (
      c == 0x0130
      || c == 0x0131
      || c == 0x0138
      || c == 0x0149
      || c == 0x017F
    )
      return c == 0x0130 ? 'i' : c;
    return (c & 1) ? c : c + 1;  // решта: велика — парна (Ā U+0100 / ā U+0101 ...)
  }
  if (
    c >= 0x0400
    && c <= 0x040F
  )  // Ѐ..Џ (Є І Ї Ў ...) -> ѐ..џ (U+0450..U+045F)
    return c + 0x50;
  if (
    c >= 0x0410
    && c <= 0x042F
  )  // А..Я -> а..я
    return c + 0x20;
  // Пари з великою парною: U+0460..U+0481 (історичні: Ѡ, Ѣ, Ѳ ...), U+048A..U+04BF
  // (зокрема Ґ U+0490 / ґ U+0491) і U+04D0..U+052F (розширення для інших мов).
  if (
    (
      c >= 0x0460
      && c <= 0x0481
    )
    || (
      c >= 0x048A
      && c <= 0x04BF
    )
    || (
      c >= 0x04D0
      && c <= 0x052F
    )
  )  // пари, зокрема Ґ (0490)
    return (c & 1) ? c : c + 1;
  if (c == 0x04C0)  // Ӏ (палочка) -> ӏ U+04CF: мала стоїть окремо, не в парі
    return 0x04CF;
  if (
    c >= 0x04C1
    && c <= 0x04CE
  )  // пари з великою непарною (Ӂ U+04C1 / ӂ U+04C2 ...)
    return (c & 1) ? c + 1 : c;
  return c;
}

// Чи розділяє c слова в пошуковій копії: пробільні символи Python, а також невидимі
// U+200B (zero width space) і U+FEFF (BOM / zero width no-break space), які ділять слова,
// хоча Python їх пробілами не вважає.
static int is_word_break(uint32_t c)
{
  return py_space(c) || c == 0x200B || c == 0xFEFF;
}

// Чи є c варіантом апострофа, який зводиться до ASCII ':
//   U+2019 ’ (права одинарна лапка, найчастіший "апостроф" в українських текстах),
//   U+02BC ʼ (літера-апостроф), U+2018 ‘, U+0060 ` (гравіс), U+00B4 ´ (акут).
static int is_apostrophe(uint32_t c)
{
  return c == 0x2019 || c == 0x02BC || c == 0x2018 || c == 0x0060 || c == 0x00B4;
}

// Пошукова копія (див. docscan_critical.h): мала літера, кожна серія пробілів -> один пробіл
// (на початку й у кінці — жодного), м'які переноси викинуті, апострофи -> '.
// Повертає malloc-буфер з NUL у кінці, *out_len — його довжина без NUL; NULL — брак пам'яті.
char* docscan_text_normalize(const char* text, size_t len, size_t* out_len)
{
  // Ніколи не довша за вхід (+1 на NUL): мала літера має ту саму довжину в UTF-8 для всіх
  // перетворень вище, крім U+0130 -> 'i' (коротше); серія пробілів (щонайменше 1 байт)
  // дає рівно один пробіл; апостроф (1..3 байти) — один байт.
  char* out = (char*) malloc(len + 1);
  if (out == NULL)
    return NULL;
  const uint8_t* p = (const uint8_t*) text;
  size_t i = 0, o = 0;
  int space = 0;
  while (i < len)
  {
    uint32_t c = dec(p, len, &i);
    if (is_word_break(c))
    {
      space = 1;  // сам пробіл пишемо лише перед наступним видимим символом
      continue;
    }
    if (c == 0x00AD)  // м'який перенос: невидимий, розбиває слова — просто викидаємо
      continue;
    if (is_apostrophe(c))
      c = '\'';
    if (
      space
      && o > 0
    )  // o > 0: пробіли на початку тексту не пишемо
      out[o++] = ' ';
    space = 0;
    c = lower(c);
    char u[4];
    int l = enc(c, u);
    if (o + (size_t) l > len)  // не може статися (див. вище); перевірка лишає межу очевидною
      break;
    memcpy(out + o, u, (size_t) l);
    o += (size_t) l;
  }
  out[o] = '\0';
  if (out_len)
    *out_len = o;
  return out;
}

// ---------------------------------------------------------------- SHA-256 --
// Пряма реалізація FIPS 180-4: блоки по 64 байти, 64 раунди, слова big-endian.

// Константи раундів SHA-256: перші 32 біти дробових частин кубічних коренів перших 64 простих чисел.
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

// Циклічний зсув 32-бітного слова вправо на n (0 < n < 32).
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

// Обробляє один 64-байтовий блок b і оновлює стан хешу h[8].
// w[0..15] — слова блока (big-endian), w[16..63] — розширення розкладу повідомлення;
// далі 64 раунди стиснення (змінні a..h; bb і hh, бо b і h — вже параметри функції).
static void sha_block(uint32_t h[8], const uint8_t* b)
{
  uint32_t w[64];
  for (int i = 0; i < 16; i++)
    w[i] = ((uint32_t) b[4 * i] << 24) | ((uint32_t) b[4 * i + 1] << 16) |
           ((uint32_t) b[4 * i + 2] << 8) | b[4 * i + 3];
  for (int i = 16; i < 64; i++)
  {
    uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
  for (int i = 0; i < 64; i++)
  {
    uint32_t S1 = ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
    uint32_t S0 = ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22);
    uint32_t mj = (a & bb) ^ (a & c) ^ (bb & c);
    uint32_t t2 = S0 + mj;
    hh = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = bb;
    bb = a;
    a = t1 + t2;
  }
  h[0] += a;
  h[1] += bb;
  h[2] += c;
  h[3] += d;
  h[4] += e;
  h[5] += f;
  h[6] += g;
  h[7] += hh;
}

// SHA-256 буфера data (size байтів) у hex: 64 малі шістнадцяткові цифри + NUL.
void docscan_sha256_hex(const uint8_t* data, size_t size, char hex[65])
{
  // Початковий стан: перші 32 біти дробових частин квадратних коренів перших 8 простих чисел.
  uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  size_t i = 0;
  for (; i + 64 <= size; i += 64) sha_block(h, data + i);  // усі повні блоки
  // Доповнення (padding) хвоста: залишок rem (< 64) байтів, потім байт 0x80, нулі і в останніх
  // 8 байтах — довжина повідомлення в бітах (big-endian). Якщо 0x80 + 8 байтів довжини не
  // вміщуються в один блок (rem + 9 > 64), хвіст займає два блоки — звідси last[128].
  uint8_t last[128];
  size_t rem = size - i;
  memset(last, 0, sizeof(last));
  if (rem)
    memcpy(last, data + i, rem);
  last[rem] = 0x80;
  size_t tot = (rem + 9 <= 64) ? 64 : 128;
  uint64_t bits = (uint64_t) size * 8;
  for (int k = 0; k < 8; k++) last[tot - 1 - k] = (uint8_t) (bits >> (8 * k));
  sha_block(h, last);
  if (tot == 128)
    sha_block(h, last + 64);
  static const char* hx = "0123456789abcdef";
  // Результат — 8 слів стану, кожне як 4 байти big-endian, кожен байт — 2 hex-цифри.
  for (int k = 0; k < 8; k++)
    for (int j = 0; j < 4; j++)
    {
      uint8_t v = (uint8_t) (h[k] >> (24 - 8 * j));
      hex[k * 8 + j * 2] = hx[v >> 4];
      hex[k * 8 + j * 2 + 1] = hx[v & 15];
    }
  hex[64] = '\0';
}

// --------------------------------------------------------------- фрагменти --

// Байтове зміщення кожної кодової точки (+ кінець тексту): n кодових точок -> n+1 зміщень,
// off[n] = len. Початок кодової точки — будь-який байт, крім продовження UTF-8 (10xxxxxx,
// тобто (b & 0xC0) == 0x80). *ncp = n. Повертає malloc-масив або NULL (брак пам'яті).
// Двічі проходить текст: спершу рахує, потім заповнює — щоб виділити рівно потрібне.
static uint32_t* cp_offsets(const char* text, size_t len, size_t* ncp)
{
  size_t n = 0;
  for (size_t i = 0; i < len; i++)
    if (((uint8_t) text[i] & 0xC0) != 0x80)
      n++;
  uint32_t* off = (uint32_t*) malloc((n + 1) * sizeof(uint32_t));
  if (off == NULL)
    return NULL;
  size_t k = 0;
  for (size_t i = 0; i < len; i++)
    if (((uint8_t) text[i] & 0xC0) != 0x80)
      off[k++] = (uint32_t) i;
  off[n] = (uint32_t) len;
  *ncp = n;
  return off;
}

// Поділ тексту на фрагменти — точно той самий алгоритм, що в yara_sender_ref.py (усі позиції — у
// кодових точках, не в байтах):
//   1) кінець фрагмента end = start + size (або кінець тексту);
//   2) якщо це не кінець тексту — шукаємо ОСТАННІЙ '\n' або ' ' у другій половині вікна
//      [start + size/2, end) і, якщо він правіше за start, ріжемо по ньому (не посеред слова);
//   3) фрагмент, що складається лише з пробілів, пропускаємо;
//   4) наступний start = end - overlap, але щонайменше start + 1 (гарантія руху вперед).
// Повертає кількість фрагментів (масив у *out, звільнити free()) або -1 (погані параметри,
// текст довший за 0xFFFFFFF0 байтів — межа зміщень uint32_t — чи брак пам'яті).
long docscan_text_split(
    const char* text,
    size_t len,
    int size,
    int overlap,
    docscan_fragment** out)
{
  *out = NULL;
  if (
    size < 1
    || overlap < 0
    || len > 0xFFFFFFF0u
  )  // зміщення в cp_offsets — uint32_t
    return -1;
  size_t n = 0;
  uint32_t* off = cp_offsets(text, len, &n);
  if (off == NULL)
    return -1;
  size_t cap = 16, cnt = 0;  // масив фрагментів росте подвоєнням
  docscan_fragment* f = (docscan_fragment*) malloc(cap * sizeof(docscan_fragment));
  if (f == NULL)
  {
    free(off);
    return -1;
  }
  const uint8_t* p = (const uint8_t*) text;
  size_t start = 0;
  while (start < n)
  {
    size_t end = start + (size_t) size < n ? start + (size_t) size : n;
    if (end < n)
    {
      size_t half = start + (size_t) size / 2;
      // max(rfind("\n", half, end), rfind(" ", half, end)): останній з двох символів.
      // Ідемо з кінця вікна назад; i - 1 — індекс кодової точки, що перевіряється (від end - 1
      // до half включно). Досить першого байта кодової точки: '\n' і ' ' — однобайтові.
      long cut = -1;
      for (size_t i = end; i > half; i--)
      {
        uint8_t b = p[off[i - 1]];
        if (
          b == '\n'
          || b == ' '
        )
        {
          cut = (long) (i - 1);
          break;
        }
      }
      if (cut > (long) start)
        end = (size_t) cut;
    }
    // Чи не порожній text[start:end].strip()? (є хоч один не пробільний символ)
    int nonblank = 0;
    for (size_t i = start; i < end && !nonblank; i++)
    {
      size_t bi = off[i];
      uint32_t c = dec(p, len, &bi);
      if (!py_space(c))
        nonblank = 1;
    }
    if (nonblank)
    {
      if (cnt == cap)
      {
        cap *= 2;
        docscan_fragment* nf = (docscan_fragment*) realloc(f, cap * sizeof(docscan_fragment));
        if (nf == NULL)
        {
          free(f);
          free(off);
          return -1;
        }
        f = nf;
      }
      f[cnt].start = start;
      f[cnt].end = end;
      cnt++;
    }
    if (end >= n)
      break;  // дійшли до кінця тексту
    // next = max(end - overlap, 0) без переповнення беззнакового віднімання
    size_t next = end > (size_t) overlap ? end - (size_t) overlap : 0;
    start = next > start + 1 ? next : start + 1;
  }
  free(off);
  *out = f;
  return (long) cnt;
}

// ------------------------------------------------------------------- JSON --

// Буфер, у який збирається JSON. Після першої помилки виділення пам'яті oom = 1, і всі
// подальші дописування мовчки ігноруються; результат перевіряється один раз у кінці.
typedef struct
{
  docscan_buf b;  // зібрані байти
  int oom;        // 1 — не вдалося виділити пам'ять, JSON неповний
} jbuf;

// Дописує n байтів s як є (без екранування).
static void jraw(jbuf* j, const char* s, size_t n)
{
  if (
    !j->oom
    && docscan_buf_push(&j->b, (const uint8_t*) s, n)
  )
    j->oom = 1;
}

// Дописує рядок s з NUL у кінці як є.
static void jlit(jbuf* j, const char* s)
{
  jraw(j, s, strlen(s));
}

// Екранування одного байта c для рядка JSON (RFC 8259): лапки, зворотна похила риска і
// керувальні символи < 0x20 (короткі форми \n \r \t \b \f, решта — \u00XX).
// Повертає рядок-заміну (для \u00XX він будується в u, тож u має жити, поки заміну не дописано)
// або NULL, якщо байт пишеться як є (зокрема всі байти >= 0x80: текст — валідний UTF-8).
static const char* json_escape(uint8_t c, char u[7])
{
  static const char* hx = "0123456789abcdef";
  switch (c)
  {
  case '"':
    return "\\\"";
  case '\\':
    return "\\\\";
  case '\n':
    return "\\n";
  case '\r':
    return "\\r";
  case '\t':
    return "\\t";
  case '\b':
    return "\\b";
  case '\f':
    return "\\f";
  default:
    break;
  }
  if (c >= 0x20)
    return NULL;
  u[0] = '\\';
  u[1] = 'u';
  u[2] = '0';
  u[3] = '0';
  u[4] = hx[c >> 4];
  u[5] = hx[c & 15];
  u[6] = '\0';
  return u;
}

// Дописує n байтів s як рядок JSON у лапках. Байти, що не потребують екранування, пишуться
// не по одному, а серіями: run — довжина поточної серії, що закінчується перед s[i].
static void jstr(jbuf* j, const char* s, size_t n)
{
  jraw(j, "\"", 1);
  size_t run = 0;
  for (size_t i = 0; i < n; i++)
  {
    char u[7];
    const char* esc = json_escape((uint8_t) s[i], u);
    if (esc)
    {
      jraw(j, s + i - run, run);
      run = 0;
      jlit(j, esc);
    }
    else
      run++;
  }
  jraw(j, s + n - run, run);  // хвостова серія
  jraw(j, "\"", 1);
}

// Дописує поле об'єкта "key":"val". Поле з NULL або "" пропускається зовсім.
// *first — чи це перше поле об'єкта (тоді без коми перед ним); після запису стає 0.
static void jfield(jbuf* j, int* first, const char* key, const char* val)
{
  if (
    val == NULL
    || val[0] == '\0'
  )
    return;
  if (!*first)
    jraw(j, ",", 1);
  *first = 0;
  jstr(j, key, strlen(key));
  jraw(j, ":", 1);
  jstr(j, val, strlen(val));
}

// Один рядок JSON (schema 2.0) для черги E5Search; формат полів — у docscan_critical.h.
// Структура: {"schema_version","document":{...},"metadata":{...,"yara_matches":[...]},
//             "text_info":{...,"chunking":{...}},"fragments":[{index,start,end,text}...]}\n
// Повертає malloc-рядок (NUL у кінці; *out_len — довжина без NUL, *out_fragments — кількість
// фрагментів) або NULL: погані параметри поділу, немає жодного непорожнього фрагмента, брак пам'яті.
char* docscan_critical_json(
    const char* text,
    size_t len,
    const docscan_critical_doc* d,
    size_t* out_len,
    int* out_fragments)
{
  // Межі параметрів поділу зі специфікації: розмір 200..1500, перекриття 0..розмір/2.
  if (
    d->chunk_size < 200
    || d->chunk_size > 1500
    || d->chunk_overlap < 0
    || d->chunk_overlap > d->chunk_size / 2
  )
    return NULL;
  docscan_fragment* fr = NULL;
  long nf = docscan_text_split(text, len, d->chunk_size, d->chunk_overlap, &fr);
  if (nf <= 0)
  {
    free(fr);
    return NULL;
  }
  // Зміщення кодових точок ще раз (split свої вже звільнив): потрібні, щоб узяти байти фрагментів.
  size_t ncp = 0;
  uint32_t* off = cp_offsets(text, len, &ncp);
  if (off == NULL)
  {
    free(fr);
    return NULL;
  }

  jbuf j = {{0}, 0};
  char num[64];  // для полів з числами (snprintf обрізає, але не переповнює)
  int first;
  jlit(&j, "{\"schema_version\":\"2.0\",\"document\":{");
  first = 1;
  jfield(&j, &first, "name", d->name);
  jfield(&j, &first, "format", d->format);
  // size_bytes пишеться завжди (навіть 0), тому після нього first = 0 без умови.
  if (!first)
    jraw(&j, ",", 1);
  snprintf(num, sizeof(num), "\"size_bytes\":%llu", (unsigned long long) d->size_bytes);
  jlit(&j, num);
  first = 0;
  jfield(&j, &first, "sha256", d->sha256);
  jfield(&j, &first, "path", d->path);

  jlit(&j, "},\"metadata\":{");
  first = 1;
  jfield(&j, &first, "author", d->author);
  jfield(&j, &first, "last_modified_by", d->last_modified_by);
  jfield(&j, &first, "created_at", d->created_at);
  jfield(&j, &first, "modified_at", d->modified_at);
  jfield(&j, &first, "title", d->title);
  jfield(&j, &first, "source", "yara");
  jfield(&j, &first, "received_at", d->received_at);
  // Кома без перевірки first: поле "source" вище записується завжди, тож поле перед нею є.
  jlit(&j, ",\"yara_matches\":[");
  for (int i = 0; i < d->n_matches; i++)
  {
    if (i)
      jraw(&j, ",", 1);
    jstr(&j, d->matches[i], strlen(d->matches[i]));
  }
  jlit(&j, "]}");

  // total_chars — кінець останнього (непорожнього) фрагмента в кодових точках.
  size_t total = fr[nf - 1].end;
  snprintf(num, sizeof(num), ",\"text_info\":{\"total_chars\":%llu,", (unsigned long long) total);
  jlit(&j, num);
  snprintf(num, sizeof(num), "\"fragment_count\":%ld,", nf);
  jlit(&j, num);
  snprintf(num, sizeof(num), "\"chunking\":{\"unit\":\"chars\",\"size\":%d,\"overlap\":%d}},",
           d->chunk_size, d->chunk_overlap);
  jlit(&j, num);

  jlit(&j, "\"fragments\":[");
  for (long i = 0; i < nf; i++)
  {
    snprintf(num, sizeof(num), "%s{\"index\":%ld,\"start\":%llu,\"end\":%llu,\"text\":",
             i ? "," : "", i, (unsigned long long) fr[i].start, (unsigned long long) fr[i].end);
    jlit(&j, num);
    // Текст фрагмента: від байта його першої кодової точки до байта точки end (не включно).
    jstr(&j, text + off[fr[i].start], off[fr[i].end] - off[fr[i].start]);
    jraw(&j, "}", 1);
  }
  jlit(&j, "]}\n");
  free(off);
  free(fr);

  if (j.oom)
  {
    docscan_buf_free(&j.b);
    return NULL;
  }
  jraw(&j, "", 0);  // нуль байтів: нічого не змінює (docscan_buf_push з n == 0 одразу повертає 0)
  // Підганяємо буфер під точний розмір + NUL; realloc(NULL, ...) теж коректний.
  char* res = (char*) realloc(j.b.p, j.b.len + 1);
  if (res == NULL)
  {
    docscan_buf_free(&j.b);
    return NULL;
  }
  res[j.b.len] = '\0';
  if (out_len)
    *out_len = j.b.len;
  if (out_fragments)
    *out_fragments = (int) nf;
  return res;
}
