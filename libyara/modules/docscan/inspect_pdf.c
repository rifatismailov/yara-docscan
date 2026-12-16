/* DocScan: інспектор PDF.

   Що робить файл
   --------------
   Аналізує PDF-документ (PDF 1.x / 2.0, включно з інкрементальними оновленнями, потоками об'єктів
   /ObjStm і шифруванням стандартного обробника безпеки з порожнім паролем користувача) і заповнює
   поля docscan_result_t: pdf_launch, pdf_js_auto, pdf_js, pdf_openaction, pdf_embedded, а також
   факти pdf_js_scripts, pdf_embedded_files, pdf_launch_target, pdf_uris, pdf_encrypted. Декодовані
   скрипти JavaScript, XFA-скрипти та вкладені файли додаються як частини ("pdf:js[N]", "pdf:xfa[N]",
   "pdf:embedded[N]!ім'я") через docscan_add_part, щоб їх далі перевірили YARA-правила.

   Місце в модулі
   --------------
   Єдина публічна функція - docscan_inspect_pdf() (оголошена в inspect.h); її викликає ядро модуля
   docscan (docscan.c), коли magic визначив файл як PDF, а також inspect_ooxml.c для PDF, знайденого
   всередині архіву / контейнера. Повторює Inspect-Pdf зі старої реалізації на
   PowerShell (doc-scan.ps1), яку виведено з ужитку.

   Дві частини
   -----------
   1. Лексер імен (pdf_names). Ключі (/JS, /JavaScript, /OpenAction, /AA, /Launch, /EmbeddedFile)
      шукаються як справжні PDF-імена, а не як звичайні підрядки: простий пошук випадково знаходить
      "/JS" чи "/AA" всередині стиснених даних потоків (зображення, шрифти) і всередині довших імен
      (/JSomething), що давало хибні спрацювання PDF_JS / PDF_OPENACTION на звичайних PDF. Лексер:
        - читає токен імені до PDF-роздільника і декодує екранування #xx (/J#53 - це /JS);
        - пропускає дані "stream ... endstream" (лише коли "stream" стоїть після ">>" словника);
        - пропускає коментарі (% ... до кінця рядка) і літеральні рядки ( ... ), щоб текст, який лише
          схожий на початок потоку, не міг сховати імена після себе.
      Потік / рядок без кінця не пропускається (пошкоджений або навмисно сконструйований файл читається
      далі як звичайні байти).
   2. Об'єктний розбір (pdf_doc, нижче): індекс об'єктів, декодування потоків, витягування скриптів,
      /Launch, вкладених файлів, XFA, /URI, розшифрування.

   Обмеження і безпека
   -------------------
   Вхід - недовірені байти: кожне читання перевіряє межі (n). Усі обсяги обмежені константами
   PDF_MAX_* / PDF_STREAM_MAX / PDF_DECODE_BUDGET, щоб навмисно сконструйований файл (zip-бомба,
   мільйони об'єктів, тисячі незакритих рядків) не з'їв пам'ять чи час. Пошкоджений файл не є
   помилкою: читається стільки, скільки вдається. Пароль не підбирається - пробується лише порожній. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypt.h"
#include "dynbuf.h"
#include "inspect.h"
#include "miniz.h"
#include "search.h"

// Небезпечний JS = API експлойтів / запуску програм або маркери shellcode. Безпечний JS переглядача / форм
// (this.print, app.alert, zoom, app.launchURL кнопки-посилання, eval обчислень форми) навмисно НЕ включено,
// щоб звичайні форми лишалися MEDIUM, а не HIGH (карантин): з декодованими потоками видно JS кожної форми.
// Повертає 1, якщо в d[0..n) є хоч один підрядок зі списку, інакше 0.
static int pdf_has_dangerous_js(const uint8_t* d, size_t n)
{
  static const char* sus[] = {
      "exportDataObject", "importDataObject", "getAnnots",
      "submitForm",    "Collab.",          "util.printf",      "getIcon",
      "media.newPlayer", "unescape(",      "String.fromCharCode",
      ".exe",          "powershell",       "cmd.exe",          "rundll32",
      "mshta",         "certutil",         "Net.HTTP",         "SOAP.",
      "heapLib",       "shellcode",        NULL};

  for (int i = 0; sus[i] != NULL; i++)
  {
    if (docscan_contains(d, n, sus[i]))
      return 1;
  }
  return 0;
}

// Бітові прапорці знайдених імен (результат pdf_names)
#define PDF_N_JS         0x01  // /JS
#define PDF_N_JAVASCRIPT 0x02  // /JavaScript
#define PDF_N_OPENACTION 0x04  // /OpenAction
#define PDF_N_AA         0x08  // /AA (додаткові дії, напр. при відкритті сторінки)
#define PDF_N_LAUNCH     0x10  // /Launch
#define PDF_N_EMBEDDED   0x20  // /EmbeddedFile або /EmbeddedFiles

#define PDF_MAX_STRING (1u << 20)  // літеральний рядок, довший за це (1 МБ), не пропускається

// Пробільний символ PDF (PDF 1.7, 7.2.2): NUL, TAB, LF, FF, CR, SPACE
static int pdf_is_space(uint8_t c)
{
  return c == 0 || c == 9 || c == 10 || c == 12 || c == 13 || c == 32;
}

// Роздільник PDF: пробіл або один із ( ) < > [ ] { } / % - на ньому закінчується токен імені / числа
static int pdf_is_delim(uint8_t c)
{
  return pdf_is_space(c) || c == '(' || c == ')' || c == '<' || c == '>' || c == '[' ||
         c == ']' || c == '{' || c == '}' || c == '/' || c == '%';
}

// Індекс першого CR / LF від i (або n): кінець коментаря "% ..."
static size_t pdf_skip_comment(const uint8_t* d, size_t n, size_t i)
{
  while (
    i < n
    && d[i] != '\r'
    && d[i] != '\n'
  )
    i++;
  return i;
}

// 1, якщо перед позицією k стоїть ">>" (кінець словника); k - позиція після пропуску пробілів назад
static int pdf_dict_closes_at(const uint8_t* d, size_t k)
{
  return k >= 2 && d[k - 1] == '>' && d[k - 2] == '>';
}

// 1, якщо в d[i] починається словник "<<" (з перевіркою межі n)
static int pdf_dict_opens_at(const uint8_t* d, size_t n, size_t i)
{
  return i + 1 < n && d[i] == '<' && d[i + 1] == '<';
}

// Значення шістнадцяткової цифри 0-9 / a-f / A-F або -1, якщо c не цифра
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

// 1, якщо "stream" у позиції i - початок потоку, дані якого можна пропустити: перед ним ">>" (пробіли
// дозволені), після нього CR / LF, і це не потік об'єктів: /Type /ObjStm містить звичайні об'єкти (словники
// з /JS ...), і нестиснений такий потік треба читати, як решту файлу. obj: індекс після останнього ключового
// слова "obj", яке пройшов лексер (початок словника цього потоку; дивимося лише в межах 4 КБ).
static int pdf_stream_at(const uint8_t* d, size_t n, size_t i, size_t obj)
{
  // i + 7 > n: потрібні 6 байт "stream" і ще один байт кінця рядка після нього
  if (
    i + 7 > n
    || memcmp(d + i, "stream", 6) != 0
    || (
      d[i + 6] != '\r'
      && d[i + 6] != '\n'
    )
  )
    return 0;
  size_t k = i;
  while (
    k > 0
    && pdf_is_space(d[k - 1])
  )
    k--;
  if (!pdf_dict_closes_at(d, k))
    return 0;
  // Початок вікна пошуку /ObjStm: від "obj", якщо він не далі 4 КБ, інакше останні 4 КБ перед ">>"
  // (обмеження, щоб не сканувати весь файл назад для кожного "stream")
  size_t s = obj <= k && k - obj <= 4096 ? obj : (k > 4096 ? k - 4096 : 0);
  // стиснений потік об'єктів (/Filter) - двійкові дані, як і будь-який інший потік: пропускається
  return docscan_memmem(d + s, k - s, "/ObjStm", 7) == NULL ||
         docscan_memmem(d + s, k - s, "/Filter", 7) != NULL;
}

// 1 для керівного байта (< 0x20), якого не буває в текстовому літеральному рядку: усе, крім TAB, LF, CR, FF
// і NUL. Такий байт означає, що '(' - частина двійкових даних, а не початок рядка.
static int pdf_is_binary_ctl(uint8_t c)
{
  return c < 0x20 && c != '\t' && c != '\n' && c != '\r' && c != '\f' && c != 0;
}

// Кінець літерального рядка, що починається в d[i] == '(' (індекс після ')'), або 0, якщо рядок не
// закінчується найближчим часом (у межах PDF_MAX_STRING) чи містить керівні байти: тоді '(' - байт двійкових
// даних (нерозпізнаного потоку), а не рядок. Дужки всередині рахуються з вкладеністю (depth), "\x" -
// екранований символ (пропускається разом із наступним байтом).
// *horizon: рядок, що дійшов до свого ліміту без закриття, ставить його туди; викликач не пробує знову до
// цієї позиції (інакше тисячі незакритих '(' кожна пересканувала б той самий мегабайт - хвилини на
// навмисно сконструйованому файлі).
static size_t pdf_string_end(const uint8_t* d, size_t n, size_t i, size_t* horizon)
{
  if (i < *horizon)
    return 0;
  size_t lim = (n - i > PDF_MAX_STRING) ? i + PDF_MAX_STRING : n;
  int depth = 0;
  for (size_t j = i; j < lim; j++)
  {
    if (pdf_is_binary_ctl(d[j]))
      return 0;
    if (d[j] == '\\')
      j++;
    else if (d[j] == '(')
      depth++;
    else if (
      d[j] == ')'
      && --depth == 0
    )
      return j + 1;
  }
  *horizon = lim;
  return 0;
}

// Токен імені в d[i] == '/' (з декодованими #xx, без '/') у out розміром sz (завжди з '\0' в кінці);
// повертає індекс після імені (щонайменше i + 1, щоб викликач завжди просувався). *too_long = 1, якщо ім'я
// не вмістилося в out (обрізане): такий токен не порівнюється з ключами, бо обрізаний префікс міг би
// збігтися з коротким ключем.
static size_t pdf_read_name(const uint8_t* d, size_t n, size_t i, char* out, size_t sz, int* too_long)
{
  size_t k = 0;
  size_t j = i + 1;
  *too_long = 0;
  while (
    j < n
    && !pdf_is_delim(d[j])
  )
  {
    int ch = d[j];
    // "#xx" - байт у шістнадцятковому вигляді (PDF 1.7, 7.3.5); неповне "#x" лишається як є
    if (
      ch == '#'
      && j + 2 < n
      && hexval(d[j + 1]) >= 0
      && hexval(d[j + 2]) >= 0
    )
    {
      ch = hexval(d[j + 1]) * 16 + hexval(d[j + 2]);
      j += 3;
    }
    else
      j++;
    if (k < sz - 1)
      out[k++] = (char) ch;
    else
      *too_long = 1;
  }
  out[k] = '\0';
  return j > i + 1 ? j : i + 1;
}

// Лексер імен: один прохід по d[0..n), повертає OR прапорців PDF_N_* для знайдених імен-ключів.
// Пропускає дані потоків, коментарі й літеральні рядки (див. заголовок файлу). Викликається для всього файлу
// і окремо для кожного декодованого потоку об'єктів.
static int pdf_names(const uint8_t* d, size_t n)
{
  static const struct
  {
    const char* name;
    int flag;
  } keys[] = {
      {"JS", PDF_N_JS},
      {"JavaScript", PDF_N_JAVASCRIPT},
      {"OpenAction", PDF_N_OPENACTION},
      {"AA", PDF_N_AA},
      {"Launch", PDF_N_LAUNCH},
      {"EmbeddedFile", PDF_N_EMBEDDED},
      {"EmbeddedFiles", PDF_N_EMBEDDED},
      {NULL, 0}};

  int found = 0;
  size_t i = 0, obj = 0, horizon = 0;
  int no_endstream = 0;  // коли попереду вже немає "endstream", його немає і для жодного пізнішого потоку
  while (i < n)
  {
    uint8_t c = d[i];

    // Перша літера як швидкий фільтр: дорожчі перевірки лише для 'o', 's', '%', '(', '/'
    if (
      c == 'o'
      && i + 3 <= n
      && memcmp(d + i, "obj", 3) == 0
    )
      obj = i + 3;
    else if (
      c == 's'
      && !no_endstream
      && pdf_stream_at(d, n, i, obj)
    )
    {
      // дані потоку пропускаються до "endstream" включно (9 байт); пошук від i + 6 - після "stream"
      const uint8_t* e = docscan_memmem(d + i + 6, n - i - 6, "endstream", 9);
      if (e != NULL)
      {
        i = (size_t) (e - d) + 9;
        continue;
      }
      // кінця немає: потік не пропускаємо (читаємо як звичайні байти) і більше не шукаємо "endstream"
      no_endstream = 1;
    }
    else if (c == '%')
    {
      i = pdf_skip_comment(d, n, i);
      continue;
    }
    else if (c == '(')
    {
      size_t e = pdf_string_end(d, n, i, &horizon);
      if (e != 0)
      {
        i = e;
        continue;
      }
      // не рядок (двійкові дані або без кінця): '(' пропускається як один байт
    }
    else if (c == '/')
    {
      // 16 байт досить для найдовшого ключа ("EmbeddedFiles", 13); довше ім'я - too_long, не ключ
      char name[16];
      int too_long;
      size_t j = pdf_read_name(d, n, i, name, sizeof(name), &too_long);
      for (int t = 0; !too_long && keys[t].name != NULL; t++)
        if (strcmp(name, keys[t].name) == 0)
          found |= keys[t].flag;
      i = j;
      continue;
    }
    i++;
  }
  return found;
}


// ---------------------------------------------------------------------------------------------------------
// Об'єкти: JavaScript, /Launch, вкладені файли.
//
// Лексер імен вище читає лише те, що не стиснено. Тут об'єкти індексуються ("N G obj ... endobj" і об'єкти,
// упаковані в потоки об'єктів /Type /ObjStm), потоки декодуються (FlateDecode, ASCIIHexDecode, ASCII85Decode,
// LZWDecode, RunLengthDecode - з будь-яким іншим фільтром потік не читається) в межах бюджету байтів, і:
//   - кожне значення /JS (рядок, шістнадцятковий рядок або посилання на рядок / потік) -> частина "pdf:js[N]";
//     перевірка небезпечних API читає також декодовані скрипти;
//   - /Launch: програма (/F або /Win /F) і її параметри (/P) -> r->pdf_launch_target;
//   - потоки /Type /EmbeddedFile -> частина "pdf:embedded[N]!ім'я" (ім'я зі специфікації файлу /UF або /F);
//   - XFA-форми: елементи <script> з XML -> частина "pdf:xfa[N]"; посилання /URI -> r->pdf_uris (лише звіт).
// Потоки об'єктів теж проходять через лексер імен: /JS, /OpenAction ..., упаковані там, раніше не було видно.

#define PDF_NONE          ((size_t) -1)        // "не знайдено" для індексів
#define PDF_MAX_OBJECTS   200000               // максимум об'єктів в індексі (захист від мільйонів "obj")
#define PDF_MAX_OBJSTM    512                  // максимум декодованих потоків об'єктів на файл
#define PDF_STREAM_MAX    (16u * 1024 * 1024)  // один декодований потік / рядок
#define PDF_DECODE_BUDGET (96u * 1024 * 1024)  // усі декодовані потоки одного файлу разом
#define PDF_MAX_JS        32                   // максимум частин JS / XFA на файл
#define PDF_MAX_EMB       32                   // максимум вкладених файлів на файл
#define PDF_MAX_FILESPEC  64                   // максимум специфікацій файлів (імена вкладень)

// Режим шифрування pdf_doc.crypt (стандартний обробник безпеки, порожній пароль користувача)
enum
{
  PDF_CRYPT_NONE = 0,    // файл не зашифрований (або не відкрився)
  PDF_CRYPT_RC4 = 1,     // RC4, ключ на кожен об'єкт (R2-R4)
  PDF_CRYPT_AES128 = 2,  // AES-128 (AESV2), ключ на кожен об'єкт
  PDF_CRYPT_AES256 = 3   // AES-256 (AESV3, R5 / R6), один ключ файлу
};

// Один об'єкт PDF в індексі (вказує в дані файлу або в декодований потік об'єктів, нічого не володіє)
typedef struct
{
  uint32_t num, gen;  // номер і покоління об'єкта ("N G obj")
  const uint8_t* p;  // тіло об'єкта: після "obj" до "endobj" (упакований: байти самого об'єкта)
  size_t n;
  int packed;        // з потоку об'єктів (власного потоку не має ніколи; його рядки не зашифровані)
} pdf_obj;

// Стан розбору одного файлу (виділяється в docscan_inspect_pdf, звільняється там само)
typedef struct
{
  pdf_obj* obj;  // усі знайдені об'єкти в порядку появи (пізніше визначення - далі)
  int n_obj, cap_obj;
  int* map;                        // номер об'єкта -> індекс його останнього визначення (відкрита адресація), map_n слотів
  size_t map_n;
  uint8_t* owned[PDF_MAX_OBJSTM];  // декодовані потоки об'єктів (упаковані об'єкти вказують у них)
  size_t owned_n[PDF_MAX_OBJSTM];
  int n_owned;
  size_t budget;                   // скільки ще декодованих байтів дозволено
  struct
  {
    uint32_t num;                  // об'єкт потоку вкладеного файлу
    char name[192];
  } spec[PDF_MAX_FILESPEC];
  int n_spec;
  uint32_t js_done[PDF_MAX_JS];    // об'єкти скриптів за посиланням, які вже взято
  int n_js_done;
  // шифрування (стандартний обробник безпеки, порожній пароль користувача): PDF_CRYPT_*
  // (0 немає, 1 RC4, 2 AES-128, 3 AES-256)
  int crypt;
  uint8_t key[32];
  size_t klen;
  int crypt_meta;                  // /EncryptMetadata (за замовчуванням true)
  uint32_t enc_num;                // об'єкт словника /Encrypt: ніколи не шифрується
  pdf_obj cur;                     // об'єкт, чиї рядки зараз читаються (їхній ключ)
  int cur_set;
} pdf_doc;

// Індекс першого байта від i, що не є пробілом і не належить коментарю "% ..." (або n)
static size_t pdf_skip_ws(const uint8_t* d, size_t n, size_t i)
{
  for (;;)
  {
    while (
      i < n
      && pdf_is_space(d[i])
    )
      i++;
    if (
      i < n
      && d[i] == '%'
    )
    {
      i = pdf_skip_comment(d, n, i);
      continue;
    }
    return i;
  }
}

// Індекс після наступного імені /key від i (рядки й коментарі пропускаються), або PDF_NONE.
// key - без '/'; ім'я, довше за 63 байти, ні з чим не збігається. Дані потоків тут НЕ пропускаються:
// викликачі передають лише словник (dict_n від pdf_stream) або невеликий фрагмент.
static size_t pdf_find_name(const uint8_t* d, size_t n, size_t i, const char* key)
{
  size_t horizon = 0;
  while (i < n)
  {
    uint8_t c = d[i];
    if (c == '%')
    {
      i = pdf_skip_comment(d, n, i);
      continue;
    }
    if (c == '(')
    {
      size_t e = pdf_string_end(d, n, i, &horizon);
      i = e ? e : i + 1;
      continue;
    }
    if (c == '/')
    {
      char nm[64];
      int tl;
      size_t j = pdf_read_name(d, n, i, nm, sizeof(nm), &tl);
      if (
        !tl
        && strcmp(nm, key) == 0
      )
        return j;
      i = j;
      continue;
    }
    i++;
  }
  return PDF_NONE;
}

// Десяткове беззнакове число в d[*i]: 1 і *v, *i - після числа; 0 (нічого не змінено), якщо цифр немає
// або число не вміщається в 32 біти (переповнення перевіряється на кожній цифрі в 64-бітному x).
static int pdf_uint(const uint8_t* d, size_t n, size_t* i, uint32_t* v)
{
  size_t k = *i;
  uint64_t x = 0;
  while (
    k < n
    && d[k] >= '0'
    && d[k] <= '9'
  )
  {
    x = x * 10 + (uint64_t) (d[k] - '0');
    if (x > 0xFFFFFFFFu)
      return 0;
    k++;
  }
  if (k == *i)
    return 0;
  *v = (uint32_t) x;
  *i = k;
  return 1;
}

// Ціле значення ключа /key словника d[0..n) у *v: 1 - знайдено, 0 - ключа немає або значення не число
static int pdf_dict_uint(const uint8_t* d, size_t n, const char* key, uint32_t* v)
{
  size_t i = pdf_find_name(d, n, 0, key);
  if (i == PDF_NONE)
    return 0;
  i = pdf_skip_ws(d, n, i);
  return pdf_uint(d, n, &i, v);
}

// 1, якщо значення /Type - ім'я want (без '/'); перше /Type у d[0..n)
static int pdf_type_is(const uint8_t* d, size_t n, const char* want)
{
  size_t i = pdf_find_name(d, n, 0, "Type");
  if (i == PDF_NONE)
    return 0;
  i = pdf_skip_ws(d, n, i);
  if (
    i >= n
    || d[i] != '/'
  )
    return 0;
  char nm[32];
  int tl;
  pdf_read_name(d, n, i, nm, sizeof(nm), &tl);
  return !tl && strcmp(nm, want) == 0;
}

// Посилання "N G R" у d[i] (пробіли перед ним дозволені): 1 і номер об'єкта N у *num, інакше 0.
// Між N, G і R має бути хоч один пробіл (k == k2 - пробілу немає: це не посилання, а напр. "12R");
// після 'R' - роздільник або кінець даних (щоб "1 0 Rect" не читалося як посилання).
static int pdf_ref(const uint8_t* d, size_t n, size_t i, uint32_t* num)
{
  uint32_t a, g;
  size_t k = pdf_skip_ws(d, n, i);
  if (!pdf_uint(d, n, &k, &a))
    return 0;
  size_t k2 = k;
  k = pdf_skip_ws(d, n, k);
  if (
    k == k2
    || !pdf_uint(d, n, &k, &g)
  )
    return 0;
  k2 = k;
  k = pdf_skip_ws(d, n, k);
  if (
    k == k2
    || k >= n
    || d[k] != 'R'
    || (
      k + 1 < n
      && !pdf_is_delim(d[k + 1])
    )
  )
    return 0;
  *num = a;
  return 1;
}

// Літеральний рядок у d[i] == '(' декодується в out (екранування, вісімкові коди, перенесення рядка),
// не більше PDF_STREAM_MAX байт. Без закривної ')' читається до кінця даних.
static void pdf_lit_string(const uint8_t* d, size_t n, size_t i, docscan_buf* out)
{
  int depth = 0;
  for (size_t j = i; j < n && out->len < PDF_STREAM_MAX; j++)
  {
    uint8_t c = d[j];
    if (
      c == '\\'
      && j + 1 < n
    )
    {
      uint8_t e = d[++j];
      uint8_t o;
      switch (e)
      {
      case 'n': o = '\n'; break;
      case 'r': o = '\r'; break;
      case 't': o = '\t'; break;
      case 'b': o = '\b'; break;
      case 'f': o = '\f'; break;
      case '\r':  // "\" + кінець рядка (CR, CRLF або LF) - перенесення: нічого не дає
        if (
          j + 1 < n
          && d[j + 1] == '\n'
        )
          j++;
        continue;
      case '\n':
        continue;
      default:
        if (
          e >= '0'
          && e <= '7'
        )
        {
          // "\ddd": 1-3 вісімкові цифри; старші біти понад 8 відкидаються приведенням до uint8_t
          int v = e - '0';
          for (int k = 0; k < 2 && j + 1 < n && d[j + 1] >= '0' && d[j + 1] <= '7'; k++)
            v = v * 8 + (d[++j] - '0');
          o = (uint8_t) v;
        }
        else
          o = e;  // "\(", "\)", "\\" і невідоме екранування - сам символ
      }
      docscan_buf_push(out, &o, 1);
      continue;
    }
    // Зовнішня '(' не потрапляє в out; вкладені збалансовані дужки - частина тексту
    if (c == '(')
    {
      if (depth++ == 0)
        continue;
    }
    else if (c == ')')
    {
      if (--depth == 0)
        return;
    }
    docscan_buf_push(out, &c, 1);
  }
}

// Шістнадцяткові цифри до '>' (усе інше пропускається; непарна остання цифра доповнюється 0) в out, не більше
// cap байт: спільне для шістнадцяткового рядка <...> і фільтра ASCIIHexDecode. hi - перша цифра пари (-1: ще
// немає).
static void pdf_hex_decode(const uint8_t* s, size_t n, size_t cap, docscan_buf* out)
{
  int hi = -1;
  for (size_t j = 0; j < n && s[j] != '>' && out->len < cap; j++)
  {
    int v = hexval(s[j]);
    if (v < 0)
      continue;
    if (hi < 0)
      hi = v;
    else
    {
      uint8_t b = (uint8_t) (hi << 4 | v);
      docscan_buf_push(out, &b, 1);
      hi = -1;
    }
  }
  if (
    hi >= 0
    && out->len < cap
  )
  {
    uint8_t b = (uint8_t) (hi << 4);
    docscan_buf_push(out, &b, 1);
  }
}

// Шістнадцятковий рядок у d[i] == '<' декодується в out (викликач гарантує i < n)
static void pdf_hex_string(const uint8_t* d, size_t n, size_t i, docscan_buf* out)
{
  pdf_hex_decode(d + i + 1, n - i - 1, PDF_STREAM_MAX, out);
}

// Кодова точка c (до 0x10FFFF) у UTF-8 в u[0..3]; повертає кількість байтів (1-4)
static size_t pdf_utf8_encode(uint32_t c, uint8_t u[4])
{
  if (c < 0x80)
  {
    u[0] = (uint8_t) c;
    return 1;
  }
  if (c < 0x800)
  {
    u[0] = (uint8_t) (0xC0 | c >> 6);
    u[1] = (uint8_t) (0x80 | (c & 63));
    return 2;
  }
  if (c < 0x10000)
  {
    u[0] = (uint8_t) (0xE0 | c >> 12);
    u[1] = (uint8_t) (0x80 | (c >> 6 & 63));
    u[2] = (uint8_t) (0x80 | (c & 63));
    return 3;
  }
  u[0] = (uint8_t) (0xF0 | c >> 18);
  u[1] = (uint8_t) (0x80 | (c >> 12 & 63));
  u[2] = (uint8_t) (0x80 | (c >> 6 & 63));
  u[3] = (uint8_t) (0x80 | (c & 63));
  return 4;
}

// Текстовий рядок із міткою порядку байтів UTF-16 (FE FF - big-endian, FF FE - little-endian) -> UTF-8
// на місці (буфер замінюється новим); без мітки рядок лишається як є. Сурогатна пара D800-DBFF + DC00-DFFF
// збирається в одну кодову точку; одиночний сурогат кодується як є. Непарний останній байт відкидається.
static void pdf_utf16(docscan_buf* b)
{
  if (b->len < 2)
    return;
  int be;
  if (
    b->p[0] == 0xFE
    && b->p[1] == 0xFF
  )
    be = 1;
  else if (
    b->p[0] == 0xFF
    && b->p[1] == 0xFE
  )
    be = 0;
  else
    return;
  docscan_buf o = {0};
  for (size_t i = 2; i + 1 < b->len; i += 2)
  {
    uint32_t c = be ? (uint32_t) (b->p[i] << 8 | b->p[i + 1]) : (uint32_t) (b->p[i + 1] << 8 | b->p[i]);
    if (
      c >= 0xD800
      && c < 0xDC00
      && i + 3 < b->len
    )
    {
      uint32_t c2 = be ? (uint32_t) (b->p[i + 2] << 8 | b->p[i + 3]) : (uint32_t) (b->p[i + 3] << 8 | b->p[i + 2]);
      if (
        c2 >= 0xDC00
        && c2 < 0xE000
      )
      {
        c = 0x10000 + ((c - 0xD800) << 10) + (c2 - 0xDC00);
        i += 2;
      }
    }
    uint8_t u[4];
    size_t k = pdf_utf8_encode(c, u);
    docscan_buf_push(&o, u, k);
  }
  docscan_buf_free(b);
  *b = o;
}

// Розбір тіла об'єкта b[0..n) на словник і потік: 1, якщо є потік ("stream" після ">>" і CR / LF), тоді
// *dict_n - довжина словника (до "stream"), *sp / *sn - сирі (ще не декодовані) дані потоку. 0 - потоку
// немає (*dict_n = n, *sp / *sn не змінюються). /Length не використовується (часто неправильна в
// пошкоджених і навмисно сконструйованих файлах): дані тягнуться до "endstream" або до кінця тіла.
static int pdf_stream(const uint8_t* b, size_t n, size_t* dict_n, const uint8_t** sp, size_t* sn)
{
  size_t i = 0;
  *dict_n = n;
  while (i + 6 <= n)
  {
    const uint8_t* s = docscan_memmem(b + i, n - i, "stream", 6);
    if (s == NULL)
      return 0;
    size_t k = (size_t) (s - b);
    size_t e = k + 6;
    size_t q = k;
    while (
      q > 0
      && pdf_is_space(b[q - 1])
    )
      q--;
    if (
      pdf_dict_closes_at(b, q)
      && e < n
      && (
        b[e] == '\r'
        || b[e] == '\n'
      )
    )
    {
      // після "stream" - CRLF або LF (PDF 1.7, 7.3.8.1); одиночний CR теж приймається
      if (b[e] == '\r')
        e++;
      if (
        e < n
        && b[e] == '\n'
      )
        e++;
      const uint8_t* end = docscan_memmem(b + e, n - e, "endstream", 9);
      size_t en = end ? (size_t) (end - b) : n;
      // кінець рядка перед "endstream" - не дані
      if (
        en >= e + 2
        && b[en - 2] == '\r'
        && b[en - 1] == '\n'
      )
        en -= 2;
      else if (
        en > e
        && (
          b[en - 1] == '\n'
          || b[en - 1] == '\r'
        )
      )
        en--;
      *dict_n = k;
      *sp = b + e;
      *sn = en - e;
      return 1;
    }
    // "stream" усередині імені / рядка словника (напр. /Substream): шукаємо далі
    i = k + 6;
  }
  return 0;
}

// FlateDecode з обмеженням виходу cap (із заголовком zlib; без нього - "сирий" deflate). Пошкоджені / обрізані
// дані: те, що декодовано до пошкодження, зберігається. Повертає malloc-буфер (*on байт) або NULL, якщо не
// декодовано жодного байта. Прохід 0 - з заголовком zlib, прохід 1 - без нього (деякі генератори пишуть
// "сирий" deflate).
static uint8_t* pdf_inflate(const uint8_t* s, size_t n, size_t cap, size_t* on)
{
  for (int pass = 0; pass < 2; pass++)
  {
    tinfl_decompressor dc;
    tinfl_init(&dc);
    int flags = (pass == 0 ? TINFL_FLAG_PARSE_ZLIB_HEADER : 0) | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    // Початковий розмір виходу: 4 КБ для малих входів, інакше 4x входу (типовий коефіцієнт стиснення), не
    // більше cap; далі буфер подвоюється до cap
    size_t oc = n < 1024 ? 4096 : (n > cap / 4 ? cap : n * 4);
    uint8_t* o = (uint8_t*) malloc(oc);
    if (o == NULL)
      return NULL;
    size_t in_ofs = 0, out_len = 0;
    for (;;)
    {
      size_t in_sz = n - in_ofs, out_sz = oc - out_len;
      tinfl_status st = tinfl_decompress(&dc, s + in_ofs, &in_sz, o, o + out_len, &out_sz, flags);
      in_ofs += in_sz;
      out_len += out_sz;
      // кінець даних, помилка або буфер уже cap: зупинка (декодоване досі лишається); інакше буфер x2
      if (
        st != TINFL_STATUS_HAS_MORE_OUTPUT
        || oc >= cap
      )
        break;
      size_t nc = oc * 2 > cap ? cap : oc * 2;
      uint8_t* no = (uint8_t*) realloc(o, nc);
      if (no == NULL)
        break;
      o = no;
      oc = nc;
    }
    if (out_len > 0)
    {
      *on = out_len;
      return o;
    }
    free(o);
  }
  return NULL;
}

// ASCIIHexDecode: malloc-буфер (*on байт; NULL, якщо нічого не декодовано), не більше cap байт
static uint8_t* pdf_ahx(const uint8_t* s, size_t n, size_t cap, size_t* on)
{
  docscan_buf b = {0};
  pdf_hex_decode(s, n, cap, &b);
  *on = b.len;
  return b.p;
}

// ASCII85Decode (PDF 1.7, 7.4.3): 5 символів '!'..'u' (основа 85) -> 4 байти big-endian; 'z' між групами -
// 4 нульові байти; "~>" - кінець; необов'язковий префікс "<~" пропускається. Будь-який інший символ
// зупиняє декодування (дані до нього лишаються). Вихід може трохи перевищити cap (до 4 байт - перевірка
// перед групою); викликач обрізає до cap.
static uint8_t* pdf_a85(const uint8_t* s, size_t n, size_t cap, size_t* on)
{
  docscan_buf b = {0};
  uint32_t t = 0;  // накопичене значення групи
  int k = 0;       // скільки символів у поточній групі
  size_t i = (n >= 2 && s[0] == '<' && s[1] == '~') ? 2 : 0;
  for (; i < n && b.len < cap; i++)
  {
    uint8_t c = s[i];
    if (c == '~')
      break;
    if (pdf_is_space(c))
      continue;
    if (
      c == 'z'
      && k == 0
    )
    {
      static const uint8_t z[4] = {0, 0, 0, 0};
      docscan_buf_push(&b, z, 4);
      continue;
    }
    if (
      c < '!'
      || c > 'u'
    )
      break;
    t = t * 85 + (uint32_t) (c - '!');
    if (++k == 5)
    {
      uint8_t o[4] = {(uint8_t) (t >> 24), (uint8_t) (t >> 16), (uint8_t) (t >> 8), (uint8_t) t};
      docscan_buf_push(&b, o, 4);
      t = 0;
      k = 0;
    }
  }
  // Неповна остання група з k символів (2-4): доповнюється 'u' (значення 84) до 5, береться k - 1 байт.
  // Одиночний символ (k == 1) не дає жодного байта.
  if (k > 1)
  {
    for (int j = k; j < 5; j++)
      t = t * 85 + 84;
    uint8_t o[4] = {(uint8_t) (t >> 24), (uint8_t) (t >> 16), (uint8_t) (t >> 8), (uint8_t) t};
    docscan_buf_push(&b, o, (size_t) (k - 1));
  }
  *on = b.len;
  return b.p;
}

// LZWDecode (EarlyChange 1, типове для PDF): коди 9-12 біт, 256 - очищення словника, 257 - кінець даних.
// Словник - 4096 записів (максимум для 12-бітних кодів): рядок коду = рядок prefix[код] + suffix[код];
// first[код] - перший байт рядка. 0xFFFF у prefix - "немає префікса" (однобайтовий рядок 0-255).
// Зламаний код (посилання вперед, крім KwKwK) зупиняє декодування; уже декодоване лишається.
// Вихід може трохи перевищити cap (перевірка перед кожним кодом); викликач обрізає до cap.
static uint8_t* pdf_lzw(const uint8_t* s, size_t n, size_t cap, size_t* on)
{
  docscan_buf b = {0};
  uint16_t prefix[4096];
  uint8_t suffix[4096], first[4096];
  uint8_t stack[4096];  // рядок коду збирається з кінця, тому виводиться у зворотному порядку
  int next = 258, width = 9, prev = -1;  // наступний вільний код, поточна ширина коду, попередній код
  uint32_t acc = 0;  // бітовий акумулятор (старші біти - раніші)
  int bits = 0;      // скільки бітів в acc ще не прочитано
  for (int i = 0; i < 256; i++)
  {
    prefix[i] = 0xFFFF;
    suffix[i] = first[i] = (uint8_t) i;
  }
  for (size_t i = 0; i < n && b.len < cap;)
  {
    while (
      bits < width
      && i < n
    )
    {
      acc = acc << 8 | s[i++];
      bits += 8;
    }
    if (bits < width)
      break;
    int code = (int) ((acc >> (bits - width)) & ((1u << width) - 1));
    bits -= width;
    if (code == 256)
    {
      next = 258;
      width = 9;
      prev = -1;
      continue;
    }
    if (code == 257)
      break;
    int cur = code;
    size_t sp = 0;
    if (code >= next)  // випадок KwKwK: попередній рядок + його перший байт
    {
      if (
        prev < 0
        || code != next
      )
        break;
      stack[sp++] = first[prev];
      cur = prev;
    }
    // ланцюжок prefix від коду до однобайтового рядка (prefix завжди менший за код, тож ланцюжок скінченний);
    // sp < sizeof(stack) - запобіжник від виходу за межі stack
    while (
      cur >= 0
      && cur != 0xFFFF
      && sp < sizeof(stack)
    )
    {
      stack[sp++] = suffix[cur];
      cur = cur < 256 ? 0xFFFF : prefix[cur];
    }
    for (size_t k = sp; k > 0; k--)
      docscan_buf_push(&b, &stack[k - 1], 1);
    // новий запис словника: попередній рядок + перший байт поточного (stack[sp - 1]); словник повний -
    // нові записи не додаються, доки не прийде код очищення 256
    if (
      prev >= 0
      && next < 4096
    )
    {
      prefix[next] = (uint16_t) prev;
      suffix[next] = stack[sp - 1];
      first[next] = first[prev];
      next++;
    }
    prev = code;
    // EarlyChange 1: ширина зростає на один код раніше, ніж потрібно (так пише Adobe і більшість генераторів)
    if (
      next + 1 >= (1 << width)
      && width < 12
    )
      width++;
  }
  *on = b.len;
  return b.p;
}

// RunLengthDecode: байт довжини 0-127 -> скопіювати len+1 байт, 129-255 -> повторити наступний байт 257-len
// разів, 128 - кінець. Обрізані дані: копіюється скільки є. Вихід може перевищити cap не більше ніж на 128
// байт (перевірка перед кожною порцією); викликач обрізає до cap.
static uint8_t* pdf_rle(const uint8_t* s, size_t n, size_t cap, size_t* on)
{
  docscan_buf b = {0};
  for (size_t i = 0; i < n && b.len < cap;)
  {
    uint8_t l = s[i++];
    if (l == 128)
      break;
    if (l < 128)
    {
      // скільки байт копіювати: len+1, але не більше, ніж лишилося у вході
      size_t c = (size_t) l + 1 < n - i ? (size_t) l + 1 : n - i;
      docscan_buf_push(&b, s + i, c);
      i += c;
    }
    else if (i < n)
    {
      for (int k = 0; k < 257 - l; k++)
        docscan_buf_push(&b, s + i, 1);
      i++;
    }
  }
  *on = b.len;
  return b.p;
}

// Імена фільтрів словника потоку в f (до 4 імен по 23 символи): кількість; 0 - фільтра немає, -1 - не
// читається (непряме посилання, більше 4 фільтрів, задовге ім'я, не ім'я в масиві). /Filter - одне ім'я
// "/FlateDecode" або масив "[/A85 /FlateDecode]" (застосовуються по черзі зліва направо).
static int pdf_filters(const uint8_t* d, size_t n, char f[4][24])
{
  size_t i = pdf_find_name(d, n, 0, "Filter");
  if (i == PDF_NONE)
    return 0;
  i = pdf_skip_ws(d, n, i);
  int tl;
  if (
    i < n
    && d[i] == '/'
  )
  {
    pdf_read_name(d, n, i, f[0], 24, &tl);
    return tl ? -1 : 1;
  }
  if (
    i >= n
    || d[i] != '['
  )
    return -1;
  int k = 0;
  for (i++;;)
  {
    i = pdf_skip_ws(d, n, i);
    if (
      i >= n
      || d[i] == ']'
    )
      return k;
    if (
      d[i] != '/'
      || k >= 4
    )
      return -1;
    i = pdf_read_name(d, n, i, f[k], 24, &tl);
    if (tl)
      return -1;
    k++;
  }
}

// Розшифровує байти рядка / потоку об'єкта num gen на місці; повертає нову довжину (AES: IV і доповнення
// прибрано; 0 - не вдалося, напр. AES-дані коротші за 32 байти). Без DOCSCAN_CRYPTO дані не змінюються.
// Ключ об'єкта (PDF 1.7, 7.6.2, Algorithm 1): MD5(ключ файлу + 3 молодші байти num + 2 молодші байти gen
// [+ "sAlT" для AES-128]), перші min(klen + 5, 16) байт. AES-256 використовує сам ключ файлу.
static size_t pdf_crypt(const pdf_doc* doc, uint32_t num, uint32_t gen, uint8_t* d, size_t n)
{
#if DOCSCAN_CRYPTO
  uint8_t ok[32];
  size_t okl = 32;
  if (doc->crypt == PDF_CRYPT_AES256)
    memcpy(ok, doc->key, 32);  // AES-256: сам ключ файлу
  else
  {
    uint8_t b[16 + 5 + 4], h[16];  // ключ файлу (до 16) + num/gen (5) + "sAlT" (4)
    memcpy(b, doc->key, doc->klen);
    b[doc->klen] = (uint8_t) num;
    b[doc->klen + 1] = (uint8_t) (num >> 8);
    b[doc->klen + 2] = (uint8_t) (num >> 16);
    b[doc->klen + 3] = (uint8_t) gen;
    b[doc->klen + 4] = (uint8_t) (gen >> 8);
    size_t bl = doc->klen + 5;
    if (doc->crypt == PDF_CRYPT_AES128)
    {
      memcpy(b + bl, "sAlT", 4);
      bl += 4;
    }
    if (!ds_digest(EVP_md5(), h, b, bl, NULL, 0, NULL, 0, NULL, 0))
      return 0;
    okl = doc->klen + 5 < 16 ? doc->klen + 5 : 16;
    memcpy(ok, h, okl);
  }
  if (doc->crypt == PDF_CRYPT_RC4)
  {
    ds_rc4(ok, okl, d, n);
    return n;
  }
  // AES-CBC: 16 байт IV, потім дані, доповнення PKCS#7. Менше 32 байт (IV + один блок) - нічого розшифровувати;
  // неповний останній блок відкидається
  if (n < 32)
    return 0;
  size_t cl = (n - 16) / 16 * 16;
  uint8_t* t = (uint8_t*) malloc(cl);
  if (
    t == NULL
    || !ds_aes_cbc(ok, doc->crypt == PDF_CRYPT_AES256 ? 32 : 16, d, d + 16, cl, t, 0)
  )
  {
    free(t);
    return 0;
  }
  // останній байт - довжина доповнення; неправдоподібне значення (пошкоджені дані) - нічого не відрізається
  size_t pad = t[cl - 1];
  if (
    pad >= 1
    && pad <= 16
    && pad <= cl
  )
    cl -= pad;
  memcpy(d, t, cl);
  free(t);
  return cl;
#else
  (void) doc, (void) num, (void) gen, (void) d;
  return n;
#endif
}

// 1, якщо потік об'єкта o зашифрований (не словник /Encrypt, не потік перехресних посилань, не метадані,
// залишені відкритими через /EncryptMetadata false). Визначення - нижче, у розділі шифрування.
static int pdf_stream_encrypted(const pdf_doc* doc, const pdf_obj* o, const uint8_t* dict, size_t dn);

// Декодер одного фільтра: вхід s[0..n), обмеження виходу cap; malloc-буфер (*on байт) або NULL
typedef uint8_t* (*pdf_filter_fn)(const uint8_t* s, size_t n, size_t cap, size_t* on);

// Декодер фільтра за повним або скороченим (вбудовані зображення) ім'ям; NULL - фільтр не підтримується
// (DCTDecode, JBIG2Decode, CCITTFaxDecode, JPXDecode, Crypt ...: такий потік не читається)
static pdf_filter_fn pdf_filter_decoder(const char* name)
{
  static const struct
  {
    const char* full;
    const char* abbr;
    pdf_filter_fn fn;
  } filters[] = {
      {"FlateDecode", "Fl", pdf_inflate},
      {"ASCIIHexDecode", "AHx", pdf_ahx},
      {"ASCII85Decode", "A85", pdf_a85},
      {"LZWDecode", "LZW", pdf_lzw},
      {"RunLengthDecode", "RL", pdf_rle}};
  for (size_t t = 0; t < sizeof(filters) / sizeof(filters[0]); t++)
    if (
      strcmp(name, filters[t].full) == 0
      || strcmp(name, filters[t].abbr) == 0
    )
      return filters[t].fn;
  return NULL;
}

// Декодовані дані потоку (malloc, *on байт) або NULL (невідомий фільтр, бюджет вичерпано, пошкоджені дані);
// o: об'єкт, якому належить потік (його ключ, коли файл зашифрований), NULL - не зашифрований.
// Спершу розшифрування (на копії: дані файлу лише для читання), потім фільтри по черзі. Кожен проміжний і
// кінцевий результат обрізається до cap = min(залишок бюджету, PDF_STREAM_MAX); з бюджету списується
// розмір кінцевого результату.
static uint8_t* pdf_decode(pdf_doc* doc, const pdf_obj* o, const uint8_t* dict, size_t dn, const uint8_t* sp,
                           size_t sn, size_t* on)
{
  uint8_t* plain = NULL;  // розшифрована копія сирого потоку
  if (
    o != NULL
    && pdf_stream_encrypted(doc, o, dict, dn)
  )
  {
    plain = (uint8_t*) malloc(sn ? sn : 1);
    if (plain == NULL)
      return NULL;
    memcpy(plain, sp, sn);
    sn = pdf_crypt(doc, o->num, o->gen, plain, sn);
    sp = plain;
  }
  uint8_t* res = NULL;
  size_t rn = 0;
  {
  char f[4][24];
  int nf = pdf_filters(dict, dn, f);
  if (
    nf < 0
    || doc->budget == 0
  )
    { free(plain); return NULL; }
  size_t cap = doc->budget < PDF_STREAM_MAX ? doc->budget : PDF_STREAM_MAX;
  uint8_t* cur;
  size_t cn;
  if (nf == 0)
  {
    // без фільтра: копія сирих даних (не більше cap)
    cn = sn > cap ? cap : sn;
    cur = (uint8_t*) malloc(cn ? cn : 1);
    if (cur == NULL)
      { free(plain); return NULL; }
    memcpy(cur, sp, cn);
  }
  else
  {
    cur = NULL;
    cn = sn;
    const uint8_t* in = sp;
    for (int k = 0; k < nf; k++)
    {
      uint8_t* o = NULL;
      size_t olen = 0;
      pdf_filter_fn fn = pdf_filter_decoder(f[k]);
      if (fn != NULL)
        o = fn(in, cn, cap, &olen);
      // вихід попереднього фільтра більше не потрібен; невідомий фільтр або порожній результат - NULL
      free(cur);
      if (o == NULL)
        { free(plain); return NULL; }
      cur = o;
      cn = olen > cap ? cap : olen;
      in = cur;
    }
  }
  doc->budget -= cn < doc->budget ? cn : doc->budget;
  res = cur;
  rn = cn;
  }
  free(plain);
  *on = rn;
  return res;
}

// Додає об'єкт до індексу (масив подвоюється за потреби). Понад PDF_MAX_OBJECTS або без пам'яті об'єкт
// мовчки не додається: розбір іде далі з тим, що є.
static void pdf_add_obj(pdf_doc* doc, uint32_t num, uint32_t gen, const uint8_t* p, size_t n, int packed)
{
  if (doc->n_obj >= PDF_MAX_OBJECTS)
    return;
  if (doc->n_obj == doc->cap_obj)
  {
    int nc = doc->cap_obj ? doc->cap_obj * 2 : 256;
    pdf_obj* no = (pdf_obj*) realloc(doc->obj, (size_t) nc * sizeof(pdf_obj));
    if (no == NULL)
      return;
    doc->obj = no;
    doc->cap_obj = nc;
  }
  pdf_obj* o = &doc->obj[doc->n_obj++];
  o->num = num;
  o->gen = gen;
  o->p = p;
  o->n = n;
  o->packed = packed;
}

// 1, якщо c - десяткова цифра
static int pdf_is_digit(uint8_t c)
{
  return c >= '0' && c <= '9';
}

// Індексує "N G obj" ... "endobj" файлу. Заголовок розбирається назад від "obj": пробіли, цифри G, пробіли,
// цифри N; перед N - роздільник або початок файлу (щоб "12 0 obj" не знаходилося всередині "x12 0 obj").
// "endobj" шукається один раз на відрізок: файл із самих "obj" без нього не повинен пересканувати решту
// файлу для кожного. Об'єкт без "endobj" закінчується там, де починається наступний (інакше кожен із них
// тягнеться до кінця файлу, і кожен пізніший погляд на об'єкт читає його знову).
static void pdf_index_file(pdf_doc* doc, const uint8_t* d, size_t n)
{
  size_t i = 0;
  const uint8_t* ahead = NULL;  // знайдений наступний "endobj", або NULL, коли далі його немає
  int searched = 0;
  int open = -1;                // останній об'єкт, якщо в нього немає "endobj"
  while (i + 3 <= n)
  {
    const uint8_t* o = docscan_memmem(d + i, n - i, "obj", 3);
    if (o == NULL)
      break;
    size_t k = (size_t) (o - d);
    size_t next = k + 3;
    i = next;
    // "obj" - окреме слово: перед ним пробіл, після нього роздільник або кінець (не "endobj", не "objx")
    if (
      k == 0
      || !pdf_is_space(d[k - 1])
      || (
        next < n
        && !pdf_is_delim(d[next])
      )
    )
      continue;
    // назад від "obj": q - кінець G, g - початок G, r - кінець N, s - початок N
    size_t q = k;
    while (
      q > 0
      && pdf_is_space(d[q - 1])
    )
      q--;
    size_t g = q;
    while (
      g > 0
      && pdf_is_digit(d[g - 1])
    )
      g--;
    if (
      g == q
      || g == 0
      || !pdf_is_space(d[g - 1])
    )
      continue;
    size_t r = g;
    while (
      r > 0
      && pdf_is_space(d[r - 1])
    )
      r--;
    size_t s = r;
    while (
      s > 0
      && pdf_is_digit(d[s - 1])
    )
      s--;
    uint32_t num;
    size_t t = s;
    if (
      s == r
      || (
        s > 0
        && !pdf_is_delim(d[s - 1])
      )
      || !pdf_uint(d, r, &t, &num)
    )
      continue;
    // новий пошук "endobj" лише тоді, коли знайдений уже позаду (або ще не шукали)
    if (
      !searched
      || (
        ahead != NULL
        && ahead < d + next
      )
    )
    {
      ahead = docscan_memmem(d + next, n - next, "endobj", 6);
      searched = 1;
    }
    const uint8_t* e = ahead;
    size_t end = e ? (size_t) (e - d) : n;
    uint32_t gen = 0;
    size_t gp = g;
    pdf_uint(d, q, &gp, &gen);  // G понад 32 біти - gen лишається 0
    // попередній об'єкт без "endobj" обрізається до початку заголовка цього
    if (
      open >= 0
      && doc->obj[open].p + doc->obj[open].n > d + s
    )
      doc->obj[open].n = (size_t) (d + s - doc->obj[open].p);
    int before = doc->n_obj;
    pdf_add_obj(doc, num, gen, d + next, end - next, 0);
    open = e == NULL && doc->n_obj > before ? doc->n_obj - 1 : -1;
    if (e != NULL)
      i = end + 6;  // наступний пошук - після "endobj"
  }
}

// Потік об'єктів (/Type /ObjStm, PDF 1.7, 7.5.7): декодується, його об'єкти додаються до індексу як
// packed. Декодований буфер зберігається в doc->owned (упаковані об'єкти вказують у нього). Заголовок
// потоку (перші /First байт) - /N пар "номер зсув"; об'єкт триває до зсуву наступного (останній - до кінця).
// o передається копією: pdf_add_obj може перевиділити doc->obj, і вказівник на елемент став би недійсним.
static void pdf_open_objstm(pdf_doc* doc, pdf_obj o)
{
  size_t dn, sn;
  const uint8_t* sp;
  uint32_t cnt, first;
  if (
    doc->n_owned >= PDF_MAX_OBJSTM
    || o.packed
    || !pdf_stream(o.p, o.n, &dn, &sp, &sn)
    || !pdf_type_is(o.p, dn, "ObjStm")
    || !pdf_dict_uint(o.p, dn, "N", &cnt)
    || !pdf_dict_uint(o.p, dn, "First", &first)
  )
    return;
  size_t un;
  uint8_t* u = pdf_decode(doc, &o, o.p, dn, sp, sn, &un);
  if (u == NULL)
    return;
  if (
    un == 0
    || first > un
  )  // заголовок /First довший за самі дані - потік зламаний
  {
    free(u);
    return;
  }
  doc->owned[doc->n_owned] = u;
  doc->owned_n[doc->n_owned++] = un;
  size_t h = 0;
  uint32_t prev_num = 0, prev_off = 0;
  int have = 0;
  // Об'єкт k додається, коли прочитано зсув k + 1 (тоді відома його довжина). Зсуви, що йдуть назад або за
  // межі даних, пропускають об'єкт; незчитувана пара зупиняє розбір заголовка. Пари читаються лише в межах
  // u[0..first).
  for (uint32_t k = 0; k < cnt && k < PDF_MAX_OBJECTS; k++)
  {
    uint32_t num, off;
    h = pdf_skip_ws(u, first, h);
    if (!pdf_uint(u, first, &h, &num))
      break;
    h = pdf_skip_ws(u, first, h);
    if (!pdf_uint(u, first, &h, &off))
      break;
    if (
      have
      && off >= prev_off
      && (size_t) first + off <= un
    )
      pdf_add_obj(doc, prev_num, 0, u + first + prev_off, off - prev_off, 1);
    prev_num = num;
    prev_off = off;
    have = 1;
  }
  if (
    have
    && (size_t) first + prev_off <= un
  )
    pdf_add_obj(doc, prev_num, 0, u + first + prev_off, un - first - prev_off, 1);
}

// Початковий слот хеш-таблиці для номера об'єкта: мультиплікативний хеш Кнута (2654435761 ~ 2^32 / золотий
// перетин), map_n - степінь двійки, тому "& (map_n - 1)" - це остача від ділення
static size_t pdf_slot(const pdf_doc* doc, uint32_t num)
{
  return (size_t) (num * 2654435761u) & (doc->map_n - 1);
}

// Індекс (num -> останнє визначення), коли всі об'єкти вже відомі; без пам'яті для нього pdf_get шукає
// лінійно. Розмір - степінь двійки, не менше 2 * n_obj (заповнення <= 50%, тож порожній слот завжди є і
// лінійне зондування закінчується).
static void pdf_build_map(pdf_doc* doc)
{
  size_t m = 64;
  while (m < (size_t) doc->n_obj * 2)
    m <<= 1;
  free(doc->map);
  doc->map = (int*) malloc(m * sizeof(int));
  doc->map_n = doc->map ? m : 0;
  if (doc->map == NULL)
    return;
  memset(doc->map, 0xFF, m * sizeof(int));  // усі байти 0xFF = -1 у кожному int: порожній слот
  for (int i = 0; i < doc->n_obj; i++)
  {
    size_t h = pdf_slot(doc, doc->obj[i].num);
    while (
      doc->map[h] >= 0
      && doc->obj[doc->map[h]].num != doc->obj[i].num
    )
      h = (h + 1) & (m - 1);
    doc->map[h] = i;  // пізніше визначення замінює раніше (інкрементальні оновлення)
  }
}

// Об'єкт із номером num (останнє визначення) або NULL. Номер покоління не враховується.
static const pdf_obj* pdf_get(const pdf_doc* doc, uint32_t num)
{
  if (doc->map != NULL)
  {
    for (size_t h = pdf_slot(doc, num); doc->map[h] >= 0; h = (h + 1) & (doc->map_n - 1))
      if (doc->obj[doc->map[h]].num == num)
        return &doc->obj[doc->map[h]];
    return NULL;
  }
  for (int i = doc->n_obj - 1; i >= 0; i--)  // перемагає останнє визначення (інкрементальні оновлення)
    if (doc->obj[i].num == num)
      return &doc->obj[i];
  return NULL;
}

// Пряме рядкове значення в d[i] (після пробілів) - (...) або <...>, але не словник << - в out: 1; для
// будь-чого іншого 0 і out не змінюється. Розшифровується ключем doc->cur, якщо файл зашифрований (крім
// упакованих об'єктів і самого словника /Encrypt); потім UTF-16 з міткою -> UTF-8. doc NULL: сирі байти,
// напр. значення /O /U словника /Encrypt.
static int pdf_direct_text(pdf_doc* doc, const uint8_t* d, size_t n, size_t i, docscan_buf* out)
{
  size_t start = out->len;
  i = pdf_skip_ws(d, n, i);
  if (
    i < n
    && d[i] == '('
  )
    pdf_lit_string(d, n, i, out);
  else if (
    i + 1 < n
    && d[i] == '<'
    && d[i + 1] != '<'
  )
    pdf_hex_string(d, n, i, out);
  else
    return 0;
  // розшифровуються лише щойно дописані байти out[start..len)
  if (
    doc != NULL
    && doc->crypt
    && doc->cur_set
    && !doc->cur.packed
    && doc->cur.num != doc->enc_num
    && out->len > start
  )
    out->len = start + pdf_crypt(doc, doc->cur.num, doc->cur.gen, out->p + start, out->len - start);
  // pdf_utf16 дивиться на мітку на початку ВСЬОГО out, а не лише дописаної частини
  if (doc != NULL)
    pdf_utf16(out);
  return 1;
}

// Значення в d[i] як текст, дописаний в out: рядок, або посилання на рядок, потік (декодований) чи
// специфікацію файлу (її /UF або /F). depth - глибина ланцюжка посилань (не більше 3: захист від циклів
// "1 0 obj 1 0 R"). Рядки, прочитані через посилання, списуються з бюджету декодування.
static void pdf_value_text(pdf_doc* doc, const uint8_t* d, size_t n, size_t i, docscan_buf* out, int depth)
{
  if (pdf_direct_text(doc, d, n, i, out))
    return;
  uint32_t num;
  if (
    depth >= 3
    || doc->budget == 0
    || !pdf_ref(d, n, i, &num)
  )
    return;
  const pdf_obj* o = pdf_get(doc, num);
  if (o == NULL)
    return;
  size_t had = out->len;
  // рядки об'єкта за посиланням читаються з його ключем; попередній doc->cur відновлюється в кінці
  pdf_obj saved = doc->cur;
  int saved_set = doc->cur_set;
  doc->cur = *o;
  doc->cur_set = 1;
  size_t dn, sn;
  const uint8_t* sp;
  if (
    !o->packed
    && pdf_stream(o->p, o->n, &dn, &sp, &sn)
  )
  {
    size_t un;
    uint8_t* u = pdf_decode(doc, o, o->p, dn, sp, sn, &un);
    if (u != NULL)
    {
      docscan_buf_push(out, u, un);
      free(u);
      pdf_utf16(out);
    }
  }
  else
  {
    size_t k = pdf_skip_ws(o->p, o->n, 0);
    if (pdf_dict_opens_at(o->p, o->n, k))  // словник - специфікація файлу: її ім'я /UF, інакше /F
    {
      size_t f = pdf_find_name(o->p, o->n, k, "UF");
      if (f == PDF_NONE)
        f = pdf_find_name(o->p, o->n, k, "F");
      if (f != PDF_NONE)
        pdf_value_text(doc, o->p, o->n, f, out, depth + 1);
    }
    else
      pdf_value_text(doc, o->p, o->n, k, out, depth + 1);
    // рядок, прочитаний через посилання, коштує бюджету так само, як декодований потік: тисячі посилань на
    // один великий рядок не повинні читати його тисячі разів
    size_t got = out->len - had;
    doc->budget -= got < doc->budget ? got : doc->budget;
  }
  doc->cur = saved;
  doc->cur_set = saved_set;
}

// Друкована однорядкова копія s[0..n) (керівні символи -> пробіл), дописана в кінець рядка dst розміром sz;
// що не вміщається, обрізається (dst завжди з '\0')
static void pdf_append_line(char* dst, size_t sz, const uint8_t* s, size_t n)
{
  size_t l = strlen(dst);
  for (size_t i = 0; i < n && l + 1 < sz; i++)
    dst[l++] = s[i] < 0x20 ? ' ' : (char) s[i];
  dst[l] = '\0';
}

// Усі значення /JS словника d[0..n) -> частини "pdf:js[N]" (не більше PDF_MAX_JS на файл); *dangerous = 1,
// якщо хоч один скрипт містить небезпечне API (pdf_has_dangerous_js)
static void pdf_take_js(pdf_doc* doc, const uint8_t* d, size_t n, docscan_result_t* r, int* dangerous)
{
  size_t i = 0;
  while (
    r->pdf_js_scripts < PDF_MAX_JS
    && (i = pdf_find_name(d, n, i, "JS")) != PDF_NONE
  )
  {
    uint32_t num;
    if (pdf_ref(d, n, i, &num))  // об'єкт скрипту, на який посилаються двічі, береться один раз
    {
      int seen = 0;
      for (int k = 0; k < doc->n_js_done; k++)
        seen |= doc->js_done[k] == num;
      if (seen)
        continue;
      if (doc->n_js_done < PDF_MAX_JS)
        doc->js_done[doc->n_js_done++] = num;
    }
    docscan_buf js = {0};
    pdf_value_text(doc, d, n, i, &js, 0);
    if (js.len > 0)
    {
      char pn[32];
      snprintf(pn, sizeof(pn), "pdf:js[%d]", r->pdf_js_scripts++);
      docscan_add_part(r, pn, js.p, js.len);
      if (pdf_has_dangerous_js(js.p, js.len))
        *dangerous = 1;
    }
    docscan_buf_free(&js);
  }
}

// Ціль дії /Launch словника d[0..n) -> r->pdf_launch_target: "програма параметри" (лише перша знайдена
// дія /Launch у файлі). Якщо є /Win - читається з нього (/Win << /F (cmd.exe) /P (параметри) >>), інакше
// /F самого словника. /Launch без читабельної цілі дає "?".
static void pdf_take_launch(pdf_doc* doc, const uint8_t* d, size_t n, docscan_result_t* r)
{
  if (
    r->pdf_launch_target[0]
    || pdf_find_name(d, n, 0, "Launch") == PDF_NONE
  )
    return;
  size_t w = pdf_find_name(d, n, 0, "Win");  // /Win << /F (cmd.exe) /P (params) >>
  const uint8_t* s = w != PDF_NONE ? d + w : d;
  size_t sn = w != PDF_NONE ? n - w : n;
  docscan_buf f = {0}, p = {0};
  size_t i = pdf_find_name(s, sn, 0, "F");
  if (i != PDF_NONE)
  {
    size_t v = pdf_skip_ws(s, sn, i);
    if (pdf_dict_opens_at(s, sn, v))  // вбудована специфікація файлу << /UF ... /F ... >>
    {
      size_t u = pdf_find_name(s, sn, v + 2, "UF");
      if (u == PDF_NONE)
        u = pdf_find_name(s, sn, v + 2, "F");
      if (u != PDF_NONE)
        pdf_value_text(doc, s, sn, u, &f, 0);
    }
    else
      pdf_value_text(doc, s, sn, i, &f, 0);
  }
  if ((i = pdf_find_name(s, sn, 0, "P")) != PDF_NONE)  // параметри - лише прямий рядок
    pdf_direct_text(doc, s, sn, i, &p);
  pdf_append_line(r->pdf_launch_target, sizeof(r->pdf_launch_target), f.p, f.len);
  if (p.len > 0)
  {
    pdf_append_line(r->pdf_launch_target, sizeof(r->pdf_launch_target), (const uint8_t*) " ", 1);
    pdf_append_line(r->pdf_launch_target, sizeof(r->pdf_launch_target), p.p, p.len);
  }
  if (!r->pdf_launch_target[0])
    snprintf(r->pdf_launch_target, sizeof(r->pdf_launch_target), "?");  // /Launch без читабельної цілі
  docscan_buf_free(&f);
  docscan_buf_free(&p);
}

// Специфікація файлу: /EF << /F N 0 R >> (об'єкт потоку вкладеного файлу) плюс її ім'я (/UF, інакше /F як
// рядок) -> doc->spec (не більше PDF_MAX_FILESPEC). Перший прохід docscan_inspect_pdf: імена потрібні
// pdf_take_embedded до того, як потоки будуть прочитані.
static void pdf_take_filespec(pdf_doc* doc, const uint8_t* d, size_t n)
{
  size_t e = pdf_find_name(d, n, 0, "EF");
  if (
    e == PDF_NONE
    || doc->n_spec >= PDF_MAX_FILESPEC
  )
    return;
  size_t v = pdf_skip_ws(d, n, e);
  if (!pdf_dict_opens_at(d, n, v))
    return;
  // посилання на потік - у /F словника /EF (або /UF); пошук від v + 2, тобто всередині << ... >>
  size_t f = pdf_find_name(d, n, v + 2, "F");
  if (f == PDF_NONE)
    f = pdf_find_name(d, n, v + 2, "UF");
  uint32_t num;
  if (
    f == PDF_NONE
    || !pdf_ref(d, n, f, &num)
  )
    return;
  docscan_buf nm = {0};
  size_t u = pdf_find_name(d, n, 0, "UF");
  if (
    u == PDF_NONE
    || !pdf_direct_text(doc, d, n, u, &nm)
    || nm.len == 0
  )
  {
    docscan_buf_free(&nm);
    // /F як ім'я - лише перед /EF, щоб не взяти /F зі словника /EF (там посилання, а не ім'я)
    u = pdf_find_name(d, n, 0, "F");
    if (
      u != PDF_NONE
      && u < e
    )
      pdf_direct_text(doc, d, n, u, &nm);
  }
  doc->spec[doc->n_spec].num = num;
  doc->spec[doc->n_spec].name[0] = '\0';
  // лише базове ім'я: без роздільників шляху в імені частини
  size_t b = 0;
  for (size_t k = 0; k < nm.len; k++)
    if (
      nm.p[k] == '/'
      || nm.p[k] == '\\'
      || nm.p[k] == ':'
    )
      b = k + 1;
  if (nm.len > b)
    pdf_append_line(doc->spec[doc->n_spec].name, sizeof(doc->spec[0].name), nm.p + b, nm.len - b);
  doc->n_spec++;
  docscan_buf_free(&nm);
}

// Потік вкладеного файлу -> частина "pdf:embedded[N]!ім'я" (не більше PDF_MAX_EMB). Потік береться, якщо на
// нього посилається специфікація файлу (ім'я звідти; за кількох - остання) або він має /Type /EmbeddedFile
// (тоді ім'я "file"; так само для порожнього імені). Порожній декодований потік частини не дає.
static void pdf_take_embedded(pdf_doc* doc, const pdf_obj* o, docscan_result_t* r)
{
  size_t dn, sn;
  const uint8_t* sp;
  if (
    o->packed
    || r->pdf_embedded_files >= PDF_MAX_EMB
    || !pdf_stream(o->p, o->n, &dn, &sp, &sn)
  )
    return;
  const char* name = NULL;
  for (int k = 0; k < doc->n_spec; k++)
    if (doc->spec[k].num == o->num)
      name = doc->spec[k].name;
  if (
    name == NULL
    && !pdf_type_is(o->p, dn, "EmbeddedFile")
  )
    return;
  size_t un;
  uint8_t* u = pdf_decode(doc, o, o->p, dn, sp, sn, &un);
  if (u == NULL)
    return;
  if (un > 0)
  {
    char pn[256];
    snprintf(pn, sizeof(pn), "pdf:embedded[%d]!%s", r->pdf_embedded_files++, name && name[0] ? name : "file");
    docscan_add_part(r, pn, u, un);
    r->pdf_embedded = 1;
  }
  free(u);
}

// ---- шифрування: стандартний обробник безпеки з порожнім паролем користувача ----
// Більшість зашифрованих PDF відкриваються без запиту (задано лише пароль власника) - шкідливе ПЗ цим
// користується, щоб сховати свій JavaScript від сканерів. Ключ файлу обчислюється для порожнього пароля
// (R2-R4: MD5 + RC4, Algorithm 2; R5 / R6: SHA-256 / Algorithm 2.B з раундами SHA-384 / SHA-512) і
// перевіряється за /U; далі рядки й потоки розшифровуються ключем свого об'єкта (RC4, AES-128) або ключем
// файлу (AES-256). Файл, що потребує пароля користувача, лишається непрочитаним: r->pdf_encrypted = 2.

// (оголошення й опис - вище, перед pdf_decode)
static int pdf_stream_encrypted(const pdf_doc* doc, const pdf_obj* o, const uint8_t* dict, size_t dn)
{
  if (
    !doc->crypt
    || o->packed
    || o->num == doc->enc_num
    || pdf_type_is(dict, dn, "XRef")
  )
    return 0;
  return doc->crypt_meta || !pdf_type_is(dict, dn, "Metadata");
}

#if DOCSCAN_CRYPTO
// 32-байтовий рядок доповнення пароля зі специфікації (PDF 1.7, 7.6.3.3, Algorithm 2, крок a): порожній
// пароль = рівно цей рядок
static const uint8_t pdf_pad[32] = {0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E,
                                    0x56, 0xFF, 0xFA, 0x01, 0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68,
                                    0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53, 0x69, 0x7A};

// Algorithm 2.B (R6, ISO 32000-2, 7.6.4.3.4) для порожнього пароля; R5: один SHA-256. salt: 8 байт солі
// (перевірочної або ключової з /U). out: 32 байти; 0 - помилка криптобібліотеки.
static int pdf_hash6(int rev, const uint8_t* salt, uint8_t* out)
{
  uint8_t k[64];  // поточний хеш K (32, 48 або 64 байти)
  if (!ds_digest(EVP_sha256(), k, salt, 8, NULL, 0, NULL, 0, NULL, 0))
    return 0;
  if (rev == 5)
  {
    memcpy(out, k, 32);
    return 1;
  }
  size_t kl = 32;
  uint8_t k1[64 * 64], e[64 * 64];  // K1 = 64 повтори K (максимум 64 x 64 байти) і його AES-шифр E
  for (int round = 0;; round++)
  {
    for (int j = 0; j < 64; j++)  // (пароль "" + K + без даних користувача) x 64
      memcpy(k1 + j * kl, k, kl);
    size_t l = 64 * kl;
    // E = AES-128-CBC(ключ - перші 16 байт K, IV - наступні 16, K1)
    if (!ds_aes_cbc(k, 16, k + 16, k1, l, e, 1))
      return 0;
    // сума перших 16 байт E за модулем 3 обирає наступний хеш: 0 - SHA-256, 1 - SHA-384, 2 - SHA-512
    int sum = 0;
    for (int j = 0; j < 16; j++)
      sum += e[j];
    const EVP_MD* md = sum % 3 == 0 ? EVP_sha256() : sum % 3 == 1 ? EVP_sha384() : EVP_sha512();
    kl = sum % 3 == 0 ? 32 : sum % 3 == 1 ? 48 : 64;
    if (!ds_digest(md, k, e, l, NULL, 0, NULL, 0, NULL, 0))
      return 0;
    // кінець: щонайменше 64 раунди і останній байт E <= номер раунду - 32 (за специфікацією)
    if (
      round >= 63
      && e[l - 1] <= round + 1 - 32
    )
      break;
    if (round > 1000)  // запобіжник; за специфікацією умова вище спрацьовує не пізніше раунду 286 (255 <= 286 - 31)
      return 0;
  }
  memcpy(out, k, 32);
  return 1;
}
#endif

// Рядкове значення ключа /key словника /Encrypt (сирі байти, не розшифровані) в out, не більше sz байт;
// повертає довжину (0 - ключа немає або значення не рядок)
static size_t pdf_enc_str(const uint8_t* d, size_t n, const char* key, uint8_t* out, size_t sz)
{
  size_t i = pdf_find_name(d, n, 0, key);
  docscan_buf b = {0};
  size_t l = 0;
  if (
    i != PDF_NONE
    && pdf_direct_text(NULL, d, n, i, &b)
  )
  {
    l = b.len < sz ? b.len : sz;
    if (l > 0)  // порожній рядок не має буфера (memcpy з NULL - невизначена поведінка)
      memcpy(out, b.p, l);
  }
  docscan_buf_free(&b);
  return l;
}

// Налаштовує розшифрування: знаходить /Encrypt і /ID, обчислює ключ файлу для порожнього пароля і
// перевіряє його за /U. Успіх: doc->crypt / key / klen заповнені, r->pdf_encrypted = 1. Файл зашифрований,
// але не відкривається (інший обробник, пароль, невідома ревізія, без DOCSCAN_CRYPTO): r->pdf_encrypted = 2,
// doc->crypt = PDF_CRYPT_NONE (рядки й потоки читаються як є). Не зашифрований - нічого не змінюється.
static void pdf_setup_crypt(pdf_doc* doc, const uint8_t* data, size_t size, docscan_result_t* r)
{
  // останні /Encrypt і /ID файлу (трейлер або потік перехресних посилань; перемагає найпізніше оновлення)
  uint32_t enc = 0;
  int have = 0;
  const uint8_t* ed = NULL;  // прямий словник /Encrypt у трейлері (NULL - через посилання enc)
  size_t en = 0;
  uint8_t id[64];  // перший елемент масиву /ID (потрібен для ключа R2-R4)
  size_t idl = 0;
  for (size_t i = 0; (i = pdf_find_name(data, size, i, "Encrypt")) != PDF_NONE;)
  {
    size_t v = pdf_skip_ws(data, size, i);
    if (pdf_ref(data, size, i, &enc))
      have = 1, ed = NULL;
    else if (pdf_dict_opens_at(data, size, v))
      // прямий словник: його межі невідомі, тож береться вікно до 4 КБ (словник /Encrypt невеликий)
      have = 1, ed = data + v, en = size - v < 4096 ? size - v : 4096;
  }
  for (size_t i = 0; (i = pdf_find_name(data, size, i, "ID")) != PDF_NONE;)
  {
    size_t v = pdf_skip_ws(data, size, i);
    if (
      v < size
      && data[v] == '['
    )
    {
      docscan_buf b = {0};
      if (pdf_direct_text(NULL, data, size, v + 1, &b))
      {
        idl = b.len < sizeof(id) ? b.len : sizeof(id);
        if (idl > 0)  // порожній рядок (напр. "<>" або зламаний hex) не має буфера: memcpy(id, NULL, 0) - UB
          memcpy(id, b.p, idl);
      }
      docscan_buf_free(&b);
    }
  }
  if (!have)
    return;
  r->pdf_encrypted = 2;  // доки не доведено, що порожній пароль його відкриває
  if (ed == NULL)
  {
    const pdf_obj* o = pdf_get(doc, enc);
    if (o == NULL)
      return;
    ed = o->p;
    en = o->n;
    doc->enc_num = enc;
  }
  size_t f = pdf_find_name(ed, en, 0, "Filter");
  char nm[32];
  int tl;
  f = f == PDF_NONE ? PDF_NONE : pdf_skip_ws(ed, en, f);
  if (
    f == PDF_NONE
    || f >= en
    || ed[f] != '/'
  )
    return;
  pdf_read_name(ed, en, f, nm, sizeof(nm), &tl);
  if (strcmp(nm, "Standard") != 0)  // інші обробники (сертифікати, сторонні) не підтримуються
    return;
  // /V - версія алгоритму, /R - ревізія обробника, /Length - довжина ключа в бітах (за замовчуванням 40)
  uint32_t v = 0, rev = 0, len = 40;
  pdf_dict_uint(ed, en, "V", &v);
  pdf_dict_uint(ed, en, "R", &rev);
  pdf_dict_uint(ed, en, "Length", &len);
  // /P - права доступу, 32-бітне число зі знаком (зазвичай від'ємне); входить у ключ R2-R4
  int32_t perm = 0;
  size_t pi = pdf_find_name(ed, en, 0, "P");
  if (pi != PDF_NONE)
  {
    pi = pdf_skip_ws(ed, en, pi);
    int neg = pi < en && ed[pi] == '-';
    uint32_t pv = 0;
    pi += neg;
    pdf_uint(ed, en, &pi, &pv);
    perm = neg ? -(int32_t) pv : (int32_t) pv;
  }
  // /EncryptMetadata false: потоки метаданих не зашифровані (і для R4 це змінює ключ, див. ff нижче)
  size_t mi = pdf_find_name(ed, en, 0, "EncryptMetadata");
  doc->crypt_meta = !(mi != PDF_NONE && pdf_skip_ws(ed, en, mi) + 5 <= en &&
                      memcmp(ed + pdf_skip_ws(ed, en, mi), "false", 5) == 0);
  // /CFM фільтра шифрування (/CF << /StdCF << /CFM /AESV2 >> >>): AESV2 - AES-128, AESV3 - AES-256,
  // інакше (V2 / None / немає) - RC4
  int aes = 0;
  size_t ci = pdf_find_name(ed, en, 0, "CFM");
  if (
    ci != PDF_NONE
    && (ci = pdf_skip_ws(ed, en, ci)) < en
    && ed[ci] == '/'
  )
  {
    pdf_read_name(ed, en, ci, nm, sizeof(nm), &tl);
    aes = strcmp(nm, "AESV2") == 0 ? 2 : strcmp(nm, "AESV3") == 0 ? 3 : 0;
  }
  // /O, /U - 32 байти для R2-R4, 48 для R5 / R6 (хеш 32 + перевірочна сіль 8 + ключова сіль 8);
  // /UE - ключ файлу, зашифрований ключем із пароля користувача (R5 / R6)
  uint8_t o_[48], u_[48], ue[32];
  size_t ol = pdf_enc_str(ed, en, "O", o_, sizeof(o_));
  size_t ul = pdf_enc_str(ed, en, "U", u_, sizeof(u_));
#if DOCSCAN_CRYPTO
  if (
    rev >= 2
    && rev <= 4
    && ol >= 32
    && ul >= 16
  )
  {
    // Algorithm 2: довжина ключа n байт - 5 (40 біт) для R2, /Length / 8 для R3 / R4 (неправдоподібна
    // довжина -> 16)
    size_t n = rev == 2 ? 5 : len / 8;
    if (
      n < 5
      || n > 16
    )
      n = rev == 2 ? 5 : 16;
    uint8_t p4[4] = {(uint8_t) perm, (uint8_t) (perm >> 8), (uint8_t) (perm >> 16), (uint8_t) (perm >> 24)};
    static const uint8_t ff[4] = {0xFF, 0xFF, 0xFF, 0xFF};
    uint8_t k[16];
    // MD5(доповнений порожній пароль + /O + /P little-endian + ID[0] [+ FF FF FF FF для R4 з
    // /EncryptMetadata false])
    uint8_t buf[32 + 32 + 4];
    memcpy(buf, pdf_pad, 32);
    memcpy(buf + 32, o_, 32);
    memcpy(buf + 64, p4, 4);
    if (!ds_digest(EVP_md5(), k, buf, sizeof(buf), id, idl, rev >= 4 && !doc->crypt_meta ? ff : NULL, 4, NULL, 0))
      return;
    // R3+: ще 50 разів MD5 від перших n байт
    for (int j = 0; rev >= 3 && j < 50; j++)
      if (!ds_digest(EVP_md5(), k, k, n, NULL, 0, NULL, 0, NULL, 0))
        return;
    // перевірка: R2 - RC4(ключ, доповнення) == U; R3/R4 - MD5(доповнення + ID) через RC4 з ключем ^ 0..19 == U[0:16]
    uint8_t x[32];
    int good;
    if (rev == 2)
    {
      memcpy(x, pdf_pad, 32);
      ds_rc4(k, n, x, 32);
      good = memcmp(x, u_, 32 < ul ? 32 : ul) == 0;
    }
    else
    {
      if (!ds_digest(EVP_md5(), x, pdf_pad, 32, id, idl, NULL, 0, NULL, 0))
        return;
      for (int j = 0; j < 20; j++)
      {
        uint8_t kj[16];
        for (size_t b = 0; b < n; b++)
          kj[b] = (uint8_t) (k[b] ^ j);
        ds_rc4(kj, n, x, 16);
      }
      good = memcmp(x, u_, 16) == 0;
    }
    if (!good)
      return;
    memcpy(doc->key, k, n);
    doc->klen = n;
    // AES-128 лише з /V 4 і /CFM /AESV2; решта R2-R4 - RC4
    doc->crypt = (v >= 4 && aes == 2) ? PDF_CRYPT_AES128 : PDF_CRYPT_RC4;
    r->pdf_encrypted = 1;
  }
  else if (
    (
      rev == 5
      || rev == 6
    )
    && ul >= 48
    && pdf_enc_str(ed, en, "UE", ue, sizeof(ue)) == 32
  )
  {
    // /U = хеш (0-31) + перевірочна сіль (32-39) + ключова сіль (40-47); ключ файлу =
    // AES-256-CBC-розшифрування /UE ключем hash(ключова сіль) з нульовим IV
    uint8_t h[32], ik[32], zero[16] = {0};
    if (
      !pdf_hash6((int) rev, u_ + 32, h)
      || memcmp(h, u_, 32) != 0
    )  // перевірочна сіль
      return;
    if (
      !pdf_hash6((int) rev, u_ + 40, ik)
      || !ds_aes_cbc(ik, 32, zero, ue, 32, doc->key, 0)
    )  // ключова сіль
      return;
    doc->klen = 32;
    doc->crypt = PDF_CRYPT_AES256;
    r->pdf_encrypted = 1;
  }
#else
  (void) v, (void) rev, (void) len, (void) perm, (void) aes, (void) ol, (void) ul, (void) ue, (void) idl;
#endif
}

// XML-текст s[0..n) у out з декодованими сутностями (&lt; &gt; &amp; &quot; &apos; &#N; &#xN;; інші символи
// як є). Числова сутність > 0x7F стає '?' (скрипти перевіряються як ASCII); числова сутність довша за ~10
// цифр або без ';' лишається як є. Неправильні цифри не зупиняють розбір (hex: рахуються як 0; десяткові
// без перевірки).
static void pdf_xml_text(const uint8_t* s, size_t n, docscan_buf* out)
{
  for (size_t i = 0; i < n; i++)
  {
    uint8_t c = s[i];
    if (c == '&')
    {
      static const struct { const char* e; uint8_t c; } ents[] = {
          {"&lt;", '<'}, {"&gt;", '>'}, {"&amp;", '&'}, {"&quot;", '"'}, {"&apos;", '\''}};
      int hit = 0;
      for (size_t t = 0; t < sizeof(ents) / sizeof(ents[0]) && !hit; t++)
      {
        size_t el = strlen(ents[t].e);
        if (
          n - i >= el
          && memcmp(s + i, ents[t].e, el) == 0
        )
        {
          docscan_buf_push(out, &ents[t].c, 1);
          i += el - 1;
          hit = 1;
        }
      }
      // "&#" + щонайменше 2 символи; цифри шукаються не далі i + 12 (захист від довгих рядків без ';')
      if (
        !hit
        && i + 3 < n
        && s[i + 1] == '#'
      )
      {
        size_t j = i + 2;
        int hex = j < n && (s[j] == 'x' || s[j] == 'X');
        uint32_t v = 0;
        for (j += hex; j < n && j < i + 12 && s[j] != ';'; j++)
          v = hex ? v * 16 + (uint32_t) (hexval(s[j]) < 0 ? 0 : hexval(s[j])) : v * 10 + (uint32_t) (s[j] - '0');
        if (
          j < n
          && s[j] == ';'
        )
        {
          uint8_t o = v < 0x80 ? (uint8_t) v : '?';
          docscan_buf_push(out, &o, 1);
          i = j;
          hit = 1;
        }
      }
      if (hit)
        continue;
    }
    docscan_buf_push(out, &c, 1);
  }
}

// 1, якщо в позиції k масиву /XFA (початок значення - v) може починатися посилання "N G R": це сам початок
// значення або перед k стоїть пробіл / '[' / ')' / кінець рядка (а не цифра попереднього числа - тоді
// "12 0 R" знайшлося б ще раз як "2 0 R"). k == v перевіряється першим: d[k - 1] при k == v не читається.
static int pdf_xfa_ref_may_start(const uint8_t* d, size_t v, size_t k)
{
  return k == v || d[k - 1] == ' ' || d[k - 1] == '[' || d[k - 1] == ')' || d[k - 1] == '\n' || d[k - 1] == '\r';
}

// XFA-форми: /XFA - потік або масив пар (ім'я) потік; XML містить елементи <script> (JavaScript або FormCalc)
// -> частини "pdf:xfa[N]", перевіряються як /JS. Усі потоки масиву склеюються в один XML (не більше
// PDF_STREAM_MAX), потім з нього вирізаються вмісти <script ...>...</script>.
static void pdf_take_xfa(pdf_doc* doc, const uint8_t* d, size_t n, docscan_result_t* r, int* dangerous)
{
  size_t i = pdf_find_name(d, n, 0, "XFA");
  if (i == PDF_NONE)
    return;
  docscan_buf xml = {0};
  size_t v = pdf_skip_ws(d, n, i);
  size_t stop = v + 1;  // не масив: перевіряється лише позиція v (одне посилання)
  if (
    v < n
    && d[v] == '['
  )  // масив закінчується на ']'; рядки в ньому пропускає pdf_ref
    for (stop = v + 1; stop < n && d[stop] != ']'; stop++) {}
  for (size_t k = v; k < stop && k < n && xml.len < PDF_STREAM_MAX; k++)
  {
    uint32_t num;
    if (
      pdf_xfa_ref_may_start(d, v, k)
      && pdf_ref(d, n, k, &num)
    )
    {
      pdf_value_text(doc, d, n, k, &xml, 0);
      while (
        k < n
        && d[k] != 'R'
      )
        k++;  // за це посилання
    }
  }
  size_t p = 0;
  while (
    xml.p != NULL
    && p < xml.len
    && r->pdf_js_scripts < PDF_MAX_JS
  )
  {
    const uint8_t* a = docscan_memmem(xml.p + p, xml.len - p, "<script", 7);
    if (a == NULL)
      break;
    size_t s0 = (size_t) (a - xml.p);
    const uint8_t* gt = (const uint8_t*) memchr(a, '>', xml.len - s0);
    if (gt == NULL)
      break;
    size_t b0 = (size_t) (gt - xml.p) + 1;  // початок тексту скрипту - після '>' відкривного тегу
    p = b0;
    if (gt[-1] == '/')  // gt > a ("<script" перед ним), тож gt[-1] у межах буфера
      continue;  // <script ... /> - порожній
    // без "</script>" скрипт триває до кінця XML
    const uint8_t* e = docscan_memmem(xml.p + b0, xml.len - b0, "</script>", 9);
    size_t e0 = e ? (size_t) (e - xml.p) : xml.len;
    docscan_buf js = {0};
    pdf_xml_text(xml.p + b0, e0 - b0, &js);
    if (js.len > 0)
    {
      char pn[32];
      snprintf(pn, sizeof(pn), "pdf:xfa[%d]", r->pdf_js_scripts++);
      docscan_add_part(r, pn, js.p, js.len);
      if (pdf_has_dangerous_js(js.p, js.len))
        *dangerous = 1;
    }
    docscan_buf_free(&js);
    p = e0;
  }
  docscan_buf_free(&xml);
}

// Дії /URI -> r->pdf_uris, по одній на рядок (показуються у звіті об'єктів; саме посилання - не знахідка).
// Кожне посилання обрізається до 299 символів; дублікати (і підрядки вже записаних) не додаються; що не
// вміщається в r->pdf_uris, відкидається.
static void pdf_take_uri(pdf_doc* doc, const uint8_t* d, size_t n, docscan_result_t* r)
{
  size_t i = 0;
  while ((i = pdf_find_name(d, n, i, "URI")) != PDF_NONE)
  {
    docscan_buf u = {0};
    if (
      pdf_direct_text(doc, d, n, i, &u)
      && u.len > 0
    )
    {
      char line[300] = "";
      pdf_append_line(line, sizeof(line), u.p, u.len);
      size_t l = strlen(r->pdf_uris);
      // + 2: '\n' і завершальний '\0'
      if (
        strstr(r->pdf_uris, line) == NULL
        && l + strlen(line) + 2 < sizeof(r->pdf_uris)
      )
        snprintf(r->pdf_uris + l, sizeof(r->pdf_uris) - l, "%s\n", line);
    }
    docscan_buf_free(&u);
  }
}

// Точка входу (inspect.h): інспектує PDF data[0..size) і виставляє прапорці / факти в r (див. заголовок
// файлу). Порядок: лексер імен по всьому файлу -> індекс об'єктів -> шифрування -> потоки об'єктів (їх
// об'єкти до індексу, їх текст - через лексер імен) -> хеш-індекс -> два проходи по об'єктах -> вердикт.
// Без пам'яті для pdf_doc працює лише лексер імен (вердикт за іменами і сирими байтами).
void docscan_inspect_pdf(const uint8_t* data, size_t size, docscan_result_t* r)
{
  int names = pdf_names(data, size);
  int dangerous = 0;

  pdf_doc* doc = (pdf_doc*) calloc(1, sizeof(pdf_doc));
  if (doc != NULL)
  {
    doc->budget = PDF_DECODE_BUDGET;
    pdf_index_file(doc, data, size);
    doc->crypt_meta = 1;
    pdf_setup_crypt(doc, data, size, r);  // до потоків об'єктів: вони теж зашифровані потоки
    int n_file = doc->n_obj;  // лише об'єкти самого файлу: упаковані об'єкти не бувають потоками
    for (int k = 0; k < n_file; k++)
      pdf_open_objstm(doc, doc->obj[k]);  // копія: індекс тим часом росте (realloc)
    pdf_build_map(doc);
    for (int k = 0; k < doc->n_owned; k++)
      names |= pdf_names(doc->owned[k], doc->owned_n[k]);

    for (int pass = 0; pass < 2; pass++)  // спершу специфікації файлів: вони дають імена вкладеним файлам
    {
      for (int k = 0; k < doc->n_obj; k++)
      {
        pdf_obj o = doc->obj[k];
        // dn - довжина словника (без даних потоку): пошук імен не заходить у дані потоку
        size_t dn = o.n, sn;
        const uint8_t* sp;
        if (!o.packed)
          pdf_stream(o.p, o.n, &dn, &sp, &sn);
        doc->cur = o;
        doc->cur_set = 1;
        if (pass == 0)
          pdf_take_filespec(doc, o.p, dn);
        else
        {
          pdf_take_js(doc, o.p, dn, r, &dangerous);
          pdf_take_launch(doc, o.p, dn, r);
          pdf_take_xfa(doc, o.p, dn, r, &dangerous);
          pdf_take_uri(doc, o.p, dn, r);
          pdf_take_embedded(doc, &doc->obj[k], r);
        }
      }
    }

    for (int k = 0; k < doc->n_owned; k++)
      free(doc->owned[k]);
    free(doc->map);
    free(doc->obj);
    free(doc);
  }

  // Вердикт. r->pdf_js_scripts може бути > 0 і від попереднього виклику для того самого r (вкладені
  // документи): тоді js теж істина.
  int js = (names & (PDF_N_JS | PDF_N_JAVASCRIPT)) != 0 || r->pdf_js_scripts > 0;
  int autoact = (names & (PDF_N_OPENACTION | PDF_N_AA)) != 0;
  int launch = (names & PDF_N_LAUNCH) != 0;
  int embed = (names & PDF_N_EMBEDDED) != 0;

  if (launch)
    r->pdf_launch = 1;  // запускає зовнішню програму - HIGH

  // небезпечне API шукається в декодованих скриптах (dangerous) і в сирих байтах усього файлу
  if (
    js
    && (
      dangerous
      || pdf_has_dangerous_js(data, size)
    )
  )
    r->pdf_js_auto = 1;  // JS експлойта / запуску - HIGH
  else if (js)
    r->pdf_js = 1;  // JS є, але не очевидно шкідливий - MEDIUM

  if (
    autoact
    && !js
  )
    r->pdf_openaction = 1;  // автодія без JS - MEDIUM

  if (embed)
    r->pdf_embedded = 1;  // MEDIUM
}
