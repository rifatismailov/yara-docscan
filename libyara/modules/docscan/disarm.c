/* DocScan: знешкодження ("лікування") документа. Інтерфейс -- yara/docscan_disarm.h.
   Працює у шляху CLI (yara --docscan-disarm, вотчер), а НЕ в модулі сканування, який лише читає.
   Робота ділиться на дві половини (для пісочниці Windows):
     docscan_disarm_plan  -- розбирає (ворожий) документ і лікує його В ПАМ'ЯТІ; жодних файлових операцій;
     docscan_disarm_apply -- лише файлові операції (резервна копія, видалення, заміна), нічого не розбирає.
   docscan_disarm() -- обидві половини підряд в одному процесі.

   Що саме прибирається (за прапорцями docscan_disarm_info, які заповнило сканування):
     OOXML (.docx/.xlsm/...): zip перебудовується в пам'яті через miniz --
       макроси: частини vbaProject.bin / vbaData.xml і зв'язки (.rels) та Override у [Content_Types].xml на них;
       вкладені об'єкти: embeddings/oleObject*.bin і зв'язки на них;
       віддалений шаблон: зв'язок attachedTemplate; протокольні обробники (ms-msdt:, search-ms: ...): їхні зв'язки;
       DDE у Word: DDEAUTO -> REMOVED, DDE -> REM (та сама довжина), розбиті на кілька w:instrText поля DDE
         затираються пробілами; DDE в Excel: формула <f> з service|'topic'!item вилучається (кешоване
         значення <v> лишається), ddeService / ddeTopic у xl/externalLinks затираються пробілами.
     RTF: керівне слово \objupdate ламається на \objupdatX (та сама довжина).
     Решта (старий OLE .doc/.xls, вкладені об'єкти та DDE в RTF, PDF у разі прапорця quarantine, zip-архів,
     OneNote, явний quarantine) лікуванню на місці не підлягає -> карантин: резервна копія + видалення файлу.
     Поганий ярлик .lnk -> видалення (з резервною копією).

   Безпечний перезапис: (1) спершу резервна копія оригіналу (у backup_dir з унікальним іменем
   <name>.<n>.docscan-bak або поруч як <file>.docscan-bak), за потреби зашифрована (docscan_enc.h); якщо
   копію не записано повністю -- файл НЕ чіпаємо взагалі; (2) вилікувані байти пишемо в <file>.docscan-tmp;
   (3) видаляємо оригінал (якщо не вдалося -- напр., файл відкритий у Word -- прибираємо tmp і звітуємо);
   (4) перейменовуємо tmp на ім'я оригіналу. Частина zip, яку не вдалося прочитати (або завелика: zip-бомба),
   скасовує лікування цілком: документ без частини гірший, ніж незмінений. */

#include <yara/docscan_disarm.h>
#include <yara/docscan_enc.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "miniz.h"
#include "search.h"  // docscan_rtf_control_word_at
#include "zip.h"     // DOCSCAN_ZIP_MAX_ENTRY

// Розмір буферів для шляхів (UTF-8 і широкі символи Windows).
#define DS_PATH_MAX 4096

// ---- дрібні допоміжні функції ----
// Усі шляхи -- UTF-8. На Windows вони йдуть через широкосимвольну CRT, щоб працювали імена з кирилицею
// (чи будь-якими не-ANSI символами); звичайний fopen() прочитав би байти UTF-8 як ANSI-кодову сторінку.
#if defined(_WIN32)
#include <io.h>     // _wrename (MSVC приймав його неявно; clang -- ні)
#include <wchar.h>  // _wfopen, _wremove
#include <windows.h>

// UTF-8 s -> UTF-16 w (wn символів разом з NUL). 1 -- успіх, 0 -- помилка або не вмістилось.
static int to_wide(const char* s, wchar_t* w, int wn)
{
  return MultiByteToWideChar(CP_UTF8, 0, s, -1, w, wn) > 0;
}

// fopen() для шляху UTF-8 (через _wfopen). NULL -- помилка або шлях задовгий.
static FILE* ds_fopen(const char* path, const char* mode)
{
  wchar_t wp[DS_PATH_MAX], wm[8];
  if (
    !to_wide(path, wp, DS_PATH_MAX)
    || !to_wide(mode, wm, 8)
  )
    return NULL;
  return _wfopen(wp, wm);
}

#else
#define ds_fopen fopen
#define ds_remove remove
#define ds_rename rename
#endif

// Читає весь файл у новий буфер (malloc, на 1 байт більше і з NUL у кінці -- зручно для тексту).
// *out / *out_len -- буфер і кількість прочитаних байтів. 0 -- успіх, -1 -- помилка (нічого не виділено).
static int read_file(const char* path, unsigned char** out, size_t* out_len)
{
  FILE* f = ds_fopen(path, "rb");
  if (!f)
    return -1;
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  if (n < 0) { fclose(f); return -1; }
  unsigned char* b = (unsigned char*) malloc((size_t) n + 1);
  if (!b) { fclose(f); return -1; }
  size_t rd = fread(b, 1, (size_t) n, f);
  fclose(f);
  b[rd] = 0;
  *out = b;
  *out_len = rd;
  return 0;
}

// Ім'я файлу без каталогу: усе після останнього '/' або '\' (вказівник усередину path).
static const char* base_name(const char* path)
{
  const char* b = path;
  for (const char* p = path; *p; p++)
    if (
      *p == '/'
      || *p == '\\'
    )
      b = p + 1;
  return b;
}

#if !defined(_WIN32)  // на Windows -- через дескриптор (docscan_disarm_apply_ex)
// Записує buf[0..len) у файл (створює / обрізає). 0 -- лише якщо записано все і fclose успішний
// (fclose скидає буфери, тож помилка запису на диск може проявитись саме там).
static int write_file(const char* path, const void* buf, size_t len)
{
  FILE* f = ds_fopen(path, "wb");
  if (!f)
    return -1;
  size_t wr = fwrite(buf, 1, len, f);
  int rc = fclose(f);
  return (wr == len && rc == 0) ? 0 : -1;
}

// 1, якщо файл існує і його можна відкрити на читання.
static int file_exists(const char* path)
{
  FILE* f = ds_fopen(path, "rb");
  if (f)
    fclose(f);
  return f != NULL;
}

// Копіює оригінал, перш ніж його чіпати. Якщо задано backup_dir, копія отримує там унікальне ім'я
// (<name>.<n>.docscan-bak, n = 0, 1, ...), тож повторні спрацювання ніколи не перезаписують попередню
// копію (після 100000 спроб береться останнє ім'я). Без backup_dir -- <path>.docscan-bak поруч.
// Повертає 0, лише якщо копію записано повністю.
static int backup(const char* path, const char* backup_dir)
{
  char bak[DS_PATH_MAX];
  if (
    backup_dir != NULL
    && backup_dir[0] != '\0'
  )
  {
    size_t l = strlen(backup_dir);
    // роздільник потрібен, лише якщо backup_dir ним не закінчується
    const char* sep = (backup_dir[l - 1] == '/' || backup_dir[l - 1] == '\\') ? "" :
#if defined(_WIN32)
                                                                                "\\";
#else
                                                                                "/";
#endif
    int i = 0;
    do
    {
      snprintf(bak, sizeof(bak), "%s%s%s.%d.docscan-bak", backup_dir, sep, base_name(path), i++);
    } while (
      file_exists(bak)
      && i < 100000
    );
  }
  else
  {
    snprintf(bak, sizeof(bak), "%s.docscan-bak", path);
  }

  unsigned char* b;
  size_t n;
  if (read_file(path, &b, &n) != 0)
  {
    fprintf(stderr, "docscan-disarm: cannot read %s for backup (errno %d)\n", path, errno);
    return -1;
  }
  // yara --docscan-encrypt-store (вотчер): копія зберігається зашифрованою (yara/docscan_enc.h) -- у
  // карантині лежать шкідливі файли, і антивірус на ПК не повинен бачити їх відкритими. Без цього
  // режиму docscan_enc_store_buf віддає ті самі байти.
  const void* wb;
  size_t wn;
  void* tofree;
  if (docscan_enc_store_buf(b, n, &wb, &wn, &tofree) != 0)
  {
    fprintf(stderr, "docscan-disarm: cannot encrypt the backup of %s\n", path);
    free(b);
    return -1;
  }
  int rc = write_file(bak, wb, wn);
  docscan_enc_free(tofree);
  if (rc != 0)
    fprintf(stderr, "docscan-disarm: cannot write backup %s (errno %d)\n", bak, errno);
  free(b);
  return rc;
}

#endif

// Дописує s до рядка дій dst (розмір sz) через кому: "a" -> "a,b". Якщо місця немає -- обрізає / пропускає.
static void append(char* dst, size_t sz, const char* s)
{
  size_t l = strlen(dst);
  if (l + 1 < sz)
    snprintf(dst + l, sz - l, "%s%s", l ? "," : "", s);
}

// ---- RTF: ламаємо керівне слово \objupdate (у пам'яті) ----
// \objupdate змушує Word оновити (тобто завантажити й запустити) вкладений об'єкт одразу під час відкриття,
// без кліку користувача. Заміна останньої літери (\objupdatX) робить слово невідомим -- Word його ігнорує,
// а довжина і решта файлу не змінюються.
// -> вилікувана копія в *out (malloc; NULL, якщо нічого не змінено). 0 -- успіх, -1 -- брак пам'яті.
static int cure_rtf_mem(const unsigned char* in, size_t n, unsigned char** out, size_t* out_len,
                        char* action, size_t asz)
{
  *out = NULL;
  *out_len = 0;
  unsigned char* b = NULL;
  for (size_t i = 0; i + 10 <= n; i++)  // 10 = strlen("\\objupdate")
  {
    // лише справжнє керівне слово (та сама перевірка, що й у виявленні): екранований текст "\\objupdate"
    // у документі не чіпаємо
    if (
      in[i] == '\\'
      && docscan_rtf_control_word_at(in, n, i, "objupdate")
    )
    {
      if (b == NULL)  // копію робимо ліниво -- лише коли є що міняти
      {
        b = (unsigned char*) malloc(n);
        if (b == NULL)
          return -1;
        memcpy(b, in, n);
      }
      b[i + 9] = 'X';  // i + 9 -- остання літера 'e': \objupdate -> \objupdatX (слово зламане)
    }
  }
  if (b != NULL)
  {
    *out = b;
    *out_len = n;
    append(action, asz, "stripped:objupdate");
  }
  return 0;
}

// ---- правки тексту OOXML ----
// Мала латинська літера для ASCII (A-Z -> a-z), решта байтів без змін. Не tolower(): та залежить від локалі.
static int lower_c(unsigned char c)
{
  return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

// Чи починається s з lit (n байтів, lit -- малими літерами) без урахування регістру ASCII.
// Межі s перевіряє викликач (має бути щонайменше n байтів).
static int starts_ci(const unsigned char* s, const char* lit, size_t n)
{
  for (size_t k = 0; k < n; k++)
    if (lower_c(s[k]) != lit[k])
      return 0;
  return 1;
}

// Знешкоджує інструкції полів DDE на місці (та сама довжина, XML лишається валідним):
//   DDEAUTO ... -> REMOVED ...      DDE ... -> REM ...
// Без урахування регістру, як і виявлення, і лише на початку інструкції поля (після '>' або '"' і
// пробілів), тож звичайний текст, у якому просто трапляються літери "DDE", не зачіпається.
static void strip_dde(unsigned char* buf, size_t len)
{
  for (size_t i = 0; i + 4 <= len; i++)
  {
    if (!starts_ci(buf + i, "dde", 3))
      continue;

    // що стоїть перед "dde" (пропускаючи пробіли): має бути кінець тега або лапка атрибута w:instr
    size_t k = i;
    while (
      k > 0
      && buf[k - 1] == ' '
    )
      k--;
    if (
      k == 0
      || (
        buf[k - 1] != '>'
        && buf[k - 1] != '"'
      )
    )
      continue;

    if (
      i + 7 <= len
      && starts_ci(buf + i + 3, "auto", 4)
    )
      memcpy(buf + i, "REMOVED", 7);
    else if (buf[i + 3] == ' ')
      memcpy(buf + i, "REM", 3);
  }
}

// Складні поля Word (w:fldChar begin ... separate/end), чия зібрана інструкція починається з DDE (можливо,
// розбита на кілька прогонів <w:instrText>): усі прогони такого поля затираються пробілами (та сама
// довжина, XML валідний, інструкція поля стає порожньою). Для перевірки достатньо перших 16 символів
// інструкції (head); запам'ятовуємо до 64 прогонів поля. Вкладене поле (новий begin) скидає накопичене.
static void blank_dde_fields(unsigned char* buf, size_t len)
{
  size_t runs[64][2];  // [початок, кінець) вмісту кожного instrText у полі
  int nr = 0, open = 0;
  char head[16];
  size_t hl = 0;

  for (size_t i = 0; i < len; i++)
  {
    if (buf[i] != '<')
      continue;
    if (
      len - i > 10
      && memcmp(buf + i, "<w:fldChar", 10) == 0
    )
    {
      // знайти кінець тега і подивитись значення w:fldCharType усередині нього
      size_t g = i;
      while (
        g < len
        && buf[g] != '>'
      )
        g++;
      size_t tl = g - i;
      int is = 0, ie = 0;  // is: "begin"; ie: "separate" або "end" (кінець інструкції)
      for (size_t k = i; k + 7 <= i + tl; k++)
      {
        if (memcmp(buf + k, "\"begin\"", 7) == 0) is = 1;
        if (
          k + 10 <= i + tl
          && memcmp(buf + k, "\"separate\"", 10) == 0
        )
          ie = 1;
        if (
          k + 5 <= i + tl
          && memcmp(buf + k, "\"end\"", 5) == 0
        )
          ie = 1;
      }
      if (is)
      {
        open = 1; nr = 0; hl = 0;
      }
      else if (
        open
        && ie
      )
      {
        size_t h = 0;
        while (
          h < hl
          && head[h] == ' '
        )
          h++;
        if (
          hl - h >= 3
          && starts_ci((const unsigned char*) head + h, "dde", 3)
        )
          for (int r = 0; r < nr; r++)
            memset(buf + runs[r][0], ' ', runs[r][1] - runs[r][0]);
        open = 0;
      }
    }
    else if (
      open
      && len - i > 12
      && memcmp(buf + i, "<w:instrText", 12) == 0
    )
    {
      // вміст між '>' тега і наступним '<' -- шматок інструкції
      size_t c = i;
      while (
        c < len
        && buf[c] != '>'
      )
        c++;
      if (c >= len)
        break;
      size_t s0 = ++c;
      while (
        c < len
        && buf[c] != '<'
      )
      {
        if (hl < sizeof(head))
          head[hl++] = (char) buf[c];
        c++;
      }
      if (nr < 64)
      {
        runs[nr][0] = s0;
        runs[nr][1] = c;
        nr++;
      }
      i = c - 1;  // далі цикл стане на '<' закривального тега
    }
  }
}

// Символ імені DDE-сервісу в формулі Excel (cmd, msexcel, Excel.Sheet ...): латинська літера, цифра, '_' або '.'.
static int is_service_char(unsigned char c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.';
}

// Excel: service|'topic'!item усередині <f>..</f> -- це DDE-формула. 1, якщо в f[0..len) є '|', перед
// яким стоїть хоча б один символ імені сервісу, а десь після нього -- '!'.
static int is_dde_formula(const unsigned char* f, size_t len)
{
  for (size_t p = 1; p < len; p++)
  {
    if (f[p] != '|')
      continue;
    size_t k = p;
    while (
      k > 0
      && is_service_char(f[k - 1])
    )
      k--;
    if (
      k < p
      && memchr(f + p, '!', len - p) != NULL
    )
      return 1;
  }
  return 0;
}

// Вилучає кожен <f ...>..</f> з DDE-формулою; кешоване значення <v> лишається, тож клітинка стає
// звичайним значенням. Порожній <f .../> не чіпаємо. Повертає новий буфер (malloc, довжина в *out_len),
// NULL -- брак пам'яті.
static unsigned char* remove_dde_formulas(const unsigned char* in, size_t len, size_t* out_len)
{
  unsigned char* out = (unsigned char*) malloc(len + 1);
  if (!out)
    return NULL;
  size_t o = 0, i = 0;
  while (i < len)
  {
    if (
      in[i] == '<'
      && i + 2 < len
      && in[i + 1] == 'f'
      && (
        in[i + 2] == '>'
        || in[i + 2] == ' '
      )
    )
    {
      size_t g = i;
      while (
        g < len
        && in[g] != '>'
      )
        g++;
      if (
        g < len
        && in[g - 1] != '/'
      )
      {
        size_t c0 = g + 1, e = c0;  // c0 -- початок тексту формули, e -- позиція "</f>"
        while (
          e + 4 <= len
          && memcmp(in + e, "</f>", 4) != 0
        )
          e++;
        if (
          e + 4 <= len
          && is_dde_formula(in + c0, e - c0)
        )
        {
          i = e + 4;  // пропустити весь елемент
          continue;
        }
      }
    }
    out[o++] = in[i++];
  }
  *out_len = o;
  return out;
}

// <ddeLink ddeService=".." ddeTopic=".."> : затерти обидва значення пробілами (та сама довжина).
static void blank_ddelink(unsigned char* buf, size_t len)
{
  const char* names[2] = {"ddeService=\"", "ddeTopic=\""};
  for (int a = 0; a < 2; a++)
  {
    size_t nl = strlen(names[a]);
    for (size_t i = 0; i + nl <= len; i++)
    {
      if (memcmp(buf + i, names[a], nl) != 0)
        continue;
      for (size_t k = i + nl; k < len && buf[k] != '"'; k++)
        buf[k] = ' ';
    }
  }
}

// Вилучає кожен елемент <Relationship ...> / <Override ...>, у тексті якого (від '<' до '>') є хоч один
// із маркерів (просте входження підрядка). Решта байтів копіюється як є. Повертає новий буфер (malloc,
// довжина в *out_len), NULL -- брак пам'яті.
static unsigned char* remove_elements(
    const unsigned char* in,
    size_t in_len,
    const char* const* markers,
    int nmarkers,
    size_t* out_len)
{
  unsigned char* out = (unsigned char*) malloc(in_len + 1);
  if (!out)
    return NULL;
  size_t o = 0, i = 0;
  while (i < in_len)
  {
    // Порівняння з перевіркою довжини: витягнута частина не закінчується NUL, і '<' в її останніх
    // байтах змушував strncmp читати за кінець буфера (знайшов libFuzzer).
    if (
      in[i] == '<'
      && (
        (
          in_len - i >= 13
          && memcmp(in + i, "<Relationship", 13) == 0
        )
        || (
          in_len - i >= 9
          && memcmp(in + i, "<Override", 9) == 0
        )
      )
    )
    {
      // знайти кінець елемента ">"
      size_t j = i;
      while (
        j < in_len
        && in[j] != '>'
      )
        j++;
      if (j < in_len)
        j++;  // включно з '>'
      size_t elen = j - i;
      int drop = 0;
      for (int m = 0; m < nmarkers && !drop; m++)
      {
        const char* mk = markers[m];
        size_t mlen = strlen(mk);
        for (size_t k = i; k + mlen <= j; k++)
          if (memcmp(in + k, mk, mlen) == 0) { drop = 1; break; }
      }
      if (!drop)
      {
        memcpy(out + o, in + i, elen);
        o += elen;
      }
      i = j;
    }
    else
    {
      out[o++] = in[i++];
    }
  }
  *out_len = o;
  return out;
}

// 1, якщо рядок name закінчується на suffix.
static int name_is(const char* name, const char* suffix)
{
  size_t ln = strlen(name), ls = strlen(suffix);
  return ln >= ls && strcmp(name + ln - ls, suffix) == 0;
}

// Лікує OOXML: читає zip buf[0..size) і записує новий zip у пам'ять, відкидаючи / правлячи частини за
// прапорцями info (див. шапку файлу). Вилікований zip -- у *out (malloc), записує його викликач. Власний
// файловий API miniz користується ANSI fopen() і ламається на не-ANSI шляхах у Windows, а в пісочниці
// доступу до файлів немає взагалі. Порядок частин у новому zip -- той самий, що в оригіналі; кожна частина
// стискається заново (MZ_DEFAULT_COMPRESSION). У action дописується, що зроблено.
// 0 -- успіх; -1 -- zip не відкрився або якусь частину не вдалося прочитати (тоді "failed:unreadable-part").
static int cure_ooxml_mem(const unsigned char* buf, size_t size, const docscan_disarm_info* info,
                          unsigned char** out, size_t* out_len, char* action, size_t asz)
{
  *out = NULL;
  *out_len = 0;
  mz_zip_archive zin;
  memset(&zin, 0, sizeof(zin));
  if (!mz_zip_reader_init_mem(&zin, buf, size, 0))
    return -1;

  mz_zip_archive zout;
  memset(&zout, 0, sizeof(zout));
  if (!mz_zip_writer_init_heap(&zout, 0, 0))
  {
    mz_zip_reader_end(&zin);
    return -1;
  }

  // маркери для вилучення Relationship / Override: схеми протокольних обробників, через які документ
  // запускає зовнішню програму (ms-msdt: -- Follina, CVE-2022-30190; search-ms: тощо)
  static const char* handlers[] = {
      "ms-msdt:", "search-ms:", "search:", "ms-officecmd:", "mhtml:",
      "ms-word:", "ms-excel:", "ms-powerpoint:", "!x-usc:", NULL};
  const char* markers[16];  // найбільше 3 + 9 обробників = 12
  int nm = 0;
  if (info->macro) markers[nm++] = "vbaProject";
  if (info->embedded) markers[nm++] = "oleObject";
  if (info->remote_template) markers[nm++] = "attachedTemplate";
  if (info->protocol_handler)
    for (int h = 0; handlers[h] != NULL; h++)
      markers[nm++] = handlers[h];

  int failed = 0;
  int n = (int) mz_zip_reader_get_num_files(&zin);
  for (int i = 0; i < n && !failed; i++)
  {
    mz_zip_archive_file_stat st;
    if (!mz_zip_reader_file_stat(&zin, (mz_uint) i, &st))
    {
      failed = 1;
      break;
    }
    const char* name = st.m_filename;

    // шкідливі двійкові частини просто не переносимо в новий zip
    if (
      info->macro
      && (
        name_is(name, "vbaProject.bin")
        || name_is(name, "vbaData.xml")
      )
    )
      continue;
    if (
      info->embedded
      && strstr(name, "embeddings/oleObject")
      && name_is(name, ".bin")
    )
      continue;

    // Частину, яку ми не можемо (або не хочемо: розмір zip-бомби) прочитати, не можна мовчки викинути з
    // вилікуваного документа -- здаємось і лишаємо файл як є.
    void* data = NULL;
    size_t dsize = 0;
    if (st.m_uncomp_size <= DOCSCAN_ZIP_MAX_ENTRY)
      data = mz_zip_reader_extract_to_heap(&zin, (mz_uint) i, &dsize, 0);
    if (!data)
    {
      failed = 1;
      break;
    }

    // payload / esize -- що саме піде в новий zip: оригінал (можливо, поправлений на місці) або нова копія
    void* edited = NULL;
    size_t esize = dsize;
    const void* payload = data;

    if (
      name_is(name, ".rels")
      && nm > 0
    )
    {
      edited = remove_elements(data, dsize, markers, nm, &esize);
      if (edited) payload = edited;
    }
    else if (
      info->macro
      && name_is(name, "[Content_Types].xml")
    )
    {
      const char* mk[1] = {"vbaProject"};
      edited = remove_elements(data, dsize, mk, 1, &esize);
      if (edited) payload = edited;
    }
    else if (
      info->dde_auto
      && (
        strstr(name, "word/document.xml")
        || strstr(name, "word/header")
        || strstr(name, "word/footer")
      )
    )
    {
      strip_dde((unsigned char*) data, dsize);         // на місці, та сама довжина
      blank_dde_fields((unsigned char*) data, dsize);  // поля DDE, розбиті на кілька прогонів
    }
    else if (
      info->dde_auto
      && strstr(name, "xl/worksheets/")
      && name_is(name, ".xml")
    )
    {
      edited = remove_dde_formulas(data, dsize, &esize);
      if (edited) payload = edited;
    }
    else if (
      info->dde_auto
      && strstr(name, "xl/externalLinks/")
      && name_is(name, ".xml")
    )
    {
      blank_ddelink((unsigned char*) data, dsize);
    }

    mz_zip_writer_add_mem(&zout, name, payload, esize, MZ_DEFAULT_COMPRESSION);
    if (edited) free(edited);
    mz_free(data);
  }

  void* zbuf = NULL;
  size_t zsize = 0;
  if (!failed)
    failed = !mz_zip_writer_finalize_heap_archive(&zout, &zbuf, &zsize);
  if (!failed)
  {
    // віддаємо копію в пам'яті malloc (пам'ять miniz звільняється через mz_free)
    *out = (unsigned char*) malloc(zsize ? zsize : 1);
    if (*out == NULL)
      failed = 1;
    else
    {
      memcpy(*out, zbuf, zsize);
      *out_len = zsize;
    }
  }
  if (zbuf)
    mz_free(zbuf);
  mz_zip_writer_end(&zout);
  mz_zip_reader_end(&zin);

  if (failed)
  {
    append(action, asz, "failed:unreadable-part");
    return -1;
  }

  if (info->macro) append(action, asz, "removed:vbaProject.bin");
  if (info->embedded) append(action, asz, "removed:embeddings");
  if (info->remote_template) append(action, asz, "removed:remote-template");
  if (info->protocol_handler) append(action, asz, "removed:protocol-rel");
  if (info->dde_auto) append(action, asz, "stripped:dde");
  return 0;
}

// Звільняє буфер *cured, виданий docscan_disarm_plan.
void docscan_disarm_free(unsigned char* p)
{
  free(p);
}

// Значення docscan_disarm_info.type (див. yara/docscan_disarm.h). Це НЕ DOCSCAN_TYPE_* з magic.h.
enum
{
  DISARM_T_OOXML = 1,
  DISARM_T_OLE = 2,
  DISARM_T_RTF = 3,
  DISARM_T_PDF = 4,
  DISARM_T_LNK = 5,
  DISARM_T_ZIP = 6,      // звичайний zip-архів
  DISARM_T_ONENOTE = 7
};

// Перша половина: вирішує, що робити з документом data[0..len), і, якщо його можна вилікувати на місці,
// лікує в пам'яті (*cured, звільняти docscan_disarm_free). Файлів не чіпає. action -- що зроблено / буде
// зроблено ("removed:vbaProject.bin", "quarantined", "detect-only" ...).
// Повертає DOCSCAN_DISARM_NONE / DELETE / REPLACE / FAILED.
int docscan_disarm_plan(const unsigned char* data, size_t len, const docscan_disarm_info* info,
                        unsigned char** cured, size_t* cured_len, char* action, size_t asz)
{
  *cured = NULL;
  *cured_len = 0;
  if (
    action
    && asz
  )
    action[0] = 0;
  if (
    !info
    || !info->present
  )
    return DOCSCAN_DISARM_NONE;

  int any = info->macro || info->remote_template || info->protocol_handler ||
            info->dde_auto || info->embedded || info->rtf_objupdate ||
            info->lnk_bad || info->quarantine;

  // Вердикт HIGH, але політика не попросила жодної дії: лише повідомляємо.
  if (!any)
  {
    append(action, asz, "detect-only");
    return DOCSCAN_DISARM_NONE;
  }

  // Старий OLE (.doc/.xls) надійно вилікувати на місці не вийде -> карантин.
  // RTF: \objupdate можна зламати, а вкладений об'єкт (Equation, Package) надійно вирізати не можна -> карантин.
  // Звичайний ZIP-архів / розділ OneNote: небезпечний файл ВСЕРЕДИНІ -> увесь файл у карантин.
  // Поле DDE в RTF: інструкцію можна розбити на групи й екрановані символи -> теж карантин.
  int quarantine = info->quarantine || (info->type == DISARM_T_OLE) || (info->type == DISARM_T_ZIP) ||
                   (info->type == DISARM_T_ONENOTE) ||
                   (info->type == DISARM_T_RTF && (info->embedded || info->dde_auto));

  // PDF: можливий лише карантин.
  if (
    info->type == DISARM_T_PDF
    && !quarantine
  )
  {
    append(action, asz, "detect-only");
    return DOCSCAN_DISARM_NONE;
  }

  // Карантин / LNK: сам файл прибирається (резервна копія його зберігає).
  if (
    quarantine
    || (
      info->type == DISARM_T_LNK
      && info->lnk_bad
    )
  )
  {
    append(action, asz, info->type == DISARM_T_LNK && !quarantine ? "deleted:lnk" : "quarantined");
    return DOCSCAN_DISARM_DELETE;
  }

  if (
    info->type == DISARM_T_RTF
    && info->rtf_objupdate
  )
  {
    if (cure_rtf_mem(data, len, cured, cured_len, action, asz) != 0)
      return DOCSCAN_DISARM_FAILED;
    return *cured ? DOCSCAN_DISARM_REPLACE : DOCSCAN_DISARM_NONE;  // нічого ламати: файл без змін
  }

  if (info->type == DISARM_T_OOXML)
    return cure_ooxml_mem(data, len, info, cured, cured_len, action, asz) == 0 ? DOCSCAN_DISARM_REPLACE
                                                                                : DOCSCAN_DISARM_FAILED;

  append(action, asz, "detect-only");
  return DOCSCAN_DISARM_NONE;
}

#if defined(_WIN32)
// ---- Windows: файлові операції лише через дескриптор (служба SYSTEM у теках користувача) ----
// Чому: шлях до файлу розбирається заново при кожному виклику. Користувач, якому належить тека, може між
// перевіркою і записом замінити теку на junction (на \RPC Control + symlink менеджера об'єктів -- це можна без
// прав адміністратора), і тоді SYSTEM видалив би або записав би системний файл. Тому: файл відкривається
// один раз без переходу за reparse point, перевіряється (звичайний файл, одне посилання, кінцевий шлях
// дескриптора -- саме той, що в path), і далі все -- через цей дескриптор: читання копії, видалення, заміна.

// \\?\C:\x -> C:\x, \\?\UNC\srv\x -> \\srv\x
static void strip_long_prefix(wchar_t* s)
{
  if (wcsncmp(s, L"\\\\?\\UNC\\", 8) == 0)
    memmove(s + 2, s + 8, (wcslen(s + 8) + 1) * sizeof(wchar_t));
  else if (wcsncmp(s, L"\\\\?\\", 4) == 0)
    memmove(s, s + 4, (wcslen(s + 4) + 1) * sizeof(wchar_t));
}

// Повний довгий шлях з імен (без розкриття junction): з ним порівнюється кінцевий шлях дескриптора.
static int named_path(const wchar_t* wp, wchar_t* out, DWORD n)
{
  wchar_t full[DS_PATH_MAX];
  DWORD l = GetFullPathNameW(wp, DS_PATH_MAX, full, NULL);
  if (l == 0 || l >= DS_PATH_MAX)
    return 0;
  DWORD m = GetLongPathNameW(full, out, n);
  if (m == 0 || m >= n)
    wcscpy(out, full);
  strip_long_prefix(out);
  return 1;
}

// Дескриптор h -- звичайний файл з одним посиланням саме за шляхом wp (без junction / symlink посередині).
// bi -- відомості про файл (може бути NULL).
static int handle_safe(HANDLE h, const wchar_t* wp, BY_HANDLE_FILE_INFORMATION* bi)
{
  FILE_ATTRIBUTE_TAG_INFO tag;
  BY_HANDLE_FILE_INFORMATION b;
  wchar_t fin[DS_PATH_MAX], exp[DS_PATH_MAX];
  if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) ||
      (tag.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0)
    return 0;
  if (!GetFileInformationByHandle(h, &b) || b.nNumberOfLinks != 1)
    return 0;
  DWORD l = GetFinalPathNameByHandleW(h, fin, DS_PATH_MAX, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  if (l == 0 || l >= DS_PATH_MAX)
    return 0;
  strip_long_prefix(fin);
  if (!named_path(wp, exp, DS_PATH_MAX) || CompareStringOrdinal(fin, -1, exp, -1, TRUE) != CSTR_EQUAL)
    return 0;
  if (bi != NULL)
    *bi = b;
  return 1;
}

static void id_from(const BY_HANDLE_FILE_INFORMATION* b, docscan_file_id* id)
{
  id->valid = 1;
  id->volume = b->dwVolumeSerialNumber;
  id->index = ((unsigned long long) b->nFileIndexHigh << 32) | b->nFileIndexLow;
  id->size = ((unsigned long long) b->nFileSizeHigh << 32) | b->nFileSizeLow;
  id->mtime = ((unsigned long long) b->ftLastWriteTime.dwHighDateTime << 32) | b->ftLastWriteTime.dwLowDateTime;
}

int docscan_file_identity(const char* path, docscan_file_id* id)
{
  wchar_t wp[DS_PATH_MAX];
  memset(id, 0, sizeof(*id));
  if (!to_wide(path, wp, DS_PATH_MAX))
    return -1;
  HANDLE h = CreateFileW(wp, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                         OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return -1;
  BY_HANDLE_FILE_INFORMATION b;
  if (handle_safe(h, wp, &b))
    id_from(&b, id);
  else
    id->valid = -1;
  CloseHandle(h);
  return 0;
}

static int delete_by_handle(HANDLE h)
{
  FILE_DISPOSITION_INFO d;
  d.DeleteFile = TRUE;
  return SetFileInformationByHandle(h, FileDispositionInfo, &d, sizeof(d)) ? 0 : -1;
}

static int write_all(HANDLE h, const unsigned char* p, size_t n)
{
  while (n > 0)
  {
    DWORD chunk = n > (1u << 30) ? (1u << 30) : (DWORD) n, w = 0;
    if (!WriteFile(h, p, chunk, &w, NULL) || w == 0)
      return -1;
    p += w;
    n -= w;
  }
  return 0;
}

// Новий файл wp (CREATE_NEW: наявний файл чи посилання з цим ім'ям не відкривається), перевірений handle_safe;
// якщо він опинився деінде (junction у шляху) -- одразу видаляється. INVALID_HANDLE_VALUE: GetLastError() --
// ERROR_FILE_EXISTS (ім'я зайняте) або інша помилка.
static HANDLE create_checked(const wchar_t* wp)
{
  HANDLE h = CreateFileW(wp, GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES, 0, NULL, CREATE_NEW,
                         FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return h;
  if (!handle_safe(h, wp, NULL))
  {
    delete_by_handle(h);
    CloseHandle(h);
    SetLastError(ERROR_ACCESS_DENIED);
    return INVALID_HANDLE_VALUE;
  }
  return h;
}

// Резервна копія вмісту data (уже прочитаного з дескриптора оригіналу): у backup_dir -- <name>.<n>.docscan-bak,
// без backup_dir -- <path>.docscan-bak (зайняте -- <path>.<n>.docscan-bak). Ніколи не перезаписує наявний файл.
static int backup_data(const char* path, const char* backup_dir, const unsigned char* data, size_t n)
{
  const void* wb;
  size_t wn;
  void* tofree;
  if (docscan_enc_store_buf(data, n, &wb, &wn, &tofree) != 0)
  {
    fprintf(stderr, "docscan-disarm: cannot encrypt the backup of %s\n", path);
    return -1;
  }
  int rc = -1;
  HANDLE h = INVALID_HANDLE_VALUE;
  char bak[DS_PATH_MAX];
  wchar_t wbak[DS_PATH_MAX];
  for (int i = 0; i < 100000; i++)
  {
    if (backup_dir != NULL && backup_dir[0] != '\0')
    {
      size_t l = strlen(backup_dir);
      const char* sep = (backup_dir[l - 1] == '/' || backup_dir[l - 1] == '\\') ? "" : "\\";
      snprintf(bak, sizeof(bak), "%s%s%s.%d.docscan-bak", backup_dir, sep, base_name(path), i);
    }
    else if (i == 0)
      snprintf(bak, sizeof(bak), "%s.docscan-bak", path);
    else
      snprintf(bak, sizeof(bak), "%s.%d.docscan-bak", path, i);
    if (!to_wide(bak, wbak, DS_PATH_MAX))
      break;
    h = create_checked(wbak);
    if (h != INVALID_HANDLE_VALUE || GetLastError() != ERROR_FILE_EXISTS)
      break;
  }
  if (h != INVALID_HANDLE_VALUE)
  {
    if (write_all(h, (const unsigned char*) wb, wn) == 0 && FlushFileBuffers(h))
      rc = 0;
    else
      delete_by_handle(h);  // неповна копія не лишається
    CloseHandle(h);
  }
  if (rc != 0)
    fprintf(stderr, "docscan-disarm: cannot write the backup of %s (error %lu)\n", path, GetLastError());
  docscan_enc_free(tofree);
  return rc;
}

int docscan_disarm_apply_ex(const char* path, const char* backup_dir, int kind, const unsigned char* cured,
                            size_t cured_len, const char* plan_action, const docscan_file_id* expect,
                            char* out_action, size_t out_action_sz)
{
  if (out_action && out_action_sz)
    out_action[0] = 0;
  if (kind == DOCSCAN_DISARM_NONE || kind == DOCSCAN_DISARM_FAILED)
  {
    append(out_action, out_action_sz, plan_action ? plan_action : "");
    return kind == DOCSCAN_DISARM_FAILED ? -1 : 0;
  }
  const char* busy = kind == DOCSCAN_DISARM_DELETE ? "failed:delete" : "failed:replace";
  wchar_t wp[DS_PATH_MAX];
  if ((expect != NULL && expect->valid == -1) || !to_wide(path, wp, DS_PATH_MAX))
  {
    append(out_action, out_action_sz, "failed:path");
    return -1;
  }
  // FILE_SHARE_READ лише: поки DocScan працює з файлом, ніхто інший його не змінить, не видалить і не
  // перейменує; відкритий в іншій програмі на запис (Word) -> не відкриється -> busy (watcher повторить)
  DWORD access = GENERIC_READ | DELETE | FILE_READ_ATTRIBUTES | (kind == DOCSCAN_DISARM_REPLACE ? GENERIC_WRITE : 0);
  HANDLE h = CreateFileW(wp, access, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                         FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  if (h == INVALID_HANDLE_VALUE)
  {
    DWORD e = GetLastError();
    append(out_action, out_action_sz,
           (e == ERROR_SHARING_VIOLATION || e == ERROR_LOCK_VIOLATION) ? busy : "failed:open");
    return -1;
  }
  int rc = -1;
  unsigned char* data = NULL;
  BY_HANDLE_FILE_INFORMATION bi;
  docscan_file_id now;
  if (!handle_safe(h, wp, &bi))
  {
    append(out_action, out_action_sz, "failed:path");
    goto done;
  }
  id_from(&bi, &now);
  // той самий файл, що його розбирав виконавець, і не змінений відтоді: інакше новішу версію не чіпати
  if (expect != NULL && expect->valid == 1 &&
      (now.volume != expect->volume || now.index != expect->index || now.size != expect->size ||
       now.mtime != expect->mtime))
  {
    append(out_action, out_action_sz, "failed:changed");
    goto done;
  }
  if (now.size > (unsigned long long) ((size_t) -1) - 1 || (data = (unsigned char*) malloc((size_t) now.size + 1)) == NULL)
  {
    append(out_action, out_action_sz, "failed:backup");
    goto done;
  }
  size_t got = 0;
  while (got < (size_t) now.size)
  {
    size_t left = (size_t) now.size - got;
    DWORD r = 0, chunk = left > (1u << 30) ? (1u << 30) : (DWORD) left;
    if (!ReadFile(h, data + got, chunk, &r, NULL) || r == 0)
      break;
    got += r;
  }
  // Ніколи не змінювати і не видаляти файл, резервну копію якого не вдалося записати.
  if (got != (size_t) now.size || backup_data(path, backup_dir, data, got) != 0)
  {
    append(out_action, out_action_sz, "failed:backup");
    goto done;
  }
  if (kind == DOCSCAN_DISARM_DELETE)
  {
    if (delete_by_handle(h) != 0)
    {
      append(out_action, out_action_sz, "failed:delete");
      goto done;
    }
  }
  else
  {
    // заміна на місці через той самий дескриптор (права й власник файлу лишаються); не вдалося -- повернути
    // оригінальні байти (копія в карантині є в будь-якому разі)
    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    if (!SetFilePointerEx(h, zero, NULL, FILE_BEGIN) || write_all(h, cured, cured_len) != 0 || !SetEndOfFile(h) ||
        !FlushFileBuffers(h))
    {
      if (SetFilePointerEx(h, zero, NULL, FILE_BEGIN) && write_all(h, data, got) == 0)
        SetEndOfFile(h);
      append(out_action, out_action_sz, "failed:write");
      goto done;
    }
  }
  append(out_action, out_action_sz, plan_action);
  rc = 0;
done:
  free(data);
  CloseHandle(h);
  return rc;
}

int docscan_disarm_apply(const char* path, const char* backup_dir, int kind, const unsigned char* cured,
                         size_t cured_len, const char* plan_action, char* out_action, size_t out_action_sz)
{
  return docscan_disarm_apply_ex(path, backup_dir, kind, cured, cured_len, plan_action, NULL, out_action,
                                 out_action_sz);
}

#else  // не Windows: служби SYSTEM немає (агент лише для Windows), тут -- для тестів і CLI

int docscan_file_identity(const char* path, docscan_file_id* id)
{
  (void) path;
  memset(id, 0, sizeof(*id));
  return 0;
}

int docscan_disarm_apply_ex(const char* path, const char* backup_dir, int kind, const unsigned char* cured,
                            size_t cured_len, const char* plan_action, const docscan_file_id* expect,
                            char* out_action, size_t out_action_sz)
{
  (void) expect;
  return docscan_disarm_apply(path, backup_dir, kind, cured, cured_len, plan_action, out_action, out_action_sz);
}

// Друга половина: виконує план kind над файлом path (UTF-8). Нічого не розбирає, лише файлові операції:
// резервна копія -> видалення (DELETE) або заміна вмістом cured (REPLACE) через <path>.docscan-tmp.
// out_action -- підсумок: дія плану або "failed:backup" / "failed:delete" / "failed:write" / "failed:replace".
// 0 -- успіх (або нічого робити), -1 -- помилка.
int docscan_disarm_apply(const char* path, const char* backup_dir, int kind, const unsigned char* cured,
                         size_t cured_len, const char* plan_action, char* out_action, size_t out_action_sz)
{
  if (
    out_action
    && out_action_sz
  )
    out_action[0] = 0;
  if (
    kind == DOCSCAN_DISARM_NONE
    || kind == DOCSCAN_DISARM_FAILED
  )
  {
    append(out_action, out_action_sz, plan_action ? plan_action : "");
    return kind == DOCSCAN_DISARM_FAILED ? -1 : 0;
  }

  // Ніколи не змінювати і не видаляти файл, резервну копію якого не вдалося записати.
  if (backup(path, backup_dir) != 0)
  {
    append(out_action, out_action_sz, "failed:backup");
    return -1;
  }

  if (kind == DOCSCAN_DISARM_DELETE)
  {
    if (ds_remove(path) != 0)
    {
      append(out_action, out_action_sz, "failed:delete");
      return -1;
    }
    append(out_action, out_action_sz, plan_action);
    return 0;
  }

  // Замінюємо оригінал вилікуваною копією через тимчасовий файл. Якщо оригінал не видаляється (відкритий
  // в іншій програмі, напр. його тримає Word) -- лишаємо його недоторканим і звітуємо, щоб викликач міг
  // спробувати пізніше; резервна копія вже є. (Видалення перед rename -- бо на Windows rename не
  // перезаписує наявний файл.)
  char tmp[DS_PATH_MAX];
  snprintf(tmp, sizeof(tmp), "%s.docscan-tmp", path);
  if (write_file(tmp, cured, cured_len) != 0)
  {
    ds_remove(tmp);
    append(out_action, out_action_sz, "failed:write");
    return -1;
  }
  if (ds_remove(path) != 0)
  {
    ds_remove(tmp);  // оригінал лишається на місці
    append(out_action, out_action_sz, "failed:replace");
    return -1;
  }
  if (ds_rename(tmp, path) != 0)
  {
    // оригіналу вже немає, а rename не вдався: вилікувана копія лишається як <file>.docscan-tmp
    append(out_action, out_action_sz, "failed:replace");
    return -1;
  }
  append(out_action, out_action_sz, plan_action);
  return 0;
}

#endif  // _WIN32

// Усе в одному процесі: прочитати файл, docscan_disarm_plan, docscan_disarm_apply. Резервні копії -- у
// info->backup_dir. 0 -- успіх або нічого робити (info відсутній / модуль не запускався), -1 -- помилка.
int docscan_disarm(const char* path, const docscan_disarm_info* info,
                   char* out_action, size_t out_action_sz)
{
  if (
    out_action
    && out_action_sz
  )
    out_action[0] = 0;
  if (
    !info
    || !info->present
  )
    return 0;

  unsigned char* data = NULL;
  size_t len = 0;
  if (read_file(path, &data, &len) != 0)
  {
    fprintf(stderr, "docscan-disarm: cannot read %s (errno %d)\n", path, errno);
    append(out_action, out_action_sz, "failed:read");
    return -1;
  }
  char plan[256] = "";
  unsigned char* cured = NULL;
  size_t cured_len = 0;
  int kind = docscan_disarm_plan(data, len, info, &cured, &cured_len, plan, sizeof(plan));
  free(data);
  int rc = docscan_disarm_apply(path, info->backup_dir, kind, cured, cured_len, plan, out_action,
                                out_action_sz);
  docscan_disarm_free(cured);
  return rc;
}
