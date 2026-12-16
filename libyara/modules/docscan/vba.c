/* DocScan: перевірка вихідного тексту VBA. Опис API — у vba.h.

   Як влаштовано: модуль VBA у vbaProject.bin (або в самому .doc/.xls) — це потік CFB виду
   [скомпільований p-code][стиснений MS-OVBA вихідний текст]. Зміщення тексту записане в потоці dir
   (MODULEOFFSET), але потік dir ми не розбираємо: натомість шукаємо в кожному потоці контейнер MS-OVBA
   (байт 0x01 + заголовок chunk-а з сигнатурою 3), розпаковуємо його й перевіряємо, що текст починається з
   "Attribute VB_...". Тоді шукаємо в тексті підозрілі конструкції (SUS), а в сирому контейнері — імена
   процедур автозапуску (AUTOEXEC).

   Ліміти: повне розпакування — до 4 MB на модуль; текст усіх модулів для повторного сканування (Layer 2)
   накопичується в r->vba_code до ~2 MB; vba_evidence обмежено розміром поля. */

#include "vba.h"
#include "cfb.h"
#include "msovba.h"
#include "search.h"

#include <stdlib.h>
#include <string.h>

// Підозрілі конструкції VBA (той самий задум, що й регулярний вираз $sus у doc-scan.ps1).
// Шукаємо лише в розпакованому тексті VBA, тож це сильні ознаки шкідливого макросу.
// Пошук без урахування регістру й за підрядком ("Shell" знайдеться й у "WScript.Shell").
static const char* SUS[] = {
    "powershell",   "cmd.exe",       "mshta",        "rundll32",
    "regsvr32",     "certutil",      "bitsadmin",    "WScript.Shell",
    "CreateObject", "Shell",         ".Run",         ".Exec",
    "DownloadString", "DownloadFile", "URLDownloadToFile", "XmlHttp",
    "WinHttp",      "FromBase64",    "StrReverse",   "Environ",
    "AutoOpen",     "Auto_Open",     "Document_Open", "Workbook_Open",
    "Auto_Exec",    NULL};

// Додати ключове слово до рядка доказів у стилі "a | b | c" з обмеженням довжини:
// якщо слово (разом з " | ") вже не вміщається, воно просто не додається.
static void add_evidence(docscan_result_t* r, const char* kw)
{
  size_t used = strlen(r->vba_evidence);
  size_t cap = sizeof(r->vba_evidence);
  size_t need = strlen(kw) + (used ? 3 : 0);

  if (used + need + 1 >= cap)
    return;

  if (used)
  {
    memcpy(r->vba_evidence + used, " | ", 3);
    used += 3;
  }
  memcpy(r->vba_evidence + used, kw, strlen(kw));
  r->vba_evidence[used + strlen(kw)] = '\0';
}

// Callback для docscan_cfb_foreach_stream: шукає в потоці перший модуль VBA (стиснений текст) і перевіряє його.
// ud — docscan_result_t*. Завжди повертає 0, щоб обхід ішов далі по всіх потоках.
static int vba_stream_cb(const uint8_t* data, size_t size, void* ud)
{
  docscan_result_t* r = (docscan_result_t*) ud;

  // Шукаємо контейнер MS-OVBA: байт 0x01, за ним заголовок chunk-а з сигнатурою 3
  // (біти 12-14 заголовка, [MS-OVBA] 2.4.1.1.5).
  for (size_t i = 0; i + 3 < size; i++)
  {
    if (data[i] != 0x01)
      continue;

    uint16_t hdr = (uint16_t) (data[i + 1] | (data[i + 2] << 8));
    if (((hdr & 0x7000) >> 12) != 3)
      continue;

    // Спершу дешевий попередній перегляд: у p-code багато хибних кандидатів 0x01, а
    // підроблений потік може містити їх тисячі; повне розпакування — лише коли
    // перегляд починається як текст VBA.
    size_t plen = 0;
    uint8_t* preview = docscan_msovba_decompress(data, size, i, 64, &plen);
    int looks_vba = preview != NULL && plen >= 8 &&
                    docscan_contains_ci(preview, plen < 48 ? plen : 48, "Attribut");
    free(preview);
    if (!looks_vba)
      continue;

    size_t dlen = 0;
    uint8_t* dec =
        docscan_msovba_decompress(data, size, i, 4u * 1024 * 1024, &dlen);
    if (dec == NULL)
      continue;

    // Справжній текст модуля VBA починається з "Attribute VB_..." (перевіряємо перші 48 байт).
    size_t head = dlen < 48 ? dlen : 48;
    if (
      dlen >= 8
      && docscan_contains_ci(dec, head, "Attribut")
    )
    {
      r->macro_present = 1;

      // Потік модуля — [скомпільований p-code][стиснений текст]; контейнер тексту
      // починається з i, отже i = розмір p-code. Скомпільований код у модулі, текст якого
      // не визначає жодної процедури, означає, що текст стерто (VBA stomping).
      // Зберігаємо найбільший такий p-code (і лише якщо він вміщається в int).
      if (
        docscan_vba_count_procedures((const char*) dec, dlen) == 0
        && i > (size_t) r->vba_pcode_nosrc
        && i < (size_t) 0x7fffffff
      )
        r->vba_pcode_nosrc = (int) i;

      for (int k = 0; SUS[k] != NULL; k++)
      {
        if (docscan_contains_ci(dec, dlen, SUS[k]))
        {
          r->macro_suspicious = 1;
          add_evidence(r, SUS[k]);
        }
      }

      // Накопичуємо повний текст VBA (з обмеженням) для необов'язкового повторного сканування (Layer 2).
      // Межа перевіряється до додавання, тож останній модуль може її перевищити.
      if (r->vba_code_len < 2u * 1024 * 1024)
      {
        char* nb = (char*) realloc(r->vba_code, r->vba_code_len + dlen + 2);
        if (nb != NULL)
        {
          r->vba_code = nb;
          memcpy(r->vba_code + r->vba_code_len, dec, dlen);
          r->vba_code_len += dlen;
          r->vba_code[r->vba_code_len++] = '\n';  // розділювач модулів
          r->vba_code[r->vba_code_len] = '\0';
        }
      }

      free(dec);
      break;  // одного модуля VBA на потік досить
    }

    free(dec);
  }

  return 0;  // сканувати інші потоки далі
}

// Імена процедур автозапуску: той самий список, що й DS_MACRO_AUTOEXEC у docscan-policy.yar.
static const char* AUTOEXEC[] = {
    "AutoOpen",      "Auto_Open",      "AutoExec",      "Auto_Exec",
    "AutoClose",     "Auto_Close",     "Document_Open", "Document_Close",
    "Workbook_Open", "Workbook_BeforeClose", NULL};

void docscan_scan_vba_container(const uint8_t* cfb, size_t size, docscan_result_t* r)
{
  docscan_cfb_foreach_stream(cfb, size, vba_stream_cb, r);

  // Шукаємо в усьому сирому контейнері, а не лише в розпакованому тексті: таблиця
  // ідентифікаторів p-code (_VBA_PROJECT) зберігає імена процедур, навіть коли текст
  // стерто ("VBA stomping"), тож порожній текст + ім'я автозапуску тут — привід
  // бути обережним (DS_MACRO_STOMPED у політиці).
  for (int k = 0; AUTOEXEC[k] != NULL; k++)
  {
    if (docscan_contains_ci(cfb, size, AUTOEXEC[k]))
    {
      r->vba_autoexec_names = 1;
      break;
    }
  }
}

// Пробіл, табуляція або CR (кінець рядка '\n' обробляється окремо).
static int is_blank(char c)
{
  return c == ' ' || c == '\t' || c == '\r';
}

// Мала латинська літера для ASCII 'A'..'Z'; інші символи (зокрема не-ASCII) без змін.
static char ascii_lower(char c)
{
  if (
    c >= 'A'
    && c <= 'Z'
  )
    c = (char) (c + 32);
  return c;
}

// Чи може байт c почати ім'я процедури: латинська літера, '_' або будь-який байт >= 0x80
// (ім'я може бути не-ASCII, напр. кирилицею в кодуванні документа).
static int is_name_start(unsigned char c)
{
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || c >= 0x80;
}

// Чи починається p..end зі слова w (ASCII, без урахування регістру), за яким іде пробіл або табуляція.
// Слово в самому кінці рядка (без пробілу після нього) не рахується.
static int starts_word(const char* p, const char* end, const char* w)
{
  size_t n = strlen(w);

  if ((size_t) (end - p) <= n)
    return 0;

  for (size_t i = 0; i < n; i++)
  {
    if (ascii_lower(p[i]) != ascii_lower(w[i]))
      return 0;
  }
  return p[n] == ' ' || p[n] == '\t';
}

int docscan_vba_count_procedures(const char* code, size_t len)
{
  static const char* MODS[] = {"Public", "Private", "Friend", "Static", NULL};
  static const char* KINDS[] = {"Sub", "Function", "Property", NULL};
  const char* p = code;
  const char* end = code + len;
  int count = 0;

  if (code == NULL)
    return 0;

  // Рядок за рядком (до '\n'); кожен рядок: пробіли, модифікатори, потім Sub/Function/Property та ім'я.
  while (p < end)
  {
    const char* eol = (const char*) memchr(p, '\n', (size_t) (end - p));
    if (eol == NULL)
      eol = end;

    const char* q = p;
    while (
      q < eol
      && is_blank(*q)
    )
      q++;

    // необов'язкові модифікатори доступу / зберігання: "Private Sub", "Public Static Function"
    // (у будь-якій кількості й порядку — після кожного знайденого перевіряємо список знову)
    for (int again = 1; again;)
    {
      again = 0;
      for (int k = 0; MODS[k] != NULL; k++)
      {
        if (starts_word(q, eol, MODS[k]))
        {
          q += strlen(MODS[k]);
          while (
            q < eol
            && is_blank(*q)
          )
            q++;
          again = 1;
          break;
        }
      }
    }

    // "Sub Name", "Function Name", "Property Get Name"; ім'я може бути не-ASCII
    for (int k = 0; KINDS[k] != NULL; k++)
    {
      if (starts_word(q, eol, KINDS[k]))
      {
        const char* n = q + strlen(KINDS[k]);
        while (
          n < eol
          && is_blank(*n)
        )
          n++;
        unsigned char c = n < eol ? (unsigned char) *n : 0;
        if (is_name_start(c))
          count++;
        break;
      }
    }

    p = eol + 1;
  }
  return count;
}
