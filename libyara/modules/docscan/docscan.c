/*
Модуль YARA "docscan" — виявлення документів-зброї (weaponised documents).

Що робить: визначає тип файлу за magic-байтами (не за розширенням) і запускає
відповідний інспектор (OOXML, OLE, RTF, PDF, LNK, OneNote, ISO, RAR, 7z; для
OOXML/OLE ще й розпаковує VBA). Результати інспектора (структура
docscan_result_t) переносяться у змінні модуля, які бачать правила YARA
(docscan.is_ooxml, docscan.macro_suspicious, docscan.parts[i].data ...).

Хто викликає: рушій YARA — module_load() для кожного файлу, що сканується
правилами з `import "docscan"` (cli/yara.c, watcher DocScan).

Обмеження й припущення безпеки:
  - Модуль ЛИШЕ ЧИТАЄ. Він ніколи не змінює файл, що сканується; лікування
    ("cure") робить cli/yara.c (--docscan-disarm -> disarm.c) вже після сканування.
  - Файл документа приходить цілком у першому блоці пам'яті; інші блоки
    (сканування процесів) не розглядаються.
  - Усі масиви фактів обмежені (DOCSCAN_MAX_* у inspect.h); прапорці *_truncated
    кажуть правилу, що елементів було більше.
Документація: docscan-project/DOCSCAN.md#code (модуль, кожна функція), #rules (політика),
#watcher (як watcher його запускає).
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <yara/modules.h>

#include "inspect.h"
#include "magic.h"
#include "vba.h"

#define MODULE_NAME docscan

begin_declarations
  // Змінні модуля, які бачать правила (docscan.<ім'я>). Позначки рівня в коментарях:
  // HIGH / MEDIUM / context — орієнтовна вага знахідки; fact — сирий факт, вагу вирішує
  // файл політики (docscan-policy.yar). Імена й порядок змінних — це інтерфейс правил, не змінювати.

  // --- Тип файлу, визначений за magic-байтами (не за розширенням); 1 — так, 0 — ні ---
  declare_integer("is_ooxml");  // ZIP-формат Office: docx docm dotx dotm xlsx xlsm xlsb
                                //   xltx xltm xlam pptx pptm potx potm ppsx ppsm
                                //   ppam (+ odt ods odp)
  declare_integer("is_ole");    // старий Office 97-2003: doc dot xls xlt xla ppt
                                //   pot pps
  declare_integer("is_rtf");    // rtf
  declare_integer("is_pdf");    // pdf
  declare_integer("is_lnk");    // lnk (ярлик Windows)
  declare_integer("is_onenote");  // one (розділ OneNote)
  declare_integer("is_iso");      // iso / img (образ диска ISO 9660): це архів (is_archive = 1)
  declare_integer("is_rar");      // rar (RAR 4 / RAR 5): це архів (is_archive = 1)
  declare_integer("is_7z");       // 7z (7-Zip): це архів (is_archive = 1)

  // --- Знахідки в RTF ---
  declare_integer("rtf_objupdate");        // HIGH: \objupdate — OLE-об'єкт оновлюється сам під час відкриття
  declare_integer("rtf_embedded_object");  // context: є вбудований об'єкт (\objdata / \objlink / \objhtml)

  // --- Знахідки в PDF ---
  declare_integer("pdf_launch");           // HIGH: дія /Launch (запуск зовнішньої програми)
  declare_integer("pdf_js_auto");          // HIGH: JavaScript з небезпечним API
  declare_integer("pdf_js");               // MEDIUM: JavaScript без явно небезпечного API
  declare_integer("pdf_openaction");       // MEDIUM: автодія під час відкриття без JS
  declare_integer("pdf_embedded");         // MEDIUM: є /EmbeddedFile
  declare_integer("pdf_js_scripts");       // fact: скільки фрагментів JavaScript декодовано (частини "pdf:js[N]")
  declare_integer("pdf_embedded_files");   // fact: скільки вкладених файлів декодовано (частини "pdf:embedded[N]!name")
  declare_integer("pdf_encrypted");        // fact: 1 — розшифровано (порожній пароль користувача), 2 — потрібен пароль

  // --- Знахідки в OOXML (та частково в OLE) ---
  declare_integer("remote_template");      // HIGH: зовнішній шаблон (attachedTemplate) з віддаленої адреси
  declare_integer("protocol_handler");     // HIGH: зовнішній зв'язок на ms-msdt: / search-ms: ... (Follina)
  declare_integer("dde_auto");             // HIGH: поле DDEAUTO (виконується під час відкриття)
  declare_integer("embedded_lnk");         // HIGH: ярлик LNK усередині вбудованого oleObject
  declare_integer("embedded_pe");          // HIGH: програма (MZ..PE) усередині вбудованого oleObject
  declare_integer("macro_present");        // MEDIUM: є проєкт VBA
  declare_integer("macro_suspicious");     // HIGH: у коді VBA є конструкції запуску / завантаження
  declare_integer("vba_procedures");       // fact: кількість визначень Sub/Function/Property у вихідному коді
  declare_integer("vba_autoexec_names");   // fact: ім'я автозапуску в сирому проєкті VBA (зокрема в p-code)
  declare_integer("vba_pcode_nosrc");      // fact: найбільший p-code (байти) у модулі без процедур (VBA stomping)
  declare_integer("external_ole");         // MEDIUM: зовнішній зв'язок oleObject
  declare_integer("external_frame");       // MEDIUM: зовнішній зв'язок frame
  declare_integer("dde_link");             // context: звичайне DDE, що запускає командний інтерпретатор

  // --- Знахідки в LNK ---
  declare_integer("lnk_lolbin");           // MEDIUM: ціль — LOLBin (cmd, powershell, mshta ...)
  declare_integer("lnk_url_args");         // HIGH: URL в аргументах
  declare_integer("lnk_obfuscated");       // HIGH: обфусковані аргументи powershell (-enc, iex ...)

  // --- Факти OneNote ---
  declare_integer("onenote_files");        // fact: вкладені файли (частини "one:file[N]!<kind>")
  declare_integer("onenote_executable");   // fact: з них програми / ярлики / HTML-HTA / скрипти
  declare_string("onenote_names");         // імена файлів, знайдені в розділі, "a.hta; b.png"

  // --- Рядки-докази (що саме знайдено) ---
  declare_string("template_url");          // ціль remote_template / protocol_handler
  declare_string("dde_command");           // перша інструкція DDE
  declare_string("vba_evidence");          // знайдені підозрілі конструкції VBA
  declare_string("lnk_target");            // шлях цілі ярлика
  declare_string("lnk_args");              // аргументи командного рядка ярлика
  declare_string("pdf_launch_target");     // PDF /Launch: програма та параметри
  declare_string("pdf_uris");              // посилання PDF /URI, по одному на рядок
  declare_string("vba_code");  // увесь розпакований код VBA (для повторного сканування на рівні 2)
  // Той самий код, але по інструкціях — для політики: "matches" у YARA пробує початок збігу
  // лише в перших YR_RE_SCAN_LIMIT (4 КБ) рядка, тож ключове слово глибоко в довгому модулі
  // було б пропущене. Один елемент = одна інструкція VBA (рядки з продовженням " _"
  // склеєні); коментарі / Rem / рядки Attribute відкинуті; довгі інструкції розрізані на
  // шматки з перекриттям, кожен з яких вміщується в цю межу.
  declare_string_array("vba_lines");

  // --- Сирі факти для правил політики (вагу вирішує docscan-policy.yar) ---
  begin_struct_array("external_rels");  // зв'язки (relationships) з TargetMode="External"
    declare_string("part");             //   файл .rels, з якого зв'язок
    declare_string("type");             //   URI типу зв'язку (Type)
    declare_string("target");           //   Target як записано у файлі
  end_struct_array("external_rels");
  declare_integer("number_of_external_rels");
  declare_integer("external_rels_truncated");  // 1 — зв'язків було більше, ніж DOCSCAN_MAX_RELS

  begin_struct_array("entries");        // кожна частина ZIP (OOXML)
    declare_string("name");             //   ім'я частини
    declare_integer("size");            //   розмір після розпакування із заголовка
  end_struct_array("entries");
  declare_integer("number_of_entries");
  declare_integer("entries_truncated");  // 1 — частин було більше, ніж DOCSCAN_MAX_ENTRIES

  begin_struct_array("embedded");       // embeddings/oleObject*.bin
    declare_string("name");             //   ім'я частини
    declare_integer("size");            //   розмір у байтах
    declare_integer("is_pe");           //   1 — усередині програма (MZ..PE)
    declare_integer("is_lnk");          //   1 — усередині ярлик LNK
  end_struct_array("embedded");
  declare_integer("number_of_embedded");

  declare_string_array("dde");          // кожна інструкція поля DDE / DDEAUTO
  declare_integer("number_of_dde");

  begin_struct_array("packages");       // вміст OLE Package (Ole10Native)
    declare_string("name");             //   ім'я файлу, що несе пакет (label, інакше база шляху)
    declare_string("source");           //   де знайдено: частина embedding, "ole" або "rtf"
    declare_string("path");             //   шлях джерела в пакеті (пакет-посилання запускає саме його)
    declare_integer("size");            //   байти вкладеного файлу; 0 — посилання без файлу
  end_struct_array("packages");
  declare_integer("number_of_packages");
  declare_integer("equation_objects");  // об'єкти Equation Editor 3.0
  declare_string_array("activex");      // елементи ActiveX: CLSID "{...}" або "ocx"
  declare_integer("number_of_activex");
  declare_string_array("altchunks");    // цілі зв'язків altChunk (aFChunk)
  declare_integer("number_of_altchunks");
  declare_integer("xlm_macrosheets");   // аркуші макросів Excel 4.0 (XLM)
  declare_string("xlm_formulas");       // аркуші макросів .xls, декодовані в текст (імена автозапуску, формули)
  declare_integer("encrypted");         // документ Office зашифрований паролем (вміст не перевірити)
  declare_integer("decrypted");         // ... але відкритий стандартним паролем Excel (вміст перевірено)

  // --- Звичайний архів ZIP (не Office / OpenDocument): записи першого рівня; документи всередині
  //     перевіряються, і їхні факти зливаються в цей результат ---
  declare_integer("is_archive");
  begin_struct_array("archive_entries");
    declare_string("name");             //   шлях усередині архіву
    declare_integer("size");            //   розмір після розпакування
    declare_integer("encrypted");       //   1 — запис захищений паролем
  end_struct_array("archive_entries");
  declare_integer("number_of_archive_entries");
  declare_integer("archive_skipped");       // записи, не перевірені через ліміти (глибина, бюджет, розмір, кількість)
  declare_integer("archive_path_traversal");  // записи з іменем поза текою архіву ("..", абсолютний шлях, диск)
  declare_integer("archive_truncated");  // 1 — записів було більше, ніж DOCSCAN_MAX_ARCHIVE
  declare_integer("archive_encrypted"); // кількість записів, захищених паролем
  declare_integer("zip_unreadable");    // ZIP, який не вдалося відкрити (імена прочитано з його каталогу)
  declare_string("archive_docs");       // документи всередині, які перевірено, "a.docm; b.lnk"

  // --- Частини для другого сканування (CLI повторно сканує їх правилами вендорів) ---
  begin_struct_array("parts");          // розпакований XML / вкладення / корисне навантаження
    declare_string("name");             //   напр. word/embeddings/oleObject1.bin!invoice.vbs
    declare_string("data");             //   байти (рядок із розміром, може містити NUL)
  end_struct_array("parts");
  declare_integer("number_of_parts");
  declare_integer("parts_truncated");   // досягнуто меж: деякі частини не передано
end_declarations

// --- vba_lines: код VBA по інструкціях, кожна досить коротка для "matches" ---------
#define VBA_PIECE 4000      // < YR_RE_SCAN_LIMIT (4096): YARA спробує кожну початкову позицію шматка
#define VBA_OVERLAP 400     // ключове слово, розрізане межею шматка, ціле потрапить у наступний шматок
#define VBA_MAX_ITEMS 50000 // найбільше елементів vba_lines на файл (захист від роздутих модулів)

// Пробіл або табуляція — "порожній" символ усередині рядка VBA (кінець рядка '\r' сюди не входить).
static int is_blank(char c)
{
  return c == ' ' || c == '\t';
}

// Чи пропустити інструкцію VBA s (n байтів, без завершального NUL) у vba_lines: 1 — порожня,
// коментар ('... або Rem ...) чи рядок Attribute (атрибути модуля / процедури, ніколи не виконуються).
// "Rem" — без урахування регістру ((x | 32) переводить ASCII-літеру в малу) і лише з пробілом /
// табуляцією після нього, щоб не відкинути інструкцію на кшталт "Remove ...". "Attribute " —
// з урахуванням регістру: так його пише сам редактор VBA.
static int vba_skip_statement(const char* s, size_t n)
{
  while (
    n > 0
    && is_blank(*s)
  )
    s++, n--;
  if (
    n == 0
    || *s == '\''
  )
    return 1;  // порожня інструкція або коментар
  if (
    n >= 4
    && (s[0] | 32) == 'r'
    && (s[1] | 32) == 'e'
    && (s[2] | 32) == 'm'
    && is_blank(s[3])
  )
    return 1;  // коментар Rem
  if (
    n >= 10
    && memcmp(s, "Attribute ", 10) == 0
  )  // 10 = strlen("Attribute ")
    return 1;  // атрибути модуля / процедури, ніколи не виконуються
  return 0;
}

// Заповнює масив модуля vba_lines з коду VBA code (len байтів): одна інструкція — один елемент,
// довга інструкція — кілька шматків по VBA_PIECE байтів з перекриттям VBA_OVERLAP.
// Фізичні рядки, що закінчуються на " _" (продовження в VBA), склеюються через пробіл.
// Не більше VBA_MAX_ITEMS елементів. Брак пам'яті — масив просто лишається порожнім.
// Буфер stmt має len + 1 байтів, і цього завжди досить: склеєна інструкція не довша за свої
// фізичні рядки (кожен '_' продовження замінюється одним пробілом, а '\n' / '\r' відкидаються).
static void set_vba_lines(const char* code, size_t len, YR_OBJECT* module_object)
{
  int items = 0;
  char* stmt = (char*) malloc(len + 1);  // одна інструкція, продовження склеєні
  if (
    stmt == NULL
    || code == NULL
  )
  {
    free(stmt);
    return;
  }

  const char* p = code;
  const char* end = code + len;
  while (
    p < end
    && items < VBA_MAX_ITEMS
  )
  {
    size_t n = 0;
    // Збираємо фізичні рядки, поки попередній закінчується на " _" (продовження).
    for (;;)
    {
      const char* eol = (const char*) memchr(p, '\n', (size_t) (end - p));
      const char* stop = eol != NULL ? eol : end;  // кінець цього рядка (без '\n')
      // last — кінець рядка без хвостових '\r', пробілів і табуляцій
      const char* last = stop;
      while (
        last > p
        && (
          last[-1] == '\r'
          || is_blank(last[-1])
        )
      )
        last--;
      // Продовження: рядок закінчується на '_', а перед ним пробіл / табуляція
      // (просто "_" у кінці ідентифікатора, напр. "a_", — не продовження).
      int cont = last - p >= 2 && last[-1] == '_' && is_blank(last[-2]);
      // Для продовження '_' не копіюємо (пробіл перед ним лишається).
      size_t take = cont ? (size_t) (last - 1 - p) : (size_t) (last - p);
      memcpy(stmt + n, p, take);
      n += take;
      p = eol != NULL ? eol + 1 : end;
      if (
        !cont
        || p >= end
      )
        break;
      stmt[n++] = ' ';  // замість переносу рядка між склеєними частинами
    }

    if (vba_skip_statement(stmt, n))
      continue;

    // Шматки починаються через кожні VBA_PIECE - VBA_OVERLAP байтів; останній — коротший.
    for (size_t off = 0; off < n && items < VBA_MAX_ITEMS; off += VBA_PIECE - VBA_OVERLAP)
    {
      size_t piece = n - off < VBA_PIECE ? n - off : VBA_PIECE;
      yr_set_sized_string(stmt + off, piece, module_object, "vba_lines[%i]", items);
      items++;
      if (off + piece >= n)
        break;  // цей шматок дійшов до кінця інструкції: наступний був би повністю в перекритті
    }
  }
  free(stmt);
}

// Ініціалізація модуля під час завантаження бібліотеки YARA: глобального стану немає, нічого не робить.
int module_initialize(YR_MODULE* module)
{
  return ERROR_SUCCESS;
}

// Завершення роботи модуля (пара до module_initialize): нічого не звільняє.
int module_finalize(YR_MODULE* module)
{
  return ERROR_SUCCESS;
}

// Головна точка входу: YARA викликає її для кожного файлу, що сканується.
// Визначає тип за magic-байтами першого блока, запускає інспектор і переносить усі результати
// у змінні модуля. module_data / module_data_size не використовуються.
// Повертає ERROR_SUCCESS або ERROR_INSUFFICIENT_MEMORY (якщо не вдалося виділити результат).
// Пам'ять, яку виділили інспектори (vba_code, xlm_text, parts[i].data), звільняється тут
// після копіювання в об'єкти YARA (yr_set_* копіюють рядки).
int module_load(
    YR_SCAN_CONTEXT* context,
    YR_OBJECT* module_object,
    void* module_data,
    size_t module_data_size)
{
  YR_MEMORY_BLOCK* block;

  // ~250 КБ разом з масивами фактів: тримаємо в купі, а не на (малому) стеку потоку сканера.
  docscan_result_t* r = (docscan_result_t*) calloc(1, sizeof(docscan_result_t));
  if (r == NULL)
    return ERROR_INSUFFICIENT_MEMORY;

  // Прапорці типу за замовчуванням 0, щоб правила могли надійно їх перевіряти
  // (неприсвоєна змінна модуля в YARA — UNDEFINED, і умова з нею завжди хибна).
  yr_set_integer(0, module_object, "is_ooxml");
  yr_set_integer(0, module_object, "is_ole");
  yr_set_integer(0, module_object, "is_rtf");
  yr_set_integer(0, module_object, "is_pdf");
  yr_set_integer(0, module_object, "is_lnk");
  yr_set_integer(0, module_object, "is_onenote");
  yr_set_integer(0, module_object, "is_iso");
  yr_set_integer(0, module_object, "is_rar");
  yr_set_integer(0, module_object, "is_7z");

  foreach_memory_block(context->iterator, block)
  {
    const uint8_t* data = yr_fetch_block_data(block);

    if (data == NULL)
      continue;

    r->type = docscan_detect_magic(data, block->size);

    switch (r->type)
    {
    case DOCSCAN_TYPE_OOXML:
      docscan_inspect_ooxml(data, block->size, r);
      // звичайний архів ZIP — не документ Office (is_archive ставить сам інспектор)
      yr_set_integer(r->is_archive ? 0 : 1, module_object, "is_ooxml");
      break;
    case DOCSCAN_TYPE_OLE:
      yr_set_integer(1, module_object, "is_ole");
      docscan_inspect_ole(data, block->size, r);
      break;
    case DOCSCAN_TYPE_RTF:
      yr_set_integer(1, module_object, "is_rtf");
      docscan_inspect_rtf(data, block->size, r);
      break;
    case DOCSCAN_TYPE_PDF:
      yr_set_integer(1, module_object, "is_pdf");
      docscan_inspect_pdf(data, block->size, r);
      break;
    case DOCSCAN_TYPE_LNK:
      yr_set_integer(1, module_object, "is_lnk");
      docscan_inspect_lnk(data, block->size, r);
      break;
    case DOCSCAN_TYPE_ONENOTE:
      yr_set_integer(1, module_object, "is_onenote");
      docscan_inspect_onenote(data, block->size, r);
      break;
    case DOCSCAN_TYPE_ISO:
      yr_set_integer(1, module_object, "is_iso");
      docscan_inspect_iso(data, block->size, r);
      break;
    case DOCSCAN_TYPE_RAR:
      yr_set_integer(1, module_object, "is_rar");
      docscan_inspect_rar7z(data, block->size, r);
      break;
    case DOCSCAN_TYPE_7Z:
      yr_set_integer(1, module_object, "is_7z");
      docscan_inspect_rar7z(data, block->size, r);  // один інспектор для RAR і 7z
      break;
    default:
      break;  // невідомий тип: усі факти лишаються нульовими
    }

    // Під час сканування документа весь файл приходить у першому блоці.
    break;
  }

  // Переносимо зібрані результати в змінні модуля (0 / "", якщо інспектор їх не заповнив:
  // r виділено calloc, тож усе непрочитане — нулі).
  yr_set_integer(r->rtf_objupdate, module_object, "rtf_objupdate");
  yr_set_integer(r->rtf_embedded_object, module_object, "rtf_embedded_object");
  yr_set_integer(r->pdf_launch, module_object, "pdf_launch");
  yr_set_integer(r->pdf_js_auto, module_object, "pdf_js_auto");
  yr_set_integer(r->pdf_js, module_object, "pdf_js");
  yr_set_integer(r->pdf_openaction, module_object, "pdf_openaction");
  yr_set_integer(r->pdf_embedded, module_object, "pdf_embedded");
  yr_set_integer(r->pdf_js_scripts, module_object, "pdf_js_scripts");
  yr_set_integer(r->pdf_embedded_files, module_object, "pdf_embedded_files");
  yr_set_integer(r->pdf_encrypted, module_object, "pdf_encrypted");

  yr_set_integer(r->remote_template, module_object, "remote_template");
  yr_set_integer(r->protocol_handler, module_object, "protocol_handler");
  yr_set_integer(r->dde_auto, module_object, "dde_auto");
  yr_set_integer(r->embedded_lnk, module_object, "embedded_lnk");
  yr_set_integer(r->embedded_pe, module_object, "embedded_pe");
  yr_set_integer(r->macro_present, module_object, "macro_present");
  yr_set_integer(r->macro_suspicious, module_object, "macro_suspicious");
  // Рахується тут, а не в інспекторі: один раз для зібраного коду всіх модулів.
  r->vba_procedures = docscan_vba_count_procedures(r->vba_code, r->vba_code_len);
  yr_set_integer(r->vba_procedures, module_object, "vba_procedures");
  yr_set_integer(r->vba_autoexec_names, module_object, "vba_autoexec_names");
  yr_set_integer(r->vba_pcode_nosrc, module_object, "vba_pcode_nosrc");
  yr_set_integer(r->external_ole, module_object, "external_ole");
  yr_set_integer(r->external_frame, module_object, "external_frame");
  yr_set_integer(r->dde_link, module_object, "dde_link");

  yr_set_integer(r->lnk_lolbin, module_object, "lnk_lolbin");
  yr_set_integer(r->lnk_url_args, module_object, "lnk_url_args");
  yr_set_integer(r->lnk_obfuscated, module_object, "lnk_obfuscated");
  yr_set_integer(r->onenote_files, module_object, "onenote_files");
  yr_set_integer(r->onenote_executable, module_object, "onenote_executable");
  yr_set_string(r->onenote_names, module_object, "onenote_names");

  yr_set_string(r->template_url, module_object, "template_url");
  yr_set_string(r->dde_command, module_object, "dde_command");
  yr_set_string(r->vba_evidence, module_object, "vba_evidence");
  yr_set_string(r->lnk_target, module_object, "lnk_target");
  yr_set_string(r->lnk_args, module_object, "lnk_args");
  yr_set_string(r->pdf_launch_target, module_object, "pdf_launch_target");
  yr_set_string(r->pdf_uris, module_object, "pdf_uris");

  if (r->vba_code != NULL)
  {
    yr_set_sized_string(
        r->vba_code, r->vba_code_len, module_object, "vba_code");
    set_vba_lines(r->vba_code, r->vba_code_len, module_object);
    free(r->vba_code);
  }
  else
  {
    yr_set_string("", module_object, "vba_code");
  }

  // --- сирі факти (масиви; кількість — у number_of_*) ---
  for (int i = 0; i < r->n_external_rels; i++)
  {
    yr_set_string(r->external_rels[i].part, module_object, "external_rels[%i].part", i);
    yr_set_string(r->external_rels[i].type, module_object, "external_rels[%i].type", i);
    yr_set_string(r->external_rels[i].target, module_object, "external_rels[%i].target", i);
  }
  yr_set_integer(r->n_external_rels, module_object, "number_of_external_rels");
  yr_set_integer(r->external_rels_truncated, module_object, "external_rels_truncated");

  for (int i = 0; i < r->n_entries; i++)
  {
    yr_set_string(r->entries[i].name, module_object, "entries[%i].name", i);
    yr_set_integer((int64_t) r->entries[i].size, module_object, "entries[%i].size", i);
  }
  yr_set_integer(r->n_entries, module_object, "number_of_entries");
  yr_set_integer(r->entries_truncated, module_object, "entries_truncated");

  for (int i = 0; i < r->n_embedded; i++)
  {
    yr_set_string(r->embedded[i].name, module_object, "embedded[%i].name", i);
    yr_set_integer((int64_t) r->embedded[i].size, module_object, "embedded[%i].size", i);
    yr_set_integer(r->embedded[i].is_pe, module_object, "embedded[%i].is_pe", i);
    yr_set_integer(r->embedded[i].is_lnk, module_object, "embedded[%i].is_lnk", i);
  }
  yr_set_integer(r->n_embedded, module_object, "number_of_embedded");

  for (int i = 0; i < r->n_dde; i++)
    yr_set_string(r->dde[i], module_object, "dde[%i]", i);
  yr_set_integer(r->n_dde, module_object, "number_of_dde");

  for (int i = 0; i < r->n_packages; i++)
  {
    yr_set_string(r->packages[i].name, module_object, "packages[%i].name", i);
    yr_set_string(r->packages[i].source, module_object, "packages[%i].source", i);
    yr_set_string(r->packages[i].path, module_object, "packages[%i].path", i);
    yr_set_integer(r->packages[i].size, module_object, "packages[%i].size", i);
  }
  yr_set_integer(r->n_packages, module_object, "number_of_packages");
  yr_set_integer(r->equation_objects, module_object, "equation_objects");
  for (int i = 0; i < r->n_activex; i++)
    yr_set_string(r->activex[i], module_object, "activex[%i]", i);
  yr_set_integer(r->n_activex, module_object, "number_of_activex");
  for (int i = 0; i < r->n_altchunks; i++)
    yr_set_string(r->altchunks[i], module_object, "altchunks[%i]", i);
  yr_set_integer(r->n_altchunks, module_object, "number_of_altchunks");
  yr_set_integer(r->xlm_macrosheets, module_object, "xlm_macrosheets");
  if (r->xlm_text != NULL)
  {
    yr_set_sized_string(r->xlm_text, r->xlm_len, module_object, "xlm_formulas");
    free(r->xlm_text);
  }
  else
    yr_set_string("", module_object, "xlm_formulas");
  yr_set_integer(r->encrypted, module_object, "encrypted");
  yr_set_integer(r->decrypted, module_object, "decrypted");

  yr_set_integer(r->is_archive, module_object, "is_archive");
  for (int i = 0; i < r->n_archive_entries; i++)
  {
    yr_set_string(r->archive_entries[i].name, module_object, "archive_entries[%i].name", i);
    yr_set_integer((int64_t) r->archive_entries[i].size, module_object, "archive_entries[%i].size", i);
    yr_set_integer(r->archive_entries[i].encrypted, module_object, "archive_entries[%i].encrypted", i);
  }
  yr_set_integer(r->n_archive_entries, module_object, "number_of_archive_entries");
  yr_set_integer(r->archive_truncated, module_object, "archive_truncated");
  yr_set_integer(r->archive_skipped, module_object, "archive_skipped");
  yr_set_integer(r->archive_path_traversal, module_object, "archive_path_traversal");
  yr_set_integer(r->archive_encrypted, module_object, "archive_encrypted");
  yr_set_integer(r->zip_unreadable, module_object, "zip_unreadable");
  {
    // Імена через "; ". Буфер фіксований: якщо імен забагато, список мовчки обрізається
    // (snprintf ніколи не пише за межу; коли буфер повний, решта додається як порожнє).
    char docs[2048] = "";
    for (int i = 0; i < r->n_archive_docs; i++)
    {
      size_t l = strlen(docs);
      snprintf(docs + l, sizeof(docs) - l, "%s%s", i ? "; " : "", r->archive_docs[i]);
    }
    yr_set_string(docs, module_object, "archive_docs");
  }

  for (int i = 0; i < r->n_parts; i++)
  {
    yr_set_string(r->parts[i].name, module_object, "parts[%i].name", i);
    yr_set_sized_string(
        (const char*) r->parts[i].data, r->parts[i].len, module_object, "parts[%i].data", i);
    free(r->parts[i].data);  // yr_set_sized_string уже зробила копію
    r->parts[i].data = NULL;
  }
  yr_set_integer(r->n_parts, module_object, "number_of_parts");
  yr_set_integer(r->parts_truncated, module_object, "parts_truncated");

  free(r);
  return ERROR_SUCCESS;
}

// Після сканування файлу: усе вже звільнено в module_load, нічого не робить.
int module_unload(YR_OBJECT* module_object)
{
  return ERROR_SUCCESS;
}
