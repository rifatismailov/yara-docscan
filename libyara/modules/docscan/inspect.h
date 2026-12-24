/* DocScan: структурні інспектори та результат, який вони заповнюють.

   Що тут: структура docscan_result_t (усі факти про один документ), межі масивів фактів
   (DOCSCAN_MAX_*), оголошення інспекторів за типами файлів і спільних допоміжних функцій
   для запису фактів.

   Хто використовує: docscan.c (виділяє результат, викликає інспектор за типом файлу й переносить
   поля в змінні модуля YARA) та самі інспектори (inspect_*.c, oleobj.c, lnk.c ...).

   Чистий C, без залежності від YARA: функції беруть буфер + розмір і заповнюють docscan_result_t.
   Вхід — ворожий файл: кожен інспектор сам стежить за межами буфера, а масиви тут обмежені. */

#ifndef DOCSCAN_INSPECT_H
#define DOCSCAN_INSPECT_H

#include <stddef.h>
#include <stdint.h>

#include "magic.h"

// Сирі факти для правил (що вони означають, вирішує файл політики).
// Масиви обмежені; *_truncated повідомляє правилу, що елементів було більше (документ, набитий
// сміттєвими записами, не повинен непомітно сховати цікаві).
#define DOCSCAN_MAX_RELS     256                  // зовнішні зв'язки (external_rels)
#define DOCSCAN_MAX_ENTRIES  512                  // частини ZIP (entries)
#define DOCSCAN_MAX_EMBEDDED 64                   // вбудовані oleObject*.bin (embedded)
#define DOCSCAN_MAX_DDE      32                   // інструкції полів DDE (dde)
#define DOCSCAN_MAX_PACKAGES 32                   // вміст OLE Package (packages)
#define DOCSCAN_MAX_ACTIVEX  32                   // елементи ActiveX (activex)
#define DOCSCAN_MAX_ALTCHUNK 16                   // цілі altChunk (altchunks)
#define DOCSCAN_MAX_PARTS    64                   // частини для 2-го сканування (правилами вендорів)
#define DOCSCAN_PART_MAX     (8u * 1024 * 1024)   // на одну частину
#define DOCSCAN_PARTS_BUDGET (32u * 1024 * 1024)  // на всі частини одного документа
#define DOCSCAN_MAX_ARCHIVE      1024                  // записи архіву, що потрапляють у факти
#define DOCSCAN_MAX_ARCHIVE_DOCS 32                    // документи всередині архіву, які перевіряються
#define DOCSCAN_ARCHIVE_BUDGET   (128u * 1024 * 1024)  // байти, що розпаковуються з одного архіву для перевірки
#define DOCSCAN_ARCHIVE_LEVELS   3                     // скільки рівнів вкладених архівів відкривається
#define DOCSCAN_ARCHIVE_WORK     (512u * 1024 * 1024)  // RAR / 7z: усього розпакованих байтів (разом із тими,
                                                       // що пропущені всередині solid-блока) — проти "бомб"

// Зовнішній зв'язок (relationship) OOXML з TargetMode="External". Рядки обрізаються до розміру поля.
typedef struct
{
  char part[192];    // файл .rels, з якого зв'язок, напр. word/_rels/settings.xml.rels
  char type[192];    // URI типу зв'язку (Type)
  char target[512];  // Target як записано у файлі
} docscan_rel_t;

// Частина (запис) ZIP-контейнера OOXML.
typedef struct
{
  char name[256];  // ім'я частини в ZIP
  uint64_t size;   // розмір після розпакування із заголовка ZIP
} docscan_entry_t;

// Запис архіву (ZIP / RAR / 7z / ISO) — для фактів archive_entries.
typedef struct
{
  char name[256];   // шлях усередині архіву
  uint64_t size;    // розмір після розпакування із заголовка
  int encrypted;    // запис захищений паролем: його вміст не прочитати
} docscan_archive_entry_t;

// Вбудований об'єкт OOXML (embeddings/oleObject*.bin).
typedef struct
{
  char name[256];  // ім'я частини
  uint64_t size;   // розмір у байтах
  int is_pe;       // 1 — усередині програма (MZ..PE)
  int is_lnk;      // 1 — усередині ярлик LNK
} docscan_embedded_t;

// Вміст OLE Package (потік Ole10Native): файл, вкладений у документ, або посилання на файл.
typedef struct
{
  char name[256];    // ім'я файлу, яке несе OLE Package (label, інакше шлях)
  char source[192];  // де знайдено: частина embedding, "ole", "rtf"
  char path[256];    // шлях джерела, збережений у пакеті (його запускає пакет-посилання подвійним кліком)
  uint32_t size;     // байти вкладеного файлу; 0 — файлу всередині немає (пакет посилається на path)
} docscan_package_t;

// Розпакований / декодований шматок документа для другого сканування правилами вендорів
// (сирі сканування не бачать усередині частин ZIP чи hex-даних RTF).
typedef struct
{
  char name[256];  // напр. "word/document.xml", "word/embeddings/oleObject1.bin!invoice.vbs"
  uint8_t* data;   // копія, виділена malloc (звільняє docscan.c)
  size_t len;      // довжина data у байтах
} docscan_part_t;

// Усі результати перевірки одного документа.
// docscan.c переносить ці поля у видимі для YARA змінні модуля.
// Велика (~250 КБ): завжди виділяти в купі. Порядок і типи полів не змінювати без потреби:
// структуру заповнюють усі інспектори. Нулі (calloc) = "нічого не знайдено".
typedef struct
{
  docscan_type_t type;  // тип файлу за magic-байтами (magic.h)

  // --- сирі факти для правил політики ---
  docscan_rel_t external_rels[DOCSCAN_MAX_RELS];  // лише TargetMode="External"
  int n_external_rels;                             // скільки заповнено
  int external_rels_truncated;                     // 1 — було більше, ніж DOCSCAN_MAX_RELS

  docscan_entry_t entries[DOCSCAN_MAX_ENTRIES];   // кожна частина ZIP
  int n_entries;                                  // скільки заповнено
  int entries_truncated;                          // 1 — було більше, ніж DOCSCAN_MAX_ENTRIES

  docscan_embedded_t embedded[DOCSCAN_MAX_EMBEDDED];  // embeddings/oleObject*.bin
  int n_embedded;                                     // скільки заповнено

  char dde[DOCSCAN_MAX_DDE][512];  // кожна інструкція поля DDE / DDEAUTO
  int n_dde;                       // скільки заповнено

  // --- вбудовані об'єкти (вкладення OOXML, старий OLE, RTF \objdata) ---
  docscan_package_t packages[DOCSCAN_MAX_PACKAGES];  // вміст OLE Package (Ole10Native)
  int n_packages;                                    // скільки заповнено
  int equation_objects;     // об'єкти Equation Editor 3.0 ("Equation Native" / Equation.3)
  char activex[DOCSCAN_MAX_ACTIVEX][64];  // елементи ActiveX: CLSID ("{...}") або "ocx"
  int n_activex;                          // скільки заповнено
  char altchunks[DOCSCAN_MAX_ALTCHUNK][256];  // цілі зв'язків altChunk (aFChunk)
  int n_altchunks;                            // скільки заповнено
  int xlm_macrosheets;      // аркуші макросів Excel 4.0 (XLM)
  char* xlm_text;           // аркуші макросів .xls, декодовані: "name: Auto_Open", "sheet: X (hidden)", "R1C1: =EXEC(..)"
  size_t xlm_len;           //   (malloc; модуль записує поле "xlm_formulas" і звільняє його)
  int encrypted;            // документ Office зашифрований паролем: вміст (макроси, зв'язки,
                            // об'єкти) не перевірити (OOXML EncryptedPackage, .doc fEncrypted,
                            // .xls FILEPASS, .ppt EncryptedSummary)                   (fact)
  int decrypted;            // зашифрований, але відкритий стандартним паролем Excel "VelvetSweatshop" (книга .xls
                            // з RC4, пакет OOXML Agile): вміст перевіряється як звичайно  (fact)

  // --- архів: звичайний ZIP (не Office / OpenDocument), RAR, 7z, образ ISO; вкладені архіви теж відкриваються ---
  int is_archive;           // файл — звичайний архів ZIP                              (fact)
  int archive_depth;        // 0 — сам файл; 1 — перевіряється документ усередині архіву
  docscan_archive_entry_t archive_entries[DOCSCAN_MAX_ARCHIVE];  // записи архіву
  int n_archive_entries;    // скільки заповнено
  int archive_truncated;    // записів більше, ніж DOCSCAN_MAX_ARCHIVE
  int archive_encrypted;    // кількість записів, захищених паролем
  int archive_skipped;      // записи, НЕ перевірені через ліміти (глибина DOCSCAN_ARCHIVE_LEVELS, бюджет, розмір запису,
                            // кількість документів, обсяг частин) — так шкідливе не сховати мовчки  (fact)
  int archive_path_traversal;  // записи з іменем, що виходить за теку архіву: "..", абсолютний шлях, диск ("C:")  (fact)
  int zip_unreadable;       // ZIP ("PK"), який не вдалося відкрити: вміст не перевірено  (fact)
  uint64_t archive_work;    // RAR / 7z: обсяг розпакування досі (внутрішнє, див. DOCSCAN_ARCHIVE_WORK)
  char archive_docs[DOCSCAN_MAX_ARCHIVE_DOCS][256];  // документи всередині, які перевірено
  int n_archive_docs;       // скільки заповнено

  // --- частини для другого сканування (див. docscan_part_t) ---
  docscan_part_t parts[DOCSCAN_MAX_PARTS];  // частини (дані — malloc, звільняє docscan.c)
  int n_parts;              // скільки заповнено
  size_t parts_bytes;       // сума len усіх частин (проти DOCSCAN_PARTS_BUDGET)
  int parts_truncated;      // частин / байтів було більше, ніж дозволяють межі

  // --- RTF ---
  int rtf_objupdate;        // \objupdate — OLE-об'єкт оновлюється сам     (HIGH)
  int rtf_embedded_object;  // \objdata/\objlink/\objhtml                (context)

  // --- PDF ---
  int pdf_launch;           // /Launch — запуск зовнішньої програми       (HIGH)
  int pdf_js_auto;          // є JS + небезпечний API                     (HIGH)
  int pdf_js;               // є JS, явно не небезпечний                  (MEDIUM)
  int pdf_openaction;       // автодія без JS                             (MEDIUM)
  int pdf_embedded;         // /EmbeddedFile                              (MEDIUM)

  // --- OOXML ---
  int remote_template;      // зовнішній attachedTemplate -> віддалений URL   (HIGH)
  int protocol_handler;     // зовнішній зв'язок ms-msdt:/search-ms: (Follina)(HIGH)
  int dde_auto;             // DDEAUTO у xml документа                    (HIGH)
  int embedded_lnk;         // сигнатура LNK у вбудованому oleObject       (HIGH)
  int embedded_pe;          // MZ..PE у вбудованому oleObject              (HIGH)
  int macro_present;        // є vbaProject.bin / потік VBA                (MEDIUM)
  int macro_suspicious;     // у коді VBA є конструкції запуску / завантаження  (HIGH)
  int vba_procedures;       // визначення Sub/Function/Property у коді VBA (fact)
  int vba_autoexec_names;   // ім'я автозапуску (Workbook_Open, AutoOpen...) будь-де в
                            // сирому проєкті VBA: зокрема в таблиці ідентифікаторів p-code,
                            // де лишаються імена стертого І видаленого коду       (fact)
  int vba_pcode_nosrc;      // найбільший скомпільований p-code (байти) у потоці модуля, у
                            // вихідному коді якого немає процедур: скомпільований код без
                            // вихідного = VBA stomping; у порожніх модулях аркушів його мало  (fact)
  int external_ole;         // зовнішній зв'язок oleObject                (MEDIUM)
  int external_frame;       // зовнішній зв'язок frame                    (MEDIUM)
  int dde_link;             // DDE + ключове слово запуску (не AUTO)      (context)

  // --- LNK ---
  int lnk_lolbin;           // ціль — LOLBin (cmd/powershell/...)         (MEDIUM)
  int lnk_url_args;         // URL в аргументах                           (HIGH)
  int lnk_obfuscated;       // обфусковані аргументи powershell (-enc/iex/...)  (HIGH)

  // --- докази (фіксовані буфери, без malloc; рядки обрізаються до розміру) ---
  char template_url[512];   // ціль remote-template / protocol-handler
  char dde_command[512];    // уривок інструкції поля DDE
  char vba_evidence[512];   // знайдені підозрілі конструкції VBA
  char lnk_target[512];     // шлях цілі LNK
  char lnk_args[512];       // аргументи командного рядка LNK
  char pdf_launch_target[512];  // PDF /Launch: програма (/F або /Win /F) і її параметри (/P)

  // JavaScript і вкладені файли PDF декодуються (потоки розпаковуються, потоки об'єктів відкриваються)
  // і передаються як частини "pdf:js[N]" / "pdf:embedded[N]!name": політика читає декодований JS, правила
  // вендорів сканують обидва, звіт про об'єкти (cli --docscan-objects) їх показує.
  int pdf_js_scripts;       // декодовані фрагменти JavaScript                            (fact)
  int pdf_embedded_files;   // декодовані вкладені файли                                  (fact)
  char pdf_uris[2048];      // посилання /URI, по одному на рядок (лише для звіту про об'єкти)
  int pdf_encrypted;        // 1 — зашифрований, відкрито порожнім паролем користувача; 2 — потрібен пароль (fact)

  // --- OneNote: файли, вкладені в розділ (FileDataStoreObject) -> частини "one:file[N]!<kind>" ---
  int onenote_files;        // вкладені файли                                             (fact)
  int onenote_executable;   // з них: програма (MZ), ярлик, HTML/HTA або текст скрипта      (fact)
  char onenote_names[512];  // імена файлів, знайдені в розділі (рядки UTF-16), "a.hta; b.png"

  // Увесь розпакований вихідний код VBA (malloc; модуль записує поле і звільняє його).
  // Відкритий назовні, щоб оркестратор міг повторно просканувати його правилами вендорів YARA.
  char* vba_code;
  size_t vba_code_len;      // довжина vba_code у байтах
} docscan_result_t;

// Кожен інспектор читає сирі байти (data, size) і заповнює відповідні поля *r.
void docscan_inspect_rtf(const uint8_t* data, size_t size, docscan_result_t* r);
void docscan_inspect_pdf(const uint8_t* data, size_t size, docscan_result_t* r);
void docscan_inspect_ooxml(const uint8_t* data, size_t size, docscan_result_t* r);  // і звичайний ZIP-архів
void docscan_inspect_ole(const uint8_t* data, size_t size, docscan_result_t* r);
void docscan_inspect_lnk(const uint8_t* data, size_t size, docscan_result_t* r);
void docscan_inspect_onenote(const uint8_t* data, size_t size, docscan_result_t* r);
void docscan_inspect_iso(const uint8_t* data, size_t size, docscan_result_t* r);  // у inspect_ooxml.c
void docscan_inspect_rar7z(const uint8_t* data, size_t size, docscan_result_t* r);  // RAR 4 / 5, 7z

// Архіви (inspect_ooxml.c): кожен запис потрапляє в список (archive_entries), документи перевіряються,
// інші файли йдуть на друге сканування як частини "archive:<path>", вкладені архіви відкриваються до
// глибини DOCSCAN_ARCHIVE_LEVELS.
int docscan_archive_doc_name(const char* name);  // 1 — ім'я має розширення документа
// Додає запис name (розмір size, enc — 1, якщо захищений паролем) в archive_entries.
void docscan_archive_list(docscan_result_t* r, const char* name, uint64_t size, int enc);
// Перевіряє документ name (d, n байтів) усередині архіву і зливає його факти в r.
void docscan_archive_document(docscan_result_t* r, const char* name, const uint8_t* d, size_t n);
// Інший файл path усередині архіву: вкладений архів (рівень level) відкривається, решта стає частиною;
// *budget — скільки байтів ще можна розпакувати зі спільного бюджету архіву (зменшується).
void docscan_archive_other(docscan_result_t* r, const char* path, const uint8_t* d, size_t n, int level,
                           size_t* budget);
// inspect_rar7z.c: RAR / 7z (верхнього рівня або всередині іншого архіву; імена отримують префікс "outer.zip/")
void docscan_rar7z_open(docscan_result_t* r, const char* prefix, const uint8_t* d, size_t n, int level,
                        size_t* budget);

// oleobj.c: факти з CFB (вбудованого oleObject*.bin або цілого старого файлу Office):
// вміст OLE Package, об'єкти Equation Editor, елементи ActiveX, аркуші макросів XLM
// у книзі BIFF8. source — звідки дані (ім'я частини або "ole"): іде в packages[].source
// і в імена частин для другого сканування ("source!stream").
void docscan_scan_ole_objects(
    const uint8_t* data,
    size_t size,
    const char* source,
    docscan_result_t* r);

// Копіює шматок документа в r->parts (з урахуванням меж; порожні дані ігноруються).
void docscan_add_part(docscan_result_t* r, const char* name, const uint8_t* d, size_t n);

// Додає інструкцію поля DDE в r->dde[] (обрізана, без повторів; перша також стає r->dde_command).
void docscan_add_dde(docscan_result_t* r, const char* s);

// Інструкція поля старого документа: DDEAUTO / "DDE " -> dde[], dde_auto / dde_link (inspect_ooxml.c).
void docscan_dde_instruction(docscan_result_t* r, const char* raw);

// Записує ідентифікатор елемента ActiveX (CLSID "{...}" або "ocx"), без повторів.
void docscan_add_activex(docscan_result_t* r, const char* id);

// Розбирає нативний потік OLE Package (розмітка Ole10Native:
// [size u32] flags u16, label\0, path\0, ...) і записує ім'я файлу.
// has_size_prefix — 1, якщо потік починається з u32-розміру; source — як у docscan_scan_ole_objects.
void docscan_record_package(
    const uint8_t* d,
    size_t n,
    int has_size_prefix,
    const char* source,
    docscan_result_t* r);

#endif
