/* Режим критичної інформації DocScan (--critical-rules): допоміжні функції на боці CLI.

   YARA тут — лише швидкий попередній фільтр. Коли фразу з критичних правил знайдено
   в ТЕКСТІ документа, увесь текст ділиться на фрагменти, і один об'єкт JSON
   (schema 2.0 специфікації відправника E5Search) дописується одним рядком у файл
   черги; інша програма відправляє його в E5Search. Вердикту тут немає.

   Хто викликає: cli/yara.c. Реалізація: text.c (видобування тексту) і critical.c
   (нормалізація, SHA-256, фрагменти, JSON).

   Чистий C, без об'єктів YARA: видобування тексту використовує парсери docscan
   (zip/OOXML, ODF, CFB/OLE, RTF). Вхідний документ — ворожий; текст на виході завжди
   валідний UTF-8 і не довший за DOCSCAN_TEXT_MAX. */

#ifndef YR_DOCSCAN_CRITICAL_H
#define YR_DOCSCAN_CRITICAL_H

#include <stddef.h>
#include <stdint.h>

// Коди результату docscan_text_extract.
#define DOCSCAN_TEXT_OK          0  // текст видобуто
#define DOCSCAN_TEXT_UNSUPPORTED 1  // формат без підтримки тексту (pdf, зображення, exe, ...)
#define DOCSCAN_TEXT_EMPTY       2  // формат підтримується, але тексту в ньому немає
#define DOCSCAN_TEXT_ENCRYPTED   3  // документ захищений паролем
#define DOCSCAN_TEXT_BROKEN      4  // формат підтримується, але файл пошкоджений
#define DOCSCAN_TEXT_NOMEM       5  // брак пам'яті

// Найбільший текст, який зберігаємо (байти UTF-8); решта величезного документа відрізається.
#define DOCSCAN_TEXT_MAX (16u * 1024 * 1024)

// Видобутий текст документа та його властивості.
typedef struct
{
  char* text;      // UTF-8, валідний, без символів NUL, \r\n -> \n, обрізані крайні пробіли; malloc
  size_t len;      // довжина text у байтах
  char kind[8];    // що це за вміст: docx xlsx pptx odt ods odp doc xls ppt rtf txt
  // З властивостей документа, якщо формат їх має ("" = невідомо).
  char author[256];            // автор
  char last_modified_by[256];  // хто змінив останнім
  char title[512];             // назва
  char created_at[32];   // ISO-8601 UTC, напр. 2026-10-12T08:30:00Z
  char modified_at[32];  // час останньої зміни, той самий формат
} docscan_text_t;

// Видобуває весь текст документа, що лежить у пам'яті (data, size). `ext` — розширення
// файлу, малими літерами, без крапки ("" якщо немає): формат визначається за вмістом;
// розширення важить лише для простого тексту (txt, csv).
// Повертає DOCSCAN_TEXT_*; при DOCSCAN_TEXT_OK звільнити результат через
// docscan_text_free().
int docscan_text_extract(
    const uint8_t* data,
    size_t size,
    const char* ext,
    docscan_text_t* out);

// Звільняє t->text (сама структура не звільняється).
void docscan_text_free(docscan_text_t* t);

// Коротка причина англійською для коду DOCSCAN_TEXT_* (рядок статичний, не звільняти).
const char* docscan_text_strerror(int code);

// Копія, яку сканують критичні правила: мала літера Unicode (латиниця, кирилиця),
// кожна серія пробільних символів -> один пробіл, м'які переноси викинуті, варіанти
// апострофа -> '. Повертає malloc-буфер UTF-8 з NUL у кінці (NULL — брак пам'яті);
// *out_len (якщо не NULL) — довжина без NUL. Результат ніколи не довший за вхід.
char* docscan_text_normalize(const char* text, size_t len, size_t* out_len);

// SHA-256 буфера як 64 малі шістнадцяткові символи + NUL.
void docscan_sha256_hex(const uint8_t* data, size_t size, char hex[65]);

// Усе, що потрібно для JSON, крім тексту. Поля NULL / "" не виводяться (крім size_bytes —
// він є завжди). Рядки не копіюються: мають жити до кінця виклику docscan_critical_json.
typedef struct
{
  const char* name;               // ім'я файлу (UTF-8)
  const char* path;               // повний шлях (UTF-8)
  const char* format;             // розширення без крапки, малими літерами
  uint64_t size_bytes;            // розмір файлу в байтах
  const char* sha256;             // 64 hex-символи
  const char* author;             // властивості документа (див. docscan_text_t)
  const char* last_modified_by;
  const char* title;
  const char* created_at;
  const char* modified_at;
  const char* received_at;        // коли почалося сканування цього файлу (UTC)
  const char* const* matches;     // імена критичних правил, що спрацювали
  int n_matches;                  // кількість елементів matches
  int chunk_size;                 // 200..1500 (кодових точок у фрагменті)
  int chunk_overlap;              // 0..chunk_size/2 (перекриття сусідніх фрагментів)
} docscan_critical_doc;

// Ділить `text` (точний алгоритм yara_sender_ref.py, у кодових точках) і будує
// ОДИН рядок JSON (schema 2.0), що закінчується на '\n'. Повертає malloc-буфер
// (*out_len — довжина, *out_fragments — кількість фрагментів; обидва можуть бути NULL)
// або NULL: брак пам'яті / погані параметри поділу / жодного фрагмента.
char* docscan_critical_json(
    const char* text,
    size_t len,
    const docscan_critical_doc* doc,
    size_t* out_len,
    int* out_fragments);

// Лише фрагменти (для тестів): початок / кінець кожного фрагмента в кодових точках.
typedef struct
{
  size_t start;  // індекс першої кодової точки
  size_t end;    // індекс після останньої (не включно)
} docscan_fragment;

// Повертає кількість фрагментів (масив у *out, звільнити free()) або -1
// (size < 1, overlap < 0, текст понад 0xFFFFFFF0 байтів, брак пам'яті).
// Фрагменти лише з пробільних символів пропускаються.
long docscan_text_split(
    const char* text,
    size_t len,
    int size,
    int overlap,
    docscan_fragment** out);

#endif  // YR_DOCSCAN_CRITICAL_H
