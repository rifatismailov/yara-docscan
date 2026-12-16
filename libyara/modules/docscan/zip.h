/* DocScan: тонка обгортка над miniz для читання ZIP (OOXML, звичайні ZIP-архіви) прямо з пам'яті.
   Тримає складність miniz осторонь від інспекторів: ті бачать лише непрозорий дескриптор
   docscan_zip і кілька функцій нижче.

   Хто викликає: inspect_ooxml.c (OOXML-пакети, звичайні ZIP, вкладені ZIP), інші інспектори,
   яким треба розкрити ZIP усередині документа.

   Безпека: розмір запису в заголовку ZIP — недовірене значення (його пише нападник), тому
   розпаковка обмежена DOCSCAN_ZIP_MAX_ENTRY; для ZIP, який miniz відкинув, є окремий читач
   центрального каталогу (лише імена, без вмісту). */

#ifndef DOCSCAN_ZIP_H
#define DOCSCAN_ZIP_H

#include <stddef.h>
#include <stdint.h>

typedef struct docscan_zip docscan_zip;  // непрозорий дескриптор (усередині — mz_zip_archive)

// Відкрити ZIP, що лежить у пам'яті. Повертає NULL, якщо буфер — не коректний ZIP (або не вистачило пам'яті).
// Буфер data не копіюється: він має жити, доки дескриптор відкритий.
docscan_zip* docscan_zip_open(const uint8_t* data, size_t size);
// Закрити дескриптор і звільнити його пам'ять. NULL допустимий (нічого не робить).
void docscan_zip_close(docscan_zip* z);

// Кількість записів (файлів і каталогів) в архіві.
int docscan_zip_count(docscan_zip* z);

// Скопіювати ім'я запису i в buf (завжди з NUL у кінці; задовге — обрізається). Повертає 0 при успіху,
// -1 якщо buf порожній або запису i немає.
int docscan_zip_entry_name(docscan_zip* z, int i, char* buf, size_t buf_size);

// Нестиснений розмір запису i, як його заявляє заголовок ZIP (недовірене значення; 0 при помилці).
uint64_t docscan_zip_entry_size(docscan_zip* z, int i);

// 1, якщо запис i зашифрований (ZIP-запис під паролем): його вміст прочитати неможливо; інакше 0
// (зокрема для z == NULL чи i < 0).
int docscan_zip_entry_encrypted(docscan_zip* z, int i);

// Для ZIP, який miniz відкидає (пошкоджений — інколи навмисно, щоб пройти повз сканери, хоча Windows
// його все одно показує): прочитати імена прямо з центрального каталогу (знайденого через запис
// end-of-central-directory). cb отримує кожне ім'я запису, його прапорець "зашифровано" та нестиснений
// розмір; ud передається в cb як є. Повертає кількість прочитаних записів (0 — EOCD не знайдено).
typedef void (*docscan_zip_name_cb)(const char* name, int encrypted, uint64_t size, void* ud);
int docscan_zip_central_names(const uint8_t* data, size_t size, docscan_zip_name_cb cb, void* ud);

// Найбільший запис, який ми розпаковуємо. Розмір береться з (недовіреного) заголовка ZIP:
// ZIP-бомба розміром 1 КБ може заявити гігабайти. Справжні частини OOXML значно менші.
#define DOCSCAN_ZIP_MAX_ENTRY (64u * 1024 * 1024)

// Розпакувати запис i в новий буфер у купі (записує його довжину в *out_size).
// Повертає NULL при помилці або якщо запис більший за DOCSCAN_ZIP_MAX_ENTRY.
// Викликач мусить звільнити буфер через docscan_zip_free().
uint8_t* docscan_zip_extract(docscan_zip* z, int i, size_t* out_size);
// Звільнити буфер, отриманий від docscan_zip_extract (алокатор miniz, тому не free()).
void docscan_zip_free(void* p);

#endif
