/* DocScan: мінімальний читач OLE Compound File (CFB) — "файлова система у файлі".
   Відтворює Read-CfbStreams зі старої реалізації на PowerShell (doc-scan.ps1). Чистий C, без залежності від YARA.

   Формат: [MS-CFB]. Контейнер складається із секторів однакового розміру (512 байт у v3, 4096 у v4); їхні
   ланцюжки описує FAT, дрібні потоки (менші за mini stream cutoff, зазвичай 4096 байт) лежать у mini stream
   і адресуються через miniFAT. Каталог (directory) — масив записів по 128 байт з іменем, типом, першим
   сектором і розміром кожного потоку.

   Хто викликає: inspect_ole.c (.doc/.xls/.ppt і зашифровані OOXML), vba.c (vbaProject.bin), oleobj.c
   (вбудовані OLE-об'єкти), text.c (текст документів для другого проходу).

   Безпека: вхідні дані недовірені — кожне читання перевіряє межі, довжина кожного ланцюжка обмежена кількістю
   секторів у файлі (зациклений FAT не зависне), а сумарний обсяг виданих потоків обмежено (див. cfb.c). */

#ifndef DOCSCAN_CFB_H
#define DOCSCAN_CFB_H

#include <stddef.h>
#include <stdint.h>

// Викликається для кожного потоку. data/size дійсні лише під час виклику (вказівник
// не зберігати). Ненульове значення повернення зупиняє обхід достроково.
typedef int (*docscan_cfb_stream_cb)(const uint8_t* data, size_t size, void* ud);

// Розібрати CFB з пам'яті й викликати cb для кожного потоку (порожні та більші за 4 MB пропускаються).
// Повертає 0 у разі успіху (навіть якщо потоків немає), -1, якщо це не коректний CFB
// (немає сигнатури D0 CF 11 E0 або неприпустимі показники розміру сектора).
int docscan_cfb_foreach_stream(
    const uint8_t* data,
    size_t size,
    docscan_cfb_stream_cb cb,
    void* ud);

// Те саме, але callback отримує ще й ім'я потоку з каталогу (ім'я UTF-16, зведене
// до ASCII: не-ASCII символи стають '?', керуючі символи зберігаються, напр. "\x01Ole10Native").
typedef int (*docscan_cfb_named_cb)(
    const char* name,
    const uint8_t* data,
    size_t size,
    void* ud);

// Обхід потоків з іменами (див. docscan_cfb_named_cb); повернення — як у docscan_cfb_foreach_stream.
int docscan_cfb_foreach_named_stream(
    const uint8_t* data,
    size_t size,
    docscan_cfb_named_cb cb,
    void* ud);

// 1, якщо в CFB є потік з таким (зведеним) іменем; вміст не читається. 0 — немає або CFB некоректний.
int docscan_cfb_has_stream(const uint8_t* data, size_t size, const char* name);

// Копія першого потоку з ім'ям `name` (зведене ім'я, як вище) розміром до
// max_size байт (не більше 64 MB; більші потоки не читаються взагалі). Звільняє
// викликач через free(). NULL, якщо такого потоку немає або CFB некоректний.
// *out_size (якщо не NULL) отримує розмір копії.
uint8_t* docscan_cfb_get_stream(
    const uint8_t* data,
    size_t size,
    const char* name,
    size_t max_size,
    size_t* out_size);

#endif
