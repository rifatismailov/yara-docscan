/* DocScan: легкий розбір OOXML-файлів зв'язків (*.rels) у пошуках шкідливих зовнішніх
   зв'язків (без повноцінного XML-парсера; повторює перевірки з Inspect-Ooxml).

   Що шукаємо: віддалений шаблон (attachedTemplate з http/UNC — template injection),
   обробники протоколів (ms-msdt: тощо — Follina), зовнішні OLE-об'єкти та фрейми.
   Хто викликає: docscan_inspect_ooxml (inspect_ooxml.c) для кожної частини *.rels пакета. */

#ifndef DOCSCAN_RELS_H
#define DOCSCAN_RELS_H

#include <stddef.h>
#include <stdint.h>

#include "inspect.h"

// Розбирає розпакований документ *.rels (xml, size байтів, без NUL у кінці) і оновлює *r:
//   remote_template / protocol_handler / external_ole / external_frame,
// а перший підозрілий target записує в r->template_url. Кожен зовнішній зв'язок також
// потрапляє в r->external_rels (сирий факт для правил; понад DOCSCAN_MAX_RELS —
// external_rels_truncated).
// part: ім'я файлу .rels усередині пакета (записується з кожним зв'язком; NULL -> "").
void docscan_scan_rels(
    const uint8_t* xml,
    size_t size,
    const char* part,
    docscan_result_t* r);

#endif
