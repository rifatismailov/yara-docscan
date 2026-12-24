/* Лікування DocScan ("cure"): знешкодити вектор атаки в документі на місці,
   зберігши сам документ. Живе на шляху CLI (НЕ в модулі сканування, який лише
   читає). Перед будь-якою зміною робить резервну копію оригіналу.

   Хто викликає: cli/yara.c (--docscan-disarm) і пісочниця Windows (cli/docscan_sandbox.c).
   Реалізація: libyara/modules/docscan/disarm.c. */

#ifndef YR_DOCSCAN_DISARM_H
#define YR_DOCSCAN_DISARM_H

#include <stddef.h>

// Що знайшло сканування — зібране, щоб disarm знав, що прибирати. Значення int — 0 / 1,
// якщо не сказано інше.
typedef struct
{
  int present;           // модуль docscan відпрацював на цьому файлі
  int type;              // 1=ooxml 2=ole 3=rtf 4=pdf 5=lnk 6=zip-архів 7=onenote (6, 7: лише карантин)
  int high;              // є хоч одна знахідка HIGH -> варто лікувати

  // Вектори OOXML / OLE
  int macro;             // видалити vbaProject.bin (+ зв'язки й content-type макросів)
  int remote_template;   // прибрати зовнішній зв'язок attachedTemplate
  int protocol_handler;  // прибрати зовнішній зв'язок на обробник протоколу
  int dde_auto;          // зламати DDEAUTO у xml документа
  int embedded;          // видалити embeddings/oleObject*.bin

  // RTF
  int rtf_objupdate;     // знешкодити \objupdate (автооновлення OLE-об'єкта)

  // LNK (вектор — сам файл)
  int lnk_bad;           // шкідливий ярлик: резервна копія і видалення

  // Будь-який тип: зробити резервну копію файлу й видалити його (коли тип не
  // вилікувати на місці, напр. макроси старого OLE чи небезпечний PDF).
  int quarantine;

  // Куди йдуть резервні копії / файли з карантину (UTF-8). NULL = "<file>.docscan-bak"
  // поруч з оригіналом.
  const char* backup_dir;
} docscan_disarm_info;

// Лікує `path` (UTF-8) на місці. Спершу робить резервну копію оригіналу (backup_dir або
// "<path>.docscan-bak"); якщо копія не вдалася, нічого не змінюється.
// Пише короткий підсумок дій в out_action. Повертає 0 при успіху / коли робити нічого.
// = docscan_disarm_plan() над байтами файлу + docscan_disarm_apply().
int docscan_disarm(
    const char* path,
    const docscan_disarm_info* info,
    char* out_action,
    size_t out_action_sz);

// Дві половини docscan_disarm, для пісочниці Windows: PLAN розбирає (ворожий) документ і
// лікує його в пам'яті — працює в обмеженому процесі-виконавці (worker) і не торкається файлів; APPLY
// лише виконує файлові операції (резервна копія, видалення, заміна вилікуваними байтами) — працює в
// брокері й нічого не розбирає. Так розбір ворожого вмісту ніколи не має прав на запис файлів.
#define DOCSCAN_DISARM_NONE    0  // робити нічого (лише виявлення, нічого не змінено); action пояснює чому
#define DOCSCAN_DISARM_DELETE  1  // резервна копія, потім видалити файл (карантин, шкідливий LNK)
#define DOCSCAN_DISARM_REPLACE 2  // резервна копія, потім замінити файл на *cured
#define DOCSCAN_DISARM_FAILED  3  // документ не вдалося вилікувати; action пояснює чому (може бути порожнім)

// Вирішує і лікує в пам'яті; повертає DOCSCAN_DISARM_*. При DOCSCAN_DISARM_REPLACE *cured / *cured_len —
// новий файл (звільнити docscan_disarm_free). action: що зроблено / буде зроблено ("removed:vbaProject.bin", ...).
int docscan_disarm_plan(
    const unsigned char* data,
    size_t len,
    const docscan_disarm_info* info,
    unsigned char** cured,
    size_t* cured_len,
    char* action,
    size_t action_sz);

// Виконує план над `path` (UTF-8): резервна копія (backup_dir або "<path>.docscan-bak"), потім видалення
// або заміна. kind — те, що повернув docscan_disarm_plan; plan_action — action плану; out_action отримує
// остаточний результат (action плану або "failed:backup" / "failed:delete" / "failed:write" /
// "failed:replace"). Повертає 0 при успіху.
int docscan_disarm_apply(
    const char* path,
    const char* backup_dir,
    int kind,
    const unsigned char* cured,
    size_t cured_len,
    const char* plan_action,
    char* out_action,
    size_t out_action_sz);

// Який саме файл бачив брокер перед розбором (Windows): том, номер файлу (file index), розмір, час зміни.
// docscan_disarm_apply_ex змінює файл, лише якщо його дескриптор показує той самий файл у тому самому стані,
// інакше "failed:changed". valid: 1 -- заповнено; 0 -- не перевіряти; -1 -- файл уже на старті небезпечний
// (reparse point, кілька жорстких посилань, шлях веде деінде) -> "failed:path".
typedef struct
{
  int valid;
  unsigned long volume;
  unsigned long long index;
  unsigned long long size;
  unsigned long long mtime;
} docscan_file_id;

// Windows: заповнює *id для path (UTF-8), відкривши файл без переходу за reparse point. 0 -- успіх (id->valid
// = 1 або -1); -1 -- файл не відкрився (id->valid = 0). Поза Windows -- id->valid = 0.
int docscan_file_identity(const char* path, docscan_file_id* id);

// docscan_disarm_apply із перевіркою, що це той самий файл (expect, може бути NULL). На Windows усе робиться
// через один дескриптор файлу, відкритий без переходу за reparse point (junction / symlink посередині шляху чи в
// самому файлі -> "failed:path"): резервна копія читається з нього, видалення й заміна -- через нього ж, тож
// служба SYSTEM не змінить файл поза текою, яку бачила.
int docscan_disarm_apply_ex(
    const char* path,
    const char* backup_dir,
    int kind,
    const unsigned char* cured,
    size_t cured_len,
    const char* plan_action,
    const docscan_file_id* expect,
    char* out_action,
    size_t out_action_sz);

// Звільняє *cured, виданий docscan_disarm_plan.
void docscan_disarm_free(unsigned char* p);

#endif  // YR_DOCSCAN_DISARM_H
