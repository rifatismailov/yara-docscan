/* DocScan: легкий розбір файлів зв'язків OOXML (*.rels). Див. rels.h.

   Зв'язки OOXML виглядають так:
     <Relationship Id="rId1"
        Type=".../attachedTemplate"
        Target="http://host/t.dotx" TargetMode="External"/>

   Ми проходимо кожен тег <Relationship ...> і вручну читаємо його атрибути Type/Target/TargetMode
   (в OOXML атрибути беруться в подвійні лапки). Повноцінного XML-парсера немає: сутності (&amp;)
   не розкриваються, значення обрізаються до розміру буферів. Цікаві лише зовнішні зв'язки
   (TargetMode="External"):
     - Target з обробником протоколу (ms-msdt:, search-ms: ...) -> protocol_handler (Follina);
     - Type attachedTemplate з віддаленим Target (http/ftp/UNC/file://host) -> remote_template
       (template injection: Word сам завантажує шаблон з макросами);
     - Type oleObject -> external_ole, Type frame -> external_frame.
   Хто викликає: docscan_inspect_ooxml (inspect_ooxml.c). */

#include "rels.h"
#include "search.h"

#include <stdio.h>
#include <string.h>

// Скопіювати значення атрибута `attr` (напр. "Target=\"", разом з '=' і відкривною лапкою), знайденого в
// [tag, tag+len), в out (з NUL у кінці, обмежено out_sz). Значення — до закривної '"' або кінця тегу.
// Повертає довжину або -1, якщо атрибута немає (тоді out НЕ змінюється).
static int get_attr(
    const char* tag,
    size_t len,
    const char* attr,
    char* out,
    size_t out_sz)
{
  const uint8_t* pos =
      docscan_memmem((const uint8_t*) tag, len, attr, strlen(attr));

  if (pos == NULL)
    return -1;

  const char* v = (const char*) pos + strlen(attr);
  const char* tag_end = tag + len;
  size_t i = 0;

  while (
    v < tag_end
    && *v != '"'
    && i + 1 < out_sz
  )
    out[i++] = *v++;

  out[i] = '\0';
  return (int) i;
}

// Чи починається рядок s з prefix без урахування регістру (ASCII). Коротший за prefix s дає 0:
// його NUL не збігається з літерою префікса, тож за межі s не читаємо.
static int starts_with_ci(const char* s, const char* prefix)
{
  while (*prefix)
  {
    char a = *s++, b = *prefix++;
    if (
      a >= 'A'
      && a <= 'Z'
    )
      a += 32;
    if (
      b >= 'A'
      && b <= 'Z'
    )
      b += 32;
    if (a != b)
      return 0;
  }
  return 1;
}

// Віддалений (небезпечний) target шаблону: http(s)/ftp(s)/sftp, UNC, file://host.
static int is_remote_target(const char* t)
{
  if (
    starts_with_ci(t, "http://")
    || starts_with_ci(t, "https://")
    || starts_with_ci(t, "ftp://")
    || starts_with_ci(t, "ftps://")
    || starts_with_ci(t, "sftp://")
  )
    return 1;

  // UNC-шлях \\host\share
  if (
    t[0] == '\\'
    && t[1] == '\\'
  )
    return 1;

  // file://host/share — віддалений; file:///C:/... (порожній host) — локальний шлях.
  // t[7] — перший символ після "file://" (рядок щонайменше такої довжини, бо префікс збігся).
  if (
    starts_with_ci(t, "file://")
    && t[7] != '/'
    && !starts_with_ci(t, "file://localhost")
  )
    return 1;

  // file:////host/share — UNC, записаний як file URL
  if (starts_with_ci(t, "file:////"))
    return 1;

  return 0;
}

// Небезпечні префікси обробників протоколів (Follina та подібні): відкривають програму/пошук
// Windows за посиланням із документа.
static int is_protocol_handler(const char* t)
{
  static const char* prefixes[] = {
      "ms-msdt:", "search-ms:", "search:", "ms-officecmd:", "mhtml:",
      "ms-word:", "ms-excel:", "ms-powerpoint:", "!x-usc:", NULL};

  for (int i = 0; prefixes[i] != NULL; i++)
    if (starts_with_ci(t, prefixes[i]))
      return 1;

  return 0;
}

// Розбір одного файлу *.rels. Див. rels.h.
void docscan_scan_rels(
    const uint8_t* xml,
    size_t size,
    const char* part,
    docscan_result_t* r)
{
  const char* p = (const char*) xml;
  const char* end = p + size;

  for (;;)
  {
    // наступний тег "<Relationship" (також збігається з кореневим "<Relationships": у нього немає
    // TargetMode, тож він відсіюється нижче)
    const uint8_t* open = docscan_memmem(
        (const uint8_t*) p, (size_t) (end - p), "<Relationship", 13);

    if (open == NULL)
      break;

    const uint8_t* close = docscan_memmem(
        open, (size_t) (end - (const char*) open), ">", 1);

    if (close == NULL)
      break;

    const char* tag = (const char*) open;
    size_t taglen = (size_t) ((const char*) close - tag) + 1;  // разом із '>'
    p = (const char*) close + 1;  // наступний пошук — після цього тегу

    // Порожні за замовчуванням: get_attr не чіпає буфер, якщо атрибута немає
    // (неініціалізований `type` колись спричиняв вихід за межі в strrchr).
    char mode[32] = "";
    char type[256] = "";
    char target[512] = "";

    get_attr(tag, taglen, "TargetMode=\"", mode, sizeof(mode));

    // Цікаві лише зовнішні зв'язки з непорожнім Target.
    if (!starts_with_ci(mode, "External"))
      continue;
    if (get_attr(tag, taglen, "Target=\"", target, sizeof(target)) <= 0)
      continue;

    get_attr(tag, taglen, "Type=\"", type, sizeof(type));

    // Сирий факт для правил політики: кожен зовнішній зв'язок.
    if (r->n_external_rels < DOCSCAN_MAX_RELS)
    {
      docscan_rel_t* e = &r->external_rels[r->n_external_rels++];
      snprintf(e->part, sizeof(e->part), "%s", part ? part : "");
      snprintf(e->type, sizeof(e->type), "%s", type);
      snprintf(e->target, sizeof(e->target), "%s", target);
    }
    else
    {
      r->external_rels_truncated = 1;
    }

    if (is_protocol_handler(target))
    {
      r->protocol_handler = 1;
      if (r->template_url[0] == '\0')
        snprintf(r->template_url, sizeof(r->template_url), "%s", target);
    }
    else
    {
      // останній сегмент шляху в Type зв'язку (".../relationships/attachedTemplate" -> "attachedTemplate")
      const char* seg = strrchr(type, '/');
      seg = seg ? seg + 1 : type;

      if (strcmp(seg, "attachedTemplate") == 0)
      {
        if (is_remote_target(target))
        {
          r->remote_template = 1;
          if (r->template_url[0] == '\0')
            snprintf(
                r->template_url, sizeof(r->template_url), "%s", target);
        }
      }
      else if (strcmp(seg, "oleObject") == 0)
      {
        r->external_ole = 1;
      }
      else if (strcmp(seg, "frame") == 0)
      {
        r->external_frame = 1;
      }
    }
  }
}
