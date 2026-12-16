/* DocScan: крихітний байтовий буфер, що росте (лише заголовок; використовують cfb.c, msovba.c,
   inspect_pdf.c, text.c, critical.c).

   Використання: docscan_buf b = {0}; docscan_buf_push(&b, ...); ... docscan_buf_free(&b);
   Ємність починається з 4 КБ і подвоюється. Обмеження загального розміру — справа викликача
   (буфер сам не знає меж). */

#ifndef DOCSCAN_DYNBUF_H
#define DOCSCAN_DYNBUF_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct
{
  uint8_t* p;   // дані (malloc/realloc; NULL, поки нічого не додано)
  size_t len;   // скільки байтів записано
  size_t cap;   // скільки байтів виділено
} docscan_buf;

// Дописує n байтів із src у кінець. Повертає 0 при успіху, -1, якщо не вдалося виділити пам'ять
// (тоді буфер лишається як був, нічого не втрачено).
static inline int docscan_buf_push(docscan_buf* b, const uint8_t* src, size_t n)
{
  if (n == 0)
    return 0;

  if (b->len + n > b->cap)
  {
    // нова ємність: 4 КБ для першого запису, далі подвоєння, доки не вміститься
    size_t nc = b->cap ? b->cap : 4096;
    while (nc < b->len + n)
      nc *= 2;
    uint8_t* np = (uint8_t*) realloc(b->p, nc);
    if (np == NULL)
      return -1;
    b->p = np;
    b->cap = nc;
  }

  memcpy(b->p + b->len, src, n);
  b->len += n;
  return 0;
}

// Звільняє пам'ять і скидає буфер у порожній стан (його можна використовувати знову).
static inline void docscan_buf_free(docscan_buf* b)
{
  free(b->p);
  b->p = NULL;
  b->len = 0;
  b->cap = 0;
}

#endif
