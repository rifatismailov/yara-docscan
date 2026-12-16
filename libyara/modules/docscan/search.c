/* DocScan: переносний пошук байтів. Див. search.h.

   Звичайний memmem() є не скрізь (немає в MSVC), тому тут власні функції пошуку в буфері
   (вказівник + довжина; дані можуть містити NUL). Регістр ігнорується лише для ASCII A-Z —
   без tolower(), бо та залежить від локалі. Хто викликає: інспектори модуля docscan. */

#include "search.h"

#include <string.h>

// Перше входження needle (needle_len байтів) у hay (hay_len байтів) з урахуванням регістру або NULL.
const uint8_t* docscan_memmem(
    const uint8_t* hay,
    size_t hay_len,
    const void* needle_,
    size_t needle_len)
{
  const uint8_t* needle = (const uint8_t*) needle_;

  if (needle_len == 0)
    return hay;
  if (
    hay == NULL
    || needle == NULL
    || hay_len < needle_len
  )
    return NULL;

  // кандидатів шукаємо за першим байтом через memchr (вона векторизована в кожній бібліотеці C):
  // модуль виконує десятки таких пошуків по кожному файлу цілком.
  // last — остання позиція, з якої needle ще вміщається в hay.
  const uint8_t* p = hay;
  const uint8_t* last = hay + (hay_len - needle_len);
  while (p <= last)
  {
    p = (const uint8_t*) memchr(p, needle[0], (size_t) (last - p) + 1);
    if (p == NULL)
      return NULL;
    if (memcmp(p, needle, needle_len) == 0)
      return p;
    p++;
  }
  return NULL;
}

// 1, якщо token трапляється в hay (з урахуванням регістру).
int docscan_contains(const uint8_t* hay, size_t hay_len, const char* token)
{
  return docscan_memmem(hay, hay_len, token, strlen(token)) != NULL;
}

// ASCII A-Z -> a-z, решта байтів без змін (не залежить від локалі, на відміну від tolower()).
static uint8_t to_lower(uint8_t c)
{
  return (c >= 'A' && c <= 'Z') ? (uint8_t) (c + 32) : c;
}

// 1, якщо token трапляється в hay без урахування регістру ASCII. Простий перебір усіх позицій
// (O(hay_len * strlen(token))): токени короткі.
int docscan_contains_ci(const uint8_t* hay, size_t hay_len, const char* token)
{
  size_t tlen = strlen(token);

  if (tlen == 0)
    return 1;
  if (
    hay == NULL
    || hay_len < tlen
  )
    return 0;

  size_t last = hay_len - tlen;  // остання позиція, з якої token ще вміщається

  for (size_t i = 0; i <= last; i++)
  {
    size_t j = 0;
    for (; j < tlen; j++)
    {
      if (to_lower(hay[i + j]) != to_lower((uint8_t) token[j]))
        break;
    }
    if (j == tlen)
      return 1;
  }

  return 0;
}

// Чи стоїть у позиції i справжнє керівне слово RTF \<word>. Див. search.h.
int docscan_rtf_control_word_at(const uint8_t* b, size_t n, size_t i, const char* word)
{
  size_t wl = strlen(word);

  // після '\' мають уміститися ще wl байтів слова (i < n гарантує, що n - i - 1 не від'ємне)
  if (
    b == NULL
    || i >= n
    || b[i] != '\\'
    || n - i - 1 < wl
  )
    return 0;

  for (size_t j = 0; j < wl; j++)
  {
    if (to_lower(b[i + 1 + j]) != to_lower((uint8_t) word[j]))
      return 0;
  }

  // \objupdatex — це інше керівне слово, а не \objupdate
  size_t end = i + 1 + wl;
  if (
    end < n
    && (
      (
        b[end] >= 'a'
        && b[end] <= 'z'
      )
      || (
        b[end] >= 'A'
        && b[end] <= 'Z'
      )
    )
  )
    return 0;

  // рахуємо зворотні риски безпосередньо перед позицією i: непарна кількість — ця риска
  // екранована ("\\word" — це текст)
  size_t k = i, slashes = 0;
  while (
    k > 0
    && b[k - 1] == '\\'
  )
  {
    slashes++;
    k--;
  }
  return slashes % 2 == 0;
}

// Чи є справжнє керівне слово \<word> будь-де в буфері (перевіряє кожну '\').
int docscan_rtf_has_control_word(const uint8_t* b, size_t n, const char* word)
{
  for (size_t i = 0; b != NULL && i < n; i++)
  {
    if (
      b[i] == '\\'
      && docscan_rtf_control_word_at(b, n, i, word)
    )
      return 1;
  }
  return 0;
}
