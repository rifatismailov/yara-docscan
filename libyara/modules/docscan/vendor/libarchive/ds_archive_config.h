/* DocScan: build settings of the vendored libarchive 3.8.11 - READING ONLY, from memory, formats RAR (4),
   RAR5 and 7z; 7z LZMA / LZMA2 / BCJ through the vendored liblzma (../xz). No zlib, bzip2, zstd, iconv, no
   crypto, no disk access: libarchive never opens a file here, it gets the bytes the module already has.
   Replaces config.h of the libarchive build (archive_platform.h includes this file, the one changed line).
   One file for Windows (MSVC), macOS and Linux. */

#ifndef DS_ARCHIVE_CONFIG_H
#define DS_ARCHIVE_CONFIG_H

#define LIBARCHIVE_STATIC 1  // linked into libyara (Windows: no dllexport / dllimport)
#define LZMA_API_STATIC 1    // vendored static liblzma (MSVC: no dllimport)
#define HAVE_LZMA_H     1
#define HAVE_LIBLZMA    1

// C99 / C11: the same everywhere
#define HAVE_CTYPE_H     1
#define HAVE_ERRNO_H     1
#define HAVE_EILSEQ      1
#define HAVE_INTTYPES_H  1
#define HAVE_LIMITS_H    1
#define HAVE_LOCALE_H    1
#define HAVE_STDARG_H    1
#define HAVE_STDINT_H    1
#define HAVE_STDLIB_H    1
#define HAVE_STRING_H    1
#define HAVE_TIME_H      1
#define HAVE_WCHAR_H     1
#define HAVE_WCHAR_T     1
#define HAVE_SYS_TYPES_H 1
#define HAVE_SYS_STAT_H  1
#define HAVE_FCNTL_H     1
#define HAVE_INTMAX_T    1
#define HAVE_UINTMAX_T   1
#define HAVE_LONG_LONG_INT            1
#define HAVE_UNSIGNED_LONG_LONG       1
#define HAVE_UNSIGNED_LONG_LONG_INT   1
#define HAVE_DECL_SIZE_MAX    1
#define HAVE_DECL_INT32_MAX   1
#define HAVE_DECL_INT32_MIN   1
#define HAVE_DECL_INT64_MAX   1
#define HAVE_DECL_INT64_MIN   1
#define HAVE_DECL_UINT32_MAX  1
#define HAVE_DECL_UINT64_MAX  1
#define HAVE_DECL_INTMAX_MAX  1
#define HAVE_DECL_INTMAX_MIN  1
#define HAVE_DECL_UINTMAX_MAX 1
#define HAVE_MBRTOWC  1
#define HAVE_WCRTOMB  1
#define HAVE_WCTOMB   1
#define HAVE_WCSCMP   1
#define HAVE_WCSCPY   1
#define HAVE_WCSLEN   1
#define HAVE_WMEMCMP  1
#define HAVE_WMEMCPY  1
#define HAVE_WMEMMOVE 1
#define HAVE_MEMMOVE  1
#define HAVE_MEMSET   1
#define HAVE_STRCHR   1
#define HAVE_STRRCHR  1
#define HAVE_STRERROR 1
#define HAVE_STRFTIME 1
#define HAVE_VPRINTF  1
#define STDC_HEADERS  1

#include <limits.h>
#ifdef SSIZE_MAX
#define HAVE_DECL_SSIZE_MAX 1
#else
#define HAVE_DECL_SSIZE_MAX 0
#endif

#if defined(_WIN32) && !defined(__CYGWIN__)
// Windows (MSVC, the release build; MinGW for a quick check): archive_windows.h maps the rest. The POSIX
// types it lacks - as libarchive's CMake build defines them on Windows
#define uid_t short
#define gid_t short
#define id_t  short
#if defined(_MSC_VER)
#define pid_t  int
#define mode_t unsigned short
#if defined(_WIN64)
#define ssize_t __int64
#else
#define ssize_t long
#endif
#endif
#define HAVE_WINDOWS_H  1
#define HAVE_IO_H       1
#define HAVE_DIRECT_H   1
#define HAVE_SIGNAL_H   1
#define HAVE_WCTYPE_H   1
#define SIZEOF_WCHAR_T  2
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601  // Windows 7 API level (archive_windows.h needs at least this)
#endif
#ifndef NTDDI_VERSION
#define NTDDI_VERSION 0x06010000
#endif
#else
// macOS / Linux
#define HAVE_UNISTD_H    1
#define HAVE_STRINGS_H   1
#define HAVE_SYS_TIME_H  1
#define HAVE_SIGNAL_H    1
#define HAVE_WCTYPE_H    1
#define HAVE_LANGINFO_H  1
#define HAVE_NL_LANGINFO 1
#define HAVE_SETLOCALE   1
#define HAVE_GMTIME_R    1
#define HAVE_LOCALTIME_R 1
#define HAVE_TIMEGM      1
#define HAVE_STRDUP      1
#define HAVE_GETPID      1
#define HAVE_PTHREAD_H   1
#define HAVE_DECL_STRERROR_R 1
#define HAVE_STRERROR_R  1
#define SIZEOF_WCHAR_T   4
#endif

#endif
