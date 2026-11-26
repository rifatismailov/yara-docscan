/* DocScan: settings of the vendored liblzma (xz 5.8.4) - raw decoders only, as libarchive's 7z reader needs
   them: LZMA, LZMA2, delta and the branch (BCJ) filters. No encoders, no .xz container, no integrity checks,
   no threads. Replaces config.h of the xz build (the one line changed in sysdefs.h). */

#ifndef DS_XZ_CONFIG_H
#define DS_XZ_CONFIG_H

#define LZMA_API_STATIC 1  // static, not a DLL (MSVC: no dllimport)

#define HAVE_DECODER_LZMA1    1
#define HAVE_DECODER_LZMA2    1
#define HAVE_DECODER_DELTA    1
#define HAVE_DECODER_X86      1
#define HAVE_DECODER_POWERPC  1
#define HAVE_DECODER_IA64     1
#define HAVE_DECODER_ARM      1
#define HAVE_DECODER_ARMTHUMB 1
#define HAVE_DECODER_ARM64    1
#define HAVE_DECODER_SPARC    1
#define HAVE_DECODER_RISCV    1

#define HAVE_STDBOOL_H 1
#define HAVE_INTTYPES_H 1
#define HAVE_STDINT_H 1

#endif
