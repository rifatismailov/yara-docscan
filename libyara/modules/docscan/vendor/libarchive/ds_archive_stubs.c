/* DocScan: the vendored libarchive is read-only from memory. archive_util.c still has the temp-file helper
   (__archive_mktemp) that wants random names; nothing here ever calls it. This stub replaces
   archive_random.c, which would pull /dev/urandom or BCrypt (bcrypt.lib) into the build for nothing. */

#include "archive_platform.h"
#include "archive.h"
#include "archive_random_private.h"

int archive_random(void* buf, size_t nbytes)
{
  (void) buf;
  (void) nbytes;
  return ARCHIVE_FATAL;
}
