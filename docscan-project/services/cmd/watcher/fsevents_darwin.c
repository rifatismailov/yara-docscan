// DocScan watcher, macOS: one FSEvents stream on a folder tree (the counterpart of ReadDirectoryChangesW on
// Windows). Per-file events (kFSEventStreamCreateFlagFileEvents), delivered on a private dispatch queue to
// goFSEvent (fs_darwin.go); the kernel keeps the queue, nothing walks the folders.

#include <CoreServices/CoreServices.h>
#include <stdint.h>

#include "_cgo_export.h"

static void ds_fsevents_cb(ConstFSEventStreamRef stream, void* info, size_t n, void* paths,
                           const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[])
{
  (void) stream;
  (void) ids;
  char** p = (char**) paths;
  for (size_t i = 0; i < n; i++)
    goFSEvent((uintptr_t) info, p[i], (uint32_t) flags[i]);
}

// the stream (an opaque pointer) or NULL; latency: seconds the kernel may gather events before a delivery
void* ds_fsevents_start(uintptr_t handle, const char* root, double latency)
{
  CFStringRef r = CFStringCreateWithCString(NULL, root, kCFStringEncodingUTF8);
  if (r == NULL)
    return NULL;
  CFArrayRef roots = CFArrayCreate(NULL, (const void**) &r, 1, &kCFTypeArrayCallBacks);
  FSEventStreamContext ctx = {0, (void*) handle, NULL, NULL, NULL};
  FSEventStreamRef s = FSEventStreamCreate(
      NULL, ds_fsevents_cb, &ctx, roots, kFSEventStreamEventIdSinceNow, latency,
      kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer | kFSEventStreamCreateFlagWatchRoot);
  CFRelease(roots);
  CFRelease(r);
  if (s == NULL)
    return NULL;
  FSEventStreamSetDispatchQueue(s, dispatch_queue_create("docscan.fsevents", DISPATCH_QUEUE_SERIAL));
  if (!FSEventStreamStart(s))
  {
    FSEventStreamInvalidate(s);
    FSEventStreamRelease(s);
    return NULL;
  }
  return (void*) s;
}
