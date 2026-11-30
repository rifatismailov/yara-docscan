//go:build darwin

package main

// macOS: change notifications from FSEvents (fsevents_darwin.c) - one stream per watched folder, recursive, the
// counterpart of ReadDirectoryChangesW on Windows. Only names come here; scanning happens elsewhere, so the
// callback never blocks the kernel's queue. Events the kernel or this process dropped set *overflow: the
// coordinator then rescans the folders, exactly as after a buffer overflow on Windows.

/*
#cgo LDFLAGS: -framework CoreServices
#include <stdint.h>
#include <stdlib.h>
void* ds_fsevents_start(uintptr_t handle, const char* root, double latency);
*/
import "C"

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/cgo"
	"sync/atomic"
	"time"
	"unsafe"
)

// FSEventStreamEventFlags (CoreServices/FSEvents.h)
const (
	fseMustScanSubDirs = 0x00000001
	fseUserDropped     = 0x00000002
	fseKernelDropped   = 0x00000004
	fseRootChanged     = 0x00000020
	fseItemCreated     = 0x00000100
	fseItemRemoved     = 0x00000200
	fseItemRenamed     = 0x00000800
	fseItemModified    = 0x00001000
	fseItemIsFile      = 0x00010000
	fseLatency         = 0.3 // s: the kernel gathers this long, the coordinator debounces anyway
)

type fsWatch struct {
	root     string
	out      chan<- fsEvent
	overflow *atomic.Bool
	log      *Logger
}

//export goFSEvent
func goFSEvent(h C.uintptr_t, p *C.char, flags C.uint32_t) {
	w := cgo.Handle(h).Value().(*fsWatch)
	f := uint32(flags)
	if f&(fseMustScanSubDirs|fseUserDropped|fseKernelDropped) != 0 {
		w.overflow.Store(true) // events were coalesced or lost: rescan
		return
	}
	if f&fseRootChanged != 0 {
		w.log.Log("WARN", "the watched folder %s was moved or deleted - rescanning", w.root)
		w.overflow.Store(true)
		return
	}
	if f&fseItemIsFile == 0 {
		return
	}
	path := C.GoString(p)
	// several changes of one file can come as one event: created wins, then renamed, then changed; a file that
	// is gone (removed, or the old name of a rename) is not reported
	evt := ""
	switch {
	case f&fseItemCreated != 0:
		evt = "Created"
	case f&fseItemRenamed != 0:
		evt = "Renamed"
	case f&fseItemModified != 0:
		evt = "Changed"
	}
	if evt == "" {
		return
	}
	if _, err := os.Lstat(path); err != nil {
		return
	}
	select {
	case w.out <- fsEvent{path: filepath.Clean(path), evt: evt, t: time.Now()}:
	default:
		w.overflow.Store(true)
	}
}

// watchTree: an FSEvents stream on root (recursive) for the life of the process.
func watchTree(root string, out chan<- fsEvent, overflow *atomic.Bool, log *Logger) error {
	if _, err := os.Stat(root); err != nil {
		return err
	}
	// FSEvents reports real paths (/private/var/... for /var/...): watch the resolved one so the paths match
	if r, err := filepath.EvalSymlinks(root); err == nil {
		root = r
	}
	h := cgo.NewHandle(&fsWatch{root: root, out: out, overflow: overflow, log: log})
	cr := C.CString(root)
	defer C.free(unsafe.Pointer(cr))
	if C.ds_fsevents_start(C.uintptr_t(h), cr, C.double(fseLatency)) == nil {
		h.Delete()
		return fmt.Errorf("FSEvents: cannot watch %s", root)
	}
	return nil
}
