//go:build !windows && !darwin

package main

// Linux (for now): polling twice a second instead of change notifications - for developing and testing the
// pipeline; a real backend (fanotify / inotify) comes with the Linux agent.

import (
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

func watchTree(root string, out chan<- fsEvent, overflow *atomic.Bool, log *Logger) error {
	if _, err := os.Stat(root); err != nil {
		return err
	}
	type st struct {
		size int64
		mod  time.Time
	}
	seen := map[string]st{}
	walk := func(emit bool) {
		now := time.Now()
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			inf, err := d.Info()
			if err != nil {
				return nil
			}
			cur := st{inf.Size(), inf.ModTime()}
			old, ok := seen[p]
			seen[p] = cur
			if !emit || (ok && old == cur) {
				return nil
			}
			evt := "Changed"
			if !ok {
				evt = "Created"
			}
			select {
			case out <- fsEvent{path: p, evt: evt, t: now}:
			default:
				overflow.Store(true)
			}
			return nil
		})
	}
	walk(false)
	go func() {
		for {
			time.Sleep(500 * time.Millisecond)
			walk(true)
		}
	}()
	return nil
}
