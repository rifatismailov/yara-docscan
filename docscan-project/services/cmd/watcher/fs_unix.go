//go:build !windows

package main

// macOS / Linux: the helpers that differ from Windows (no hidden windows, no mandatory file locks, no archive bit).
// Watching the folders: fs_darwin.go (FSEvents), fs_poll.go (Linux, until its own backend).

import (
	"os"
	"os/exec"
)

func hideWindow(cmd *exec.Cmd) {}
func fileLocked(p string) bool { return false }
func archiveBit(p string) bool { return false }

func ansiToUTF8(b []byte) string { // Latin-1
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func hostName() string { h, _ := os.Hostname(); return h }

type cpuMeter struct{}

func (m *cpuMeter) busy() float64 { return -1 } // unknown: the pool then scales on the queue only
