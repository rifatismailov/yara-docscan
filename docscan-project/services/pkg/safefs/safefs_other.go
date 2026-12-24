//go:build !windows

package safefs

import (
	"fmt"
	"os"
	"syscall"
)

// Not Windows: the DocScan agent is Windows only; here — the same checks as far as POSIX allows, for the tests.

// Open — path (not a symbolic link, one link) for reading and deleting (write: also for Replace).
func Open(path string, write bool) (*File, error) {
	flag := os.O_RDONLY
	if write {
		flag = os.O_RDWR
	}
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err := check(f, path); err != nil {
		f.Close()
		return nil, err
	}
	return &File{f: f, path: path}, nil
}

// CreateNew — a new file path (an existing file or link with this name is not opened).
func CreateNew(path string) (*File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return nil, err
	}
	return &File{f: f, path: path}, nil
}

// Delete — removes the file (POSIX: by its name, checked to be the same file).
func (f *File) Delete() error {
	st, err := f.f.Stat()
	if err != nil {
		return err
	}
	if lst, err := os.Lstat(f.path); err != nil || !os.SameFile(st, lst) {
		return fmt.Errorf("%s: %w", f.path, ErrUnsafe)
	}
	return os.Remove(f.path)
}

func check(f *os.File, path string) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("%s: %w", path, ErrUnsafe)
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok && s.Nlink != 1 {
		return fmt.Errorf("%s: %w", path, ErrUnsafe)
	}
	return nil
}
