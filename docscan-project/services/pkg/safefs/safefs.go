// Package safefs — file operations of the DocScan services (they run as SYSTEM) on files in folders that users
// own: the quarantine of the watcher, the restore of the web interface. Опис: docscan-project/DOCSCAN.md#safefs.
//
// Why: a path is resolved again on every call. The user who owns the folder can replace a folder of the path
// with a junction between the check and the change (to \RPC Control plus an object manager symbolic link —
// no administrator rights needed), and SYSTEM would then delete, read or write a system file. So a file is
// opened ONCE without following a reparse point and checked on its handle:
//   - a regular file, not a reparse point (symbolic link, junction, mount point) and not a folder;
//   - one link only (a hard link to a system file is refused);
//   - the final path of the handle is the path it was opened by (no junction anywhere on the way);
//
// and everything after that goes through the same handle: read, delete, replace. While it is open nobody else
// can change, delete or rename the file (share: read only); a file open in another program for writing does
// not open (ErrBusy).
package safefs

import (
	"errors"
	"io"
	"os"
)

var (
	// ErrUnsafe — a reparse point or a hard link, or the file is not where its path says (a junction on the way).
	ErrUnsafe = errors.New("unsafe path: a junction, symbolic link or hard link, or the file is not where its path says")
	// ErrBusy — the file is open in another program.
	ErrBusy = errors.New("the file is open in another program")
)

// File — a checked file (Open / CreateNew).
type File struct {
	f    *os.File
	path string
}

// ReadAll — the whole content, from the start.
func (f *File) ReadAll() ([]byte, error) {
	if _, err := f.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return io.ReadAll(f.f)
}

// Write — appends b (a new file from CreateNew).
func (f *File) Write(b []byte) error {
	_, err := f.f.Write(b)
	return err
}

// Replace — the content becomes b, in place (the owner and the permissions of the file stay). Open(path, true).
func (f *File) Replace(b []byte) error {
	if _, err := f.f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := f.f.Write(b); err != nil {
		return err
	}
	if err := f.f.Truncate(int64(len(b))); err != nil {
		return err
	}
	return f.f.Sync()
}

// Close — closes the handle (after Delete: the file is gone now).
func (f *File) Close() error { return f.f.Close() }
