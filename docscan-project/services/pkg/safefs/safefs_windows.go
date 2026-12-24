//go:build windows

package safefs

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const fileAttributeTagInfo = 9 // FILE_INFO_BY_HANDLE_CLASS FileAttributeTagInfo

// Open — path for reading and deleting (write: also for Replace), checked (package comment).
func Open(path string, write bool) (*File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_READ | windows.DELETE | windows.FILE_READ_ATTRIBUTES)
	if write {
		access |= windows.GENERIC_WRITE
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, fmt.Errorf("%s: %w", path, ErrBusy)
		}
		return nil, err
	}
	if err := check(h, path); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &File{f: os.NewFile(uintptr(h), path), path: path}, nil
}

// CreateNew — a new file path (an existing file or link with this name is not opened), checked; created
// somewhere else (a junction on the way) — deleted at once, ErrUnsafe.
func CreateNew(path string) (*File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE|windows.GENERIC_READ|windows.DELETE|windows.FILE_READ_ATTRIBUTES,
		0, nil, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	if err := check(h, path); err != nil {
		deleteHandle(h)
		windows.CloseHandle(h)
		return nil, err
	}
	return &File{f: os.NewFile(uintptr(h), path), path: path}, nil
}

// Delete — the file is deleted when it is closed (by the handle: the same file that was checked).
func (f *File) Delete() error { return deleteHandle(windows.Handle(f.f.Fd())) }

func deleteHandle(h windows.Handle) error {
	d := byte(1) // FILE_DISPOSITION_INFO.DeleteFile
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &d, 1)
}

func check(h windows.Handle, path string) error {
	var tag struct{ FileAttributes, ReparseTag uint32 }
	if err := windows.GetFileInformationByHandleEx(h, fileAttributeTagInfo, (*byte)(unsafe.Pointer(&tag)), uint32(unsafe.Sizeof(tag))); err != nil {
		return err
	}
	if tag.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return fmt.Errorf("%s: %w", path, ErrUnsafe)
	}
	var bi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &bi); err != nil {
		return err
	}
	if bi.NumberOfLinks != 1 {
		return fmt.Errorf("%s: %w", path, ErrUnsafe)
	}
	final, err := finalPath(h)
	if err != nil {
		return err
	}
	named, err := namedPath(path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(final, named) {
		return fmt.Errorf("%s (is %s): %w", path, final, ErrUnsafe)
	}
	return nil
}

func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 4096)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0) // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return stripPrefix(windows.UTF16ToString(buf[:n])), nil
		}
		buf = make([]uint16, n+1)
	}
}

// namedPath — the full long path made of the names only (a junction on the way is not resolved).
func namedPath(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	full := make([]uint16, 32768)
	n, err := windows.GetFullPathName(p, uint32(len(full)), &full[0], nil)
	if err != nil || int(n) >= len(full) {
		return "", fmt.Errorf("%s: full path: %v", path, err)
	}
	long := make([]uint16, 32768)
	if m, err := windows.GetLongPathName(&full[0], &long[0], uint32(len(long))); err == nil && int(m) < len(long) {
		return stripPrefix(windows.UTF16ToString(long[:m])), nil
	}
	return stripPrefix(windows.UTF16ToString(full[:n])), nil
}

// \\?\C:\x -> C:\x, \\?\UNC\srv\x -> \\srv\x
func stripPrefix(s string) string {
	if strings.HasPrefix(s, `\\?\UNC\`) {
		return `\\` + s[8:]
	}
	return strings.TrimPrefix(s, `\\?\`)
}
