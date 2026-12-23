package protocol

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

var kernel32 = syscall.NewLazyDLL("kernel32.dll")

func openLockDirectory(path string) (*os.File, error) { return openLockHandle(path, true) }
func openLockFile(path string) (*os.File, error)      { return openLockHandle(path, false) }
func openLockHandle(path string, directory bool) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	access, disposition := uint32(syscall.GENERIC_READ|syscall.GENERIC_WRITE), uint32(syscall.OPEN_ALWAYS)
	flags := uint32(0x00200000) // FILE_FLAG_OPEN_REPARSE_POINT
	if directory {
		access = syscall.GENERIC_READ
		disposition = syscall.OPEN_EXISTING
		flags |= 0x02000000 /* FILE_FLAG_BACKUP_SEMANTICS */
	}
	// Omitting FILE_SHARE_DELETE prevents path replacement while the lock lives.
	h, err := syscall.CreateFile(p, access, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, disposition, flags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
func validateLockHandle(f *os.File, _ os.FileInfo, directory bool) error {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return err
	}
	if info.FileAttributes&0x400 != 0 {
		return errors.New("protocol lock reparse point refused")
	}
	if !directory && info.NumberOfLinks != 1 {
		return errors.New("protocol lock has multiple hard links")
	}
	var owner *syscall.SID
	var descriptor uintptr
	r, _, _ := syscall.NewLazyDLL("advapi32.dll").NewProc("GetSecurityInfo").Call(
		f.Fd(), 1 /* SE_FILE_OBJECT */, 1 /* OWNER_SECURITY_INFORMATION */, uintptr(unsafe.Pointer(&owner)), 0, 0, 0, uintptr(unsafe.Pointer(&descriptor)))
	if r != 0 {
		return syscall.Errno(r)
	}
	defer kernel32.NewProc("LocalFree").Call(descriptor)
	if owner == nil {
		return errors.New("protocol lock owner unavailable")
	}
	var token syscall.Token
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	if err = syscall.OpenProcessToken(process, syscall.TOKEN_QUERY, &token); err != nil {
		return err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	actual, err := owner.String()
	if err != nil {
		return err
	}
	want, err := user.User.Sid.String()
	if err != nil {
		return err
	}
	if actual != want {
		return errors.New("unsafe protocol lock owner")
	}
	return nil
}

func lockFile(f *os.File) error {
	var o syscall.Overlapped
	ok, _, e := kernel32.NewProc("LockFileEx").Call(f.Fd(), 3, 0, 1, 0, uintptr(unsafe.Pointer(&o)))
	if ok == 0 {
		return e
	}
	return nil
}
func replaceFile(from, to string) error {
	a, e := syscall.UTF16PtrFromString(from)
	if e != nil {
		return e
	}
	b, e := syscall.UTF16PtrFromString(to)
	if e != nil {
		return e
	}
	ok, _, e := kernel32.NewProc("MoveFileExW").Call(uintptr(unsafe.Pointer(a)), uintptr(unsafe.Pointer(b)), 9)
	if ok == 0 {
		return e
	}
	return nil
}
func syncDir(string) error { return nil } // MoveFileExW uses WRITE_THROUGH.
