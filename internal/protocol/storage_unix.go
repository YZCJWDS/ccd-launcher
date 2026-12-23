//go:build !windows

package protocol

import (
	"errors"
	"os"
	"syscall"
)

func openLockDirectory(path string) (*os.File, error) {
	return openNoFollow(path, syscall.O_RDONLY|syscall.O_DIRECTORY)
}
func openLockFile(path string) (*os.File, error) {
	return openNoFollow(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NONBLOCK)
}
func openNoFollow(path string, flags int) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
func validateLockHandle(_ *os.File, info os.FileInfo, directory bool) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	unsafeMode := info.Mode().Perm() != 0600
	if directory {
		// Existing state directories may be searchable; other users must never
		// be able to replace the inode that provides process exclusion. New
		// state directories are still created with 0700 above.
		unsafeMode = info.Mode().Perm()&0022 != 0
	}
	if !ok || st.Uid != uint32(os.Geteuid()) || unsafeMode || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return errors.New("unsafe protocol lock ownership or permissions")
	}
	if !directory && st.Nlink != 1 {
		return errors.New("protocol lock has multiple hard links")
	}
	return nil
}

func lockFile(f *os.File) error         { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }
func replaceFile(from, to string) error { return os.Rename(from, to) }
func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
