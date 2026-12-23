//go:build !windows

package protocol

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func TestStoreLockRejectsUnsafePath(t *testing.T) {
	for _, name := range []string{"symlink", "wide_file", "nonempty_file", "directory_file", "fifo", "hardlink", "wide_dir", "symlink_dir", "foreign_file_owner", "foreign_dir_owner"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "state")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(dir, "protocol-write.lock")
			target := filepath.Join(root, "untouched")
			if err := os.WriteFile(target, nil, 0600); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "symlink":
				if err := os.Symlink(target, lock); err != nil {
					t.Fatal(err)
				}
			case "wide_file":
				if err := os.WriteFile(lock, nil, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(lock, 0666); err != nil {
					t.Fatal(err)
				}
			case "nonempty_file":
				if err := os.WriteFile(lock, []byte("untouched"), 0600); err != nil {
					t.Fatal(err)
				}
			case "directory_file":
				if err := os.Mkdir(lock, 0700); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(lock, 0600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(target, lock); err != nil {
					t.Fatal(err)
				}
			case "wide_dir":
				if err := os.Chmod(dir, 0777); err != nil {
					t.Fatal(err)
				}
			case "symlink_dir":
				if err := os.Remove(dir); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(root, dir); err != nil {
					t.Fatal(err)
				}
			case "foreign_file_owner", "foreign_dir_owner":
				if os.Geteuid() != 0 {
					t.Skip("requires root in the isolated Linux fixture")
				}
				p := dir
				if name == "foreign_file_owner" {
					if err := os.WriteFile(lock, nil, 0600); err != nil {
						t.Fatal(err)
					}
					p = lock
				}
				if err := os.Chown(p, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			}
			unlock, err := (Store{Dir: dir}).Lock("protocol-write.lock")
			if err == nil {
				unlock()
				t.Fatal("unsafe writer lock path accepted")
			}
			if raw, err := os.ReadFile(target); err != nil || len(raw) != 0 {
				t.Fatalf("external target changed: %q %v", raw, err)
			}
		})
	}
}

func TestStoreLockProcessHelper(t *testing.T) {
	if os.Getenv("CCD_PROTOCOL_LOCK_PROCESS") != "1" {
		return
	}
	unlock, err := (Store{Dir: os.Getenv("CCD_PROTOCOL_LOCK_DIR")}).Lock("protocol-write.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	fmt.Println("LOCKED")
	_, _ = bufio.NewReader(os.Stdin).ReadByte()
}

func TestStoreLockStableInodeAndCrashRelease(t *testing.T) {
	dir := t.TempDir()
	s := Store{Dir: dir}
	unlock, err := s.Lock("protocol-write.lock")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "protocol-write.lock")
	before, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || before.Size() != 0 || before.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		t.Fatalf("unexpected new lock: %v", before)
	}
	unlock()
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("unlock replaced or removed lock: %v", err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestStoreLockProcessHelper$")
	cmd.Env = append(os.Environ(), "CCD_PROTOCOL_LOCK_PROCESS=1", "CCD_PROTOCOL_LOCK_DIR="+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line != "LOCKED\n" {
		t.Fatalf("child lock not acquired: %q %v", line, err)
	}
	if release, err := s.Lock("protocol-write.lock"); err == nil {
		release()
		t.Fatal("cross-process lock exclusion failed")
	}
	// The directly created test process owns this handle and holds the lock.
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	unlock, err = s.Lock("protocol-write.lock")
	if err != nil {
		t.Fatalf("OS did not release crashed process lock: %v", err)
	}
	defer unlock()
	after, err = os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("lock inode changed across process crash: %v", err)
	}
}
