//go:build windows

package activation

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// Windows OpenSSH rejects private keys when the temp directory's inherited
// ACL grants access to other principals. Protect the newly-created directory
// before the one-time enrollment key is written; any ACL setup failure is
// fail-closed and removes the directory. The child key file inherits this
// protected, current-user-only DACL.
func privateTempDir(pattern string) (string, error) {
	dir, err := os.MkdirTemp("", pattern)
	if err != nil {
		return "", err
	}
	fail := func(err error) (string, error) {
		_ = os.RemoveAll(dir)
		return "", err
	}
	current, err := user.Current()
	if err != nil || !strings.HasPrefix(current.Uid, "S-1-") {
		return fail(fmt.Errorf("cannot identify current Windows user SID for private enrollment key"))
	}
	icacls := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
	if os.Getenv("SystemRoot") == "" {
		icacls = "icacls.exe"
	}
	cmd := exec.Command(icacls, dir, "/inheritance:r", "/grant:r", "*"+current.Uid+":(OI)(CI)F")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fail(fmt.Errorf("cannot protect private enrollment key directory: %w (%s)", err, strings.TrimSpace(string(out))))
	}
	return dir, nil
}
