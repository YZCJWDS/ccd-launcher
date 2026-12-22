//go:build !windows

package activation

import "os"

func privateTempDir(pattern string) (string, error) {
	return os.MkdirTemp("", pattern)
}
