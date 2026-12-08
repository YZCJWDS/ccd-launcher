//go:build windows

package main

import (
	"os"
	"time"
)

// renameFile retries briefly: on Windows a just-written executable can be held
// by an antivirus scanner for a moment, and a mapped image can delay a rename.
func renameFile(from, to string) error {
	var err error
	for attempt := 0; attempt < 10; attempt++ {
		if err = os.Rename(from, to); err == nil {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return err
}

// removeFileIfPossible ignores the failure: a mapped executable cannot be
// deleted until the process using it exits, and that is not an error here.
func removeFileIfPossible(path string) { _ = os.Remove(path) }
