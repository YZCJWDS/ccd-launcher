package main

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Binary replacement, shared by both platforms. The platform files provide
// renameFile (with retries on Windows, where an antivirus or a mapped image
// can hold the file for a moment) and removeFileIfPossible.

// replaceLauncherBinary swaps target with staged and keeps the old binary as
// target+".prev". Both files are in the same directory, so the final rename is
// atomic: there is no moment where the target path is missing or partial.
func replaceLauncherBinary(target, staged string) (string, error) {
	if err := os.Chmod(staged, 0o755); err != nil {
		return "", err
	}
	if err := syncFile(staged); err != nil {
		return "", err
	}
	previous := target + ".prev"
	removeFileIfPossible(previous)
	if err := renameFile(target, previous); err != nil {
		return "", err
	}
	if err := renameFile(staged, target); err != nil {
		// put the old binary back before reporting the failure
		_ = renameFile(previous, target)
		return "", err
	}
	return previous, nil
}

// restoreLauncherBinary puts previous back at target and keeps the rejected
// binary as target+".failed" (removed by the next start).
func restoreLauncherBinary(target, previous string) error {
	failed := target + ".failed"
	removeFileIfPossible(failed)
	if err := renameFile(target, failed); err != nil {
		return err
	}
	if err := renameFile(previous, target); err != nil {
		_ = renameFile(failed, target)
		return err
	}
	return nil
}

// revertRollback undoes a rollback whose health check failed: the newer
// binary goes back to target.
func revertRollback(target string) error {
	failed := target + ".failed"
	if !isFile(failed) {
		return errors.New("no .failed copy to restore")
	}
	bad := target + ".rolled-back"
	removeFileIfPossible(bad)
	if err := renameFile(target, bad); err != nil {
		return err
	}
	if err := renameFile(failed, target); err != nil {
		_ = renameFile(bad, target)
		return err
	}
	removeFileIfPossible(bad)
	return nil
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0o755)
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// cleanupStaleUpdateFiles removes leftovers of an interrupted update. Staging
// directories are only touched when they are old enough that no concurrent
// update can still own them.
func cleanupStaleUpdateFiles(target string) {
	dir := filepath.Dir(target)
	for _, suffix := range []string{".failed", ".rolled-back"} {
		removeFileIfPossible(target + suffix)
	}
	if matches, err := filepath.Glob(filepath.Join(dir, "."+filepath.Base(target)+".new*")); err == nil {
		for _, m := range matches {
			removeFileIfPossible(m)
		}
	}
	if dirs, err := filepath.Glob(filepath.Join(dir, ".ccd-update-*")); err == nil {
		for _, d := range dirs {
			st, err := os.Stat(d)
			if err != nil || time.Since(st.ModTime()) < time.Hour {
				continue
			}
			_ = os.RemoveAll(d)
		}
	}
}
