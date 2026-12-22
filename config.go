package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config handling rules for v1.6.0 (they are a hard requirement, not a style
// choice):
//
//   - a write never drops a field this launcher does not know about: a newer
//     launcher (or a hand edit) may have added one, and silently rewriting the
//     file from the struct would delete it;
//   - the file is replaced atomically (temp file in the same directory, fsync,
//     rename), so an interrupted write can never leave half a config;
//   - the original permission bits are preserved (0600 when the file is new);
//   - the previous content is kept once as config.json.bak before the first
//     change, so a failed upgrade can be reverted by hand;
//   - encoding is UTF-8 without BOM and LF newlines on every platform.
//
// None of this touches credentials: the launcher never stores or reads the
// service token, the Claude OAuth state or the SSH private key.

// configBackupPath is the one-shot backup written before a config change.
func configBackupPath() string { return configPath() + ".bak" }

// knownConfigKeys is the closed set of keys this launcher owns. Everything
// else found in an existing file is preserved verbatim.
var knownConfigKeys = []string{
	"ssh_mode", "ssh_host", "ssh_port", "ssh_user", "ssh_key",
	"server_port", "local_bind_port", "server_url", "cert_sha256",
	"expected_ccdt_version", "release_repo", "release_version", "setup_state",
	"launcher_repo", "gitee_repo", "update_source",
	"update_check", "update_check_hours",
	"ssh_server_alive_interval", "ssh_server_alive_count_max",
	"terminal_grace_seconds", "reconnect_disabled",
	"enroll_user",
}

// configJSON renders the config on top of the file that is already on disk.
func configJSON(cfg *Config) ([]byte, error) {
	merged := make(map[string]json.RawMessage)
	if data, err := os.ReadFile(configPath()); err == nil {
		_ = json.Unmarshal(data, &merged) // unreadable JSON is replaced, not merged
	}
	own, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var known map[string]json.RawMessage
	if err := json.Unmarshal(own, &known); err != nil {
		return nil, err
	}
	for _, k := range knownConfigKeys {
		if v, ok := known[k]; ok {
			merged[k] = v
		}
	}
	out, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// writeFileAtomic replaces path with data without ever exposing a partial file.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if st, err := os.Stat(path); err == nil && st.Mode().Perm() != 0 {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// backupConfig keeps the pre-change content once. A missing or unchanged file
// is not an error: the backup is a convenience, the atomic write is the
// guarantee.
func backupConfig() {
	cur, err := os.ReadFile(configPath())
	if err != nil {
		return
	}
	if old, err := os.ReadFile(configBackupPath()); err == nil && string(old) == string(cur) {
		return
	}
	_ = writeFileAtomic(configBackupPath(), cur, 0o600)
}

// migrateConfig adds the fields this version introduced to an existing config.
// It works on the FILE, not on the in-memory struct: only missing keys are
// added, so a value the caller happens to hold in memory can never overwrite
// the user's file. Unknown fields, formatting-independent values and the
// permission bits all survive.
func migrateConfig(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	data, err := os.ReadFile(configPath())
	if err != nil {
		return nil // nothing on disk yet; the normal save path handles it
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return nil // unreadable config is reported by loadConfig, never rewritten here
	}
	add := func(key, value string) {
		if _, ok := m[key]; ok {
			return
		}
		m[key] = json.RawMessage(value)
		switch key {
		case "gitee_repo":
			if cfg.GiteeRepo == "" {
				cfg.GiteeRepo = defaultGiteeRepo
			}
		case "update_source":
			if cfg.UpdateSource == "" {
				cfg.UpdateSource = "gitee"
			}
		case "launcher_repo":
			if cfg.LauncherRepo == "" {
				cfg.LauncherRepo = launcherRepoDefault()
			}
		case "release_repo":
			if cfg.ReleaseRepo == "" {
				cfg.ReleaseRepo = defaultRepo
			}
		case "release_version":
			if cfg.ReleaseVersion == "" {
				cfg.ReleaseVersion = cfg.ExpectedCcdtVer
			}
		case "expected_ccdt_version":
			if cfg.ExpectedCcdtVer == "" {
				cfg.ExpectedCcdtVer = defaultVer
			}
		}
	}
	before := len(m)
	add("gitee_repo", jsonQuote(defaultGiteeRepo))
	add("update_source", `"gitee"`)
	add("launcher_repo", jsonQuote(launcherRepoDefault()))
	add("release_repo", jsonQuote(defaultRepo))
	if cfg.ExpectedCcdtVer == "" {
		add("expected_ccdt_version", jsonQuote(defaultVer))
	}
	if cfg.ReleaseVersion == "" {
		add("release_version", jsonQuote(cfg.ExpectedCcdtVer))
	}
	if len(m) == before {
		return nil
	}
	backupConfig()
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(configPath(), append(out, '\n'), 0o600)
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// readConfigFile returns the raw file for diagnostics (never printed).
func readConfigFile() ([]byte, error) { return os.ReadFile(configPath()) }

// configFieldPresent reports whether a top-level key exists in the file on
// disk. Used by tests and by `ccd -check` to show migration state.
func configFieldPresent(key string) bool {
	data, err := os.ReadFile(configPath())
	if err != nil {
		return false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(data, &m) != nil {
		return false
	}
	_, ok := m[key]
	return ok
}

func validFingerprint(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// stateDir is where launcher state (not configuration) lives: caches, logs,
// leases and update bookkeeping. It is created lazily with 0700.
func stateDir() string { return stateDirFunc() }

func ensureStateDir() (string, error) {
	dir := stateDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("cannot create %s: %w", dir, err)
	}
	return dir, nil
}

func statePath(name string) string { return filepath.Join(stateDir(), name) }

// trimSpaceLower is a small helper shared by the update code.
func trimSpaceLower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
