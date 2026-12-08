package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// out is where launcher notices are written. `ccd sessions --json` switches it
// to stderr so the official JSON on stdout stays machine-readable.
var out io.Writer = os.Stdout

func outf(format string, a ...interface{}) { fmt.Fprintf(out, format, a...) }

func outln(a ...interface{}) { fmt.Fprintln(out, a...) }

// Logger writes launcher diagnostics to a size-limited, rotated file. It never
// writes to the terminal: while ccdt owns the TTY any launcher output would
// corrupt the interactive screen.
type Logger struct {
	mu       sync.Mutex
	enabled  bool
	path     string
	maxSize  int64
	maxFiles int
}

const (
	logMaxSize  = 1 << 20 // 1 MiB per file
	logMaxFiles = 3
)

func newLogger(stateDir string, enabled bool) *Logger {
	return &Logger{
		enabled:  enabled,
		path:     filepath.Join(stateDir, "logs", "ccd.log"),
		maxSize:  logMaxSize,
		maxFiles: logMaxFiles,
	}
}

func (l *Logger) logf(format string, a ...interface{}) {
	if l == nil || !l.enabled {
		return
	}
	line := fmt.Sprintf("%s %s %s\n", time.Now().Format("2006-01-02T15:04:05Z07:00"), levelOf(format), scrub(fmt.Sprintf(format, a...)))
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return
	}
	l.rotateIfNeeded()
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}

func levelOf(format string) string {
	switch {
	case strings.HasPrefix(format, "[!]"):
		return "WARN"
	case strings.HasPrefix(format, "[+]"):
		return "OK"
	default:
		return "INFO"
	}
}

func (l *Logger) rotateIfNeeded() {
	st, err := os.Stat(l.path)
	if err != nil || st.Size() < l.maxSize {
		return
	}
	for i := l.maxFiles - 1; i >= 1; i-- {
		_ = os.Rename(l.path+"."+itoa(i), l.path+"."+itoa(i+1))
	}
	_ = os.Rename(l.path, l.path+".1")
}

func itoa(i int) string { return fmt.Sprintf("%d", i) }

var (
	rePrivateKey = regexp.MustCompile(`-----BEGIN[^-]*-----[\s\S]*?-----END[^-]*-----`)
	reSecretKV   = regexp.MustCompile(`(?i)(token|secret|password|passwd|authorization|bearer)\s*[:=]?\s*\S+`)
)

// scrub removes anything that could be a credential before it reaches the log.
// The launcher does not handle secrets by design; this is a second line of
// defence against an unexpected value ending up in a message.
func scrub(s string) string {
	s = rePrivateKey.ReplaceAllString(s, "[redacted key material]")
	s = reSecretKV.ReplaceAllString(s, "$1=[redacted]")
	return s
}

// runtimeState is the small amount of tunnel history that survives across runs
// so `ccd -check` can report what happened while nobody was looking.
type runtimeState struct {
	Reconnects     int    `json:"reconnects"`
	LastDisconnect string `json:"last_disconnect,omitempty"`
	LastRecovery   string `json:"last_recovery,omitempty"`
	LastError      string `json:"last_error,omitempty"`
	LastErrorAt    string `json:"last_error_at,omitempty"`
}

func runtimeStatePath() string {
	return filepath.Join(stateDirFunc(), "tunnel-state.json")
}

func loadRuntimeState() runtimeState {
	var st runtimeState
	data, err := os.ReadFile(runtimeStatePath())
	if err != nil {
		return st
	}
	_ = json.Unmarshal(data, &st)
	return st
}

func saveRuntimeState(st runtimeState) {
	path := runtimeStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

func (s *runtimeState) noteDisconnect(reason string) {
	s.LastDisconnect = time.Now().Format(time.RFC3339)
	s.noteError(reason)
}

func (s *runtimeState) noteError(reason string) {
	if reason == "" {
		return
	}
	s.LastError = reason
	s.LastErrorAt = time.Now().Format(time.RFC3339)
}

func (s *runtimeState) noteRecovery() {
	s.LastRecovery = time.Now().Format(time.RFC3339)
	s.Reconnects++
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "none recorded"
	}
	return s
}

// cappedBuffer keeps the tail of a child process' stderr for diagnostics
// without letting a chatty process grow without bound.
type cappedBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.max <= 0 {
		c.max = 8192
	}
	c.buf = append(c.buf, p...)
	if len(c.buf) > c.max {
		c.buf = c.buf[len(c.buf)-c.max:]
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.buf)
}
