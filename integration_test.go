//go:build integration

// Integration tests: they build the REAL launcher binary and drive it against a
// mock ssh (a real forwarding process) and a mock official CCDT client, on
// isolated ports and an isolated HOME/APPDATA/LOCALAPPDATA/WINDIR. Nothing here
// touches the production machine, the real VPS, the real official client or
// any real credential.
//
// Run with:
//
//	go test -tags integration -run Integration -v ./...
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------- mock sources ----------

// A mock must be pinned by the harness while its real parent is still alive.
// Tickets are discovery hints only. The harness checks both OS identities
// before acknowledging; an unacknowledged mock exits without doing any work.
const mockRegistrationSource = `package main

import (
	"os"
	"strconv"
	"time"
)

func awaitFile(path string) {
	for deadline := time.Now().Add(10*time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10*time.Millisecond)
	}
	os.Exit(125)
}

func register(role string) {
	dir := os.Getenv("MOCK_REGISTRY")
	if dir == "" {
		os.Exit(125)
	}
	f, err := os.CreateTemp(dir, role+"-"+strconv.Itoa(os.Getpid())+"-")
	if err != nil {
		os.Exit(125)
	}
	f.Close()
	awaitFile(f.Name()+".ok")
}
`

const mockSSHSource = `package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

func logStart() {
	if p := os.Getenv("MOCK_SSH_LOG"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintf(f, "start pid=%d argv=%v\n", os.Getpid(), os.Args[1:])
			f.Close()
		}
	}
}

// failOnce consumes one queued start failure from MOCK_SSH_FAIL_FILE.
func failOnce() bool {
	p := os.Getenv("MOCK_SSH_FAIL_FILE")
	if p == "" {
		return false
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || n <= 0 {
		return false
	}
	os.WriteFile(p, []byte(strconv.Itoa(n-1)), 0o600)
	return true
}

// broken simulates a forward that still listens but whose backend is
// unreachable: the connection is accepted and then reset.
func broken() bool {
	p := os.Getenv("MOCK_SSH_BREAK_FILE")
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func main() {
	if os.Getenv("MOCK_DIRECT_SSH") == "1" {
		awaitFile(filepath.Join(os.Getenv("MOCK_REGISTRY"), "direct.ready"))
	} else {
		register("ssh")
	}
	logStart()
	if os.Getenv("MOCK_SSH_FAIL") != "" || failOnce() {
		fmt.Fprintln(os.Stderr, "mock ssh: could not resolve hostname")
		os.Exit(255)
	}
	spec := ""
	for i := 1; i < len(os.Args)-1; i++ {
		if os.Args[i] == "-L" {
			spec = os.Args[i+1]
		}
	}
	parts := strings.Split(spec, ":")
	if len(parts) != 4 || spec != os.Getenv("MOCK_FORWARD") ||
		os.Args[len(os.Args)-1] != "ccd-tunnel@mock.invalid" {
		fmt.Fprintln(os.Stderr, "mock ssh: unusable -L specification: "+spec)
		os.Exit(2)
	}
	local := net.JoinHostPort(parts[0], parts[1])
	remote := net.JoinHostPort(parts[2], parts[3])
	ln, err := net.Listen("tcp", local)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mock ssh: cannot bind local port: "+err.Error())
		os.Exit(255)
	}
	defer ln.Close()
	if ms := os.Getenv("MOCK_SSH_DIE_AFTER_MS"); ms != "" {
		if n, err := strconv.Atoi(ms); err == nil {
			go func() {
				time.Sleep(time.Duration(n) * time.Millisecond)
				os.Exit(1)
			}()
		}
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if broken() {
			c.Close()
			continue
		}
		go forward(c, remote)
	}
}

func forward(c net.Conn, remote string) {
	defer c.Close()
	r, err := net.DialTimeout("tcp", remote, 5*time.Second)
	if err != nil {
		return
	}
	defer r.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(r, c)
		if tc, ok := r.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		io.Copy(c, r)
		if tc, ok := c.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	wg.Wait()
}
`

const mockCcdtSource = `package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"strconv"
)

type record struct {
	Argv []string
	Cwd  string
	PID  int
	PPID int
}

func version() string {
	if v := os.Getenv("MOCK_CCDT_VERSION"); v != "" {
		return v
	}
	return "0.3.25"
}

func main() {
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "--version" {
		fmt.Println("ccdt v" + version())
		return
	}
	if os.Getenv("MOCK_CCDT_HOLD") != "" {
		register("ccdt")
	}
	cwd, _ := os.Getwd()
	data, err := json.Marshal(map[string]interface{}{
		"argv": args,
		"cwd":  cwd,
		"pid":  os.Getpid(),
		"ppid": os.Getppid(),
	})
	if err == nil {
		if p := os.Getenv("MOCK_CCDT_RECORD"); p != "" {
			os.WriteFile(p, data, 0o600)
		}
		if p := os.Getenv("MOCK_CCDT_LOG"); p != "" {
			if f, ferr := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); ferr == nil {
				f.Write(append(data, '\n'))
				f.Close()
			}
		}
	}
	if s := os.Getenv("MOCK_CCDT_STDOUT"); s != "" {
		fmt.Println(s)
	}
	if os.Getenv("MOCK_CCDT_HOLD") != "" {
		ch := make(chan os.Signal, 2)
		signal.Notify(ch, os.Interrupt)
		<-ch
		os.Exit(130)
	}
	if v := os.Getenv("MOCK_CCDT_EXIT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			os.Exit(n)
		}
	}
	os.Exit(0)
}
`

const mockGUISource = `package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"
)

func main() {
	ready := filepath.Join(os.Getenv("MOCK_REGISTRY"), "handoff.ready")
	if os.Getenv("MOCK_GUI_CHILD") == "1" {
		register("handoff")
		if err := os.WriteFile(ready, nil, 0o600); err != nil {
			os.Exit(125)
		}
	} else {
		register("gui")
	}
	if p := os.Getenv("MOCK_GUI_LOG"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintf(f, "start pid=%d ppid=%d argv=%v\n", os.Getpid(), os.Getppid(), os.Args[1:])
			f.Close()
		}
	}
	if ms := os.Getenv("MOCK_GUI_LIFETIME_MS"); ms != "" {
		if n, err := strconv.Atoi(ms); err == nil {
			time.Sleep(time.Duration(n) * time.Millisecond)
		}
	}
	if os.Getenv("MOCK_GUI_HANDOFF") != "" {
		child := exec.Command(os.Args[0], os.Args[1:]...)
		child.Env = append(os.Environ(),
			"MOCK_GUI_HANDOFF=",
			"MOCK_GUI_CHILD=1",
			"MOCK_GUI_LIFETIME_MS="+os.Getenv("MOCK_GUI_HANDOFF_MS"))
		if err := child.Start(); err != nil {
			os.Exit(125)
		}
		awaitFile(ready)
	}
	os.Exit(0)
}
`

// ---------- one-time build of the launcher and the mocks ----------

var (
	buildOnce  sync.Once
	buildDir   string
	buildErr   error
	launcherEx string
	mockSSHEx  string
	mockCcdtEx string
	mockGUIEx  string
)

func exeName(base string) string {
	if runtime.GOOS == "windows" {
		return base + ".exe"
	}
	return base
}

func buildAll(t *testing.T) {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "ccd-integration-")
		if err != nil {
			buildErr = err
			return
		}
		buildDir = dir

		pkgDir, err := os.Getwd()
		if err != nil {
			buildErr = err
			return
		}
		launcherEx = filepath.Join(dir, exeName("ccd"))
		if out, err := runGo(pkgDir, "build", "-o", launcherEx, "."); err != nil {
			buildErr = fmt.Errorf("building the launcher failed: %v\n%s", err, out)
			return
		}

		mockSSHEx = filepath.Join(dir, exeName("ssh"))
		mockCcdtEx = filepath.Join(dir, exeName("ccdt"))
		mockGUIEx = filepath.Join(dir, "CC Desk Tunnel"+exeSuffix())
		for _, m := range []struct {
			name string
			src  string
			out  string
		}{
			{"mockssh", mockSSHSource, mockSSHEx},
			{"mockccdt", mockCcdtSource, mockCcdtEx},
			{"mockgui", mockGUISource, mockGUIEx},
		} {
			srcDir := filepath.Join(dir, m.name)
			if err := os.MkdirAll(srcDir, 0o755); err != nil {
				buildErr = err
				return
			}
			if err := os.WriteFile(filepath.Join(srcDir, "main.go"), []byte(m.src), 0o600); err != nil {
				buildErr = err
				return
			}
			if err := os.WriteFile(filepath.Join(srcDir, "register.go"), []byte(mockRegistrationSource), 0o600); err != nil {
				buildErr = err
				return
			}
			if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module "+m.name+"\n\ngo 1.27\n"), 0o600); err != nil {
				buildErr = err
				return
			}
			if out, err := runGo(srcDir, "build", "-o", m.out, "."); err != nil {
				buildErr = fmt.Errorf("building %s failed: %v\n%s", m.name, err, out)
				return
			}
		}
	})
	if buildErr != nil {
		t.Fatalf("integration build failed: %v", buildErr)
	}
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func runGo(dir string, args ...string) (string, error) {
	c := exec.Command("go", args...)
	c.Dir = dir
	c.Env = os.Environ()
	out, err := c.CombinedOutput()
	return string(out), err
}

// ---------- harness ----------

type harness struct {
	t    *testing.T
	root string

	procMu    sync.Mutex
	processes []*harnessProcess

	home           string
	appData        string
	localApp       string
	winDir         string
	binDir         string
	projectDir     string
	sshLog         string
	ccdtLog        string
	ccdtRecord     string
	guiLog         string
	localPort      string
	serverPort     string
	certFP         string
	mockVersion    string
	serverProtocol int32

	unhealthy int32 // 1 => the backend answers /health with 503
	srv       *httptest.Server
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	buildAll(t)

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{
		t:           t,
		root:        root,
		home:        filepath.Join(root, "home"),
		appData:     filepath.Join(root, "appdata"),
		localApp:    filepath.Join(root, "localappdata"),
		winDir:      filepath.Join(root, "windir"),
		binDir:      filepath.Join(root, "bin"),
		projectDir:  filepath.Join(root, "project"),
		sshLog:      filepath.Join(root, "ssh.log"),
		ccdtLog:     filepath.Join(root, "ccdt.log"),
		ccdtRecord:  filepath.Join(root, "ccdt-record.json"),
		guiLog:      filepath.Join(root, "gui.log"),
		mockVersion: "0.3.25",
	}
	for _, d := range []string{h.home, h.appData, h.localApp, h.winDir, h.binDir, h.projectDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// the mock ssh must be discovered where the launcher looks for ssh
	if runtime.GOOS == "windows" {
		// findSSH prefers this absolute path even with a private WINDIR.
		if _, err := os.Stat(`C:\Program Files\Git\usr\bin\ssh.exe`); !os.IsNotExist(err) {
			t.Fatal("cannot isolate the mock ssh from Git for Windows ssh")
		}
	}
	if err := copyFile(launcherEx, h.launcherPath()); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(mockSSHEx, h.sshPath()); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(mockCcdtEx, h.ccdtPath()); err != nil {
		t.Fatal(err)
	}
	if err := copyFile(mockGUIEx, h.guiPath()); err != nil {
		t.Fatal(err)
	}
	guiClient := filepath.Join(h.binDir, "resources", "ccdt", "bin", "ccdt")
	if runtime.GOOS == "windows" {
		guiClient = filepath.Join(h.binDir, "resources", "ccdt", "ccdt.exe")
	}
	if err := copyFile(mockCcdtEx, guiClient); err != nil {
		t.Fatal(err)
	}

	// mock official CCDT server: TLS with a certificate the harness pins
	h.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		if atomic.LoadInt32(&h.unhealthy) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		protocol := atomic.LoadInt32(&h.serverProtocol)
		if protocol == 0 {
			protocol = 32
		}
		fmt.Fprintf(w, `{"status":"ok","protocolVersion":%d,"adapter":"claude"}`, protocol)
	}))
	t.Cleanup(h.srv.Close)

	sum := sha256.Sum256(h.srv.Certificate().Raw)
	h.certFP = hex.EncodeToString(sum[:])
	_, port, _ := net.SplitHostPort(h.srv.Listener.Addr().String())
	h.serverPort = port
	h.localPort = freePort(t)

	// isolated launcher config
	if err := os.MkdirAll(filepath.Join(h.home, ".ccd"), 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(h.home, ".ssh", "ccd_tunnel_ed25519")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("mock-key-placeholder-not-a-real-private-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.writeConfig(h.certFP)

	// isolated official-client settings (endpoint + pinned fingerprint, no token)
	if err := os.MkdirAll(filepath.Join(h.appData, "ccdt"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.writeCcdtSettings(h.certFP)

	h.watchMocks()

	return h
}

func (h *harness) writeConfig(certFP string) {
	h.t.Helper()
	cfg := map[string]interface{}{
		"ssh_mode":              "ssh",
		"ssh_host":              "mock.invalid",
		"ssh_port":              "22",
		"ssh_user":              "ccd-tunnel",
		"ssh_key":               filepath.Join(h.home, ".ssh", "ccd_tunnel_ed25519"),
		"server_port":           h.serverPort,
		"local_bind_port":       h.localPort,
		"server_url":            "wss://127.0.0.1:" + h.localPort + "/ws",
		"cert_sha256":           certFP,
		"expected_ccdt_version": h.mockVersion,
		"release_repo":          "sun168567/cc-desk-tunnel",
		"release_version":       h.mockVersion,
		"setup_state":           "ready",
		"update_check":          false,
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.home, ".ccd", "config.json"), data, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) writeCcdtSettings(certFP string) {
	h.t.Helper()
	settings := map[string]interface{}{
		"current": "wss://127.0.0.1:" + h.localPort + "/ws",
		"servers": []map[string]string{{
			"url":         "wss://127.0.0.1:" + h.localPort + "/ws",
			"fingerprint": certFP,
		}},
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.appData, "ccdt", "config.json"), data, 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) env(extra map[string]string) []string {
	base := map[string]string{
		"HOME":              h.home,
		"USERPROFILE":       h.home,
		"APPDATA":           h.appData,
		"LOCALAPPDATA":      h.localApp,
		"WINDIR":            h.winDir,
		"PATH":              h.binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"CCD_GUI_PATH":      h.guiPath(),
		"CCD_NO_GUI_DIALOG": "1",
		"MOCK_SSH_LOG":      h.sshLog,
		"MOCK_REGISTRY":     h.registryDir(),
		"MOCK_FORWARD":      "127.0.0.1:" + h.localPort + ":127.0.0.1:" + h.serverPort,
		"MOCK_CCDT_LOG":     h.ccdtLog,
		"MOCK_CCDT_RECORD":  h.ccdtRecord,
		"MOCK_CCDT_VERSION": h.mockVersion,
		"MOCK_GUI_LOG":      h.guiLog,
	}
	if runtime.GOOS == "windows" {
		base["SystemRoot"] = os.Getenv("SystemRoot")
		base["ComSpec"] = os.Getenv("ComSpec")
		base["TEMP"] = os.Getenv("TEMP")
		base["TMP"] = os.Getenv("TMP")
	} else {
		base["XDG_CONFIG_HOME"] = filepath.Join(h.appData)
	}
	for k, v := range extra {
		base[k] = v
	}
	env := make([]string, 0, len(base))
	for k, v := range base {
		env = append(env, k+"="+v)
	}
	return env
}

func (h *harness) command(dir string, extra map[string]string, args ...string) *exec.Cmd {
	c := exec.Command(h.launcherPath(), args...)
	c.Dir = dir
	c.Env = h.env(extra)
	return c
}

type result struct {
	code   int
	stdout string
	stderr string
}

func (h *harness) run(dir string, extra map[string]string, args ...string) result {
	h.t.Helper()
	c := h.command(dir, extra, args...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := <-h.start(c, "launcher")
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		h.t.Fatalf("running %v failed: %v", args, err)
	}
	return result{code: code, stdout: out.String(), stderr: errb.String()}
}

// ---------- assertions ----------

type ccdtRecord struct {
	Argv []string `json:"argv"`
	Cwd  string   `json:"cwd"`
	PID  int      `json:"pid"`
	PPID int      `json:"ppid"`
}

func (h *harness) lastCcdtRecord() (ccdtRecord, bool) {
	h.t.Helper()
	data, err := os.ReadFile(h.ccdtRecord)
	if err != nil {
		return ccdtRecord{}, false
	}
	var rec ccdtRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		h.t.Fatalf("unreadable ccdt record: %v", err)
	}
	return rec, true
}

func (h *harness) ccdtStarted() bool {
	_, err := os.Stat(h.ccdtRecord)
	return err == nil
}

func (h *harness) sshStarts() int {
	h.t.Helper()
	data, err := os.ReadFile(h.sshLog)
	if err != nil {
		return 0
	}
	return len(strings.Split(strings.TrimSpace(string(data)), "\n"))
}

func (h *harness) liveSSH() []*harnessProcess {
	h.t.Helper()
	var live []*harnessProcess
	for _, p := range h.owned() {
		if p.role == "ssh" && h.alive(p) {
			live = append(live, p)
		}
	}
	return live
}

func (h *harness) assertNoSSH() {
	h.t.Helper()
	if live := h.liveSSH(); len(live) != 0 {
		h.t.Fatalf("mock ssh %d survived cleanup", live[0].proc.Pid)
	}
}

func (h *harness) leasePath() string {
	return filepath.Join(h.home, ".ccd", "tunnel-"+h.localPort+".json")
}

func (h *harness) launcherPath() string { return filepath.Join(h.binDir, exeName("ccd")) }
func (h *harness) guiPath() string      { return filepath.Join(h.binDir, exeName("CC Desk Tunnel")) }

func (h *harness) ccdtPath() string {
	if runtime.GOOS == "linux" {
		// Discovery checks this before the system-wide desktop installation.
		return filepath.Join(h.home, ".local", "bin", "ccdt")
	}
	return filepath.Join(h.binDir, exeName("ccdt"))
}

// sshPath is where the harness installed the mock ssh — exactly where the
// launcher's own discovery looks for it.
func (h *harness) sshPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(h.winDir, "System32", "OpenSSH", exeName("ssh"))
	}
	return filepath.Join(h.binDir, exeName("ssh"))
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o755)
}

// ---------- flows: real argv, cwd, exit codes ----------

func TestIntegrationExactProtocols(t *testing.T) {
	for _, tc := range []struct {
		version  string
		protocol int32
		match    bool
	}{
		{"0.3.30", 36, true}, {"0.3.27", 33, true},
		{"0.3.27", 36, false}, {"0.3.30", 32, false},
	} {
		t.Run(fmt.Sprintf("%s-p%d", tc.version, tc.protocol), func(t *testing.T) {
			h := newHarness(t)
			h.mockVersion = tc.version
			h.writeConfig(h.certFP)
			atomic.StoreInt32(&h.serverProtocol, tc.protocol)
			res := h.run(h.projectDir, map[string]string{"MOCK_CCDT_EXIT": "0"})
			if (res.code == 0) != tc.match || h.ccdtStarted() != tc.match || (!tc.match && !strings.Contains(res.stdout+res.stderr, "protocol mismatch")) {
				t.Fatalf("exit %d: %s%s", res.code, res.stdout, res.stderr)
			}
			h.assertNoSSH()
		})
	}
}

func TestIntegrationLaunchFlows(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantArgv []string
	}{
		{"plain launch", nil, nil},
		{"resume", []string{"-r"}, []string{"-r"}},
		{"resume all", []string{"-r", "--all"}, []string{"-r", "--all"}},
		{"new", []string{"new"}, []string{"new"}},
		{"new with title", []string{"new", "集成 测试"}, []string{"new", "集成 测试"}},
		{"open by prefix", []string{"open", "abc123"}, []string{"open", "abc123"}},
		{"sessions json", []string{"sessions", "--json"}, []string{"sessions", "--json"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			res := h.run(h.projectDir, map[string]string{"MOCK_CCDT_EXIT": "0"}, c.args...)

			if res.code != 0 {
				t.Fatalf("launcher exit code = %d, want 0\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
			}
			rec, ok := h.lastCcdtRecord()
			if !ok {
				t.Fatalf("the official client was never started\nstdout:\n%s\nstderr:\n%s", res.stdout, res.stderr)
			}
			if strings.Join(rec.Argv, "\x00") != strings.Join(c.wantArgv, "\x00") {
				t.Fatalf("ccdt argv = %q, want %q", rec.Argv, c.wantArgv)
			}
			if !sameDirStr(rec.Cwd, h.projectDir) {
				t.Fatalf("ccdt cwd = %q, want %q", rec.Cwd, h.projectDir)
			}
			if h.sshStarts() != 1 {
				t.Fatalf("expected exactly one tunnel start, got %d", h.sshStarts())
			}
			if _, err := os.Stat(h.leasePath()); !os.IsNotExist(err) {
				t.Fatalf("the lease must be removed after the last holder exits (err=%v)", err)
			}
			h.assertNoSSH()
		})
	}
}

func sameDirStr(a, b string) bool {
	ca, err1 := filepath.EvalSymlinks(a)
	cb, err2 := filepath.EvalSymlinks(b)
	if err1 != nil || err2 != nil {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return strings.EqualFold(ca, cb)
}

func TestIntegrationProjectFlagAndUnicodePath(t *testing.T) {
	h := newHarness(t)
	dir := filepath.Join(h.root, "中文 项目 目录")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	res := h.run(h.projectDir, map[string]string{"MOCK_CCDT_EXIT": "0"}, "-p", dir, "-r")
	if res.code != 0 {
		t.Fatalf("exit code = %d\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
	}
	rec, ok := h.lastCcdtRecord()
	if !ok {
		t.Fatal("the official client was never started")
	}
	if strings.Join(rec.Argv, " ") != "-r" {
		t.Fatalf("ccdt argv = %q, want [-r]", rec.Argv)
	}
	if !sameDirStr(rec.Cwd, dir) {
		t.Fatalf("ccdt cwd = %q, want %q", rec.Cwd, dir)
	}
}

func TestIntegrationClientExitCodeIsPropagated(t *testing.T) {
	for _, code := range []string{"0", "1", "42", "130"} {
		t.Run("exit "+code, func(t *testing.T) {
			h := newHarness(t)
			want, _ := strconv.Atoi(code)
			res := h.run(h.projectDir, map[string]string{"MOCK_CCDT_EXIT": code})
			if res.code != want {
				t.Fatalf("launcher exit code = %d, want %d\nstderr:\n%s", res.code, want, res.stderr)
			}
		})
	}
}

func TestIntegrationSessionsJSONStaysOnStdout(t *testing.T) {
	h := newHarness(t)
	const payload = `{"sessions":[{"id":"abc"}]}`
	res := h.run(h.projectDir, map[string]string{
		"MOCK_CCDT_EXIT":   "0",
		"MOCK_CCDT_STDOUT": payload,
	}, "sessions", "--json")

	if res.code != 0 {
		t.Fatalf("exit code = %d\nstderr:\n%s", res.code, res.stderr)
	}
	if !strings.Contains(res.stdout, payload) {
		t.Fatalf("the official JSON must stay on stdout, got:\n%s", res.stdout)
	}
	if strings.Contains(res.stdout, "[*] launching official ccdt") {
		t.Fatalf("launcher notices must not pollute stdout for `sessions --json`:\n%s", res.stdout)
	}
	if !strings.Contains(res.stderr, "launching official ccdt") {
		t.Fatalf("launcher notices belong on stderr, got:\n%s", res.stderr)
	}
}

// ---------- safety: the client must not start ----------

func TestIntegrationSSHFailureNeverStartsTheClient(t *testing.T) {
	h := newHarness(t)
	res := h.run(h.projectDir, map[string]string{"MOCK_SSH_FAIL": "1"})
	if res.code == 0 {
		t.Fatalf("the launcher must fail when ssh fails\nstdout:\n%s", res.stdout)
	}
	if h.ccdtStarted() {
		t.Fatal("the official client must never be started when the tunnel failed")
	}
	if !strings.Contains(res.stdout+res.stderr, "ssh exited") {
		t.Fatalf("expected an ssh-exit diagnostic, got:\n%s\n%s", res.stdout, res.stderr)
	}
	h.assertNoSSH()
}

func TestIntegrationFingerprintMismatchNeverStartsTheClient(t *testing.T) {
	h := newHarness(t)
	wrong := strings.Repeat("a", 64)
	h.writeConfig(wrong)
	h.writeCcdtSettings(wrong) // the client agrees, so only the TUNNEL check can catch it

	res := h.run(h.projectDir, map[string]string{"MOCK_CCDT_EXIT": "0"})
	if res.code == 0 {
		t.Fatalf("the launcher must fail on a certificate mismatch\nstdout:\n%s", res.stdout)
	}
	if h.ccdtStarted() {
		t.Fatal("the official client must never be started when the fingerprint does not match")
	}
	if !strings.Contains(res.stdout+res.stderr, "did not become usable") &&
		!strings.Contains(res.stdout+res.stderr, "different server certificate") {
		t.Fatalf("expected a fingerprint diagnostic, got:\n%s\n%s", res.stdout, res.stderr)
	}
	h.assertNoSSH()
}

func TestIntegrationServerPassthroughIsRefused(t *testing.T) {
	h := newHarness(t)
	for _, args := range [][]string{
		{"sessions", "--", "--server", "other"},
		{"sessions", "--", "-s", "other"},
		{"-r", "--", "--server", "other"},
		{"-gui", "--", "--json"},
	} {
		res := h.run(h.projectDir, nil, args...)
		if res.code != 2 {
			t.Fatalf("%v: exit code = %d, want 2\nstderr:\n%s", args, res.code, res.stderr)
		}
		if h.ccdtStarted() {
			t.Fatalf("%v: the official client must not be started", args)
		}
	}
}

func TestIntegrationEndpointMismatchNeverStartsTheClient(t *testing.T) {
	h := newHarness(t)
	// the official client would connect somewhere this launcher never verified
	settings := map[string]interface{}{
		"current": "wss://127.0.0.1:1/ws",
		"servers": []map[string]string{{
			"url":         "wss://127.0.0.1:1/ws",
			"fingerprint": h.certFP,
		}},
	}
	data, _ := json.MarshalIndent(settings, "", "  ")
	if err := os.WriteFile(filepath.Join(h.appData, "ccdt", "config.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	res := h.run(h.projectDir, map[string]string{"MOCK_CCDT_EXIT": "0"})
	if res.code == 0 {
		t.Fatalf("the launcher must refuse an unverified endpoint\nstdout:\n%s", res.stdout)
	}
	if h.ccdtStarted() {
		t.Fatal("the official client must never be started when the endpoint is unverified")
	}
	if !strings.Contains(res.stdout+res.stderr, "endpoint check failed") {
		t.Fatalf("expected an endpoint diagnostic, got:\n%s\n%s", res.stdout, res.stderr)
	}
}

// ---------- sharing ----------

func TestIntegrationExistingHealthyTunnelIsReusedAndLeftAlone(t *testing.T) {
	h := newHarness(t)

	// a tunnel this launcher did not start (v1.4.0 / hand-started forward)
	ssh := exec.Command(h.sshPath(), "-N", "-L",
		"127.0.0.1:"+h.localPort+":127.0.0.1:"+h.serverPort,
		"-i", filepath.Join(h.home, ".ssh", "ccd_tunnel_ed25519"),
		"ccd-tunnel@mock.invalid")
	ssh.Env = h.env(map[string]string{"MOCK_SSH_LOG": "", "MOCK_DIRECT_SSH": "1"})
	h.start(ssh, "direct-ssh")
	forward := h.directChild(ssh, "direct-ssh")
	if err := os.WriteFile(filepath.Join(h.registryDir(), "direct.ready"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the external forward to accept connections", 10*time.Second, func() bool {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+h.localPort, 500*time.Millisecond)
		if err != nil {
			return false
		}
		c.Close()
		return true
	})

	res := h.run(h.projectDir, map[string]string{"MOCK_CCDT_EXIT": "0"}, "-v")
	if res.code != 0 {
		t.Fatalf("verify failed: %d\nstdout:\n%s\nstderr:\n%s", res.code, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "reusing it") {
		t.Fatalf("expected the external tunnel to be reused, got:\n%s", res.stdout)
	}
	if !h.alive(forward) {
		t.Fatal("a tunnel this launcher did not start must never be terminated")
	}
	if _, err := os.Stat(h.leasePath()); !os.IsNotExist(err) {
		t.Fatal("an unmanaged tunnel must not be recorded in a lease")
	}
	if h.sshStarts() != 0 {
		t.Fatalf("no tunnel may be started when a healthy one exists, got %d", h.sshStarts())
	}
}

func TestIntegrationTwoConcurrentLaunchersShareOneTunnel(t *testing.T) {
	h := newHarness(t)

	var wg sync.WaitGroup
	results := make([]result, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = h.run(h.projectDir, nil, "-v")
		}(i)
	}
	wg.Wait()

	for i, r := range results {
		if r.code != 0 {
			t.Fatalf("instance %d failed: %d\nstdout:\n%s\nstderr:\n%s", i, r.code, r.stdout, r.stderr)
		}
	}
	if got := h.sshStarts(); got != 1 {
		t.Fatalf("two concurrent launchers must converge on one tunnel, got %d starts", got)
	}
	if _, err := os.Stat(h.leasePath()); !os.IsNotExist(err) {
		t.Fatal("the lease must be removed once the last holder exits")
	}
	h.assertNoSSH()
}

func TestIntegrationGUIAndCLIShareTheTunnel(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the GUI handoff detection is only exercised on Windows in this harness")
	}
	h := newHarness(t)

	gui := h.command(h.projectDir, map[string]string{"MOCK_GUI_LIFETIME_MS": "60000"}, "-gui")
	var guiOut bytes.Buffer
	gui.Stdout, gui.Stderr = &guiOut, &guiOut
	guiDone := h.start(gui, "launcher")

	waitFor(t, "the GUI to start", 30*time.Second, func() bool {
		data, err := os.ReadFile(h.guiLog)
		return err == nil && len(data) > 0
	})
	waitFor(t, "the lease to exist", 30*time.Second, func() bool {
		_, err := os.Stat(h.leasePath())
		return err == nil
	})

	// a CLI session joins the same tunnel
	res := h.run(h.projectDir, nil, "-v")
	if res.code != 0 {
		t.Fatalf("CLI verify failed: %d\n%s\n%s", res.code, res.stdout, res.stderr)
	}
	if got := h.sshStarts(); got != 1 {
		t.Fatalf("GUI and CLI must share one tunnel, got %d starts", got)
	}
	if !strings.Contains(res.stdout, "reusing it") {
		t.Fatalf("the CLI must reuse the GUI's tunnel, got:\n%s", res.stdout)
	}

	// the CLI is gone; the GUI still holds the tunnel
	waitFor(t, "the CLI holder to leave the lease", 10*time.Second, func() bool {
		data, err := os.ReadFile(h.leasePath())
		if err != nil {
			return false
		}
		return !strings.Contains(string(data), fmt.Sprint(os.Getpid()))
	})
	if len(h.liveSSH()) != 1 {
		t.Fatal("the tunnel must survive while the GUI still holds it")
	}

	// now the GUI exits: the last holder closes the tunnel
	h.stopMocks("gui")
	select {
	case err := <-guiDone:
		if err != nil {
			t.Fatalf("the GUI launcher exited with %v\n%s", err, guiOut.String())
		}
	case <-time.After(30 * time.Second):
		h.stopLauncher(gui)
		t.Fatalf("the GUI launcher did not exit after the GUI closed\n%s", guiOut.String())
	}
	h.assertNoSSH()
	if _, err := os.Stat(h.leasePath()); !os.IsNotExist(err) {
		t.Fatal("the lease must be removed once the last holder exits")
	}
}

func TestIntegrationGUIHandoffKeepsTheTunnelAlive(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the GUI handoff detection is only exercised on Windows in this harness")
	}
	h := newHarness(t)

	gui := h.command(h.projectDir, map[string]string{
		"MOCK_GUI_HANDOFF":    "1",
		"MOCK_GUI_HANDOFF_MS": "6000",
	}, "-gui")
	var guiOut bytes.Buffer
	gui.Stdout, gui.Stderr = &guiOut, &guiOut
	done := h.start(gui, "launcher")

	// the first GUI process exits immediately and hands off to a second one
	waitFor(t, "the handoff child", 30*time.Second, func() bool {
		data, err := os.ReadFile(h.guiLog)
		return err == nil && strings.Count(string(data), "start pid=") >= 2
	})
	select {
	case err := <-done:
		t.Fatalf("the launcher exited while a GUI window was still open (%v)\n%s", err, guiOut.String())
	case <-time.After(2 * time.Second):
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the GUI launcher exited with %v\n%s", err, guiOut.String())
		}
	case <-time.After(60 * time.Second):
		h.stopLauncher(gui)
		t.Fatalf("the launcher never exited after the GUI fully closed\n%s", guiOut.String())
	}
	h.assertNoSSH()
}
