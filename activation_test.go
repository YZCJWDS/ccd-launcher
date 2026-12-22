package main

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"ccdlauncher/internal/activation"
)

func withLauncherStdin(t *testing.T, input string) {
	t.Helper()
	old := stdin
	stdin = bufio.NewReader(strings.NewReader(input))
	t.Cleanup(func() { stdin = old })
}

func withEnrollStub(t *testing.T, fn func(cfg *Config, deviceName, code string) (activation.Result, error)) *[]string {
	t.Helper()
	old := enrollDeviceFunc
	seen := new([]string)
	enrollDeviceFunc = func(cfg *Config, deviceName, code string) (activation.Result, error) {
		*seen = append(*seen, deviceName+"|"+code)
		return fn(cfg, deviceName, code)
	}
	t.Cleanup(func() { enrollDeviceFunc = old })
	return seen
}

func isolatedHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

// launcherOut redirects os.Stdout and reads it back on demand; fmt.Println
// writes are unbuffered, so text() sees them at once.
type stdoutTap struct {
	old *os.File
	f   *os.File
}

func (s *stdoutTap) text() string {
	data, _ := os.ReadFile(s.f.Name())
	return string(data)
}

func launcherOut(t *testing.T) *stdoutTap {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	tap := &stdoutTap{old: os.Stdout, f: f}
	os.Stdout = f
	t.Cleanup(func() {
		os.Stdout = tap.old
		f.Close()
	})
	return tap
}

func TestEnrollUserDefaultAndOverride(t *testing.T) {
	if got := (&Config{}).enrollUser(); got != activation.DefaultEnrollUser {
		t.Fatalf("default enroll user = %q", got)
	}
	if got := (&Config{EnrollUser: "enroll-x"}).enrollUser(); got != "enroll-x" {
		t.Fatalf("override = %q", got)
	}
}

// An existing device's config must not change just because this launcher
// version knows the new optional field.
func TestEnrollUserIsNotWrittenUnlessSet(t *testing.T) {
	isolatedHome(t)
	if err := os.MkdirAll(filepath.Join(configPath(), ".."), 0o700); err != nil {
		t.Fatal(err)
	}
	original := "{\n  \"ssh_mode\": \"ssh\",\n  \"ssh_host\": \"203.0.113.10\",\n  \"some_future_field\": true\n}\n"
	if err := os.WriteFile(configPath(), []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{SSHMode: "ssh", SSHHost: "203.0.113.10", ExpectedCcdtVer: "0.3.25"}
	data, err := configJSON(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "enroll_user") {
		t.Fatalf("an empty enroll_user must not be written into an existing config:\n%s", data)
	}
	cfg.EnrollUser = "enroll-x"
	data, err = configJSON(cfg)
	if err != nil || !strings.Contains(string(data), `"enroll_user": "enroll-x"`) || !strings.Contains(string(data), `"some_future_field": true`) {
		t.Fatalf("set enroll_user must be written and unknown fields kept: %v\n%s", err, data)
	}
}

func TestDescribeEnrollError(t *testing.T) {
	cases := map[error]string{
		activation.ErrCodeRejected:                                "无效、已被使用或已过期",
		&activation.ServerError{Reason: "code-used"}:              "已被使用",
		&activation.ServerError{Reason: "code-expired"}:           "已过期",
		&activation.ServerError{Reason: "not-initialized"}:        "8)",
		&activation.ServerError{Reason: "busy"}:                   "稍后重试",
		&activation.ServerError{Reason: "write-failed"}:           "已恢复",
		&activation.ServerError{Reason: "write-failed-norestore"}: "重新签发",
		&activation.ServerError{Reason: "odd-one"}:                "odd-one",
		activation.ErrHostKeyUnverified:                           "主机密钥",
		errors.New("plain failure"):                               "plain failure",
	}
	for err, want := range cases {
		if got := describeEnrollError(err); !strings.Contains(got, want) {
			t.Fatalf("describeEnrollError(%v) = %q, want it to mention %q", err, got, want)
		}
	}
}

// A brand-new device trusts no host key yet, and the enrollment connection is
// the first one it makes: the operator's pinned key has to be in known_hosts
// before the enrollment runs, and only for the pre-seeded server.
func TestActivationFlowPinsTheDeployHostKeyFirst(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found")
	}
	line := "[203.0.113.10]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat("A", 40) + " harness"
	oldHost, oldLine := deploySSHHost, deployKnownHostsLine
	t.Cleanup(func() { deploySSHHost, deployKnownHostsLine = oldHost, oldLine })

	home := isolatedHome(t)
	deploySSHHost, deployKnownHostsLine = "203.0.113.10", line
	kh := filepath.Join(home, ".ssh", "known_hosts")
	cfg := &Config{SSHMode: "ssh", SSHHost: "203.0.113.10", SSHKey: filepath.Join(home, ".ssh", "ccd_tunnel_ed25519")}
	withLauncherStdin(t, "lab-pc\n7F3K-9Q2M-X4WD-8HCP\n")
	pinnedAtEnroll := false
	withEnrollStub(t, func(_ *Config, _, _ string) (activation.Result, error) {
		b, err := os.ReadFile(kh)
		pinnedAtEnroll = err == nil && strings.Contains(string(b), line)
		return activation.Result{Fingerprint: strings.Repeat("ab", 32)}, nil
	})
	out := launcherOut(t)
	if !activationFlow(cfg) || !pinnedAtEnroll {
		t.Fatalf("the host key was not pinned before the enrollment (pinned=%v):\n%s", pinnedAtEnroll, out.text())
	}
	if b, err := os.ReadFile(kh); err != nil || strings.TrimSpace(string(b)) != line {
		t.Fatalf("known_hosts holds %q (%v), want exactly the pinned line", b, err)
	}

	// A configuration that points anywhere else never gets a key from the
	// deployment profile, and without a deployment profile nothing is pinned.
	other := isolatedHome(t)
	deploySSHHost, deployKnownHostsLine = "198.51.100.7", "[198.51.100.7]:22 ssh-ed25519 AAAABBBB other"
	cfg = &Config{SSHMode: "ssh", SSHHost: "203.0.113.10", SSHKey: filepath.Join(other, ".ssh", "ccd_tunnel_ed25519")}
	withLauncherStdin(t, "lab-pc\n7F3K-9Q2M-X4WD-8HCP\n")
	withEnrollStub(t, func(_ *Config, _, _ string) (activation.Result, error) {
		return activation.Result{Fingerprint: strings.Repeat("ab", 32)}, nil
	})
	launcherOut(t)
	activationFlow(cfg)
	deploySSHHost, deployKnownHostsLine = "", ""
	public := isolatedHome(t)
	cfg = &Config{SSHMode: "ssh", SSHHost: "203.0.113.10", SSHKey: filepath.Join(public, ".ssh", "ccd_tunnel_ed25519")}
	withLauncherStdin(t, "lab-pc\n7F3K-9Q2M-X4WD-8HCP\n")
	withEnrollStub(t, func(_ *Config, _, _ string) (activation.Result, error) {
		return activation.Result{Fingerprint: strings.Repeat("ab", 32)}, nil
	})
	launcherOut(t)
	activationFlow(cfg)
	for _, h := range []string{other, public} {
		if _, err := os.Stat(filepath.Join(h, ".ssh", "known_hosts")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: a host key was pinned that the deployment profile does not name", h)
		}
	}
}

func TestActivationFlowGeneratesKeyAndRegisters(t *testing.T) {
	home := isolatedHome(t)
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found")
	}
	key := filepath.Join(home, ".ssh", "ccd_tunnel_ed25519")
	cfg := &Config{SSHMode: "ssh", SSHHost: "203.0.113.10", SSHPort: "22", SSHKey: key}
	withLauncherStdin(t, "lab-pc\n7F3K-9Q2M-X4WD-8HCP\n")
	seen := withEnrollStub(t, func(cfg *Config, deviceName, code string) (activation.Result, error) {
		if cfg.SSHKey != key {
			t.Errorf("stub got cfg.SSHKey %q", cfg.SSHKey)
		}
		return activation.Result{Fingerprint: strings.Repeat("ab", 32)}, nil
	})
	out := launcherOut(t)
	if !activationFlow(cfg) {
		t.Fatalf("flow failed:\n%s", out.text())
	}
	if len(*seen) != 1 || (*seen)[0] != "lab-pc|7F3K-9Q2M-X4WD-8HCP" {
		t.Fatalf("enrollment calls: %v", *seen)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil || !strings.HasSuffix(strings.TrimSpace(string(pub)), " lab-pc") {
		t.Fatalf("device public key missing or mislabeled: %v %q", err, pub)
	}
	// The key must be usable by a BatchMode ssh: no passphrase.
	if b, err := exec.Command("ssh-keygen", "-y", "-P", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("generated key is not passphrase-less: %v\n%s", err, b)
	}
	if !strings.Contains(out.text(), "设备已激活：lab-pc") || strings.Contains(out.text(), "7F3K") {
		t.Fatalf("success not reported, or the code echoed into the transcript:\n%s", out.text())
	}
}

func TestActivationFlowReusesAnExistingKey(t *testing.T) {
	home := isolatedHome(t)
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found")
	}
	key := filepath.Join(home, ".ssh", "k")
	if err := generateDeviceKey(key, "old-name"); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(key)
	cfg := &Config{SSHMode: "ssh", SSHHost: "203.0.113.10", SSHKey: key}
	withLauncherStdin(t, "\n0000000000000000\n") // default name, any code
	seen := withEnrollStub(t, func(*Config, string, string) (activation.Result, error) {
		return activation.Result{AlreadyAuthorized: true}, nil
	})
	out := launcherOut(t)
	if !activationFlow(cfg) {
		t.Fatalf("flow failed:\n%s", out.text())
	}
	after, _ := os.ReadFile(key)
	if string(before) != string(after) {
		t.Fatal("an existing device key must never be replaced")
	}
	host, _ := os.Hostname()
	if len(*seen) != 1 || (*seen)[0] != host+"|0000000000000000" {
		t.Fatalf("existing key should be registered under the default name: %v", *seen)
	}
	if !strings.Contains(out.text(), "无需再次注册") {
		t.Fatalf("already-authorized not reported:\n%s", out.text())
	}
}

func TestActivationFlowCancelRetryAndBadName(t *testing.T) {
	home := isolatedHome(t)
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found")
	}
	cfg := &Config{SSHMode: "ssh", SSHHost: "203.0.113.10", SSHKey: filepath.Join(home, ".ssh", "k1")}
	// cancelled at the code prompt: nothing is sent
	withLauncherStdin(t, "lab-pc\n\n")
	seen := withEnrollStub(t, func(*Config, string, string) (activation.Result, error) {
		return activation.Result{}, activation.ErrCodeRejected
	})
	launcherOut(t)
	if activationFlow(cfg) || len(*seen) != 0 {
		t.Fatalf("a cancelled flow must not enroll anything: %v", *seen)
	}
	// three refusals, then the flow gives up
	withLauncherStdin(t, "lab-pc\n1111-1111-1111-1111\n2222-2222-2222-2222\n3333-3333-3333-3333\n4444-4444-4444-4444\n")
	out := launcherOut(t)
	if activationFlow(cfg) || len(*seen) != 3 {
		t.Fatalf("exactly three attempts expected, got %d", len(*seen))
	}
	if !strings.Contains(out.text(), "无效、已被使用或已过期") || !strings.Contains(out.text(), "方式 2") {
		t.Fatalf("the user must learn why and what the alternative is:\n%s", out.text())
	}
	// a device name the server would refuse is caught before anything is sent
	cfg2 := &Config{SSHMode: "ssh", SSHHost: "203.0.113.10", SSHKey: filepath.Join(home, ".ssh", "k2")}
	withLauncherStdin(t, "bad name\n0000000000000000\n")
	seen = withEnrollStub(t, func(*Config, string, string) (activation.Result, error) {
		return activation.Result{}, nil
	})
	launcherOut(t)
	if activationFlow(cfg2) || len(*seen) != 0 {
		t.Fatalf("an invalid device name must stop the flow: %v", *seen)
	}
	// no server configured
	withLauncherStdin(t, "lab-pc\n0000000000000000\n")
	launcherOut(t)
	if activationFlow(&Config{SSHMode: "ssh", SSHKey: filepath.Join(home, ".ssh", "k3")}) || len(*seen) != 0 {
		t.Fatal("without a server address nothing can be enrolled")
	}
}

func TestRunActivateSavesConfigOnlyOnSuccess(t *testing.T) {
	home := isolatedHome(t)
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found")
	}
	if runActivate(&Config{SSHMode: "direct"}) == 0 {
		t.Fatal("direct mode has nothing to activate")
	}
	if runActivate(&Config{SSHMode: "ssh"}) == 0 {
		t.Fatal("without a server address activation must stop")
	}
	cfg := &Config{SSHMode: "ssh", SSHHost: "203.0.113.10", SSHPort: "22", SSHKey: filepath.Join(home, ".ssh", "k"), CertSHA256: strings.Repeat("a", 64), ExpectedCcdtVer: "0.3.25"}
	withLauncherStdin(t, "lab-pc\n0000000000000000\n")
	withEnrollStub(t, func(*Config, string, string) (activation.Result, error) {
		return activation.Result{}, activation.ErrCodeRejected
	})
	launcherOut(t)
	if runActivate(cfg) == 0 {
		t.Fatal("a rejected code must not report success")
	}
	if _, err := os.Stat(configPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a failed activation must not write the configuration")
	}
	withLauncherStdin(t, "lab-pc\n0000-0000-0000-0000\n")
	withEnrollStub(t, func(*Config, string, string) (activation.Result, error) {
		return activation.Result{Fingerprint: strings.Repeat("ab", 32)}, nil
	})
	launcherOut(t)
	if runActivate(cfg) != 0 {
		t.Fatal("activation should succeed")
	}
	data, err := os.ReadFile(configPath())
	if err != nil || !strings.Contains(string(data), `"ssh_host"`) {
		t.Fatalf("config not written after success: %v\n%s", err, data)
	}
	if strings.Contains(string(data), "enroll_user") {
		t.Fatalf("the default enroll user must not be persisted needlessly:\n%s", data)
	}
}
