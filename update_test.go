package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ---------- helpers ----------

// testHome isolates ~/.ccd, ~/.ssh and the official client's config directory.
func testHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(home, "AppData", "Local"))
	return home
}

// captureOutput redirects launcher notices into a buffer.
func captureOutput(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	old := out
	out = buf
	t.Cleanup(func() { out = old })
	return buf
}

func newTestSigner(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := releasePublicKeyB64
	releasePublicKeyB64 = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { releasePublicKeyB64 = old })
	return priv
}

func signBytes(priv ed25519.PrivateKey, data []byte) []byte {
	return []byte("# ccd release signature (ed25519)\n" + base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data)) + "\n")
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fakeReleaseServer serves the GitHub Releases API and the asset downloads over
// TLS, so the production download path (HTTPS only) is exercised unchanged.
type fakeReleaseServer struct {
	srv        *httptest.Server
	tag        string
	gitee      bool
	prerelease bool
	draft      bool
	files      map[string][]byte
	truncate   map[string]bool
	status     map[string]int
	list       []ghRelease // when set, served verbatim by the Gitee list endpoint
}

func newFakeRelease(t *testing.T, tag string, files map[string][]byte) *fakeReleaseServer {
	t.Helper()
	f := &fakeReleaseServer{
		tag:      tag,
		files:    files,
		truncate: map[string]bool{},
		status:   map[string]int{},
	}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case f.gitee && strings.HasSuffix(r.URL.Path, "/releases"):
			if f.list != nil {
				_ = json.NewEncoder(w).Encode(f.list)
				return
			}
			var assets []ghAsset
			for name, data := range f.files {
				assets = append(assets, ghAsset{
					Name:               name,
					Size:               int64(len(data)),
					BrowserDownloadURL: f.srv.URL + "/download/" + name,
				})
			}
			// Gitee adds the tag archives as assets; they must be ignored.
			assets = append(assets, ghAsset{Name: "v1.0.0.zip", BrowserDownloadURL: f.srv.URL + "/archive/refs/tags/v1.0.0.zip"})
			list := []ghRelease{{TagName: f.tag, Assets: assets, Prerelease: f.prerelease, Draft: f.draft}}
			_ = json.NewEncoder(w).Encode(list)
		case strings.HasSuffix(r.URL.Path, "/releases/latest"):
			var assets []ghAsset
			for name, data := range f.files {
				assets = append(assets, ghAsset{
					Name:               name,
					Size:               int64(len(data)),
					BrowserDownloadURL: f.srv.URL + "/download/" + name,
				})
			}
			rel := ghRelease{TagName: f.tag, Assets: assets, Prerelease: f.prerelease, Draft: f.draft}
			_ = json.NewEncoder(w).Encode(rel)
		case strings.HasPrefix(r.URL.Path, "/download/"):
			name := strings.TrimPrefix(r.URL.Path, "/download/")
			if code, ok := f.status[name]; ok {
				w.WriteHeader(code)
				return
			}
			data, ok := f.files[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if f.truncate[name] {
				w.Header().Set("Content-Length", fmt.Sprint(len(data)))
				_, _ = w.Write(data[:len(data)/2])
				return
			}
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	oldAPI, oldClient := githubAPIBase, updateHTTPClient
	oldHost, oldGitee := downloadHostAllowedFunc, giteeAPIBase
	githubAPIBase = f.srv.URL
	giteeAPIBase = f.srv.URL + "/api/v5"
	updateHTTPClient = f.srv.Client()
	downloadHostAllowedFunc = func(string) bool { return true }
	t.Cleanup(func() {
		githubAPIBase, updateHTTPClient = oldAPI, oldClient
		downloadHostAllowedFunc = oldHost
		giteeAPIBase = oldGitee
	})
	return f
}

// assets returns the fake release's asset list for hand-built lists.
func (f *fakeReleaseServer) assets() []ghAsset {
	var assets []ghAsset
	for name, data := range f.files {
		assets = append(assets, ghAsset{
			Name:               name,
			Size:               int64(len(data)),
			BrowserDownloadURL: f.srv.URL + "/download/" + name,
		})
	}
	return assets
}

// newFakeGiteeRelease serves the Gitee list endpoint shape.
func newFakeGiteeRelease(t *testing.T, tag string, files map[string][]byte) *fakeReleaseServer {
	t.Helper()
	f := newFakeRelease(t, tag, files)
	f.gitee = true
	return f
}

// fakeBinaryContent is what the test binaries "contain"; the version hook
// parses it, so a real file replacement is still what is being asserted.
func fakeBinaryContent(version string) []byte {
	return []byte("CCD " + version + " fake launcher binary\n")
}

func versionFromFakeBinary(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 || fields[0] != "CCD" {
		return "", errors.New("not a launcher binary")
	}
	return fields[1], nil
}

// selfUpdateFixture prepares a fake installed launcher and the version hooks.
func selfUpdateFixture(t *testing.T, installed string) (target string, priv ed25519.PrivateKey) {
	t.Helper()
	testHome(t)
	dir := t.TempDir()
	target = filepath.Join(dir, binaryNameForTests())
	if err := os.WriteFile(target, fakeBinaryContent(installed), 0o755); err != nil {
		t.Fatal(err)
	}
	oldExec := executableFunc
	executableFunc = func() (string, error) { return target, nil }
	oldVer, oldHealth := launcherVersionFunc, basicHealthFunc
	launcherVersionFunc = versionFromFakeBinary
	basicHealthFunc = func(string) error { return nil }
	t.Cleanup(func() {
		executableFunc = oldExec
		launcherVersionFunc, basicHealthFunc = oldVer, oldHealth
	})
	return target, newTestSigner(t)
}

func binaryNameForTests() string {
	if runtime.GOOS == "windows" {
		return "CCD.exe"
	}
	return "ccd"
}

func updateCfg() *Config {
	cfg := defaultConfig()
	cfg.LauncherRepo = "owner/repo"
	cfg.GiteeRepo = "" // isolate GitHub-only tests from the real Gitee repo
	return cfg
}

func updateCfgGitee() *Config {
	cfg := defaultConfig()
	cfg.GiteeRepo = "owner/repo"
	cfg.LauncherRepo = ""
	return cfg
}

// releaseFiles builds a correctly signed release for this platform.
func releaseFiles(priv ed25519.PrivateKey, version string) (map[string][]byte, []byte) {
	bin := fakeBinaryContent(version)
	name, err := assetNameFor(runtime.GOOS, runtime.GOARCH, version)
	if err != nil {
		panic(err)
	}
	sums := renderSHA256SUMS([]signedDigest{{Name: name, SHA256: sha256Hex(bin)}})
	return map[string][]byte{
		name:                 bin,
		"SHA256SUMS":         sums,
		"SHA256SUMS.ed25519": signBytes(priv, sums),
	}, bin
}

func readState(t *testing.T) updateState {
	t.Helper()
	data, err := os.ReadFile(updateStatePath())
	if err != nil {
		t.Fatalf("update state not written: %v", err)
	}
	var st updateState
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// ---------- release lookup ----------

func TestCheckLatestReleaseReportsNewerAndUpToDate(t *testing.T) {
	priv := newTestSigner(t)
	files, _ := releaseFiles(priv, appVersion)
	newFakeRelease(t, "v"+appVersion, files)
	rel, err := checkLatestGitHub("owner/repo")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rel.version() != appVersion {
		t.Fatalf("got %q", rel.version())
	}

	files2, _ := releaseFiles(priv, "9.9.9")
	newFakeRelease(t, "v9.9.9", files2)
	rel, err = checkLatestGitHub("owner/repo")
	if err != nil {
		t.Fatal(err)
	}
	if rel.version() != "9.9.9" {
		t.Fatalf("got %q", rel.version())
	}
}

func TestCheckLatestReleaseRefusesPrereleaseAndBadTag(t *testing.T) {
	priv := newTestSigner(t)
	files, _ := releaseFiles(priv, "1.7.0")
	f := newFakeRelease(t, "v1.7.0", files)
	f.prerelease = true
	if _, err := checkLatestGitHub("owner/repo"); err == nil || !strings.Contains(err.Error(), "prerelease") {
		t.Fatalf("a prerelease must be refused, got %v", err)
	}

	f2 := newFakeRelease(t, "main", files)
	f2.prerelease = false
	if _, err := checkLatestGitHub("owner/repo"); err == nil {
		t.Fatal("a non-version tag must be refused")
	}
}

func TestCheckLatestReleaseReportsRateLimitAndNetworkErrors(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Reset", "1700000000")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	oldAPI, oldClient := githubAPIBase, updateHTTPClient
	githubAPIBase, updateHTTPClient = srv.URL, srv.Client()
	t.Cleanup(func() { githubAPIBase, updateHTTPClient = oldAPI, oldClient })

	_, err := checkLatestGitHub("owner/repo")
	if err == nil || !isRateLimit(err) {
		t.Fatalf("expected a rate-limit error, got %v", err)
	}
	if !strings.Contains(err.Error(), "1700000000") {
		t.Fatalf("the reset time should be reported: %v", err)
	}
}

func TestUpdateCheckFailureNeverAffectsTheInstalledVersion(t *testing.T) {
	captureOutput(t)
	testHome(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	oldAPI, oldClient := githubAPIBase, updateHTTPClient
	githubAPIBase, updateHTTPClient = srv.URL, srv.Client()
	t.Cleanup(func() { githubAPIBase, updateHTTPClient = oldAPI, oldClient })

	if code := runUpdateCheck(updateCfg(), nil); code == 0 {
		t.Fatal("a failed check must report failure")
	}
	// The launcher still starts: the hint is simply absent and nothing throws.
	noteAvailableUpdate(updateCfg())
	st := readState(t)
	if st.LastError == "" {
		t.Fatal("the failure should be recorded for diagnostics")
	}
}

// ---------- self-update ----------

func TestSelfUpdateInstallsVerifiedRelease(t *testing.T) {
	buf := captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	files, newBin := releaseFiles(priv, "1.7.0")
	newFakeRelease(t, "v1.7.0", files)

	if code := runSelfUpdate(updateCfg(), nil); code != 0 {
		t.Fatalf("update failed with %d:\n%s", code, buf.String())
	}
	got, _ := os.ReadFile(target)
	if !bytes.Equal(got, newBin) {
		t.Fatalf("target was not replaced: %q", got)
	}
	prev, err := os.ReadFile(target + ".prev")
	if err != nil {
		t.Fatalf("no rollback copy: %v", err)
	}
	if string(prev) != string(fakeBinaryContent(appVersion)) {
		t.Fatalf("rollback copy is %q", prev)
	}
	st := readState(t)
	if st.InstalledVersion != "1.7.0" || st.PreviousVersion != appVersion {
		t.Fatalf("unexpected state %+v", st)
	}
	if !strings.Contains(buf.String(), "signature verified") || !strings.Contains(buf.String(), "SHA256 verified") {
		t.Fatalf("the output should show what was verified:\n%s", buf.String())
	}
}

func TestSelfUpdateRefusesUnsignedRelease(t *testing.T) {
	buf := captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	files, _ := releaseFiles(priv, "1.7.0")
	delete(files, "SHA256SUMS.ed25519")
	newFakeRelease(t, "v1.7.0", files)

	if code := runSelfUpdate(updateCfg(), nil); code == 0 {
		t.Fatalf("an unsigned release must not install:\n%s", buf.String())
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(fakeBinaryContent(appVersion)) {
		t.Fatal("the binary was replaced by an unsigned release")
	}
}

func TestSelfUpdateRefusesSignatureFromAnotherKey(t *testing.T) {
	buf := captureOutput(t)
	target, _ := selfUpdateFixture(t, appVersion)
	other := newTestSigner(t) // replaces the trusted key
	trusted := newTestSigner(t)
	_ = other
	files, _ := releaseFiles(trusted, "1.7.0")
	newFakeRelease(t, "v1.7.0", files)
	// Sign with a key the binary does not trust.
	roguePub, roguePriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = roguePub
	sums := files["SHA256SUMS"]
	files["SHA256SUMS.ed25519"] = signBytes(roguePriv, sums)

	if code := runSelfUpdate(updateCfg(), nil); code == 0 {
		t.Fatalf("a signature from another key must be refused:\n%s", buf.String())
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(fakeBinaryContent(appVersion)) {
		t.Fatal("the binary was replaced despite a bad signature")
	}
}

func TestSelfUpdateRefusesSHA256Mismatch(t *testing.T) {
	buf := captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	files, _ := releaseFiles(priv, "1.7.0")
	// Keep the signed digest list but serve different bytes.
	name, _ := assetNameFor(runtime.GOOS, runtime.GOARCH, "1.7.0")
	files[name] = []byte("CCD 1.7.0 tampered\n")
	newFakeRelease(t, "v1.7.0", files)

	if code := runSelfUpdate(updateCfg(), nil); code == 0 {
		t.Fatalf("a digest mismatch must abort:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "SHA256 mismatch") {
		t.Fatalf("the reason should be explicit:\n%s", buf.String())
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(fakeBinaryContent(appVersion)) {
		t.Fatal("the binary was replaced despite a digest mismatch")
	}
}

func TestSelfUpdateRefusesTruncatedDownload(t *testing.T) {
	buf := captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	files, _ := releaseFiles(priv, "1.7.0")
	f := newFakeRelease(t, "v1.7.0", files)
	name, _ := assetNameFor(runtime.GOOS, runtime.GOARCH, "1.7.0")
	f.truncate[name] = true

	if code := runSelfUpdate(updateCfg(), nil); code == 0 {
		t.Fatalf("a truncated download must abort:\n%s", buf.String())
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(fakeBinaryContent(appVersion)) {
		t.Fatal("the binary was replaced after a truncated download")
	}
}

func TestSelfUpdateRefusesWrongPlatformArtifact(t *testing.T) {
	buf := captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	// A release that only publishes the other platform.
	other := "ccd-1.7.0-linux-amd64"
	if runtime.GOOS == "linux" {
		other = "ccd-1.7.0-windows-amd64.exe"
	}
	bin := fakeBinaryContent("1.7.0")
	sums := renderSHA256SUMS([]signedDigest{{Name: other, SHA256: sha256Hex(bin)}})
	newFakeRelease(t, "v1.7.0", map[string][]byte{
		other:                bin,
		"SHA256SUMS":         sums,
		"SHA256SUMS.ed25519": signBytes(priv, sums),
	})

	if code := runSelfUpdate(updateCfg(), nil); code == 0 {
		t.Fatalf("a release without this platform's artifact must be refused:\n%s", buf.String())
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(fakeBinaryContent(appVersion)) {
		t.Fatal("the binary was replaced by a wrong-platform artifact")
	}
}

func TestSelfUpdateRefusesDowngrade(t *testing.T) {
	buf := captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	files, _ := releaseFiles(priv, "1.5.0")
	newFakeRelease(t, "v1.5.0", files)

	if code := runSelfUpdate(updateCfg(), nil); code == 0 {
		t.Fatalf("an older release must not replace a newer launcher:\n%s", buf.String())
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(fakeBinaryContent(appVersion)) {
		t.Fatal("the launcher was downgraded")
	}
}

func TestSelfUpdateIsANoOpOnTheSameVersion(t *testing.T) {
	buf := captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	files, _ := releaseFiles(priv, appVersion)
	newFakeRelease(t, "v"+appVersion, files)

	if code := runSelfUpdate(updateCfg(), nil); code != 0 {
		t.Fatalf("same-version update should succeed as a no-op: %d\n%s", code, buf.String())
	}
	if !strings.Contains(buf.String(), "nothing to do") {
		t.Fatalf("expected a no-op message:\n%s", buf.String())
	}
	if _, err := os.Stat(target + ".prev"); err == nil {
		t.Fatal("a no-op update must not create a rollback copy")
	}
}

func TestSelfUpdateRollsBackWhenHealthCheckFails(t *testing.T) {
	buf := captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	files, _ := releaseFiles(priv, "1.7.0")
	newFakeRelease(t, "v1.7.0", files)
	launcherVersionFunc = func(path string) (string, error) {
		return "", errors.New("the new binary does not start")
	}

	if code := runSelfUpdate(updateCfg(), nil); code == 0 {
		t.Fatalf("a failed health check must fail the update:\n%s", buf.String())
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(fakeBinaryContent(appVersion)) {
		t.Fatalf("the previous binary was not restored: %q", got)
	}
	if !strings.Contains(buf.String(), "previous launcher restored") {
		t.Fatalf("the rollback should be reported:\n%s", buf.String())
	}
}

func TestSelfUpdateRefusesWhileAnotherSessionRuns(t *testing.T) {
	buf := captureOutput(t)
	testHome(t)
	pid := startSleepingHelper(t)
	dir := filepath.Dir(configPath())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "session.lock"), []byte(fmt.Sprint(pid)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runSelfUpdate(updateCfg(), nil); code == 0 {
		t.Fatalf("an update must not run while a session is active:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "another CCD session is running") {
		t.Fatalf("the reason should be explicit:\n%s", buf.String())
	}
}

func TestSelfUpdateRefusesConcurrentUpdate(t *testing.T) {
	buf := captureOutput(t)
	testHome(t)
	if _, err := ensureStateDir(); err != nil {
		t.Fatal(err)
	}
	// A lock held by a live process (this one) means another update is running.
	if err := os.WriteFile(statePath(updateLockName), []byte(fmt.Sprintf("%d %s\n", os.Getpid(), time.Now().Format(time.RFC3339))), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := acquireUpdateLock()
	if err == nil || !strings.Contains(err.Error(), "another update is already running") {
		t.Fatalf("expected the lock to be refused, got %v", err)
	}
	if !strings.Contains(buf.String(), "") { // keep buf used
		t.Fatal("unreachable")
	}
}

// ---------- rollback ----------

func TestRollbackRestoresPreviousBinary(t *testing.T) {
	buf := captureOutput(t)
	target, _ := selfUpdateFixture(t, "1.7.0")
	if err := os.WriteFile(target+".prev", fakeBinaryContent("1.6.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldVersion := appVersion
	appVersion = "1.7.0"
	t.Cleanup(func() { appVersion = oldVersion })

	if code := runRollback(updateCfg(), nil); code != 0 {
		t.Fatalf("rollback failed with %d:\n%s", code, buf.String())
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(fakeBinaryContent("1.6.0")) {
		t.Fatalf("target is %q", got)
	}
}

func TestRollbackRefusesWithoutPreviousBinary(t *testing.T) {
	buf := captureOutput(t)
	selfUpdateFixture(t, appVersion)
	if code := runRollback(updateCfg(), nil); code == 0 {
		t.Fatalf("rollback without a previous binary must fail:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "no previous launcher") {
		t.Fatalf("the reason should be explicit:\n%s", buf.String())
	}
}

func TestRollbackRefusesWhenPreviousIsNotOlder(t *testing.T) {
	buf := captureOutput(t)
	target, _ := selfUpdateFixture(t, appVersion)
	if err := os.WriteFile(target+".prev", fakeBinaryContent("9.9.9"), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := runRollback(updateCfg(), nil); code == 0 {
		t.Fatalf("a newer rollback copy must be refused:\n%s", buf.String())
	}
	if !strings.Contains(buf.String(), "that is an upgrade") {
		t.Fatalf("the reason should be explicit:\n%s", buf.String())
	}
}

// ---------- background check ----------

func TestBackgroundCheckCachesAndOnlyPrintsFromCache(t *testing.T) {
	buf := captureOutput(t)
	testHome(t)
	priv := newTestSigner(t)
	files, _ := releaseFiles(priv, "9.9.9")
	newFakeRelease(t, "v9.9.9", files)

	maybeBackgroundUpdateCheck(updateCfg(), nil)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st := loadUpdateState(); st.LatestVersion == "9.9.9" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the background check did not write its cache")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if strings.Contains(buf.String(), "is available") {
		t.Fatalf("the background check must not print mid-start:\n%s", buf.String())
	}
	if !noteAvailableUpdate(updateCfg()) {
		t.Fatal("the next start should print the cached hint")
	}
	if !strings.Contains(buf.String(), "run `ccd update`") {
		t.Fatalf("the hint should tell the user what to run:\n%s", buf.String())
	}
}

func TestBackgroundCheckIsDisabledByConfigAndFreshness(t *testing.T) {
	testHome(t)
	priv := newTestSigner(t)
	files, _ := releaseFiles(priv, "9.9.9")
	f := newFakeRelease(t, "v9.9.9", files)
	off := false
	cfg := updateCfg()
	cfg.UpdateCheck = &off
	maybeBackgroundUpdateCheck(cfg, nil)
	time.Sleep(200 * time.Millisecond)
	if st := loadUpdateState(); st.LatestVersion != "" {
		t.Fatal("a disabled check must not contact GitHub")
	}

	// Fresh cache: no second request.
	on := true
	cfg.UpdateCheck = &on
	maybeBackgroundUpdateCheck(cfg, nil)
	deadline := time.Now().Add(3 * time.Second)
	for loadUpdateState().LatestVersion != "9.9.9" {
		if time.Now().After(deadline) {
			t.Fatal("first check did not complete")
		}
		time.Sleep(20 * time.Millisecond)
	}
	before := loadUpdateState().CheckedAt
	f.status["/repos/owner/repo/releases/latest"] = 500 // a second call would fail
	maybeBackgroundUpdateCheck(cfg, nil)
	time.Sleep(200 * time.Millisecond)
	if after := loadUpdateState().CheckedAt; after != before {
		t.Fatalf("a fresh cache must suppress the request: %q -> %q", before, after)
	}
}

// ---------- credentials, config, deployment data ----------

func TestCredentialFilesAreUntouchedByASelfUpdate(t *testing.T) {
	captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	home := os.Getenv("HOME")

	cfgPath := filepath.Join(home, ".ccd", "config.json")
	keyPath := filepath.Join(home, ".ssh", "ccd_tunnel_ed25519")
	ccdtCfg := filepath.Join(home, ".config", "ccdt", "config.json")
	for _, p := range []string{cfgPath, keyPath, ccdtCfg} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	configBody := `{"ssh_mode":"ssh","ssh_host":"203.0.113.9","cert_sha256":"` + strings.Repeat("ab", 32) + `","expected_ccdt_version":"0.3.25","future_field":{"keep":"me"}}`
	files := map[string]string{
		cfgPath: configBody,
		keyPath: "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n-----END OPENSSH PRIVATE KEY-----\n",
		ccdtCfg: `{"current":"wss://127.0.0.1:8787/ws","servers":[{"url":"wss://127.0.0.1:8787/ws","fingerprint":"` + strings.Repeat("AB:", 31) + `AB"}],"token":"fixture-token-not-real"}`,
	}
	before := map[string]string{}
	for p, body := range files {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		before[p] = sha256Hex([]byte(body))
	}

	release, _ := releaseFiles(priv, "1.7.0")
	newFakeRelease(t, "v1.7.0", release)
	if code := runSelfUpdate(updateCfg(), nil); code != 0 {
		t.Fatalf("update failed: %d", code)
	}
	// The SSH key and the official client's saved login must be byte-identical.
	for _, p := range []string{keyPath, ccdtCfg} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s disappeared: %v", p, err)
		}
		if sha256Hex(data) != before[p] {
			t.Fatalf("%s was modified by the launcher update", p)
		}
	}
	// The launcher config may gain a missing field (migration), but every
	// existing value and every unknown field must survive.
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("config disappeared: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("config is not valid JSON after the update: %v", err)
	}
	for key, want := range map[string]string{
		"ssh_mode":              `"ssh"`,
		"ssh_host":              `"203.0.113.9"`,
		"cert_sha256":           `"` + strings.Repeat("ab", 32) + `"`,
		"expected_ccdt_version": `"0.3.25"`,
		"future_field":          `{"keep":"me"}`,
	} {
		got := string(m[key])
		if key == "future_field" {
			var nested map[string]string
			if json.Unmarshal(m[key], &nested) != nil || nested["keep"] != "me" {
				t.Fatalf("unknown config field lost: %s", got)
			}
			continue
		}
		if got != want {
			t.Fatalf("config field %s changed: %s != %s", key, got, want)
		}
	}
	if st, _ := os.Stat(cfgPath); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("config mode changed to %v", st.Mode().Perm())
	}
	_ = target
}

func TestSaveConfigPreservesUnknownFieldsModeAndIsAtomic(t *testing.T) {
	testHome(t)
	if err := os.MkdirAll(filepath.Dir(configPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	body := `{"ssh_mode":"ssh","ssh_host":"203.0.113.9","cert_sha256":"` + strings.Repeat("cd", 32) + `","expected_ccdt_version":"0.3.25","release_version":"0.3.25","release_repo":"sun168567/cc-desk-tunnel","future_field":{"keep":"me"},"another":42}`
	if err := os.WriteFile(configPath(), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := loadConfig()
	cfg.LauncherRepo = "owner/repo"
	if err := saveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(configPath())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("the config is not valid JSON: %v\n%s", err, data)
	}
	if string(m["future_field"]) != `{"keep":"me"}` {
		var nested map[string]string
		if err := json.Unmarshal(m["future_field"], &nested); err != nil || nested["keep"] != "me" {
			t.Fatalf("unknown field lost: %s", m["future_field"])
		}
	}
	if string(m["another"]) != "42" {
		t.Fatalf("unknown scalar lost: %s", m["another"])
	}
	if !strings.Contains(string(data), `"launcher_repo": "owner/repo"`) {
		t.Fatalf("known field not written: %s", data)
	}
	if st, _ := os.Stat(configPath()); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("mode changed to %v", st.Mode().Perm())
	}
	if matches, _ := filepath.Glob(filepath.Join(filepath.Dir(configPath()), ".*.tmp-*")); len(matches) != 0 {
		t.Fatalf("temporary files left behind: %v", matches)
	}
	if _, err := os.Stat(configBackupPath()); err != nil {
		t.Fatalf("no backup of the previous config: %v", err)
	}
}

func TestMigrateConfigAddsNewFieldsWithoutTouchingTheRest(t *testing.T) {
	testHome(t)
	if err := os.MkdirAll(filepath.Dir(configPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	old := `{"ssh_mode":"ssh","ssh_host":"203.0.113.9","cert_sha256":"` + strings.Repeat("ef", 32) + `","expected_ccdt_version":"0.3.25","future_field":"keep"}`
	if err := os.WriteFile(configPath(), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := loadConfig()
	if err := migrateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(configPath())
	if !strings.Contains(string(data), `"future_field": "keep"`) {
		t.Fatalf("unknown field lost: %s", data)
	}
	if !strings.Contains(string(data), `"launcher_repo"`) {
		t.Fatalf("new field missing: %s", data)
	}
	if !strings.Contains(string(data), `"expected_ccdt_version": "0.3.25"`) {
		t.Fatalf("existing pin changed: %s", data)
	}
}

func TestPublicBuildHasNoDeploymentProfile(t *testing.T) {
	if deployPreseeded() {
		t.Fatal("the source build must not carry a deployment profile")
	}
	cfg := defaultConfig()
	if cfg.SSHHost != "" || cfg.CertSHA256 != "" {
		t.Fatalf("a public build must not preseed a server: %+v", cfg)
	}
}

// ---------- platform replacement ----------

func TestWindowsReplacesARunningExecutable(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only file-lock behaviour")
	}
	testHome(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "CCD.exe")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, data, 0o755); err != nil {
		t.Fatal(err)
	}
	// Run the copy so the image is mapped while it is replaced.
	cmd := exec.Command(target, "-test.run=TestHelperSleepingProcess")
	cmd.Env = append(os.Environ(), "CCD_TEST_SLEEP=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	time.Sleep(300 * time.Millisecond)

	staged := filepath.Join(dir, "staged.exe")
	if err := os.WriteFile(staged, fakeBinaryContent("1.7.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	previous, err := replaceLauncherBinary(target, staged)
	if err != nil {
		t.Fatalf("replacing a running executable failed: %v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(fakeBinaryContent("1.7.0")) {
		t.Fatalf("target content is %q", got)
	}
	if _, err := os.Stat(previous); err != nil {
		t.Fatalf("the running image should have been kept as the rollback copy: %v", err)
	}
}

func TestCleanupStaleUpdateFilesKeepsFreshStagingDirs(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "ccd")
	if err := os.WriteFile(target, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(dir, ".ccd-update-fresh")
	old := filepath.Join(dir, ".ccd-update-old")
	for _, d := range []string{fresh, old} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target+".failed", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupStaleUpdateFiles(target)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("an old staging directory should be removed")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("a fresh staging directory belongs to a running update and must stay")
	}
	if _, err := os.Stat(target + ".failed"); !os.IsNotExist(err) {
		t.Fatal("the rejected binary should be removed")
	}
}

// ---------- helper process ----------

func startSleepingHelper(t *testing.T) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperSleepingProcess")
	cmd.Env = append(os.Environ(), "CCD_TEST_SLEEP=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})
	return cmd.Process.Pid
}

func TestHelperSleepingProcess(t *testing.T) {
	if os.Getenv("CCD_TEST_SLEEP") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
}

// ---------- end to end with real binaries ----------

func nextPatchVersion(t *testing.T, v string) string {
	t.Helper()
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected version %q", v)
	}
	n := 0
	if _, err := fmt.Sscanf(parts[2], "%d", &n); err != nil {
		t.Fatalf("unexpected version %q", v)
	}
	return parts[0] + "." + parts[1] + "." + fmt.Sprint(n+1)
}

func buildLauncherForTest(t *testing.T, out, version string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-X main.appVersion="+version, "-o", out, ".")
	cmd.Dir = "."
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building launcher %s failed: %v\n%s", version, err, data)
	}
}

// TestSelfUpdateEndToEndWithRealBinaries exercises the production code path:
// a real launcher binary is replaced by another real launcher binary and the
// post-install health check runs the new binary (`-version`) for real.
func TestSelfUpdateEndToEndWithRealBinaries(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two launcher binaries")
	}
	captureOutput(t)
	testHome(t)
	dir := t.TempDir()
	target := filepath.Join(dir, binaryNameForTests())
	buildLauncherForTest(t, target, appVersion)
	newVer := nextPatchVersion(t, appVersion)
	newBin := filepath.Join(dir, "new"+filepath.Ext(binaryNameForTests()))
	buildLauncherForTest(t, newBin, newVer)

	oldExec := executableFunc
	executableFunc = func() (string, error) { return target, nil }
	t.Cleanup(func() { executableFunc = oldExec })

	priv := newTestSigner(t)
	name, err := assetNameFor(runtime.GOOS, runtime.GOARCH, newVer)
	if err != nil {
		t.Skip("platform without a self-update artifact")
	}
	data, err := os.ReadFile(newBin)
	if err != nil {
		t.Fatal(err)
	}
	sums := renderSHA256SUMS([]signedDigest{{Name: name, SHA256: sha256Hex(data)}})
	newFakeRelease(t, "v"+newVer, map[string][]byte{
		name:                 data,
		"SHA256SUMS":         sums,
		"SHA256SUMS.ed25519": signBytes(priv, sums),
	})

	if code := runSelfUpdate(updateCfg(), nil); code != 0 {
		t.Fatalf("end-to-end update failed with %d", code)
	}
	got, err := launcherVersionOf(target)
	if err != nil {
		t.Fatalf("the installed binary does not run: %v", err)
	}
	if got != newVer {
		t.Fatalf("installed binary reports %s, want %s", got, newVer)
	}
	prev, err := launcherVersionOf(target + ".prev")
	if err != nil || prev != appVersion {
		t.Fatalf("rollback copy reports %q err=%v, want %s", prev, err, appVersion)
	}
}

func TestUpdateCheckMigratesAnOldConfigWithoutLosingFields(t *testing.T) {
	buf := captureOutput(t)
	testHome(t)
	priv := newTestSigner(t)
	files, _ := releaseFiles(priv, "1.7.0")
	newFakeRelease(t, "v1.7.0", files)

	if err := os.MkdirAll(filepath.Dir(configPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	old := `{"ssh_mode":"ssh","ssh_host":"203.0.113.9","expected_ccdt_version":"0.3.25","future_field":{"keep":"me"}}`
	if err := os.WriteFile(configPath(), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := loadConfig()
	cfg.LauncherRepo = "owner/repo" // the build profile; the file has no such field
	if code := runUpdateCheck(cfg, nil); code != 0 {
		t.Fatalf("check failed: %d\n%s", code, buf.String())
	}
	data, _ := os.ReadFile(configPath())
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("config is not valid JSON: %v", err)
	}
	if string(m["future_field"]) == "" {
		t.Fatalf("unknown field lost: %s", data)
	}
	if _, ok := m["launcher_repo"]; !ok {
		t.Fatalf("launcher_repo was not migrated: %s", data)
	}
	if !strings.Contains(string(data), `"expected_ccdt_version": "0.3.25"`) {
		t.Fatalf("the pinned official version changed: %s", data)
	}
}
