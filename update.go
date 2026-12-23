package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Launcher self-update.
//
// Trust model:
//   - the release repository is a setting (owner/repo), not a URL taken from
//     the network;
//   - the release must be a published, non-prerelease, non-draft GitHub
//     Release; a branch file is never an update source;
//   - the binary is only installed after the detached Ed25519 signature over
//     SHA256SUMS verifies against the key compiled into this binary, and the
//     binary's own SHA256 matches the signed list;
//   - the new binary must run and report the expected version before the
//     previous one is discarded; otherwise it is rolled back automatically;
//   - an update never kills processes, never touches the tunnel, never
//     installs a prerelease and never downgrades automatically.

const (
	updateStateName = "update-state.json"
	updateLockName  = "update.lock"

	defaultUpdateCheckHours = 24
	maxReleaseDownloadBytes = 512 << 20
)

var (
	// Test hooks. Production values are the real GitHub API and the real
	// executable.
	githubAPIBase       = "https://api.github.com"
	updateHTTPClient    = &http.Client{Timeout: 45 * time.Second}
	executableFunc      = os.Executable
	nowFunc             = time.Now
	launcherVersionFunc = launcherVersionOf
	basicHealthFunc     = basicHealthCheck
)

var launcherRepoRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// launcherRepoDefault is the repository a private build points at. Public
// source has no owner baked in: the user sets `launcher_repo` in the config.
func launcherRepoDefault() string { return deployLauncherRepo }

func launcherRepo(cfg *Config) string {
	if cfg != nil && strings.TrimSpace(cfg.LauncherRepo) != "" {
		return strings.TrimSpace(cfg.LauncherRepo)
	}
	return launcherRepoDefault()
}

func updateCheckEnabled(cfg *Config) bool {
	if cfg == nil || cfg.UpdateCheck == nil {
		return true
	}
	return *cfg.UpdateCheck
}

func updateCheckInterval(cfg *Config) time.Duration {
	h := defaultUpdateCheckHours
	if cfg != nil && cfg.UpdateCheckHours > 0 {
		h = cfg.UpdateCheckHours
	}
	return time.Duration(h) * time.Hour
}

// ---------- persisted state ----------

type updateState struct {
	CheckedAt        string `json:"checked_at,omitempty"`
	Source           string `json:"source,omitempty"`
	LatestVersion    string `json:"latest_version,omitempty"`
	LatestTag        string `json:"latest_tag,omitempty"`
	Repo             string `json:"repo,omitempty"`
	LastError        string `json:"last_error,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	PreviousVersion  string `json:"previous_version,omitempty"`
	InstalledAt      string `json:"installed_at,omitempty"`
}

func updateStatePath() string { return statePath(updateStateName) }

func loadUpdateState() updateState {
	var st updateState
	data, err := os.ReadFile(updateStatePath())
	if err != nil {
		return st
	}
	_ = json.Unmarshal(data, &st)
	return st
}

func saveUpdateState(st updateState) {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = writeFileAtomic(updateStatePath(), append(data, '\n'), 0o600)
}

// ---------- GitHub Releases ----------

type ghAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	CreatedAt   string    `json:"created_at"`
	Body        string    `json:"body"`
	Assets      []ghAsset `json:"assets"`

	// Source is "gitee" or "github"; it is not part of either API response.
	Source string `json:"-"`
}

func (r *ghRelease) version() string { return strings.TrimPrefix(strings.TrimSpace(r.TagName), "v") }

func (r *ghRelease) asset(name string) (ghAsset, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return ghAsset{}, false
}

type httpStatusError struct {
	Code  int
	URL   string
	Reset string
}

func (e *httpStatusError) Error() string {
	switch e.Code {
	case http.StatusTooManyRequests:
		return fmt.Sprintf("release API rate limit reached (HTTP 429%s)", resetSuffix(e.Reset))
	case http.StatusForbidden:
		if e.Reset != "" {
			return fmt.Sprintf("release API refused the request (HTTP 403, rate limit resets at %s)", e.Reset)
		}
		return "release API refused the request (HTTP 403)"
	case http.StatusNotFound:
		return "no published release found (HTTP 404)"
	default:
		return fmt.Sprintf("release API returned HTTP %d", e.Code)
	}
}

func resetSuffix(reset string) string {
	if reset == "" {
		return ""
	}
	return ", resets at " + reset
}

func isRateLimit(err error) bool {
	var se *httpStatusError
	if errors.As(err, &se) {
		return se.Code == http.StatusTooManyRequests || se.Code == http.StatusForbidden
	}
	return false
}

// assetNameFor is the exact file name this platform expects in a release.
func assetNameFor(goos, goarch, ver string) (string, error) {
	switch goos + "/" + goarch {
	case "windows/amd64":
		return "ccd-" + ver + "-windows-amd64.exe", nil
	case "linux/amd64":
		return "ccd-" + ver + "-linux-amd64", nil
	case "linux/arm64":
		return "ccd-" + ver + "-linux-arm64", nil
	case "darwin/amd64", "darwin/arm64":
		return "", fmt.Errorf("launcher self-update is not published for %s/%s yet", goos, goarch)
	default:
		return "", fmt.Errorf("launcher self-update is not supported on %s/%s", goos, goarch)
	}
}

// ---------- download ----------

func downloadToFile(url, dst string, maxBytes int64) (int64, string, error) {
	return downloadToFileContext(context.Background(), url, dst, maxBytes)
}

func downloadToFileContext(ctx context.Context, url, dst string, maxBytes int64) (int64, string, error) {
	if !strings.HasPrefix(url, "https://") {
		return 0, "", fmt.Errorf("refusing a non-HTTPS download URL: %s", url)
	}
	if u, err := neturl.Parse(url); err != nil || !downloadHostAllowedFunc(u.Hostname()) {
		return 0, "", fmt.Errorf("refusing a download from an unexpected host: %s", url)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", appName+"/"+appVersion)
	resp, err := updateHTTPClient.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, "", &httpStatusError{Code: resp.StatusCode, URL: url, Reset: resp.Header.Get("X-RateLimit-Reset")}
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxBytes+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(dst)
		return 0, "", fmt.Errorf("download interrupted after %d bytes: %w", n, err)
	}
	if n > maxBytes {
		_ = os.Remove(dst)
		return 0, "", fmt.Errorf("download exceeds the %d byte limit — ABORTED", maxBytes)
	}
	if resp.ContentLength > 0 && n != resp.ContentLength {
		_ = os.Remove(dst)
		return 0, "", fmt.Errorf("download is incomplete: got %d of %d bytes", n, resp.ContentLength)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func fetchReleaseBytes(rel *ghRelease, name string, maxBytes int64) ([]byte, error) {
	return fetchReleaseBytesContext(context.Background(), rel, name, maxBytes)
}

func fetchReleaseBytesContext(ctx context.Context, rel *ghRelease, name string, maxBytes int64) ([]byte, error) {
	a, ok := rel.asset(name)
	if !ok {
		return nil, fmt.Errorf("release %s does not publish %s", rel.TagName, name)
	}
	dir, err := ensureStateDir()
	if err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpName)
	if _, _, err := downloadToFileContext(ctx, a.BrowserDownloadURL, tmpName, maxBytes); err != nil {
		return nil, err
	}
	return os.ReadFile(tmpName)
}

// ---------- locks and guards ----------

// interactiveSessionBusy reports whether another launcher instance is holding
// an interactive CCD session. Replacing the launcher while a research session
// runs is exactly what the update must not do.
func interactiveSessionBusy() (bool, string) {
	p := filepath.Join(filepath.Dir(configPath()), "session.lock")
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, ""
	}
	if err != nil {
		return true, "cannot verify the current session lock"
	}
	var pid int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &pid); err != nil || pid <= 0 {
		return true, "invalid session lock; refusing to update"
	}
	if !processAlive(pid) {
		return false, ""
	}
	return true, fmt.Sprintf("another CCD session is running (PID %d); the launcher never replaces itself or the official client while a session is active — exit that session first", pid)
}

// Shared by CLI and GUI for their lifetime. Kernel locks are released on exit,
// including a crash. Keep the inode in place, even when nobody holds it.
func activityLock(exclusive bool) (func(), error) {
	dir, err := ensureStateDir()
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "activity.lock"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	if err := lockActivity(f, exclusive); err != nil {
		f.Close()
		return nil, fmt.Errorf("another update is already running or a CCD client is active: %w", err)
	}
	return func() { _ = f.Close() }, nil
}

func updateAllowed(cfg *Config) error {
	if busy, why := interactiveSessionBusy(); busy {
		return errors.New(why)
	}
	if cfg != nil {
		path, _ := leasePaths(cfg.localPort())
		if lease, ok := readTunnelLease(path); ok {
			if n := len(pruneHolders(lease.Holders, 0, lease.HolderStarts)); n != 0 {
				return fmt.Errorf("shared tunnel currently in use by %d client(s); no tunnel is closed; exit before updating", n)
			}
		} else if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			return errors.New("unable to verify tunnel lease")
		}
	}
	return nil
}

func beginUpdate(cfg *Config) (func(), error) {
	unlock, err := acquireUpdateLock()
	if err != nil {
		return nil, err
	}
	if err := updateAllowed(cfg); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

func acquireUpdateLock() (func(), error) {
	release, err := activityLock(true)
	if err != nil {
		return nil, err
	}
	legacy, err := legacyUpdateLock()
	if err != nil {
		release()
		return nil, err
	}
	return func() { legacy(); release() }, nil
}

func legacyUpdateLock() (func(), error) {
	dir, err := ensureStateDir()
	if err != nil {
		return nil, err
	}
	p := filepath.Join(dir, updateLockName)
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, writeErr := fmt.Fprintf(f, "%d %s\n", os.Getpid(), nowFunc().Format(time.RFC3339))
			if closeErr := f.Close(); writeErr != nil || closeErr != nil {
				_ = os.Remove(p)
				return nil, errors.New("cannot write update lock")
			}
			return func() { _ = os.Remove(p) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("cannot create %s: %w", p, err)
		}
		data, _ := os.ReadFile(p)
		fields := strings.Fields(string(data))
		pid := 0
		if len(fields) > 0 {
			fmt.Sscanf(fields[0], "%d", &pid)
		}
		if pid <= 0 || processAlive(pid) {
			return nil, fmt.Errorf("another update is already running (PID %d, lock %s) — wait for it to finish", pid, p)
		}
		_ = os.Remove(p)
	}
	return nil, fmt.Errorf("cannot take the update lock %s", p)
}

// ---------- version health ----------

// launcherVersionOf runs `-version` on a binary and returns the version it
// reports. It makes no network or model request.
func launcherVersionOf(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	outBytes, err := exec.CommandContext(ctx, path, "-version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s -version failed: %w (%s)", path, err, strings.TrimSpace(string(outBytes)))
	}
	fields := strings.Fields(string(outBytes))
	if len(fields) < 2 || fields[0] != appName {
		return "", fmt.Errorf("%s -version printed an unexpected answer: %q", path, strings.TrimSpace(string(outBytes)))
	}
	return fields[1], nil
}

// verifyLauncherBinary is the post-install health gate: the new binary must
// run and report the version it claims to be.
func verifyLauncherBinary(path, want string) error {
	got, err := launcherVersionFunc(path)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("the new binary reports version %s, expected %s", got, want)
	}
	return nil
}

// basicHealthCheck runs the read-only `-check` of the new binary. A failure is
// reported but does not roll the update back: `-check` also inspects the
// tunnel, which may legitimately be down.
func basicHealthCheck(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-check")
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	return cmd.Run()
}

// ---------- commands ----------

func selfBinaryPath() (string, error) {
	exe, err := executableFunc()
	if err != nil {
		return "", fmt.Errorf("cannot locate this executable: %w", err)
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return "", err
	}
	if st, err := os.Stat(exe); err != nil || st.IsDir() {
		return "", fmt.Errorf("this executable (%s) is not a regular file", exe)
	}
	return exe, nil
}

func printUpdateCheckResult(cfg *Config, rel *ghRelease) {
	ver := rel.version()
	cmp, _ := compareVersions(ver, appVersion)
	outf("[i] launcher %s (%s/%s), update source %s\n", appVersion, runtime.GOOS, runtime.GOARCH, describeSources(cfg))
	outf("[i] newest published release: %s from %s (%s)\n", rel.TagName, rel.Source, rel.version())
	switch {
	case cmp > 0:
		outf("[*] a newer launcher is available: %s -> %s\n", appVersion, ver)
		outln("    run `ccd update` to install it (Ed25519-signed release, verified before install)")
	case cmp == 0:
		outf("[+] already up to date (%s is the newest published release)\n", ver)
	default:
		outf("[i] the release channel is older (%s) than this launcher (%s); automatic downgrade is refused\n", ver, appVersion)
	}
}

// runUpdateCheck implements `ccd update --check`.
func runUpdateCheck(cfg *Config, log *Logger) int {
	_ = migrateConfig(cfg)
	if len(releaseSources(cfg)) == 0 {
		outln("[!] no update source is configured.")
		outln("    set \"gitee_repo\" (or \"launcher_repo\" for a GitHub mirror) in ~/.ccd/config.json")
		return 1
	}
	rel, warnings, err := checkLatestRelease(cfg)
	for _, w := range warnings {
		outf("[i] source unavailable: %s\n", w)
	}
	st := loadUpdateState()
	if err != nil {
		st.Repo = describeSources(cfg)
		st.LastError = err.Error()
		saveUpdateState(st)
		if isRateLimit(err) {
			outf("[!] a release API is rate limiting this machine: %v\n", err)
			outln("    the launcher keeps working with the installed version; try again later")
		} else {
			outf("[!] cannot check for updates: %v\n", err)
			outln("    an unreachable source never blocks this launcher; the installed version keeps working")
		}
		log.logf("update check failed: %v", err)
		return 1
	}
	st.CheckedAt = nowFunc().UTC().Format(time.RFC3339)
	st.LatestVersion = rel.version()
	st.LatestTag = rel.TagName
	st.Source = rel.Source
	st.Repo = describeSources(cfg)
	st.LastError = ""
	saveUpdateState(st)
	printUpdateCheckResult(cfg, rel)
	return 0
}

// runSelfUpdate implements `ccd update`.
func runSelfUpdate(cfg *Config, log *Logger) int {
	unlock, err := beginUpdate(cfg)
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	defer unlock()
	if len(releaseSources(cfg)) == 0 {
		outln("[!] no update source is configured; nothing to update from.")
		outln("    set \"gitee_repo\" (or \"launcher_repo\" for a GitHub mirror) in ~/.ccd/config.json")
		return 1
	}
	_ = migrateConfig(cfg)
	target, err := selfBinaryPath()
	if err != nil {
		fail("%v", err)
	}

	release, warnings, err := checkLatestRelease(cfg)
	for _, w := range warnings {
		outf("[i] source unavailable: %s\n", w)
	}
	if err != nil {
		outf("[!] cannot check for updates: %v\n", err)
		outln("    nothing was changed; the installed launcher keeps working")
		return 1
	}
	latest := release.version()
	cmp, ok := compareVersions(latest, appVersion)
	if !ok {
		outf("[!] release tag %q is not a plain x.y.z version — refusing\n", release.TagName)
		return 1
	}
	if cmp == 0 {
		outf("[+] launcher %s is already the newest published release — nothing to do.\n", appVersion)
		return 0
	}
	if cmp < 0 {
		outf("[!] the release channel (%s) is older than the installed launcher (%s).\n", latest, appVersion)
		outln("    automatic downgrade is refused. Use the package manager or the offline installer if you really need an older build.")
		return 1
	}

	name, err := assetNameFor(runtime.GOOS, runtime.GOARCH, latest)
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	outf("[*] updating launcher %s -> %s (%s/%s) from %s\n", appVersion, latest, runtime.GOOS, runtime.GOARCH, release.Source)
	outf("    binary: %s\n", target)

	// 1. signed digest list
	sumsData, err := fetchReleaseBytes(release, "SHA256SUMS", 1<<20)
	if err != nil {
		outf("[!] %v\n", err)
		outln("    a release without a digest list is not installable; nothing was changed")
		return 1
	}
	sigData, err := fetchReleaseBytes(release, "SHA256SUMS.ed25519", 1<<16)
	if err != nil {
		outf("[!] %v\n", err)
		outln("    a release without a signature is not installable; nothing was changed")
		return 1
	}
	if err := verifyDetached(sumsData, sigData); err != nil {
		outf("[!] release signature check failed: %v\n", err)
		return 1
	}
	outln("[+] release signature verified (Ed25519)")
	sums, err := parseSHA256SUMS(sumsData)
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	wantSHA, ok := sums[name]
	if !ok {
		outf("[!] the signed digest list does not cover %s — refusing\n", name)
		return 1
	}

	// 2. download next to the target so the final rename stays on one filesystem
	dir := filepath.Dir(target)
	if err := checkWritableDir(dir); err != nil {
		outf("[!] %v\n", err)
		outln("    install into a directory you can write to, or run the update with the rights that own the binary")
		return 1
	}
	tmpDir, err := os.MkdirTemp(dir, ".ccd-update-")
	if err != nil {
		outf("[!] cannot create a staging directory in %s: %v\n", dir, err)
		return 1
	}
	defer os.RemoveAll(tmpDir)
	staged := filepath.Join(tmpDir, name)
	asset, _ := release.asset(name)
	size, gotSHA, err := downloadToFile(asset.BrowserDownloadURL, staged, maxReleaseDownloadBytes)
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	if asset.Size > 0 && size != asset.Size {
		outf("[!] downloaded %d bytes but the release lists %d — ABORTED\n", size, asset.Size)
		return 1
	}
	if !strings.EqualFold(gotSHA, wantSHA) {
		outf("[!] SHA256 mismatch: got %s, signed list says %s — ABORTED\n", gotSHA, wantSHA)
		return 1
	}
	outf("[+] SHA256 verified: %s (%d bytes)\n", gotSHA, size)

	// 3. replace, verify, roll back on failure
	if err := updateAllowed(cfg); err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	previous, err := replaceLauncherBinary(target, staged)
	if err != nil {
		outf("[!] cannot replace %s: %v\n", target, err)
		return 1
	}
	if err := verifyLauncherBinary(target, latest); err != nil {
		outf("[!] the new launcher failed its health check: %v\n", err)
		if rerr := restoreLauncherBinary(target, previous); rerr != nil {
			outf("[!] automatic rollback also failed: %v — restore %s to %s by hand\n", rerr, previous, target)
			return 1
		}
		outln("[+] previous launcher restored; nothing was changed")
		return 1
	}
	outf("[+] launcher %s installed and verified (%s)\n", latest, target)
	if err := basicHealthFunc(target); err != nil {
		outf("[i] the new binary's `-check` did not complete: %v (version check passed)\n", err)
	}
	st := loadUpdateState()
	st.InstalledVersion = latest
	st.PreviousVersion = appVersion
	st.InstalledAt = nowFunc().UTC().Format(time.RFC3339)
	st.CheckedAt = st.InstalledAt
	st.LatestVersion = latest
	st.LatestTag = release.TagName
	st.Source = release.Source
	st.Repo = describeSources(cfg)
	st.LastError = ""
	saveUpdateState(st)
	outln("[i] rollback: `ccd rollback` restores the previous launcher")
	log.logf("launcher updated %s -> %s", appVersion, latest)
	return 0
}

// runRollback implements `ccd rollback`.
func runRollback(cfg *Config, log *Logger) int {
	unlock, err := beginUpdate(cfg)
	if err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	defer unlock()
	target, err := selfBinaryPath()
	if err != nil {
		fail("%v", err)
	}
	previous := target + ".prev"
	if !isFile(previous) {
		outf("[!] no previous launcher recorded next to %s\n", target)
		outln("    only a self-update made by `ccd update` keeps a rollback copy")
		return 1
	}
	prevVer, err := launcherVersionFunc(previous)
	if err != nil {
		outf("[!] the rollback copy is not runnable: %v\n", err)
		return 1
	}
	cmp, ok := compareVersions(prevVer, appVersion)
	if !ok {
		outf("[!] the rollback copy reports %q, which is not a version — refusing\n", prevVer)
		return 1
	}
	if cmp == 0 {
		outf("[!] the rollback copy is the same version (%s) as the running launcher — nothing to roll back\n", prevVer)
		return 1
	}
	if cmp > 0 {
		outf("[!] the rollback copy is newer (%s) than the running launcher (%s) — that is an upgrade, use `ccd update`\n", prevVer, appVersion)
		return 1
	}
	if boundary, valid := compareVersions(prevVer, "1.7.0"); valid && boundary < 0 {
		if _, stateErr := os.Stat(protocolTrustStatePath()); !errors.Is(stateErr, os.ErrNotExist) {
			outln("[!] SECURITY BOUNDARY: the previous launcher cannot enforce v1.7 signed revocations or clock quarantine.")
			outln("    Trust files are preserved, but protection is absent while running the older launcher.")
			outln("    Do not run revoked clients with it; return to v1.7 or newer to enforce the saved trust state.")
		}
	}
	outf("[*] rolling launcher back %s -> %s\n", appVersion, prevVer)
	if err := updateAllowed(cfg); err != nil {
		outf("[!] %v\n", err)
		return 1
	}
	if err := restoreLauncherBinary(target, previous); err != nil {
		outf("[!] rollback failed: %v\n", err)
		return 1
	}
	if err := verifyLauncherBinary(target, prevVer); err != nil {
		outf("[!] the restored binary failed its health check: %v — restoring the newer one\n", err)
		if rerr := revertRollback(target); rerr != nil {
			outf("[!] could not restore the newer binary automatically: %v\n", rerr)
			return 1
		}
		outln("[i] the newer launcher is in place again; nothing was changed")
		return 1
	}
	st := loadUpdateState()
	st.InstalledVersion = prevVer
	st.PreviousVersion = appVersion
	st.InstalledAt = nowFunc().UTC().Format(time.RFC3339)
	saveUpdateState(st)
	outf("[+] launcher %s restored and verified\n", prevVer)
	log.logf("launcher rolled back %s -> %s", appVersion, prevVer)
	return 0
}

func checkWritableDir(dir string) error {
	f, err := os.CreateTemp(dir, ".ccd-write-test-*")
	if err != nil {
		return fmt.Errorf("%s is not writable: %w", dir, err)
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

// ---------- low-frequency background check ----------

// noteAvailableUpdate prints the one-line hint from the cached check. It never
// touches the network, so a normal start is never delayed.
func noteAvailableUpdate(cfg *Config) bool {
	if !updateCheckEnabled(cfg) {
		return false
	}
	st := loadUpdateState()
	if st.LatestVersion == "" {
		return false
	}
	if cmp, ok := compareVersions(st.LatestVersion, appVersion); ok && cmp > 0 {
		outf("[i] launcher %s is available (installed %s) — run `ccd update` when convenient; nothing was changed.\n", st.LatestVersion, appVersion)
		return true
	}
	return false
}

// maybeBackgroundUpdateCheck refreshes the cached release information at most
// once per interval. It runs in the background and never prints: the hint is
// shown on the next start, before the official client takes over the terminal.
// Any failure is swallowed by design — an unreachable GitHub must never affect
// starting a compatible, installed version.
func maybeBackgroundUpdateCheck(cfg *Config, log *Logger) {
	if cfg == nil || !updateCheckEnabled(cfg) {
		return
	}
	if len(releaseSources(cfg)) == 0 {
		return
	}
	noteAvailableUpdate(cfg)
	st := loadUpdateState()
	if st.CheckedAt != "" {
		if t, err := time.Parse(time.RFC3339, st.CheckedAt); err == nil {
			if nowFunc().Sub(t) < updateCheckInterval(cfg) {
				return
			}
		}
	}
	go func() {
		rel, _, err := checkLatestRelease(cfg)
		if err != nil {
			st.LastError = err.Error()
			st.Repo = describeSources(cfg)
			saveUpdateState(st)
			if log != nil {
				log.logf("background update check failed: %v", err)
			}
			return
		}
		st.CheckedAt = nowFunc().UTC().Format(time.RFC3339)
		st.LatestVersion = rel.version()
		st.LatestTag = rel.TagName
		st.Source = rel.Source
		st.Repo = describeSources(cfg)
		st.LastError = ""
		saveUpdateState(st)
	}()
}

// cleanupUpdateLeftovers removes staging files a killed update may have left
// next to the binary. It never touches a running image.
func cleanupUpdateLeftovers() {
	target, err := selfBinaryPath()
	if err != nil {
		return
	}
	cleanupStaleUpdateFiles(target)
}

// printUpdateDiagnostics is the read-only update/compatibility section of
// `ccd -check`. Nothing here downloads, installs or starts a process.
func printUpdateDiagnostics(cfg *Config, serverProtocol int) {
	outln("[7] updates and compatibility")
	outf("    update sources  : %s\n", describeSources(cfg))
	if gitee := giteeRepo(cfg); gitee != "" {
		outf("    gitee repo      : %s\n", gitee)
	}
	if gh := launcherRepo(cfg); gh != "" {
		outf("    github mirror   : %s\n", gh)
	} else {
		outln("    github mirror   : not configured")
	}
	enabled := "enabled"
	if !updateCheckEnabled(cfg) {
		enabled = "disabled"
	}
	outf("    auto check      : %s, at most every %dh (never blocks a start)\n", enabled, int(updateCheckInterval(cfg).Hours()))
	st := loadUpdateState()
	outf("    last check      : %s\n", orNone(st.CheckedAt))
	outf("    latest known    : %s (%s)\n", orNone(st.LatestVersion), orNone(st.Source))
	if st.InstalledVersion != "" {
		outf("    last install    : %s (previous %s, %s)\n", st.InstalledVersion, orNone(st.PreviousVersion), orNone(st.InstalledAt))
	}
	if st.LastError != "" {
		outf("    last error      : %s\n", st.LastError)
	}
	if m, note := loadCompat(); m != nil {
		outf("    client manifest : v%d, %d official releases, issued %s\n", m.ManifestVersion, len(m.Clients), orNone(m.IssuedAt))
		if note != "" {
			outf("    manifest note   : %s\n", note)
		}
		if serverProtocol > 0 {
			if c, usable, err := selectClientForProtocol(m, serverProtocol); err == nil {
				outf("    target client   : %s (protocol %d%s)\n", c.Version, c.Protocol, map[bool]string{true: ", approved", false: ""}[usable])
			} else if c.Version != "" {
				outf("    target client   : %s (protocol %d) — %v\n", c.Version, c.Protocol, err)
			} else {
				outf("    target client   : none — %v\n", err)
			}
		} else {
			outln("    target client   : unknown (server protocol not confirmed right now)")
		}
	}
	ic := detectInstalledClients()
	if ic.CLIVer != "" {
		outf("    installed ccdt  : %s (%s)\n", ic.CLIVer, ic.CLIPath)
	}
	if ic.GUIVer != "" {
		outf("    GUI ccdt        : %s (%s)\n", ic.GUIVer, ic.GUIPath)
	}
}
