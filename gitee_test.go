package main

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
)

// ---------- Gitee release parsing ----------

func TestGiteeReleaseListPicksHighestStableVersion(t *testing.T) {
	testHome(t)
	priv := newTestSigner(t)
	files, _ := releaseFiles(priv, "1.7.0")
	f := newFakeGiteeRelease(t, "v1.6.0", files)
	// A second, newer entry that is a prerelease must be ignored, and an older
	// one must not win.
	f.list = []ghRelease{
		{TagName: "v1.6.0", Assets: f.assets()},
		{TagName: "v1.9.0", Prerelease: true, Assets: f.assets()},
		{TagName: "v1.5.9", Assets: f.assets()},
	}
	rel, err := checkLatestGitee("owner/repo")
	if err != nil {
		t.Fatal(err)
	}
	if rel.version() != "1.6.0" {
		t.Fatalf("picked %q, want 1.6.0", rel.version())
	}
	if rel.Source != "gitee" {
		t.Fatalf("source is %q", rel.Source)
	}
	for _, a := range rel.Assets {
		if strings.Contains(a.BrowserDownloadURL, "/archive/") {
			t.Fatalf("a generated tag archive was treated as a release asset: %s", a.Name)
		}
	}
}

func TestGiteeRejectsAMalformedList(t *testing.T) {
	testHome(t)
	f := newFakeGiteeRelease(t, "v1.6.0", map[string][]byte{"x": []byte("x")})
	f.list = []ghRelease{{TagName: "main", Assets: f.assets()}}
	if _, err := checkLatestGitee("owner/repo"); err == nil {
		t.Fatal("a non-version tag must not be selected")
	}
}

// ---------- source selection ----------

func TestSourcesPreferGiteeAndFallBackToGitHub(t *testing.T) {
	testHome(t)
	cfg := defaultConfig()
	cfg.GiteeRepo = "owner/gitee"
	cfg.LauncherRepo = "owner/github"

	old := latestFromSourceFunc
	t.Cleanup(func() { latestFromSourceFunc = old })

	latestFromSourceFunc = func(src releaseSource) (*ghRelease, error) {
		if src.Kind == "gitee" {
			return nil, errors.New("gitee is down")
		}
		return &ghRelease{TagName: "v1.7.0", Assets: []ghAsset{{Name: "x"}}}, nil
	}
	rel, warnings, err := checkLatestRelease(cfg)
	if err != nil {
		t.Fatalf("the fallback should answer: %v", err)
	}
	if rel.version() != "1.7.0" || rel.Source != "github" {
		t.Fatalf("got %q from %q", rel.version(), rel.Source)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "gitee") {
		t.Fatalf("the failed source should be reported: %v", warnings)
	}
}

func TestSourcesNeverDowngradeAcrossMirrors(t *testing.T) {
	testHome(t)
	cfg := defaultConfig()
	cfg.GiteeRepo = "owner/gitee"
	cfg.LauncherRepo = "owner/github"
	old := latestFromSourceFunc
	t.Cleanup(func() { latestFromSourceFunc = old })

	// Gitee is newer: the older GitHub mirror must not win.
	latestFromSourceFunc = func(src releaseSource) (*ghRelease, error) {
		if src.Kind == "gitee" {
			return &ghRelease{TagName: "v1.9.0"}, nil
		}
		return &ghRelease{TagName: "v1.6.1"}, nil
	}
	rel, _, err := checkLatestRelease(cfg)
	if err != nil || rel.version() != "1.9.0" {
		t.Fatalf("got %v %v, want 1.9.0", rel, err)
	}

	// GitHub is newer: that is an upgrade, so it may win.
	latestFromSourceFunc = func(src releaseSource) (*ghRelease, error) {
		if src.Kind == "gitee" {
			return &ghRelease{TagName: "v1.6.1"}, nil
		}
		return &ghRelease{TagName: "v1.7.0"}, nil
	}
	rel, _, err = checkLatestRelease(cfg)
	if err != nil || rel.version() != "1.7.0" {
		t.Fatalf("got %v %v, want 1.7.0", rel, err)
	}
}

func TestUpdateSourcePreferenceIsHonoured(t *testing.T) {
	cfg := defaultConfig()
	cfg.GiteeRepo = "owner/gitee"
	cfg.LauncherRepo = "owner/github"
	if got := releaseSources(cfg)[0].Kind; got != "gitee" {
		t.Fatalf("default order starts with %q", got)
	}
	cfg.UpdateSource = "github"
	srcs := releaseSources(cfg)
	if len(srcs) != 2 || srcs[0].Kind != "github" || srcs[1].Kind != "gitee" {
		t.Fatalf("github preference not honoured: %+v", srcs)
	}
	// Without a GitHub repository the Gitee source still works.
	cfg.LauncherRepo = ""
	if got := releaseSources(cfg); len(got) != 1 || got[0].Kind != "gitee" {
		t.Fatalf("unexpected sources: %+v", got)
	}
}

func TestAllSourcesFailingLeavesTheInstalledVersionAlone(t *testing.T) {
	testHome(t)
	cfg := defaultConfig()
	cfg.GiteeRepo = "owner/gitee"
	cfg.LauncherRepo = "owner/github"
	old := latestFromSourceFunc
	t.Cleanup(func() { latestFromSourceFunc = old })
	latestFromSourceFunc = func(releaseSource) (*ghRelease, error) {
		return nil, errors.New("network down")
	}
	if _, warnings, err := checkLatestRelease(cfg); err == nil {
		t.Fatal("both sources failing must be an error")
	} else if len(warnings) != 2 {
		t.Fatalf("both failures should be reported: %v", warnings)
	}
}

// ---------- end to end from Gitee ----------

func TestSelfUpdateInstallsFromGitee(t *testing.T) {
	buf := captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	files, newBin := releaseFiles(priv, "1.7.0")
	f := newFakeGiteeRelease(t, "v1.7.0", files)
	f.list = []ghRelease{{TagName: "v1.7.0", Assets: f.assets()}}

	cfg := defaultConfig()
	cfg.GiteeRepo = "owner/repo"
	cfg.LauncherRepo = ""
	if code := runSelfUpdate(cfg, nil); code != 0 {
		t.Fatalf("gitee update failed: %d\n%s", code, buf.String())
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(newBin) {
		t.Fatal("the binary was not replaced from the Gitee release")
	}
	if !strings.Contains(buf.String(), "from gitee") {
		t.Fatalf("the source should be reported:/n%s", buf.String())
	}
	if st := readState(t); st.Source != "gitee" {
		t.Fatalf("state source is %q", st.Source)
	}
}

func TestGiteeUpdateRequiresSignatureToo(t *testing.T) {
	buf := captureOutput(t)
	target, priv := selfUpdateFixture(t, appVersion)
	files, _ := releaseFiles(priv, "1.7.0")
	delete(files, "SHA256SUMS.ed25519")
	f := newFakeGiteeRelease(t, "v1.7.0", files)
	f.list = []ghRelease{{TagName: "v1.7.0", Assets: f.assets()}}

	cfg := defaultConfig()
	cfg.GiteeRepo = "owner/repo"
	cfg.LauncherRepo = ""
	if code := runSelfUpdate(cfg, nil); code == 0 {
		t.Fatalf("an unsigned Gitee release must be refused:/n%s", buf.String())
	}
	got, _ := os.ReadFile(target)
	if string(got) != string(fakeBinaryContent(appVersion)) {
		t.Fatal("the binary was replaced without a signature")
	}
}

func TestGiteeConfigMigration(t *testing.T) {
	testHome(t)
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath(), []byte(`{"expected_ccdt_version":"0.3.25","future_field":"keep"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _ := loadConfig()
	if err := migrateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(configPath())
	for _, want := range []string{`"gitee_repo": "yzcjwds/ccd-launcher"`, `"update_source": "gitee"`, "future_field"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("missing %s in %s", want, data)
		}
	}
}

func TestDownloadHostAllowlist(t *testing.T) {
	for _, h := range []string{"gitee.com", "github.com", "objects.githubusercontent.com"} {
		if !allowedDownloadHost(h) {
			t.Fatalf("%s should be allowed", h)
		}
	}
	for _, h := range []string{"evil.example", "127.0.0.1", ""} {
		if allowedDownloadHost(h) {
			t.Fatalf("%s must be refused", h)
		}
	}
	if runtime.GOOS == "" {
		t.Fatal("unreachable")
	}
}
