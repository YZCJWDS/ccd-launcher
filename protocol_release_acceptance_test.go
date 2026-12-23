package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// These acceptance tests exercise the production target version explicitly.
// TestMain otherwise retains v1.6.6 for the historical self-update fixtures.
func releaseAcceptanceVersion(t *testing.T, version string) {
	t.Helper()
	old := appVersion
	appVersion = version
	t.Cleanup(func() { appVersion = old })
}

type releaseAcceptanceRoundTripper func(*http.Request) (*http.Response, error)

func (f releaseAcceptanceRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func releaseAcceptanceOffline(t *testing.T) *atomic.Int32 {
	t.Helper()
	requests := &atomic.Int32{}
	oldClient := updateHTTPClient
	updateHTTPClient = &http.Client{Transport: releaseAcceptanceRoundTripper(func(*http.Request) (*http.Response, error) {
		requests.Add(1)
		return nil, errors.New("isolated acceptance: network unavailable")
	})}
	t.Cleanup(func() { updateHTTPClient = oldClient })
	return requests
}

func TestReleaseAcceptanceFirstLaunchOffline(t *testing.T) {
	testHome(t)
	releaseAcceptanceVersion(t, "1.7.0")
	captureOutput(t)
	requests := releaseAcceptanceOffline(t)
	if got := checkProtocol(updateCfg(), protocolHandle(36), "0.3.30", nil); got != protoEqual {
		t.Fatalf("known bootstrap client unavailable offline: %v", got)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("known bootstrap lookup required network: %d requests", got)
	}
	if got := checkProtocol(updateCfg(), protocolHandle(38), "0.3.99", nil); got != protoUnknown {
		t.Fatalf("unknown client was guessed offline: %v", got)
	}
	if requests.Load() == 0 {
		t.Fatal("unknown-client refresh did not exercise isolated offline transport")
	}
	if _, err := os.Stat(protocolTrustStatePath()); !os.IsNotExist(err) {
		t.Fatalf("failed offline refresh wrote trust state: %v", err)
	}
}

func TestReleaseAcceptanceRollbackPreservesNewTrustBytes(t *testing.T) {
	captureOutput(t)
	target, priv := selfUpdateFixture(t, "1.7.0")
	releaseAcceptanceVersion(t, "1.7.0")
	m, err := embeddedCompat()
	if err != nil {
		t.Fatal(err)
	}
	m.Sequence = 8
	m.ManifestVersion = 0
	for i := range m.Clients {
		if m.Clients[i].Version == "0.3.30" {
			m.Clients[i].Revoked = true
			m.Clients[i].RevocationReason = "acceptance revocation"
		}
	}
	if _, err = NewProtocolResolver().AcceptProtocolBundle(makeTestCompatBundle(t, priv, m)); err != nil {
		t.Fatal(err)
	}
	paths := []string{protocolTrustStatePath(), compatBundlePath()}
	before := map[string][]byte{}
	for _, path := range paths {
		before[path], err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err = os.WriteFile(target+".prev", fakeBinaryContent("1.6.6"), 0700); err != nil {
		t.Fatal(err)
	}
	if got := runRollback(updateCfg(), nil); got != 0 {
		t.Fatalf("isolated launcher rollback failed: %d", got)
	}
	for _, path := range paths {
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before[path], after) {
			t.Fatalf("launcher rollback changed trust data %s: %v", filepath.Base(path), err)
		}
	}
	if got, ok := clientProtocol("0.3.30"); ok || got != 0 {
		t.Fatal("v1.7 resolver trusted revoked client after binary rollback")
	}
	t.Log("simulated binary replacement preserves v1.7 trust bytes; this test does not claim v1.6.6 enforces the v1.7 revocation format")
}

func TestReleaseAcceptanceInterruptedTrustUpdateKeepsPriorRevocation(t *testing.T) {
	testHome(t)
	releaseAcceptanceVersion(t, "1.7.0")
	priv := newTestSigner(t)
	m, err := embeddedCompat()
	if err != nil {
		t.Fatal(err)
	}
	m.Sequence = 8
	m.ManifestVersion = 0
	for i := range m.Clients {
		if m.Clients[i].Version == "0.3.30" {
			m.Clients[i].Revoked = true
			m.Clients[i].RevocationReason = "acceptance revocation"
		}
	}
	store := protocolStore()
	if _, err = store.Accept(makeTestCompatBundle(t, priv, m)); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(protocolTrustStatePath())
	if err != nil {
		t.Fatal(err)
	}
	m.Sequence = 9
	store.BeforeCommit = func() error { return os.ErrInvalid }
	if _, err = store.Accept(makeTestCompatBundle(t, priv, m)); err == nil {
		t.Fatal("injected interrupted update succeeded")
	}
	after, err := os.ReadFile(protocolTrustStatePath())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("interruption replaced the committed trust pointer: %v", err)
	}
	loaded, note := loadCompat()
	if loaded == nil || loaded.Sequence != 8 || note != "" {
		t.Fatalf("prior trusted cache lost: %v %q", loaded, note)
	}
	if p, ok := clientProtocol("0.3.30"); ok || p != 0 {
		t.Fatal("interruption restored revoked client")
	}
}

func TestReleaseAcceptanceBothMirrorsOfflineKeepTrustedCache(t *testing.T) {
	testHome(t)
	releaseAcceptanceVersion(t, "1.7.0")
	priv := newTestSigner(t)
	m, err := embeddedCompat()
	if err != nil {
		t.Fatal(err)
	}
	m.Sequence = 8
	m.ManifestVersion = 0
	if _, err = NewProtocolResolver().AcceptProtocolBundle(makeTestCompatBundle(t, priv, m)); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(protocolTrustStatePath())
	if err != nil {
		t.Fatal(err)
	}
	releaseAcceptanceOffline(t)
	if _, note, err := refreshIndependentCompat(updateCfg()); err == nil || !strings.Contains(note, "gitee") || !strings.Contains(note, "github") {
		t.Fatalf("both mirror failures not reported: %q %v", note, err)
	}
	after, err := os.ReadFile(protocolTrustStatePath())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("offline refresh changed trusted state: %v", err)
	}
	if got, note := loadCompat(); got == nil || got.Sequence != 8 || note != "" {
		t.Fatalf("trusted offline cache unavailable: %v %q", got, note)
	}
}

func TestReleaseAcceptanceProtocolMirrorFallbackAndConflict(t *testing.T) {
	for _, scenario := range []string{"github-unavailable", "gitee-unavailable", "same-sequence-conflict"} {
		t.Run(scenario, func(t *testing.T) {
			testHome(t)
			releaseAcceptanceVersion(t, "1.7.0")
			priv := newTestSigner(t)
			m, err := embeddedCompat()
			if err != nil {
				t.Fatal(err)
			}
			m.Sequence = 8
			m.ManifestVersion = 0
			good := makeTestCompatBundle(t, priv, m)
			m.Clients[0].Notes = "different signed content at the same sequence"
			conflicting := makeTestCompatBundle(t, priv, m)
			oldClient, oldGitHub, oldGitee := updateHTTPClient, githubAPIBase, giteeAPIBase
			githubAPIBase, giteeAPIBase = "https://api.github.com", "https://gitee.com/api/v5"
			updateHTTPClient = &http.Client{Transport: releaseAcceptanceRoundTripper(func(r *http.Request) (*http.Response, error) {
				isGitee := r.URL.Hostname() == "gitee.com"
				if (scenario == "gitee-unavailable" && isGitee) || (scenario == "github-unavailable" && !isGitee) {
					return nil, errors.New("isolated acceptance mirror unavailable")
				}
				body := good
				if !strings.Contains(r.URL.Path, "/releases/download/") {
					host := "github.com"
					if isGitee {
						host = "gitee.com"
					}
					rel := ghRelease{TagName: "compat-8", Assets: []ghAsset{{Name: compatBundleName, Size: int64(len(good)), BrowserDownloadURL: "https://" + host + "/owner/repo/releases/download/compat-8/compat.bundle"}}}
					body, _ = json.Marshal([]ghRelease{rel})
				} else if scenario == "same-sequence-conflict" && isGitee {
					body = conflicting
				}
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: r}, nil
			})}
			t.Cleanup(func() { updateHTTPClient, githubAPIBase, giteeAPIBase = oldClient, oldGitHub, oldGitee })
			got, note, err := refreshIndependentCompat(updateCfg())
			if scenario == "same-sequence-conflict" {
				if err == nil || !strings.Contains(err.Error(), "mirrors disagree") {
					t.Fatalf("conflicting mirrors accepted: %v", err)
				}
				if _, err = os.Stat(protocolTrustStatePath()); !os.IsNotExist(err) {
					t.Fatalf("conflicting mirrors wrote trust state: %v", err)
				}
				return
			}
			if err != nil || got == nil || got.Sequence != 8 || note == "" {
				t.Fatalf("healthy mirror fallback failed: %v %q %v", got, note, err)
			}
		})
	}
}

func TestReleaseAcceptanceExpiredCacheCannotReviveAfterClockRollback(t *testing.T) {
	testHome(t)
	releaseAcceptanceVersion(t, "1.7.0")
	priv := newTestSigner(t)
	clock := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	oldNow := nowFunc
	nowFunc = func() time.Time { return clock }
	t.Cleanup(func() { nowFunc = oldNow })
	m, err := embeddedCompat()
	if err != nil {
		t.Fatal(err)
	}
	m.Sequence = 8
	m.ManifestVersion = 0
	m.ExpiresAt = clock.Add(time.Hour).Format(time.RFC3339)
	if _, err = NewProtocolResolver().AcceptProtocolBundle(makeTestCompatBundle(t, priv, m)); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(protocolTrustStatePath())
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(2 * time.Hour)
	if got, _ := loadCompat(); got != nil {
		t.Fatal("expired trusted cache remained usable")
	}
	// The persisted acceptance time proves this clock is earlier than the
	// last trusted observation. Moving it backwards must not restore validity.
	clock = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	if got, note := loadCompat(); got != nil {
		t.Fatalf("FAIL: expired sequence %d became usable after clock rollback before persisted accepted_at; note=%q", got.Sequence, note)
	}
	after, err := os.ReadFile(protocolTrustStatePath())
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("clock anomaly changed trust state: %v", err)
	}
}
