package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTimeSecurityMirrorDelaySwitchAndHTTPDateCannotRevive(t *testing.T) {
	testHome(t)
	releaseAcceptanceVersion(t, "1.7.0")
	priv := newTestSigner(t)
	t0 := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	wall := t0
	oldNow, oldClient := nowFunc, updateHTTPClient
	nowFunc = func() time.Time { return wall }
	t.Cleanup(func() { nowFunc, updateHTTPClient = oldNow, oldClient })
	m, _ := embeddedCompat()
	m.Sequence, m.ManifestVersion = 8, 0
	m.ExpiresAt = t0.Add(time.Hour).Format(time.RFC3339)
	oldBundle := makeTestCompatBundle(t, priv, m)
	if _, err := NewProtocolResolver().AcceptProtocolBundle(oldBundle); err != nil {
		t.Fatal(err)
	}
	wall = t0.Add(2 * time.Hour)
	if got, _ := loadCompat(); got != nil {
		t.Fatal("fixture failed to observe expiry")
	}
	m.Sequence, m.ExpiresAt = 9, t0.Add(24*time.Hour).Format(time.RFC3339)
	newBundle := makeTestCompatBundle(t, priv, m)
	m.Sequence = 10
	recoveryBundle := makeTestCompatBundle(t, priv, m)
	serve := func(giteeSeq, githubSeq uint64) {
		updateHTTPClient = &http.Client{Transport: releaseAcceptanceRoundTripper(func(r *http.Request) (*http.Response, error) {
			seq := githubSeq
			if r.URL.Hostname() == "gitee.com" {
				seq = giteeSeq
			}
			body := oldBundle
			if seq == 9 {
				body = newBundle
			} else if seq == 10 {
				body = recoveryBundle
			}
			if !strings.Contains(r.URL.Path, "/releases/download/") {
				host := "github.com"
				if r.URL.Hostname() == "gitee.com" {
					host = "gitee.com"
				}
				rel := ghRelease{TagName: fmt.Sprintf("compat-%d", seq), Assets: []ghAsset{{Name: compatBundleName, Size: int64(len(body)), BrowserDownloadURL: fmt.Sprintf("https://%s/owner/repo/releases/download/compat-%d/compat.bundle", host, seq)}}}
				body, _ = json.Marshal([]ghRelease{rel})
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Date": []string{t0.Format(http.TimeFormat)}}, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: r}, nil
		})}
	}
	wall = t0.Add(30 * time.Minute)
	serve(8, 8)
	if _, _, err := refreshIndependentCompat(updateCfg()); err == nil {
		t.Fatal("replayed mirrors reset expiry quarantine")
	}
	serve(8, 9)
	// Even a signed new payload and an old HTTP Date cannot replace the
	// anomalous current local time; Date is not an authenticated clock.
	wall = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, _, err := refreshIndependentCompat(updateCfg()); err == nil {
		t.Fatal("HTTP Date bypassed candidate expiry")
	}
	wall = t0.Add(30 * time.Minute)
	if _, _, err := refreshIndependentCompat(updateCfg()); err == nil {
		t.Fatal("same expired candidate revived after the local clock was corrected")
	}
	serve(8, 10)
	if got, _, err := refreshIndependentCompat(updateCfg()); err != nil || got == nil || got.Sequence != 10 {
		t.Fatalf("fresh signed mirror could not recover while other mirror lagged: %+v %v", got, err)
	}
	serve(8, 8)
	if _, _, err := refreshIndependentCompat(updateCfg()); err == nil {
		t.Fatal("mirror switch rolled sequence back")
	}
	if got, note := loadCompat(); got == nil || got.Sequence != 10 || note != "" {
		t.Fatalf("mirror switch lost recovered snapshot: %+v %q", got, note)
	}
}

func TestTimeSecurityHeldManifestCannotBypassExpiryOrRollback(t *testing.T) {
	testHome(t)
	releaseAcceptanceVersion(t, "1.7.0")
	priv := newTestSigner(t)
	wall := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	oldNow := nowFunc
	nowFunc = func() time.Time { return wall }
	t.Cleanup(func() { nowFunc = oldNow })
	m, _ := embeddedCompat()
	m.Sequence, m.ManifestVersion = 8, 0
	m.ExpiresAt = wall.Add(time.Hour).Format(time.RFC3339)
	if _, err := NewProtocolResolver().AcceptProtocolBundle(makeTestCompatBundle(t, priv, m)); err != nil {
		t.Fatal(err)
	}
	c, ok := m.client("0.3.30")
	if !ok {
		t.Fatal("fixture client missing")
	}
	wall = wall.Add(2 * time.Hour)
	// Resolve is the first observer; no loadCompat call writes the tombstone
	// for it. Both startup and installer approval must enforce that decision.
	if got := NewProtocolResolver().Resolve(m, c.Version); got.Known {
		t.Fatalf("held manifest bypassed expiry: %+v", got)
	}
	wall = wall.Add(-90 * time.Minute)
	if got := NewProtocolResolver().Resolve(m, c.Version); got.Known {
		t.Fatalf("held manifest revived after rollback: %+v", got)
	}
	if err := permitted(c); err == nil {
		t.Fatal("installer approval bypassed durable time quarantine")
	}
}

func TestTimeSecurityLegacyDetachedCacheImportsWithDurableExpiry(t *testing.T) {
	testHome(t)
	releaseAcceptanceVersion(t, "1.7.0")
	priv := newTestSigner(t)
	wall := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	oldNow := nowFunc
	nowFunc = func() time.Time { return wall }
	t.Cleanup(func() { nowFunc = oldNow })
	var legacy map[string]any
	if err := json.Unmarshal([]byte(embeddedCompatJSON), &legacy); err != nil {
		t.Fatal(err)
	}
	delete(legacy, "schema_version")
	delete(legacy, "sequence")
	legacy["schema"], legacy["manifest_version"] = 1, 8
	legacy["expires_at"] = wall.Add(time.Hour).Format(time.RFC3339)
	raw, _ := json.Marshal(legacy)
	if err := os.MkdirAll(stateDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(compatCachePath(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(compatCacheSigName), signBytes(priv, raw), 0600); err != nil {
		t.Fatal(err)
	}
	if got, note := loadCompat(); got == nil || manifestSequence(got) != 8 || note != "" {
		t.Fatalf("original-schema cache import failed: %+v %q", got, note)
	}
	if p, ok := clientProtocol("0.3.30"); !ok || p != 36 {
		t.Fatal("imported protocol unavailable")
	}
	wall = wall.Add(2 * time.Hour)
	if got, _ := loadCompat(); got != nil {
		t.Fatal("expired imported cache accepted")
	}
	wall = wall.Add(-90 * time.Minute)
	if got, note := loadCompat(); got != nil || !strings.Contains(note, "quarantined") {
		t.Fatalf("legacy source revived quarantined snapshot: %+v %q", got, note)
	}
	after, err := os.ReadFile(compatCachePath())
	if err != nil || string(after) != string(raw) {
		t.Fatal("migration altered original signed legacy bytes")
	}
}

func TestTimeSecurityRollbackDisclosesOldLauncherBoundary(t *testing.T) {
	out := captureOutput(t)
	target, priv := selfUpdateFixture(t, "1.7.0")
	releaseAcceptanceVersion(t, "1.7.0")
	m, _ := embeddedCompat()
	m.Sequence, m.ManifestVersion = 8, 0
	if _, err := NewProtocolResolver().AcceptProtocolBundle(makeTestCompatBundle(t, priv, m)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target+".prev", fakeBinaryContent("1.6.6"), 0700); err != nil {
		t.Fatal(err)
	}
	if code := runRollback(updateCfg(), nil); code != 0 {
		t.Fatalf("explicit rollback failed: %d", code)
	}
	if !strings.Contains(out.String(), "protection is absent") || !strings.Contains(out.String(), "Trust files are preserved") {
		t.Fatal("old launcher boundary was not disclosed before replacement")
	}
}
