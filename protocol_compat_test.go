package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func protocolHandle(p int) *tunnelHandle {
	return &tunnelHandle{probe: probeResult{State: probeHealthy, Protocol: p}}
}

func TestInstalledProtocolOffline(t *testing.T) {
	testHome(t)
	captureOutput(t)
	var requests atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "offline", 503)
	}))
	defer srv.Close()
	a, b, c := giteeAPIBase, githubAPIBase, updateHTTPClient
	defer func() { giteeAPIBase, githubAPIBase, updateHTTPClient = a, b, c }()
	giteeAPIBase, githubAPIBase, updateHTTPClient = srv.URL, srv.URL, srv.Client()
	cfg := updateCfg()
	m, err := embeddedCompat()
	if err != nil {
		t.Fatal(err)
	}
	for ver, p := range map[string]int{"0.3.27": 33, "0.3.28": 34, "0.3.29": 35, "0.3.30": 36} {
		client, ok := m.client(ver)
		if !ok || client.Protocol != p || len(client.Assets) != 6 || permitted(client) == nil || client.Tested || client.Approved {
			t.Fatalf("invalid recognition-only mapping %s", ver)
		}
		if got := checkProtocol(cfg, protocolHandle(p), ver, nil); got != protoEqual {
			t.Fatalf("%s + %d returned %d", ver, p, got)
		}
		if _, usable, err := selectClientForProtocol(m, p); usable || err == nil {
			t.Fatal("recognition authorized an install")
		}
	}
	for ver, p := range map[string]int{"0.3.31": 37, "0.3.32": 38, "0.3.33": 38} {
		if got, ok := clientProtocol(ver); !ok || got != p {
			t.Fatalf("official mapping %s -> %d, got %d known=%v", ver, p, got, ok)
		}
		if got := checkProtocol(cfg, protocolHandle(p), ver, nil); got != protoEqual {
			t.Fatalf("%s + protocol %d returned %d", ver, p, got)
		}
	}
	if checkProtocol(cfg, protocolHandle(38), "0.3.31", nil) != protoClientOlder ||
		checkProtocol(cfg, protocolHandle(37), "0.3.33", nil) != protoClientNewer {
		t.Fatal("protocol 37/38 mismatch was not rejected")
	}
	if checkProtocol(cfg, protocolHandle(36), "0.3.27", nil) != protoClientOlder || checkProtocol(cfg, protocolHandle(33), "0.3.30", nil) != protoClientNewer {
		t.Fatal("mismatch not rejected")
	}
	bad := protocolHandle(36)
	bad.probe.State = probeMismatch
	if checkProtocol(cfg, bad, "0.3.30", nil) != protoUnknown || checkProtocol(cfg, protocolHandle(0), "0.3.30", nil) != protoUnknown {
		t.Fatal("unverified /health accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("known or unverified endpoint requested a network lookup")
	}
}

func TestUnknownProtocolFailsClosed(t *testing.T) {
	testHome(t)
	out := captureOutput(t)
	for _, line := range []string{"ccdt 0.3.30-rc1", "ccdt 0.3.30.1", "ccdt 0.3.30+other"} {
		if verRe.MatchString(line) {
			t.Fatalf("version truncated: %q", line)
		}
	}
	for _, v := range []string{"0.3.34", "9.9.9", "0.3.30-pre", "0.3.30.1", ""} {
		if p, ok := protocolSpokenBy(v); ok || p != 0 {
			t.Fatalf("guessed %q as %d", v, p)
		}
	}
	m, _ := embeddedCompat()
	m.ManifestVersion++
	m.Clients[5].Version = "0.3.34"
	m.Clients[5].Protocol = 32
	m.Clients[5].ReleaseTag = "v0.3.34"
	data, _ := json.Marshal(m)
	f := newFakeGiteeRelease(t, "compat-2026.12.15", map[string][]byte{compatCacheName: data, compatCacheSigName: []byte("invalid")})
	cfg := updateCfgGitee()
	if checkProtocol(cfg, protocolHandle(32), "0.3.34", nil) != protoUnknown || !strings.Contains(out.String(), "client protocol unknown") {
		t.Fatalf("bad signature did not fail closed: %s", out)
	}
	if _, err := os.Stat(compatCachePath()); !os.IsNotExist(err) {
		t.Fatal("bad signature replaced cache")
	}
	f.files[compatCacheSigName] = signBytes(newTestSigner(t), data)
	f.tag = "v9.0.0"
	if checkProtocol(cfg, protocolHandle(32), "0.3.34", nil) != protoUnknown {
		t.Fatal("startup must not substitute launcher artifacts for the independent channel")
	}
}

func TestUnknownProtocolRefreshFromGitHub(t *testing.T) {
	for _, failure := range []string{"api", "asset", "stale", "conflict"} {
		t.Run(failure, func(t *testing.T) {
			testHome(t)
			captureOutput(t)
			priv := newTestSigner(t)
			m, _ := embeddedCompat()
			old := makeTestCompatBundle(t, priv, m)
			m.Sequence++
			addUnapprovedClient(m, "0.3.34", 38)
			data := makeTestCompatBundle(t, priv, m)
			conflictManifest := *m
			conflictManifest.Clients = append([]compatClient(nil), m.Clients...)
			conflictManifest.Clients[len(conflictManifest.Clients)-1].Notes = "same sequence mirror conflict"
			conflictBundle := makeTestCompatBundle(t, priv, &conflictManifest)
			var ghCalls atomic.Int32
			var server *httptest.Server
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gitee := strings.HasPrefix(r.URL.Path, "/gitee/")
				if !gitee {
					ghCalls.Add(1)
				}
				if gitee && (failure == "api" || (failure == "asset" && strings.HasSuffix(r.URL.Path, "compat.bundle"))) {
					http.Error(w, "unavailable", 503)
					return
				}
				body := data
				tag := "compat-8"
				prefix := "/github/"
				if gitee {
					prefix = "/gitee/"
					if failure == "stale" {
						body = old
						tag = "compat-7"
					}
					if failure == "conflict" {
						body = conflictBundle
					}
				}
				switch {
				case strings.HasSuffix(r.URL.Path, "/releases"):
					assets := []ghAsset{}
					for _, name := range []string{compatBundleName} {
						assets = append(assets, ghAsset{Name: name, BrowserDownloadURL: server.URL + prefix + name})
					}
					_ = json.NewEncoder(w).Encode([]ghRelease{{TagName: tag, Assets: assets}})
				case strings.HasSuffix(r.URL.Path, "compat.bundle"):
					w.Write(body)
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			a, b, c, d := giteeAPIBase, githubAPIBase, updateHTTPClient, downloadHostAllowedFunc
			defer func() { giteeAPIBase, githubAPIBase, updateHTTPClient, downloadHostAllowedFunc = a, b, c, d }()
			giteeAPIBase, githubAPIBase, updateHTTPClient = server.URL+"/gitee", server.URL+"/github", server.Client()
			downloadHostAllowedFunc = func(host string) bool { return host == "127.0.0.1" }
			cfg := updateCfg()
			cfg.GiteeRepo = cfg.LauncherRepo
			verdict := checkProtocol(cfg, protocolHandle(38), "0.3.34", nil)
			if failure == "conflict" {
				if verdict != protoUnknown || ghCalls.Load() != 2 {
					t.Fatal("same sequence, different mirror content must be rejected")
				}
				return
			}
			if verdict != protoEqual || ghCalls.Load() != 2 {
				t.Fatal("signed fallback not used")
			}
			if got, note := loadCompat(); got.Sequence != 8 || note != "" {
				t.Fatalf("wrong cache: %d %s", got.Sequence, note)
			}
			if checkProtocol(cfg, protocolHandle(38), "0.3.34", nil) != protoEqual || ghCalls.Load() != 2 {
				t.Fatal("cache not reused")
			}
		})
	}
}

func TestSameVersionCacheCannotChangeEmbeddedProtocol(t *testing.T) {
	testHome(t)
	priv := newTestSigner(t)
	m, _ := embeddedCompat()
	m.Clients[5].Protocol = 32
	data, _ := json.Marshal(m)
	if _, err := ensureStateDir(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(compatCachePath(), data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath(compatCacheSigName), signBytes(priv, data), 0600); err != nil {
		t.Fatal(err)
	}
	if p, ok := clientProtocol("0.3.30"); !ok || p != 36 {
		t.Fatalf("same version shadowed exact mapping: %d", p)
	}
}
