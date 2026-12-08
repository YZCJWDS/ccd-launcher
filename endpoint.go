package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ccdtSettings is the part of the official client's settings file this
// launcher reads. The token field is deliberately absent from the struct, so
// it is never decoded, printed or logged: only the endpoint and the pinned
// certificate fingerprint are read.
type ccdtSettings struct {
	Current string `json:"current"`
	Servers []struct {
		URL         string `json:"url"`
		Fingerprint string `json:"fingerprint"`
	} `json:"servers"`
}

type endpointVerdict int

const (
	endpointVerified      endpointVerdict = iota // client will connect to the verified endpoint
	endpointNoCredentials                        // nothing stored yet; the client will ask the user to log in
	endpointRefused                              // the client would connect somewhere this launcher did not verify
)

func (v endpointVerdict) String() string {
	switch v {
	case endpointVerified:
		return "verified"
	case endpointNoCredentials:
		return "no credentials stored"
	default:
		return "refused"
	}
}

// ccdtSettingsPath returns where the official client keeps its settings and
// saved logins (documented in the official CLI docs).
func ccdtSettingsPath() string {
	switch runtime.GOOS {
	case "windows":
		if appData := os.Getenv("APPDATA"); appData != "" {
			return filepath.Join(appData, "ccdt", "config.json")
		}
	case "darwin":
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, "Library", "Application Support", "ccdt", "config.json")
		}
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "ccdt", "config.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "ccdt", "config.json")
	}
	return ""
}

// verifyCcdtEndpoint makes sure the endpoint the official client will actually
// connect to is the one this launcher verified: the same URL, on the loopback
// forward this launcher manages, with the same pinned certificate fingerprint.
// Without this check the client could silently talk to another server (its
// "last connected" server is whatever was used before) and hand its service
// token to an endpoint nobody verified.
func verifyCcdtEndpoint(cfg *Config) (endpointVerdict, string) {
	path := ccdtSettingsPath()
	if path == "" {
		return endpointRefused, "cannot locate the official client's settings directory"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if strings.TrimSpace(os.Getenv("CCDT_TOKEN")) != "" {
				return endpointRefused, "CCDT_TOKEN is set but the official client has no saved server (" + path + "), so the endpoint it will use cannot be verified"
			}
			return endpointNoCredentials, "the official client has no saved login yet (" + path + "); it will ask which server to log in to"
		}
		return endpointRefused, "cannot read the official client's settings (" + path + "): " + err.Error()
	}
	var st ccdtSettings
	if err := json.Unmarshal(data, &st); err != nil {
		return endpointRefused, "the official client's settings are unreadable (" + path + "): " + err.Error()
	}

	current := strings.TrimSpace(st.Current)
	if current == "" {
		if len(st.Servers) == 0 {
			if strings.TrimSpace(os.Getenv("CCDT_TOKEN")) != "" {
				return endpointRefused, "CCDT_TOKEN is set but the official client has no saved server, so the endpoint it will use cannot be verified"
			}
			return endpointNoCredentials, "the official client has no saved login yet; it will ask which server to log in to"
		}
		return endpointRefused, "the official client has no current server recorded, so the endpoint it will use cannot be verified — pick one with `ccdt server`"
	}

	if !sameEndpoint(current, cfg.ServerURL) {
		return endpointRefused, fmt.Sprintf("the official client would connect to %s, but this launcher verified the tunnel for %s — refusing to start (switch the client back with `ccdt server`, or re-run `ccd -setup`)", current, cfg.ServerURL)
	}

	u, err := url.Parse(current)
	if err != nil {
		return endpointRefused, "the official client's server URL is unparseable: " + err.Error()
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		host, port = u.Host, ""
	}
	if !isLoopbackHost(host) {
		return endpointRefused, fmt.Sprintf("the official client's server URL points at %s, which is not the loopback forward this launcher manages — it would bypass the SSH tunnel and the pinned certificate check", host)
	}
	if port != "" && port != cfg.localPort() {
		return endpointRefused, fmt.Sprintf("the official client's server URL uses port %s, but this launcher forwards 127.0.0.1:%s", port, cfg.localPort())
	}

	var pinned string
	for _, s := range st.Servers {
		if sameEndpoint(s.URL, current) {
			pinned = normalizeFingerprint(s.Fingerprint)
			break
		}
	}
	if pinned == "" {
		return endpointRefused, "the official client has no saved certificate fingerprint for " + current + ", so its TLS check cannot be compared with the pinned value"
	}
	if !strings.EqualFold(pinned, normalizeFingerprint(cfg.CertSHA256)) {
		return endpointRefused, "the official client pins a different certificate fingerprint for " + current + " than this launcher — refusing to start"
	}

	extra := ""
	if n := len(st.Servers) - 1; n > 0 {
		extra = fmt.Sprintf(" (%d other saved server(s) exist; choosing one inside ccdt bypasses this check)", n)
	}
	return endpointVerified, "client endpoint matches the verified tunnel: " + current + extra
}

func sameEndpoint(a, b string) bool {
	return strings.EqualFold(strings.TrimRight(strings.TrimSpace(a), "/"), strings.TrimRight(strings.TrimSpace(b), "/"))
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	return isLoopbackIP(net.ParseIP(h))
}
