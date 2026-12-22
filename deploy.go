package main

import "strings"

// Deployment-specific values are deliberately NOT part of the source tree.
// A public source checkout and a public release binary must contain no server
// address, no certificate fingerprint, no SSH host key and no personal path.
//
// A private build injects them at link time only when the build tool receives
// both `--mode private` and an explicit deployment file. Public build tools do
// not open a local deployment file, even when one exists:
//
//	go build -ldflags "\
//	  -X main.buildMode=private \
//	  -X main.deploySSHHost=... \
//	  -X main.deployCertSHA256=... \
//	  -X main.deployKnownHostsLine=... \
//	  -X main.deployServerPort=8787 \
//	  -X main.deployServerURL=wss://127.0.0.1:8787/ws \
//	  -X main.deploySSHPort=22 \
//	  -X main.deployTunnelUser=ccd-tunnel \
//	  -X main.deployLauncherRepo=owner/repo"
//
// A binary built without them is a public build: it starts with an empty
// connection profile and the onboarding wizard asks the user for the server
// address and the pinned TLS fingerprint. Nothing is guessed and no
// verification is weakened.
var (
	// buildMode is stamped by packaging tools and inspected by the public
	// publication gate. Raw `go build` binaries are not publication artifacts.
	buildMode             = "source"
	deploySSHHost         = ""
	deploySSHPort         = "22"
	deployServerPort      = "8787"
	deployServerURL       = ""
	deployCertSHA256      = ""
	deployKnownHostsLine  = ""
	deployTunnelUser      = "ccd-tunnel"
	deployLauncherRepo    = ""
	deployKnownHostsToken = ""
)

// deployServerURLOr derives the local WebSocket URL from the control port when
// no explicit URL was injected. The endpoint is always the loopback forward;
// the pinned TLS fingerprint is what proves which server answers there.
func deployServerURLOr() string {
	if deployServerURL != "" {
		return deployServerURL
	}
	return "wss://127.0.0.1:" + deployServerPort + "/ws"
}

// deployPreseeded reports whether this build carries a deployment profile.
func deployPreseeded() bool {
	return buildMode == "private" && deploySSHHost != "" && deployCertSHA256 != ""
}

// knownHostsToken returns the public-key blob of a known_hosts line, which is
// what has to be present for the host key to count as pinned.
func knownHostsToken(line string) string {
	if deployKnownHostsToken != "" {
		return deployKnownHostsToken
	}
	fields := strings.Fields(line)
	if len(fields) >= 3 {
		return fields[2]
	}
	return ""
}
