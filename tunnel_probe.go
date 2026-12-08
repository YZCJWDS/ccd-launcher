package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// listenEntriesFunc is a test hook; production uses the platform enumeration.
var listenEntriesFunc = listenEntries

// probeState describes what the local forward port currently looks like.
type probeState string

const (
	probeDown      probeState = "down"      // nothing is listening
	probeHealthy   probeState = "healthy"   // our server, fingerprint matches, /health ok
	probeMismatch  probeState = "mismatch"  // TLS server with a different certificate
	probeNotTLS    probeState = "not_tls"   // something listens but does not speak TLS
	probeUnhealthy probeState = "unhealthy" // our server, but /health is not ok
)

type probeResult struct {
	State        probeState
	Fingerprint  string
	Protocol     int
	Adapter      string
	Listeners    []listenerEntry
	LoopbackOnly bool
	OwnerPID     int
	Detail       string
}

func (p probeResult) usable() bool { return p.State == probeHealthy }

// probeTunnel inspects the local port without changing anything: which
// process listens, whether it is bound to loopback only, whether the server
// behind it presents the pinned certificate, and whether the server answers
// /health. A TLS handshake alone is not enough — the backend behind a forward
// can accept TCP and then fail, which must not be reported as "port occupied".
func probeTunnel(cfg *Config) probeResult {
	port := cfg.localPort()
	portNum, err := strconv.Atoi(port)
	if err != nil {
		return probeResult{State: probeDown, Detail: "invalid local port " + port}
	}

	res := probeResult{State: probeDown}
	entries, lerr := listenEntriesFunc(portNum)
	if lerr == nil {
		res.Listeners = entries
		res.LoopbackOnly = entriesLoopbackOnly(entries)
		res.OwnerPID = singleOwnerPID(entries)
	}
	if len(entries) == 0 {
		// No listener according to the OS table. Still try to connect: on some
		// systems the table can lag behind a just-started forward.
		if !dialable(port) {
			return res
		}
	}

	addr := net.JoinHostPort("127.0.0.1", port)
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		if len(entries) == 0 {
			return res
		}
		res.State = probeNotTLS
		res.Detail = "listener present but not accepting connections"
		return res
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))

	conn := tls.Client(raw, &tls.Config{
		// X.509 chain validation is deliberately replaced by an exact SHA256
		// fingerprint pin of the server certificate (public TLS metadata, taken
		// over a trusted SSH channel). A mismatch is a hard error, never a
		// silent pass.
		InsecureSkipVerify: true,
		ServerName:         "127.0.0.1",
	})
	if err := conn.Handshake(); err != nil {
		res.State = probeNotTLS
		res.Detail = "TLS handshake failed: " + err.Error()
		return res
	}
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		res.State = probeNotTLS
		res.Detail = "no peer certificate"
		return res
	}
	sum := sha256.Sum256(certs[0].Raw)
	res.Fingerprint = hex.EncodeToString(sum[:])
	if !strings.EqualFold(res.Fingerprint, cfg.CertSHA256) {
		res.State = probeMismatch
		res.Detail = "server certificate fingerprint differs from the pinned value"
		return res
	}

	// The pinned certificate is ours; ask the server whether it is healthy.
	status, protocol, adapter, herr := healthOverTLS(conn, addr)
	if herr != nil {
		res.State = probeUnhealthy
		res.Detail = "/health failed: " + herr.Error()
		return res
	}
	res.Protocol = protocol
	res.Adapter = adapter
	if status != "ok" {
		res.State = probeUnhealthy
		res.Detail = "/health status: " + status
		return res
	}
	res.State = probeHealthy
	return res
}

func dialable(port string) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 2*time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// healthOverTLS performs GET /health on the already-established TLS connection.
// /health is unauthenticated and returns the server protocol version, which is
// what the official client actually requires to match.
func healthOverTLS(conn *tls.Conn, addr string) (status string, protocol int, adapter string, err error) {
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/health", nil)
	if err != nil {
		return "", 0, "", err
	}
	req.Header.Set("Accept", "application/json")
	if err := req.Write(conn); err != nil {
		return "", 0, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return "", 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", 0, "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "http " + resp.Status, 0, "", nil
	}
	var payload struct {
		Status          string `json:"status"`
		ProtocolVersion int    `json:"protocolVersion"`
		Adapter         string `json:"adapter"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", 0, "", fmt.Errorf("unreadable /health body: %w", err)
	}
	return payload.Status, payload.ProtocolVersion, payload.Adapter, nil
}

// protocolForRelease maps an official release to the protocol version it
// introduced. Releases that did not introduce a new protocol keep the previous
// number, so an unknown release is reported as unknown rather than guessed.
// Entries are taken verbatim from the official PROTOCOL_HISTORY
// (packages/protocol/src/index.ts) of the release they name.
var protocolForRelease = map[string]int{
	"0.2.4": 10, "0.2.6": 11, "0.2.9": 12, "0.2.10": 13, "0.2.11": 14,
	"0.2.12": 15, "0.3.0": 16, "0.3.2": 17, "0.3.3": 18, "0.3.5": 19,
	"0.3.6": 20, "0.3.7": 21, "0.3.8": 22, "0.3.10": 23, "0.3.12": 24,
	"0.3.14": 25, "0.3.15": 26, "0.3.16": 27, "0.3.17": 28, "0.3.18": 29,
	"0.3.22": 30, "0.3.23": 31, "0.3.25": 32,
}

// compareVersions compares two plain x.y.z version strings. ok is false when
// either side is not such a triple.
func compareVersions(a, b string) (int, bool) {
	pa, oka := parseVersion(a)
	pb, okb := parseVersion(b)
	if !oka || !okb {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	parts := strings.Split(strings.TrimSpace(v), ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// protocolIntroducedBy returns the protocol number a release introduced, and
// whether that is known.
func protocolIntroducedBy(version string) (int, bool) {
	if v, ok := protocolForRelease[version]; ok {
		return v, true
	}
	return 0, false
}

// protocolSpokenBy returns the protocol number a release actually speaks: the
// newest entry in the official history that is not newer than the release
// (0.3.24, for example, speaks the 31 that 0.3.23 introduced).
func protocolSpokenBy(version string) (int, bool) {
	best, found := 0, false
	for rel, proto := range protocolForRelease {
		cmp, ok := compareVersions(rel, version)
		if !ok || cmp > 0 {
			continue
		}
		if !found || proto > best {
			best, found = proto, true
		}
	}
	return best, found
}

// highestKnownProtocol is the newest protocol number this launcher knows.
func highestKnownProtocol() int {
	best := 0
	for _, v := range protocolForRelease {
		if v > best {
			best = v
		}
	}
	return best
}
