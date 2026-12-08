package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// listenerEntry describes one listening socket on the local machine.
type listenerEntry struct {
	Addr     string // local address, textual
	Port     int
	PID      int    // owning process, 0 when unknown
	Loopback bool
	inode    string // /proc/net socket inode (unix only)
}

// isLoopbackIP reports whether an address is a loopback address. A local
// forward must never be reachable from outside the machine.
func isLoopbackIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	// IPv4-mapped IPv6 (::ffff:127.0.0.1) reports IsLoopback() == true in Go,
	// but be explicit about the 4-in-6 form as well.
	if v4 := ip.To4(); v4 != nil {
		return v4[0] == 127
	}
	return false
}

func entriesLoopbackOnly(entries []listenerEntry) bool {
	if len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		if !e.Loopback {
			return false
		}
	}
	return true
}

// singleOwnerPID returns the owning pid when every listening socket on the
// port belongs to the same process, otherwise 0.
func singleOwnerPID(entries []listenerEntry) int {
	pid := 0
	for _, e := range entries {
		if e.PID == 0 {
			return 0
		}
		if pid == 0 {
			pid = e.PID
			continue
		}
		if pid != e.PID {
			return 0
		}
	}
	return pid
}

// parseProcNetTCP parses the content of /proc/net/tcp (v6 == false) or
// /proc/net/tcp6 (v6 == true) and returns the LISTEN entries for port.
func parseProcNetTCP(data []byte, port int, v6 bool) []listenerEntry {
	var out []listenerEntry
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 {
			continue // header
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		if !strings.EqualFold(fields[3], "0A") { // TCP_LISTEN
			continue
		}
		local := fields[1]
		colon := strings.LastIndex(local, ":")
		if colon < 0 {
			continue
		}
		p, err := strconv.ParseUint(local[colon+1:], 16, 16)
		if err != nil || int(p) != port {
			continue
		}
		ip := decodeProcAddr(local[:colon], v6)
		out = append(out, listenerEntry{
			Addr:     ip.String(),
			Port:     port,
			Loopback: isLoopbackIP(ip),
			inode:    fields[9],
		})
	}
	return out
}

// decodeProcAddr converts the little-endian hex address used by /proc/net into
// a net.IP.
func decodeProcAddr(h string, v6 bool) net.IP {
	raw, err := hex.DecodeString(h)
	if err != nil {
		return nil
	}
	if !v6 {
		if len(raw) != 4 {
			return nil
		}
		return net.IPv4(raw[3], raw[2], raw[1], raw[0])
	}
	if len(raw) != 16 {
		return nil
	}
	out := make([]byte, 16)
	for word := 0; word < 4; word++ {
		// each 32-bit word is stored in host (little-endian) byte order
		v := binary.LittleEndian.Uint32(raw[word*4 : word*4+4])
		binary.BigEndian.PutUint32(out[word*4:word*4+4], v)
	}
	return net.IP(out)
}

// expectedSSHSignature returns the substrings that must appear on the command
// line of an ssh process for it to be considered this launcher's tunnel.
// A tunnel started by hand (different account, key or forward) never matches.
func expectedSSHSignature(cfg *Config) []string {
	sig := []string{
		fmt.Sprintf("127.0.0.1:%s:127.0.0.1:%s", cfg.localPort(), cfg.ServerPort),
		fmt.Sprintf("%s@%s", cfg.SSHUser, cfg.SSHHost),
	}
	if cfg.SSHKey != "" {
		sig = append(sig, cfg.SSHKey)
	}
	return sig
}

func commandLineMatches(cmdline string, sig []string) bool {
	if cmdline == "" {
		return false
	}
	for _, want := range sig {
		if want == "" {
			continue
		}
		if !strings.Contains(cmdline, want) {
			return false
		}
	}
	return true
}

func trimLine(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", " "))
}
