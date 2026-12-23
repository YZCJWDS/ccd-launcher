package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

const testPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICHU/piy6up1By5YY92LuipW12vFEIY+1cNNpNpsjfI= test@host"

func fakeBlob(tag string) string {
	return base64.StdEncoding.EncodeToString([]byte("ssh-ed25519" + tag))
}

func TestBuildAuthLineFromRawPub(t *testing.T) {
	k, err := buildAuthLine(testPub, "LAPTOP-X", "8787")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(k.Raw, `restrict,port-forwarding,permitopen="127.0.0.1:8787",command="/bin/false" `) {
		t.Fatalf("restricted prefix missing: %s", k.Raw)
	}
	if !strings.HasSuffix(k.Raw, " LAPTOP-X") {
		t.Fatalf("device comment missing: %s", k.Raw)
	}
	if !k.Restricted {
		t.Fatal("Restricted flag not set")
	}
	if !strings.HasPrefix(k.FP, "SHA256:") || strings.Contains(k.FP, "=") {
		t.Fatalf("fingerprint form unexpected: %s", k.FP)
	}
	p2, ok := parseAuthLine(k.Raw)
	if !ok || p2.Blob != k.Blob || p2.Comment != "LAPTOP-X" || !p2.Restricted {
		t.Fatalf("round trip failed: ok=%v %+v", ok, p2)
	}
}

func TestBuildAuthLineAcceptsFullRestrictedLine(t *testing.T) {
	full := `restrict,port-forwarding,permitopen="127.0.0.1:9999",command="/bin/false" ` + testPub
	k, err := buildAuthLine(full, "", "8787")
	if err != nil {
		t.Fatal(err)
	}
	// pasting a full line must be re-normalized to the configured port
	if !strings.Contains(k.Raw, `permitopen="127.0.0.1:8787"`) {
		t.Fatalf("port not normalized: %s", k.Raw)
	}
}

func TestParseAuthLineVariants(t *testing.T) {
	if _, ok := parseAuthLine("# comment"); ok {
		t.Fatal("comment line parsed")
	}
	if _, ok := parseAuthLine("garbage"); ok {
		t.Fatal("garbage parsed")
	}
	if _, ok := parseAuthLine("ssh-ed25519 not-base64!!"); ok {
		t.Fatal("bad base64 parsed")
	}
	if _, ok := parseAuthLine("weird-type AAAAB3NzaC1 teste"); ok {
		t.Fatal("unknown key type parsed")
	}
	k, ok := parseAuthLine(testPub)
	if !ok || k.Restricted {
		t.Fatalf("plain key: ok=%v restricted=%v", ok, k.Restricted)
	}
	if k.Comment != "test@host" {
		t.Fatalf("comment: %q", k.Comment)
	}
}

func TestRevokeFilterKeepsOtherDevices(t *testing.T) {
	a, _ := buildAuthLine(testPub, "dev-a", "8787")
	bLine := "ssh-ed25519 " + fakeBlob("-dev-b") + " dev-b"
	b, _ := buildAuthLine(bLine, "dev-b", "8787")
	if a.Blob == b.Blob {
		t.Fatal("test keys must differ")
	}
	all := parseAllKeys(a.Raw + "\n" + b.Raw + "\n")
	if len(all) != 2 {
		t.Fatalf("parse count: %d", len(all))
	}
	var kept []*authKey
	for _, k := range all {
		if k.Blob != a.Blob {
			kept = append(kept, k)
		}
	}
	if len(kept) != 1 || kept[0].Comment != "dev-b" {
		t.Fatalf("revoke filter wrong: %+v", kept)
	}
}

func TestDedupeByBlob(t *testing.T) {
	a1, _ := buildAuthLine(testPub, "dev-a", "8787")
	a2, _ := buildAuthLine(testPub, "dev-a-renamed", "8787")
	if a1.Blob != a2.Blob {
		t.Fatal("same key must map to same blob")
	}
	keys := parseAllKeys(a1.Raw + "\n" + a2.Raw + "\n")
	if len(keys) != 2 {
		t.Fatalf("parse count: %d", len(keys))
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k.Blob] {
			return // dedupe path exercised by caller logic
		}
		seen[k.Blob] = true
	}
	t.Fatal("dedupe by blob did not detect duplicate")
}

func TestProtocolResolverUsesSharedExactMapping(t *testing.T) {
	if p, ok := resolveProtocolForVersion("0.3.33"); !ok || p != 38 {
		t.Fatalf("shared protocol resolver drifted: %d %t", p, ok)
	}
	if p, ok := resolveProtocolForVersion("0.3.34"); ok || p != 0 {
		t.Fatalf("unknown protocol was guessed: %d %t", p, ok)
	}
}
