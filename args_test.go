package main

import (
	"reflect"
	"strings"
	"testing"
)

func mustParse(t *testing.T, argv ...string) *options {
	t.Helper()
	o, err := parseArgs(argv)
	if err != nil {
		t.Fatalf("parseArgs(%q) unexpected error: %v", argv, err)
	}
	return o
}

func TestParseDefaultLaunch(t *testing.T) {
	o := mustParse(t)
	if o.action != actLaunch {
		t.Fatalf("action = %q, want launch", o.action)
	}
	if got := o.ccdtArgs(); len(got) != 0 {
		t.Fatalf("ccdtArgs = %q, want empty", got)
	}
	if o.hasProject || o.debug {
		t.Fatalf("unexpected flags: %+v", o)
	}
}

func TestParseResume(t *testing.T) {
	o := mustParse(t, "-r")
	if o.action != actResume {
		t.Fatalf("action = %q, want resume", o.action)
	}
	if got := o.ccdtArgs(); !reflect.DeepEqual(got, []string{"-r"}) {
		t.Fatalf("ccdtArgs = %q, want [-r]", got)
	}
}

func TestParseResumeAll(t *testing.T) {
	o := mustParse(t, "-r", "--all")
	if got := o.ccdtArgs(); !reflect.DeepEqual(got, []string{"-r", "--all"}) {
		t.Fatalf("ccdtArgs = %q", got)
	}
}

func TestParseNewAndSessions(t *testing.T) {
	o := mustParse(t, "new")
	if o.action != actNew || !reflect.DeepEqual(o.ccdtArgs(), []string{"new"}) {
		t.Fatalf("new: action=%q args=%q", o.action, o.ccdtArgs())
	}

	o = mustParse(t, "new", "实验记录 A")
	if !reflect.DeepEqual(o.ccdtArgs(), []string{"new", "实验记录 A"}) {
		t.Fatalf("new title: %q", o.ccdtArgs())
	}

	o = mustParse(t, "sessions")
	if o.action != actSessions || !reflect.DeepEqual(o.ccdtArgs(), []string{"sessions"}) {
		t.Fatalf("sessions: action=%q args=%q", o.action, o.ccdtArgs())
	}

	o = mustParse(t, "sessions", "--all", "--json")
	if !reflect.DeepEqual(o.ccdtArgs(), []string{"sessions", "--all", "--json"}) {
		t.Fatalf("sessions flags: %q", o.ccdtArgs())
	}
}

func TestParseOpen(t *testing.T) {
	o := mustParse(t, "open", "23098394")
	if o.action != actOpen || !reflect.DeepEqual(o.ccdtArgs(), []string{"open", "23098394"}) {
		t.Fatalf("open: action=%q args=%q", o.action, o.ccdtArgs())
	}
}

func TestParseProjectDir(t *testing.T) {
	o := mustParse(t, "-p", `E:\科研 项目\实验 1`)
	if !o.hasProject || o.projectDir != `E:\科研 项目\实验 1` {
		t.Fatalf("project = %q hasProject=%v", o.projectDir, o.hasProject)
	}
	if o.action != actLaunch {
		t.Fatalf("action = %q", o.action)
	}

	o = mustParse(t, "-p", "/home/developer/piper x", "-r")
	if o.action != actResume || o.projectDir != "/home/developer/piper x" {
		t.Fatalf("action=%q project=%q", o.action, o.projectDir)
	}
	if !reflect.DeepEqual(o.ccdtArgs(), []string{"-r"}) {
		t.Fatalf("ccdtArgs = %q", o.ccdtArgs())
	}

	o = mustParse(t, "-p=/tmp/x", "sessions")
	if o.projectDir != "/tmp/x" || o.action != actSessions {
		t.Fatalf("action=%q project=%q", o.action, o.projectDir)
	}

	// -p after the subcommand must still be recognised.
	o = mustParse(t, "new", "-p", "/tmp/y")
	if o.projectDir != "/tmp/y" || o.action != actNew {
		t.Fatalf("action=%q project=%q", o.action, o.projectDir)
	}
}

func TestParsePassthrough(t *testing.T) {
	o := mustParse(t, "-r", "--", "--all")
	if !reflect.DeepEqual(o.ccdtArgs(), []string{"-r", "--all"}) {
		t.Fatalf("ccdtArgs = %q", o.ccdtArgs())
	}
	o = mustParse(t, "sessions", "--", "--json")
	if !reflect.DeepEqual(o.ccdtArgs(), []string{"sessions", "--json"}) {
		t.Fatalf("ccdtArgs = %q", o.ccdtArgs())
	}
}

func TestServerSelectionIsNeverForwarded(t *testing.T) {
	// `-s` / `--server` would make the official client connect to a different
	// server than the one this launcher verified.
	for _, argv := range [][]string{
		{"-r", "--", "--server", "prod"},
		{"-r", "--", "-s"},
		{"sessions", "--", "--server", "other"},
		{"-gui", "--", "--server", "other"},
		{"-gui", "--", "--all"},
	} {
		if _, err := parseArgs(argv); err == nil {
			t.Fatalf("parseArgs(%q) must be rejected", argv)
		}
	}
}

func TestParseManagementFlagsBackwardCompatible(t *testing.T) {
	cases := map[string]action{
		"-v":            actVerify,
		"-check":        actCheck,
		"-gui":          actGUI,
		"-login":        actLogin,
		"-install-ccdt": actInstall,
		"-ssh-auth":     actSSHAuth,
		"-setup":        actSetup,
		"-version":      actVersion,
		"-h":            actHelp,
	}
	for argv, want := range cases {
		o, err := parseArgs([]string{argv})
		if err != nil {
			t.Fatalf("%s: unexpected error %v", argv, err)
		}
		if o.action != want {
			t.Fatalf("%s: action = %q, want %q", argv, o.action, want)
		}
	}
}

func TestParseRejectsUnknownAndMalformed(t *testing.T) {
	bad := [][]string{
		{"-r", "23098394"},         // -r never takes a value
		{"-x"},                     // unknown option
		{"frobnicate"},             // unknown command
		{"-p"},                     // missing value
		{"-p", ""},                 // empty value
		{"-p", "a", "-p", "b"},     // duplicate
		{"-v", "-check"},           // conflicting modes
		{"-r", "new"},              // conflicting modes
		{"-gui", "sessions"},       // conflicting modes
		{"sessions", "extra"},      // no positionals
		{"new", "a", "b"},          // at most one title
		{"open"},                   // id required
		{"open", "a", "b"},         // exactly one id
		{"sessions", "--all", "x"}, // no positionals after flags
		{"new", "--json"},          // flag not valid for new
		{"--", "upgrade"},          // not in the passthrough allowlist
		{"--", "-p", "task"},       // agent mode is not forwarded
		{"-r", "--", "--server"},   // --server needs a value
		{"-setup", "-p", "/tmp"},   // -p not applicable
		{"-version", "-debug"},     // -debug not applicable
		{"-"},                      // bare dash
		{"-r=true"},                // -r is boolean
		{"sessions", "--all=1"},    // boolean flag with value
	}
	for _, argv := range bad {
		if _, err := parseArgs(argv); err == nil {
			t.Fatalf("parseArgs(%q) should have failed", argv)
		}
	}
}

func TestParseErrorMessagesAreActionable(t *testing.T) {
	_, err := parseArgs([]string{"-r", "23098394"})
	if err == nil || !strings.Contains(err.Error(), "ccd open") {
		t.Fatalf("expected a hint pointing at `ccd open`, got %v", err)
	}
	_, err = parseArgs([]string{"--", "upgrade"})
	if err == nil || !strings.Contains(err.Error(), "--all") {
		t.Fatalf("expected the allowlist in the message, got %v", err)
	}
}

func TestNeedsTunnelAndInteractive(t *testing.T) {
	if !mustParse(t).needsTunnel() {
		t.Fatal("default launch must need a tunnel")
	}
	if !mustParse(t, "sessions").needsTunnel() {
		t.Fatal("sessions must need a tunnel")
	}
	if mustParse(t, "-setup").needsTunnel() {
		t.Fatal("-setup must not need a tunnel")
	}
	if mustParse(t, "sessions").interactiveSession() {
		t.Fatal("sessions is not an interactive terminal session")
	}
	if !mustParse(t, "-r").interactiveSession() {
		t.Fatal("-r is an interactive terminal session")
	}
}

func TestParseUpdateAndRollback(t *testing.T) {
	o := mustParse(t, "update")
	if o.action != actUpdate || o.updateCheck || o.clientUpdate || o.clientTo != "" {
		t.Fatalf("unexpected options: %+v", o)
	}
	if o.needsTunnel() || o.interactiveSession() {
		t.Fatal("update must not need a tunnel or a session lock")
	}

	o = mustParse(t, "update", "--check")
	if !o.updateCheck || o.clientUpdate {
		t.Fatalf("--check not parsed: %+v", o)
	}

	o = mustParse(t, "update", "--client")
	if !o.clientUpdate || o.updateCheck {
		t.Fatalf("--client not parsed: %+v", o)
	}

	o = mustParse(t, "update", "--client", "--to", "0.3.25")
	if o.clientTo != "0.3.25" {
		t.Fatalf("--to not parsed: %+v", o)
	}

	o = mustParse(t, "update", "--client", "--to=v0.3.25")
	if o.clientTo != "0.3.25" {
		t.Fatalf("--to=v... not parsed: %+v", o)
	}

	o = mustParse(t, "update", "--client", "--rollback")
	if !o.clientRollback {
		t.Fatalf("--rollback not parsed: %+v", o)
	}

	o = mustParse(t, "update", "--rollback")
	if !o.upgradeRollback {
		t.Fatalf("--rollback without --client should be the coordinated rollback: %+v", o)
	}

	o = mustParse(t, "update", "--all", "--to", "0.3.27")
	if !o.upgradeAll || o.clientTo != "0.3.27" {
		t.Fatalf("--all --to not parsed: %+v", o)
	}

	o = mustParse(t, "update", "--resume")
	if !o.upgradeResume {
		t.Fatalf("--resume not parsed: %+v", o)
	}

	o = mustParse(t, "rollback")
	if o.action != actRollback {
		t.Fatalf("action = %q", o.action)
	}
}

func TestParseUpdateRejectsContradictions(t *testing.T) {
	cases := [][]string{
		{"update", "--rollback", "--plan"},
		{"update", "--check", "--rollback"},
		{"update", "--resume", "--rollback"},
		{"update", "--all", "--rollback"},
		{"update", "--client", "--rollback", "--to", "0.3.25"},
		{"update", "--check", "--client"},
		{"update", "--to", "0.3.25"},
		{"update", "--client", "--to", "0.3"},
		{"update", "--client", "--to"},
		{"update", "0.3.25"},
		{"rollback", "now"},
		{"rollback", "--check"},
		{"update", "--client", "--unknown"},
		{"update", "-p", "dir"},
	}
	for _, argv := range cases {
		if _, err := parseArgs(argv); err == nil {
			t.Fatalf("parseArgs(%q) should fail", argv)
		}
	}
}
