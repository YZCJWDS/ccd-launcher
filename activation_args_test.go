package main

import "testing"

func TestParseActivate(t *testing.T) {
	o := mustParse(t, "-activate")
	if o.action != actActivate {
		t.Fatalf("action = %q, want activate", o.action)
	}
	if o.needsTunnel() || o.interactiveSession() {
		t.Fatal("-activate registers a key; it opens no tunnel and no session")
	}
	if got := o.ccdtArgs(); len(got) != 0 {
		t.Fatalf("ccdtArgs = %q, want empty", got)
	}
	o = mustParse(t, "-debug", "-activate")
	if o.action != actActivate || !o.debug {
		t.Fatalf("-debug -activate: %+v", o)
	}
	// The code is typed at a prompt: it must not be accepted as an argument,
	// or it would end up in process listings and in the launcher's own log
	// of argv.
	for _, argv := range [][]string{
		{"-activate", "7f3k9q2mx4wd8hcp"},
		{"-activate", "7f3k-9q2m-x4wd-8hcp"},
		{"-activate", "--all"},
		{"-activate", "--", "--json"},
		{"-activate", "-v"},
		{"-activate=1"},
		{"-p", "somewhere", "-activate", "-check"},
		{"-p", "somewhere", "-activate"},
		{"activate"},
	} {
		if o, err := parseArgs(argv); err == nil {
			t.Fatalf("parseArgs(%q) was accepted: %+v", argv, o)
		}
	}
}
