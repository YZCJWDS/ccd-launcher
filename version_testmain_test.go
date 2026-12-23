package main

import (
	"fmt"
	"os"
	"testing"
)

// Existing update fixtures model an installed v1.6.6 launcher while compiling
// the v1.7 source target. Production binaries keep appVersion at 1.7.0.
func TestMain(m *testing.M) {
	if appVersion != "1.7.0" {
		fmt.Fprintln(os.Stderr, "test binary was not built from v1.7 source")
		os.Exit(2)
	}
	appVersion = "1.6.6"
	os.Exit(m.Run())
}
