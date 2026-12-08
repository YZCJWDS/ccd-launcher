//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintf(os.Stderr, "CCD-GUI %s is a Windows GUI launcher.\n", buildVersion)
	os.Exit(1)
}
