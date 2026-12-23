package main

import (
	sharedprotocol "ccdlauncher/internal/protocol"
	"os"
	"path/filepath"
)

// resolveProtocolForVersion intentionally delegates to the same resolver data
// used by ccd-launcher. Admin's observation UI can display protocol evidence,
// but it does not approve installations or mutate the tunnel.
func resolveProtocolForVersion(version string) (int, bool) {
	home, err := os.UserHomeDir()
	if err != nil {
		return 0, false
	}
	// Store already selects the embedded baseline on a clean first launch.
	// Falling back here would bypass its lock, revocation and time failures.
	store := sharedprotocol.Store{Dir: filepath.Join(home, ".ccd"), RootKey: sharedprotocol.PublicKeyB64}
	return resolveProtocolFromStore(store, version)
}

func resolveProtocolFromStore(store sharedprotocol.Store, version string) (int, bool) {
	res := store.Resolve(version)
	return res.Protocol, res.Known && !res.Revoked && res.Protocol > 0
}
