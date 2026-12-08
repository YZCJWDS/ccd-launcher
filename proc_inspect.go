package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func splitNullArgs(b []byte) []string {
	parts := bytes.Split(b, []byte{0})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if len(p) > 0 {
			out = append(out, string(p))
		}
	}
	return out
}

func isMainElectronGUIArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if filepath.Base(args[0]) != "cc-desk-tunnel" {
		return false
	}
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "--type=") {
			return false
		}
	}
	return true
}

func isZombieProc(statPath string) bool {
	data, err := os.ReadFile(statPath)
	if err != nil {
		return false
	}
	idx := bytes.LastIndexByte(data, ')')
	if idx < 0 || idx+2 >= len(data) {
		return false
	}
	rest := strings.TrimSpace(string(data[idx+1:]))
	return strings.HasPrefix(rest, "Z")
}

func guiProcessesInProc(procDir string) bool {
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return false
	}
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		if _, err := strconv.Atoi(ent.Name()); err != nil {
			continue
		}
		pdir := filepath.Join(procDir, ent.Name())
		if isZombieProc(filepath.Join(pdir, "stat")) {
			continue
		}
		rawCmd, err := os.ReadFile(filepath.Join(pdir, "cmdline"))
		if err != nil || len(rawCmd) == 0 {
			continue
		}
		if isMainElectronGUIArgs(splitNullArgs(rawCmd)) {
			return true
		}
	}
	return false
}

func isSSHProcessInProc(procDir string, pid int) bool {
	if pid <= 0 {
		return false
	}
	pdir := filepath.Join(procDir, strconv.Itoa(pid))
	if isZombieProc(filepath.Join(pdir, "stat")) {
		return false
	}
	comm, err := os.ReadFile(filepath.Join(pdir, "comm"))
	if err == nil && strings.TrimSpace(string(comm)) == "ssh" {
		return true
	}
	rawCmd, err := os.ReadFile(filepath.Join(pdir, "cmdline"))
	if err == nil && len(rawCmd) > 0 {
		args := splitNullArgs(rawCmd)
		if len(args) > 0 && filepath.Base(args[0]) == "ssh" {
			return true
		}
	}
	return false
}
