//go:build integration

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Direct children retain Cmd.Start's process. For descendants we pin a handle
// during registration, before allowing the mock (or its parent) to proceed.
// Never reopen a PID at signal time, including after a launcher has died.
type harnessProcess struct {
	role   string
	proc   *os.Process
	start  int64
	cmd    *exec.Cmd       // direct child only
	parent *harnessProcess // verified at registration, survives reparenting
	waited chan struct{}   // closed by the sole Cmd.Wait caller
}

func (h *harness) imagePath(role string) string {
	switch role {
	case "launcher":
		return h.launcherPath()
	case "ssh", "direct-ssh":
		return h.sshPath()
	case "gui", "handoff":
		return h.guiPath()
	case "ccdt":
		return h.ccdtPath()
	}
	return ""
}

func (h *harness) checkImage(role, image string) error {
	want := h.imagePath(role)
	rel, err := filepath.Rel(h.root, want)
	if err != nil || !filepath.IsAbs(h.root) || !filepath.IsLocal(rel) || rel == "." {
		return fmt.Errorf("%s image outside harness", role)
	}
	resolved, err := filepath.EvalSymlinks(want)
	if err != nil || resolved != want || image != want {
		return fmt.Errorf("unexpected %s image %q, want %q", role, image, want)
	}
	return nil
}

// WithHandle is mandatory: without it Go can fall back to numeric PID signals
// on Linux. Both Signal and Kill on this same *os.Process use the pinned handle.
func (h *harness) withImage(p *harnessProcess, check func(int64) error) error {
	var result error
	err := p.proc.WithHandle(func(handle uintptr) {
		image, start, err := harnessImage(p.proc, handle)
		if err != nil {
			result = err
			return
		}
		if result = h.checkImage(p.role, image); result != nil {
			return
		}
		if start <= 0 {
			result = fmt.Errorf("unverified %s creation time", p.role)
			return
		}
		result = check(start)
	})
	if err != nil {
		select {
		case <-p.waited:
			return os.ErrProcessDone
		default:
			return err
		}
	}
	return result
}

func (h *harness) capture(p *harnessProcess) error {
	return h.withImage(p, func(start int64) error {
		p.start = start
		return nil
	})
}

func (h *harness) inspect(p *harnessProcess, action func() error) error {
	return h.withImage(p, func(start int64) error {
		if start != p.start {
			return fmt.Errorf("%s creation time changed", p.role)
		}
		if action == nil {
			return nil
		}
		return action()
	})
}

func (h *harness) alive(p *harnessProcess) bool {
	h.t.Helper()
	err := h.inspect(p, nil)
	if errors.Is(err, os.ErrProcessDone) {
		return false
	}
	if err != nil {
		h.t.Fatalf("cannot determine %s identity: %v", p.role, err)
	}
	return true
}

// A path and start time alone are not launch attribution. Only accept the
// original in-memory registration, never a reconstructed process or a copy.
func (h *harness) act(p *harnessProcess, action func() error) error {
	owned := h.owned()
	if p == nil || !slices.Contains(owned, p) || p.start <= 0 {
		return errors.New("unregistered harness process")
	}
	if p.cmd != nil {
		if p.cmd.Process != p.proc || p.cmd.Path != h.imagePath(p.role) || (p.role != "launcher" && p.role != "direct-ssh") {
			return errors.New("wrong direct child")
		}
	} else if p.parent == nil || !slices.Contains(owned, p.parent) || p.parent.role != mockParentRole(p.role) {
		return errors.New("missing or wrong harness parent")
	}
	return h.inspect(p, action)
}

// Serialize Start and registration so even the fastest mock has a known parent.
func (h *harness) start(c *exec.Cmd, role string) chan error {
	h.t.Helper()
	h.procMu.Lock()
	defer h.procMu.Unlock()
	if role != "launcher" && role != "direct-ssh" {
		h.t.Fatalf("unsupported direct child: %s", role)
	}
	if err := h.checkImage(role, c.Path); err != nil {
		h.t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		h.t.Fatal(err)
	}
	p := &harnessProcess{role: role, proc: c.Process, cmd: c, waited: make(chan struct{})}
	err := h.capture(p)
	done := make(chan error, 1)
	go func() {
		err := c.Wait()
		close(p.waited)
		done <- err
	}()
	if err == nil {
		h.processes = append(h.processes, p)
	} else if !errors.Is(err, os.ErrProcessDone) { // short-lived CLI may already be gone
		h.t.Fatalf("cannot pin %s: %v", role, err)
	}
	return done
}

func (h *harness) registryDir() string { return filepath.Join(h.root, "processes") }

func (h *harness) watchMocks() {
	h.t.Helper()
	dir := h.registryDir()
	if err := os.Mkdir(dir, 0o700); err != nil {
		h.t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		seen := make(map[string]bool)
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				h.t.Error(err)
				return
			}
			for _, entry := range entries {
				name := entry.Name()
				if seen[name] || strings.Contains(name, ".") {
					continue
				}
				seen[name] = true
				if err := h.registerMock(name); err != nil {
					h.t.Errorf("refusing mock registration %q: %v", name, err)
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, name+".ok"), nil, 0o600); err != nil {
					h.t.Error(err)
				}
			}
		}
	}()
	h.t.Cleanup(func() {
		close(stop)
		<-stopped
		h.cleanupProcesses()
	})
}

func mockParentRole(role string) string {
	switch role {
	case "ssh", "gui", "ccdt":
		return "launcher"
	case "handoff":
		return "gui"
	}
	return ""
}

func (h *harness) registerMock(name string) error {
	role, rest, _ := strings.Cut(name, "-")
	number, suffix, _ := strings.Cut(rest, "-")
	pid, err := strconv.Atoi(number)
	if err != nil || pid <= 0 || pid > 1<<31-1 || pid == os.Getpid() || suffix == "" {
		return errors.New("invalid mock ticket")
	}
	parentRole := mockParentRole(role)
	if parentRole == "" {
		return errors.New("invalid mock role")
	}
	h.procMu.Lock()
	defer h.procMu.Unlock()
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	p := &harnessProcess{role: role, proc: proc}
	if err := h.capture(p); err != nil {
		proc.Release()
		return err
	}
	ppid, err := harnessParent(pid)
	if err == nil {
		for _, known := range h.processes {
			if known.proc.Pid == pid && known.start == p.start {
				proc.Release()
				return errors.New("duplicate mock registration")
			}
		}
		for _, parent := range h.processes {
			if parent.role == parentRole && parent.proc.Pid == ppid && parent.start <= p.start &&
				h.inspect(parent, nil) == nil && h.inspect(p, nil) == nil {
				p.parent = parent
				h.processes = append(h.processes, p)
				return nil
			}
		}
	}
	proc.Release()
	return fmt.Errorf("cannot prove %s was launched by a live harness %s", role, parentRole)
}

func (h *harness) owned() []*harnessProcess {
	h.procMu.Lock()
	defer h.procMu.Unlock()
	return append([]*harnessProcess(nil), h.processes...)
}

func (h *harness) directChild(c *exec.Cmd, role string) *harnessProcess {
	h.t.Helper()
	for _, p := range h.owned() {
		if p.role == role && p.cmd == c && p.proc == c.Process {
			return p
		}
	}
	h.t.Fatalf("unregistered %s", role)
	return nil
}

func (h *harness) launcher(c *exec.Cmd) *harnessProcess { return h.directChild(c, "launcher") }

func (h *harness) consoleClient(launcher *harnessProcess) *harnessProcess {
	h.t.Helper()
	for _, p := range h.owned() {
		if p.role == "ccdt" && p.parent == launcher {
			return p
		}
	}
	h.t.Fatal("no verified foreground mock client")
	return nil
}

// Called only with a registration from this harness. Wait for the same handle
// to exit; a stale ticket or an already-dead process is not a successful fault.
func (h *harness) stop(p *harnessProcess) error {
	if err := h.act(p, p.proc.Kill); err != nil {
		return err
	}
	if p.cmd != nil {
		select {
		case <-p.waited:
			return nil
		case <-time.After(5 * time.Second):
			return fmt.Errorf("%s did not exit", p.role)
		}
	}
	// A dying Linux task can lose /proc/<pid>/exe before it becomes a
	// zombie. Only retry observation, never the signal or handle lookup.
	var lastErr error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		lastErr = h.inspect(p, nil)
		if errors.Is(lastErr, os.ErrProcessDone) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	if lastErr != nil {
		return fmt.Errorf("cannot confirm %s exit: %w", p.role, lastErr)
	}
	return fmt.Errorf("%s did not exit", p.role)
}

func (h *harness) stopLauncher(c *exec.Cmd) {
	h.t.Helper()
	if err := h.stop(h.launcher(c)); err != nil {
		h.t.Fatalf("launcher termination failed: %v", err)
	}
}

func (h *harness) stopMocks(role string) {
	h.t.Helper()
	stopped := 0
	for _, p := range h.owned() {
		if p.role != role || p.parent == nil {
			continue
		}
		if err := h.stop(p); errors.Is(err, os.ErrProcessDone) {
			continue
		} else if err != nil {
			h.t.Fatalf("mock %s termination failed: %v", role, err)
		}
		stopped++
	}
	if stopped == 0 {
		h.t.Fatalf("no live, verified mock %s to stop", role)
	}
}

func (h *harness) cleanupProcesses() {
	for _, p := range h.owned() {
		if err := h.stop(p); err != nil && !errors.Is(err, os.ErrProcessDone) {
			h.t.Errorf("%s cleanup failed: %v", p.role, err)
		}
		if p.cmd == nil {
			p.proc.Release()
		}
	}
}
