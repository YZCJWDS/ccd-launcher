package main

import (
	"fmt"
	"strings"
)

// action is what this invocation of the launcher does.
type action string

const (
	actLaunch   action = "launch"   // ccdt              continue this project's latest session
	actResume   action = "resume"   // ccdt -r           pick one of this project's sessions
	actNew      action = "new"      // ccdt new [title]  create an independent session
	actSessions action = "sessions" // ccdt sessions     list sessions (read only)
	actOpen     action = "open"     // ccdt open <id>    open a session by id prefix
	actVerify   action = "verify"   // -v
	actCheck    action = "check"    // -check
	actGUI      action = "gui"      // -gui
	actLogin    action = "login"    // -login
	actInstall  action = "install"  // -install-ccdt
	actSSHAuth  action = "ssh-auth" // -ssh-auth
	actActivate action = "activate" // -activate: register with an activation code
	actSetup    action = "setup"    // -setup
	actVersion  action = "version"  // -version
	actHelp     action = "help"     // -h / --help
	actUpdate   action = "update"   // update [--check] [--client] [--to VER] [--rollback]
	actRollback action = "rollback" // rollback (launcher binary)
)

// options is the parsed command line. ccdt arguments are kept as a structured
// slice and handed to exec.Command as argv — never concatenated into a shell
// string.
type options struct {
	action      action
	projectDir  string
	hasProject  bool
	debug       bool
	subArgs     []string // arguments that belong to the ccdt subcommand
	passthrough []string // arguments after "--"

	updateCheck     bool   // update --check: look only, change nothing
	clientUpdate    bool   // update --client: official client only
	clientTo        string // update --client/--all --to x.y.z: explicit version
	clientRollback  bool   // update --client --rollback
	upgradeAll      bool   // update --all: server + GUI + CLI
	upgradeResume   bool   // update --resume: continue the saved plan
	upgradePlan     bool   // update --plan: print the coordinated plan only
	upgradeRollback bool   // update --rollback: undo the last coordinated upgrade
}

func (o *options) ccdtArgs() []string {
	var args []string
	switch o.action {
	case actResume:
		args = append(args, "-r")
	case actNew:
		args = append(args, "new")
	case actSessions:
		args = append(args, "sessions")
	case actOpen:
		args = append(args, "open")
	}
	args = append(args, o.subArgs...)
	args = append(args, o.passthrough...)
	return args
}

// needsTunnel reports whether the action talks to the server and therefore
// requires a verified tunnel.
func (o *options) needsTunnel() bool {
	switch o.action {
	case actLaunch, actResume, actNew, actSessions, actOpen, actVerify, actLogin, actGUI:
		return true
	}
	return false
}

// interactiveSession reports whether the action opens an interactive ccdt
// terminal (as opposed to listing sessions or a management command).
func (o *options) interactiveSession() bool {
	switch o.action {
	case actLaunch, actResume, actNew, actOpen:
		return true
	}
	return false
}

var modeFlags = map[string]action{
	"v":            actVerify,
	"check":        actCheck,
	"gui":          actGUI,
	"login":        actLogin,
	"install-ccdt": actInstall,
	"ssh-auth":     actSSHAuth,
	"activate":     actActivate,
	"setup":        actSetup,
	"version":      actVersion,
	"h":            actHelp,
	"help":         actHelp,
}

var subcommands = map[string]action{
	"new":      actNew,
	"sessions": actSessions,
	"open":     actOpen,
	"update":   actUpdate,
	"rollback": actRollback,
}

// passthroughAllowed is the closed set of official ccdt options that may be
// forwarded after "--". Anything else is rejected instead of being passed on
// blindly: `upgrade` would change the server and the installed client, and the
// agent-mode options would start model requests.
//
// `-s` / `--server <name>` is deliberately NOT forwardable: it makes the
// official client connect to a DIFFERENT server than the one this launcher
// verified (SSH forward + pinned TLS fingerprint), which would send the service
// token to an endpoint nobody verified. The endpoint is checked instead — see
// verifyCcdtEndpoint.
var passthroughAllowed = map[string]bool{
	"--all":  true,
	"--json": true,
}

// parseArgs implements the launcher command line. It deliberately does not use
// the standard flag package: that package stops at the first positional
// argument, which would make `ccd new`, `ccd sessions` and `ccd -p DIR -r`
// impossible to express consistently.
func parseArgs(argv []string) (*options, error) {
	opts := &options{action: actLaunch}
	mode := ""
	setMode := func(a action, token string) error {
		if mode != "" && mode != string(a) {
			return fmt.Errorf("conflicting options: %s and %s", mode, token)
		}
		mode = string(a)
		opts.action = a
		return nil
	}

	sub := ""
	projectSeen := false
	for i := 0; i < len(argv); i++ {
		tok := argv[i]
		if tok == "--" {
			opts.passthrough = argv[i+1:]
			break
		}
		if tok == "-" {
			return nil, fmt.Errorf("unexpected argument %q", tok)
		}

		if strings.HasPrefix(tok, "-") {
			name := strings.TrimLeft(tok, "-")
			value := ""
			hasValue := false
			if eq := strings.Index(name, "="); eq >= 0 {
				value = name[eq+1:]
				name = name[:eq]
				hasValue = true
			}
			if sub == "update" && name == "all" {
				if hasValue {
					return nil, fmt.Errorf("flag --all does not take a value")
				}
				opts.upgradeAll = true
				continue
			}
			switch name {
			case "p":
				if projectSeen {
					return nil, fmt.Errorf("flag -p given more than once")
				}
				projectSeen = true
				if hasValue {
					opts.projectDir = value
				} else {
					if i+1 >= len(argv) {
						return nil, fmt.Errorf("flag -p needs a project directory")
					}
					i++
					opts.projectDir = argv[i]
				}
				if strings.TrimSpace(opts.projectDir) == "" {
					return nil, fmt.Errorf("flag -p needs a non-empty project directory")
				}
				opts.hasProject = true
				continue
			case "debug":
				if hasValue {
					return nil, fmt.Errorf("flag -debug does not take a value")
				}
				opts.debug = true
				continue
			case "r":
				if hasValue {
					return nil, fmt.Errorf("flag -r does not take a value — to open one specific session use: ccd open <session-id>")
				}
				if err := setMode(actResume, "-r"); err != nil {
					return nil, err
				}
				continue
			case "all":
				if hasValue {
					return nil, fmt.Errorf("flag --all does not take a value")
				}
				if opts.action != actResume && sub != "sessions" {
					return nil, fmt.Errorf("--all is only valid with `ccd -r` or `ccd sessions`")
				}
				opts.subArgs = append(opts.subArgs, "--all")
				continue
			case "json":
				if hasValue {
					return nil, fmt.Errorf("flag --json does not take a value")
				}
				if sub != "sessions" {
					return nil, fmt.Errorf("--json is only valid with `ccd sessions`")
				}
				opts.subArgs = append(opts.subArgs, "--json")
				continue
			}

			if sub == "update" {
				switch name {
				case "check":
					if hasValue {
						return nil, fmt.Errorf("flag --check does not take a value")
					}
					opts.updateCheck = true
					continue
				case "client":
					if hasValue {
						return nil, fmt.Errorf("flag --client does not take a value")
					}
					opts.clientUpdate = true
					continue
				case "rollback":
					if hasValue {
						return nil, fmt.Errorf("flag --rollback does not take a value")
					}
					opts.upgradeRollback = true
					continue
				case "resume":
					if hasValue {
						return nil, fmt.Errorf("flag --resume does not take a value")
					}
					opts.upgradeResume = true
					continue
				case "plan":
					if hasValue {
						return nil, fmt.Errorf("flag --plan does not take a value")
					}
					opts.upgradePlan = true
					continue
				case "to":
					if hasValue {
						opts.clientTo = value
					} else {
						if i+1 >= len(argv) {
							return nil, fmt.Errorf("flag --to needs a version, e.g. --to 0.3.25")
						}
						i++
						opts.clientTo = argv[i]
					}
					opts.clientTo = strings.TrimPrefix(strings.TrimSpace(opts.clientTo), "v")
					if opts.clientTo == "" {
						return nil, fmt.Errorf("flag --to needs a non-empty version")
					}
					continue
				}
			}
			if sub == "rollback" {
				return nil, fmt.Errorf("`ccd rollback` takes no options (got %q)", tok)
			}

			if a, ok := modeFlags[name]; ok {
				if hasValue {
					return nil, fmt.Errorf("flag -%s does not take a value", name)
				}
				if err := setMode(a, "-"+name); err != nil {
					return nil, err
				}
				continue
			}
			return nil, fmt.Errorf("unknown option %q — run `ccd -h` for the supported commands", tok)
		}

		if sub == "" {
			if opts.action == actResume {
				return nil, fmt.Errorf("`ccd -r` takes no positional arguments (got %q) — to open one specific session use: ccd open <session-id>", tok)
			}
			if mode != "" {
				return nil, fmt.Errorf("unexpected argument %q — %s does not take a command", tok, modeFlagName(opts.action))
			}
			a, ok := subcommands[tok]
			if !ok {
				return nil, fmt.Errorf("unknown command %q — valid commands: new, sessions, open (run `ccd -h`)", tok)
			}
			if err := setMode(a, tok); err != nil {
				return nil, err
			}
			sub = tok
			continue
		}

		switch sub {
		case "new", "open":
			if len(opts.subArgs) > 0 && !flagLike(opts.subArgs[0]) {
				return nil, fmt.Errorf("`ccd %s` takes at most one argument", sub)
			}
			opts.subArgs = append(opts.subArgs, tok)
		case "sessions":
			return nil, fmt.Errorf("`ccd sessions` takes no positional arguments (got %q)", tok)
		case "update", "rollback":
			return nil, fmt.Errorf("`ccd %s` takes no positional arguments (got %q)", sub, tok)
		}
	}

	if opts.action == actUpdate {
		if opts.clientTo != "" && !opts.clientUpdate && !opts.upgradeAll && !opts.upgradePlan {
			return nil, fmt.Errorf("--to is only valid with `ccd update --client` or `ccd update --all`")
		}
		if opts.upgradeRollback && (opts.upgradePlan || opts.upgradeAll || opts.upgradeResume || opts.updateCheck || opts.clientTo != "") {
			return nil, fmt.Errorf("--rollback accepts only the optional --client selector")
		}
		if opts.upgradeRollback && opts.clientUpdate {
			opts.clientRollback = true
			opts.upgradeRollback = false
		}
		if opts.upgradeAll && opts.clientUpdate {
			return nil, fmt.Errorf("--all and --client are different upgrades; pick one")
		}
		if opts.upgradeResume && (opts.upgradeAll || opts.clientUpdate || opts.updateCheck || opts.upgradePlan) {
			return nil, fmt.Errorf("--resume continues the saved plan; it takes no other update flag")
		}
		if opts.upgradePlan && (opts.upgradeResume || opts.clientUpdate || opts.updateCheck) {
			return nil, fmt.Errorf("--plan only prints the coordinated plan")
		}
		if opts.updateCheck && (opts.clientUpdate || opts.clientRollback || opts.upgradeAll) {
			return nil, fmt.Errorf("--check only looks for a launcher update; it cannot be combined with a component upgrade")
		}
		if opts.clientTo != "" {
			if _, ok := parseVersion(opts.clientTo); !ok {
				return nil, fmt.Errorf("--to needs a plain x.y.z version, got %q", opts.clientTo)
			}
		}
	}

	if len(opts.passthrough) > 0 {
		if err := validatePassthrough(opts); err != nil {
			return nil, err
		}
	}

	if opts.action != actResume && opts.action != actNew && opts.action != actSessions && opts.action != actOpen {
		if len(opts.subArgs) > 0 {
			return nil, fmt.Errorf("unexpected argument %q", opts.subArgs[0])
		}
	}
	if opts.action == actOpen {
		if len(opts.subArgs) != 1 || flagLike(opts.subArgs[0]) {
			return nil, fmt.Errorf("`ccd open` needs exactly one session id (a prefix is enough)")
		}
	}
	if opts.action == actNew {
		for _, a := range opts.subArgs {
			if flagLike(a) {
				return nil, fmt.Errorf("`ccd new` accepts no flags (got %q)", a)
			}
		}
		if len(opts.subArgs) > 1 {
			return nil, fmt.Errorf("`ccd new` takes at most one title")
		}
	}
	if opts.action == actSessions {
		for _, a := range opts.subArgs {
			if !flagLike(a) {
				return nil, fmt.Errorf("`ccd sessions` takes no positional arguments (got %q)", a)
			}
		}
	}
	if opts.action == actResume {
		for _, a := range opts.subArgs {
			if !flagLike(a) {
				return nil, fmt.Errorf("`ccd -r` takes no positional arguments (got %q) — to open one specific session use: ccd open <session-id>", a)
			}
		}
	}
	if opts.hasProject && !opts.needsTunnel() && opts.action != actCheck {
		return nil, fmt.Errorf("flag -p is not applicable to %s", modeFlagName(opts.action))
	}
	if opts.debug && (opts.action == actVersion || opts.action == actHelp) {
		return nil, fmt.Errorf("flag -debug is not applicable to %s", modeFlagName(opts.action))
	}
	return opts, nil
}

func flagLike(s string) bool { return strings.HasPrefix(s, "-") }

func modeFlagName(a action) string {
	for name, act := range modeFlags {
		if act == a {
			return "-" + name
		}
	}
	return string(a)
}

func validatePassthrough(opts *options) error {
	if len(opts.passthrough) == 0 {
		return nil
	}
	if opts.action == actGUI {
		// The desktop client picks its own server from its saved connections and
		// accepts launcher-independent flags; forwarding anything here could
		// point it at another server, so `-gui` forwards nothing.
		return fmt.Errorf("`ccd -gui` does not forward arguments after `--` (got %q)", opts.passthrough[0])
	}
	if !opts.needsTunnel() {
		return fmt.Errorf("arguments after `--` are not applicable to %s", modeFlagName(opts.action))
	}
	for i := 0; i < len(opts.passthrough); i++ {
		tok := opts.passthrough[i]
		if tok == "" {
			return fmt.Errorf("empty argument after `--`")
		}
		if !passthroughAllowed[tok] {
			if tok == "-s" || tok == "--server" {
				return fmt.Errorf("argument %q after `--` is not allowed: it would point the official client at a different server than the one this launcher verified (SSH tunnel + pinned TLS fingerprint); permitted: --all, --json", tok)
			}
			return fmt.Errorf("argument %q after `--` is not allowed; permitted: --all, --json", tok)
		}
	}
	return nil
}

func usage() string {
	return `CCD launcher — starts the OFFICIAL CC Desk Tunnel terminal client (ccdt)

usage:
  ccd                      continue this project's latest session (or create one)
  ccd -r                   pick one of this project's sessions  (official ` + "`ccdt -r`" + `)
  ccd -r --all             pick from ALL sessions
  ccd new [title]          create an independent session          (official ` + "`ccdt new`" + `)
  ccd sessions [--all] [--json]
                           list sessions without opening one    (official ` + "`ccdt sessions`" + `)
  ccd open <session-id>    open a session by id prefix          (official ` + "`ccdt open`" + `)
  ccd -p <dir> [...]       run in <dir> instead of the current directory
  ccd -gui                 ensure the tunnel, then start the official desktop GUI
  ccd -check               environment and tunnel diagnostics only
  ccd -v                   verify tunnel and server only (NOT ssh verbose)
  ccd -version             print launcher version
  ccd -debug               also write a diagnostic log to ~/.ccd/logs/ccd.log

management:
  ccd -setup               (re)write this machine's configuration
  ccd -activate            register this device with an activation code (CCD-Admin 5); the code is
                           typed at a prompt, never passed as an argument
  ccd -ssh-auth            one-time SSH authorization for this device (manual public-key path)
  ccd -install-ccdt        install/repair ccdt via the OFFICIAL installer (SHA256 verified, version pinned)
  ccd -login               run the official ` + "`ccdt login`" + ` (you type the token)

updates (v1.6.3):
  ccd update --check       check configured release sources without installing
  ccd update               install the newer launcher (Ed25519-signed, SHA256 verified, health checked)
  ccd rollback             restore the launcher binary kept by the last ` + "`ccd update`" + `
  ccd update --client      install the official ccdt version that matches the SERVER protocol
  ccd update --client --to <x.y.z>
                           install one specific approved official version (the only downgrade path)
  ccd update --client --rollback
                           reinstall the official client version replaced by the last client update
  ccd update --all         coordinate local GUI/CLI; server changes require a separate administrator
  ccd update --all --to <x.y.z>
                           the same, for one explicit approved official version
  ccd update --plan        print the coordinated plan, change nothing
  ccd update --resume      continue a saved plan after a network drop or a closed terminal
  ccd update --rollback    restore recorded clients after verifying the server rollback

  Gitee is the preferred update source; a GitHub mirror is used as a fallback
  once "launcher_repo" is configured ("update_source" picks the first one).
  The launcher never installs a prerelease, never downgrades automatically, and
  never upgrades the server. A background check runs at most once per 24h and
  only prints a one-line hint; it never delays startup and never blocks a working
  version when a source is unreachable. Turn it off with "update_check": false
  in ~/.ccd/config.json.

forwarding official options:
  ccd [command] -- --all | --json
  Only these official options may follow "--". Everything is passed to ccdt as
  structured arguments; no shell string is ever built. ` + "`-s` / `--server`" + ` is
  NOT forwardable: the official client would connect to another server than the
  one this launcher verified, so the endpoint is checked before ccdt starts.

session binding (important):
  A CCDT session id IS the native Claude Code session id. The server does not
  re-bind a terminal after Claude Code's own /clear or /resume — it keeps
  attributing the terminal to the session that was selected when it started.
  To switch to an existing conversation use ` + "`ccd -r`" + ` (or ` + "`ccd open <id>`" + `);
  to start a fresh one use ` + "`ccd new`" + `. Running /clear or /resume inside the
  terminal can leave the CCDT session and the Claude native transcript out of
  sync.

tunnel:
  One managed SSH forward per local port, shared by CLI and GUI. A tunnel this
  launcher created is closed when the last client exits; a tunnel it did not
  create is reused and never terminated.
`
}
