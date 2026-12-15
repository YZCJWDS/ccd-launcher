# CCD launcher

**[简体中文](README.zh-CN.md) | English**

**v1.6.5**: [Gitee](https://gitee.com/yzcjwds/ccd-launcher/releases/tag/v1.6.5) | [GitHub](https://github.com/YZCJWDS/ccd-launcher/releases/tag/v1.6.5). The signed `BUILD_COMMIT` identifies the exact tagged build. Release does not imply deployment.

For an existing v1.6.2 installation, check that `ccd update --check` offers v1.6.5, then run `ccd update` when no CCD session is active. Verify with `ccd -version` and `ccd -v`. No intermediate version, client installation or new login is needed.

**Updating is optional.** Normal startup only checks and notifies. Use `ccd update --check` to check without installing. Run `ccd update` only when you choose to replace the launcher. Neither normal startup nor a launcher update upgrades or downgrades the official client.

The historical v1.6.2 tag was not moved. `ffb0894` preserves the working sources, not a proven reproduction of the historical binaries.

A thin, cross-platform starter for the **official** CC Desk Tunnel terminal
client (`ccdt`). It does not modify, repackage or re-implement any official
component.

The launcher owns exactly three things:

1. **One managed SSH forward** per local port, shared by CLI and GUI, with host
   key verification, TLS certificate fingerprint pinning and an ownership proof
   before any process is ever terminated.
2. **Starting the official client** with structured arguments, after checking
   that the endpoint the client would use is the loopback forward this launcher
   verified.
3. **Version management**: a signed self-update for the launcher, and a signed
   compatibility manifest that selects the official client version matching
   the protocol the server actually reports.

It never reads, stores or transmits a service token, an SSH private key or a
Claude OAuth credential. It never sends a model request. It never upgrades the
server.

## Build

```bash
go vet ./... && go test ./...
GOOS=windows GOARCH=amd64 go build ./...
GOOS=linux   GOARCH=amd64 go build ./...
GOOS=linux   GOARCH=arm64 go build ./...
```

A **public** build contains no server address, no TLS fingerprint and no SSH
host key. A **private** build injects them at link time from an untracked file:

```bash
# Only for a new installation without an existing profile:
cp -n packaging/deploy.local.env.example packaging/deploy.local.env
```

`packaging/release.py` refuses to build when the version in `main.go` differs
from `--version`, when the signing key does not match the public key compiled
into `signing.go`, or when a signed artifact would be missing.

## Commands

| Command | What it does |
|---|---|
| `ccd` | continue this project's latest session |
| `ccd -r [--all]` | pick one of this project's sessions |
| `ccd new [title]` | create an independent session |
| `ccd sessions [--all] [--json]` | list sessions, open nothing |
| `ccd open <id>` | open a session by id prefix |
| `ccd -p <dir>` | run in another project directory |
| `ccd -gui` | ensure the tunnel, start the official desktop client |
| `ccd -check` | read-only diagnostics (config, client, port, lease, updates) |
| `ccd -v` | verify tunnel + server only |
| `ccd -setup` / `-ssh-auth` / `-install-ccdt` / `-login` | management |
| `ccd update --check` | is a newer launcher published? (changes nothing) |
| `ccd update` | install the signed newer launcher, verify, roll back on failure |
| `ccd rollback` | restore the launcher kept by the last update |
| `ccd update --client` | install the official client that matches the server protocol |
| `ccd update --client --to <x.y.z>` | install one specific approved official version |
| `ccd update --client --rollback` | reinstall the official version replaced last time |
| `ccd update --plan [--to x.y.z]` | read-only preview using an existing verified tunnel, without creating one |
| `ccd update --all [--to x.y.z]` | coordinate local desktop and CLI changes, with an external administrator checkpoint |
| `ccd update --resume` | re-authorize, validate the saved plan and reconcile the actual installation |
| `ccd update --rollback` | restore original client versions after the required server verification |

These preview and coordination semantics apply to **1.6.3**, not 1.6.2. Do not
use `update --plan` on 1.6.2 as a read-only command. The launcher never opens a
management SSH connection. For a protocol change, on the management computer
run the separately built `ccdadmin --record-server-version` before coordination
and after the separately authorized server operation. This only reads the running
program over strict SSH and writes a local observation valid for five minutes.
The launcher checks the pinned TLS connection and protocol independently.
No server version is inferred from a protocol or from the local CLI. A pending
operation or failure is not acceptance. After an external server rollback,
record the original server again before resuming client rollback. No database,
credential, device registration or SSH key is restored or replaced by the launcher.

Only `--all` and `--json` may follow `--`. `-s` / `--server` is refused: it
would point the official client at a server this launcher did not verify.

## Update trust model

* **Gitee is the preferred source** (`gitee_repo`, default
  `yzcjwds/ccd-launcher`); a GitHub mirror (`launcher_repo`) is a fallback once
  configured. `update_source` picks which one is tried first.
* The two platforms publish the same signed artifacts, and both are read
  through their own API: Gitee's release list is filtered by version (its
  `/latest` can point at a prerelease) and its generated tag archives are never
  treated as artifacts.
* Only a **published, non-prerelease release** is used. Branch files, drafts and
  prereleases are never used.
* When both sources answer, the newer version wins; an older mirror never causes
  a downgrade.
* Each release publishes `SHA256SUMS`, `SHA256SUMS.ed25519`, `compat.json` and
  `compat.json.ed25519`. The launcher verifies the detached **Ed25519**
  signature with the public key compiled into it, and only then trusts the
  digests. A digest fetched from the same server as the binary is not proof of
  authorship.
* The private signing key never enters this repository, a release artifact or
  a client. Losing it means a new key and a new launcher build.
* Installation is atomic: the new binary is staged next to the target, the old
  one is kept as `<binary>.prev`, and the new one must run and report the
  expected version. A failed health check restores the previous binary.
* Windows cannot overwrite a running image; the launcher renames the running
  executable to `.prev` and moves the new one into place, so no helper process
  and no process kill is needed.
* An update refuses to run while another interactive CCD session is active, and
  concurrent updates are serialized with a lock.
* A background check runs at most once per 24 hours, never prints from the
  background and never affects startup. GitHub being down, slow or rate-limited
  changes nothing about the installed version. Turn it off with
  `"update_check": false` in `~/.ccd/config.json`.

## Official client compatibility manifest

Following an official CCDT release no longer requires editing a constant and
rebuilding the launcher. `compat.json` records, per official release:

* the version and the **protocol** it speaks,
* the official repository, tag and per-platform archive,
* the full SHA256 of every archive,
* whether it was tested and whether it is **approved** for use,
* the minimum launcher version, known issues and the upgrade requirement.

The launcher carries a small bootstrap copy (`embeddedCompatJSON` in
`compat.go`, embedded from `packaging/compat.json`) for offline use. It checks
the signed compatibility channel, falling back to launcher releases when the
channel is absent. A cached manifest is re-verified on every load; a
tampered cache is ignored, a manifest older than the one in force is rejected
as a rollback, and an expired manifest is refused.

`/health` only reports a protocol number. Several official releases can share a
protocol, so the launcher selects by protocol and never guesses the exact
server release. An unknown protocol is reported explicitly and nothing is
installed. A version that matches the protocol but is not both tested and
approved is named but not installed.

Manifest v4 ships both embedded and as `compat-2026.12.15`. Installed clients
0.3.27, 0.3.28, 0.3.29 and 0.3.30 speak 33, 34, 35 and 36 respectively.
Recognition does not authorize installation. A newer verified cache takes
precedence; the built-in record wins ties. Missing exact versions trigger a
bounded independent manifest lookup on configured mirrors. Failure to establish
an exact mapping reports `unknown` and stops launch. Neither an unknown nor a
mismatched protocol is accepted. The GUI checks its own bundled client.

## Release process

Use the existing signing key. Commit all sources, then create a **new** local
version tag at that commit. Never move a published tag. Tags do not publish:
the workflow has read-only permissions and does not load any signing key.

```bash
python -B packaging/release.py verify --dir release-1.6.5
python -B packaging/publish_release.py --version 1.6.5 --preflight-only
```

The builder requires a clean tree and matching tag, compiles in a fresh
detached checkout, checks Go VCS metadata and live version/commit stamps,
and signs `BUILD_COMMIT` via `SHA256SUMS`. Existing output is not overwritten.
The default publisher mode is local only. After separate publication approval,
both public `main` branches must contain the commit and both tags must peel to it.
Only `--publish` uploads the single staged set to both mirrors. `--verify-only`
checks the public source refs, downloads all attachments and verifies signatures
and byte identity without uploading. Any failure stops verification. The same
requirements apply to `publish_compat.py --version 1.6.5 --tag compat-2026.12.15`.

## Repository layout

| Path | Purpose |
|---|---|
| `main.go`, `args.go` | CLI, configuration, onboarding, diagnostics |
| `tunnel_*.go`, `platform*.go`, `proc_inspect.go` | tunnel lifecycle, ownership proof, probing |
| `update.go`, `release_source.go`, `update_replace*.go`, `signing.go` | launcher self-update, Gitee/GitHub sources, signatures, atomic replacement |
| `compat.go` | official client compatibility manifest and `update --client` |
| `config.go` | atomic config writes that preserve unknown fields |
| `deploy.go` | build-time deployment defaults (empty in public builds) |
| `packaging/` | release tooling (`release.py`, `gitee_release.py`, first-upgrade template), offline package builder, install/verify scripts |
| `cmd/ccdgui/`, `cmd/ccdadmin/` | Windows GUI wrapper, device authorization manager |
| `.github/workflows/release.yml` | read-only tests; no signing or publication |

## Security constraints (unchanged since v1.4.0)

* No public port is opened; no HTTP/HTTPS/WebSocket reverse proxy is created.
* Only loopback listeners are accepted; a foreign listener is reported, never
  killed.
* SSH host keys and the server TLS fingerprint are always verified. Nothing is
  auto-accepted.
* No `killall ssh`, no killing by port or PID file: a process is only
  terminated after its identity *and* ownership are proven.
* The official client and server are never modified or upgraded automatically.
* No model request is ever sent by the launcher.

## Known limits

* Self-update artifacts are published for `windows/amd64`, `linux/amd64` and
  `linux/arm64`; other platforms fall back to the offline installer.
* When `ccdt` resolves to the desktop copy, update the desktop package only;
  never overwrite the Ubuntu symlink with a standalone client. Existing 0.3.27
  installations do not imply approval for new installs or automatic downgrades.
* `/health` exposes a protocol number only; the exact server release cannot be
  inferred from it.
* macOS is not a supported launcher platform yet.
