# CCD launcher

**[简体中文](README.zh-CN.md) | English**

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
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/CCD.exe .
GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/ccd-linux-amd64 .
GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/ccd-linux-arm64 .
```

A **public** build contains no server address, no TLS fingerprint and no SSH
host key. A **private** build injects them at link time from an untracked file:

```bash
cp packaging/deploy.local.env.example packaging/deploy.local.env   # fill in
python packaging/release.py build --version 1.6.0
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
`compat.go`) for offline use and refreshes it from the signed `compat.json` of
the newest launcher release. A cached manifest is re-verified on every load; a
tampered cache is ignored, a manifest older than the one in force is rejected
as a rollback, and an expired manifest is refused.

`/health` only reports a protocol number. Several official releases can share a
protocol, so the launcher selects by protocol and never guesses the exact
server release. An unknown protocol is reported explicitly and nothing is
installed. A version that matches the protocol but is not both tested and
approved is named but not installed.

## Release process

```bash
# once: create the signing key OUTSIDE the repository
python packaging/release.py keygen --out ../secrets/ccd-release-ed25519.json
# put the printed public key into signing.go (releasePublicKeyB64)

python packaging/release.py build --version 1.6.0
python packaging/release.py verify --dir release-1.6.0
```

Tag `v1.6.1` and push: `.github/workflows/release.yml` runs the tests, imports
the signing key from the `CCD_RELEASE_KEY` secret, builds, signs, verifies and
publishes the release. The workflow fails rather than publishing anything
unsigned.

For Gitee and GitHub together:

```bash
python packaging/publish_release.py --version 1.6.1
```

It is idempotent: an existing release is reused, missing assets are uploaded,
uploads are retried, and every asset is downloaded back from BOTH platforms and
compared with the local signed file (and with each other). Gitee uses a token
from `../secrets/gitee-token.txt`, `GITEE_TOKEN` or the git credential helper;
GitHub uses the official `gh auth login` session. No token is ever printed.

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
| `.github/workflows/release.yml` | test → build → sign → publish |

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
* The official desktop client's bundled `ccdt` is upgraded with the desktop app,
  not by `ccd update --client`.
* `/health` exposes a protocol number only; the exact server release cannot be
  inferred from it.
* macOS is not a supported launcher platform yet.
