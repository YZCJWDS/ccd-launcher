# CCD launcher

**[简体中文](README.zh-CN.md) | English**

**v1.7.0 (local implementation target)**: protocol compatibility uses a signed, sequence-numbered `compat.bundle` and a shared ProtocolResolver. This work is local only and has not been published or deployed.

For an initialized v1.6.2 or v1.6.5 installation, check that `ccd update --check` offers v1.6.6, then run `ccd update` when no CCD session is active. Verify with `ccd -version` and `ccd -v`. No intermediate version, client installation or new login is needed.

**Updating is optional.** Normal startup only checks and notifies. Use `ccd update --check` to check without installing. Run `ccd update` only when you choose to replace the launcher. Neither normal startup nor a launcher update upgrades or downgrades the official client.

The historical v1.6.2 tag was not moved. `ffb0894` preserves the working sources, not a proven reproduction of the historical binaries.

A thin, cross-platform starter for the **official** CC Desk Tunnel terminal
client (`ccdt`). It does not modify, repackage or re-implement any official
component.

Protocol compatibility is resolved by one shared `internal/protocol` resolver.
The embedded map is an offline bootstrap; accepted updates arrive as a
purpose-bound, Ed25519-signed `compat.bundle` with an independent monotonic
sequence. Recognition never approves installation, and revoked or unknown
versions fail closed.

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

It never reads, stores or transmits a service token or a Claude OAuth
credential. It never sends a model request. It never upgrades the server. A
device's tunnel key is generated on the device by the system `ssh-keygen` and
never leaves it; the throwaway key derived from an activation code exists only
while `ssh` runs and is deleted afterwards.

## First installation (public release)

Both mirrors offer the same 12 attachments, including `compat.bundle`. **No full offline installer, official
client, deployment profile or CCD-Admin installer is included.** The first-upgrade
script is for existing installations, not for setting up a new device.

1. Download all 11 attachments into an empty directory. Keep the original names;
   exclude the hosting service's automatic source archives. From an independently
   trusted v1.6.6 source checkout with Python 3.10+, `cryptography` and Go installed,
   run `python -B packaging/release.py verify --dir /path/to/downloads`. This checks
   both Ed25519 signatures and all signed hashes. Confirm `BUILD_MODE` is `public`
   and `BUILD_COMMIT` matches the trusted tag's commit. Stop on any mismatch.
2. Windows x64: copy `ccd-1.6.6-windows-amd64.exe` as `CCD.exe` to a new folder.
   Optionally place `ccd-gui-1.6.6-windows-amd64.exe` there as `CCD-GUI.exe`.
   Run `.\CCD.exe -version` in PowerShell. On Ubuntu, check `uname -m`: use
   `ccd-1.6.6-linux-amd64` for `x86_64` or `ccd-1.6.6-linux-arm64` for `aarch64`.
   Install the selected file as `~/.local/bin/ccd` (mode 0755) and run `~/.local/bin/ccd -version`.
3. Install OpenSSH client tools and an official `ccdt` compatible with your server.
   Obtain the SSH endpoint, host key and TLS fingerprint from your administrator
   through a trusted channel. Verify the host key and add it to `~/.ssh/known_hosts`
   before connecting. Run `.\CCD.exe` or `~/.local/bin/ccd` and follow the wizard.
   Use manual authorization (option 2) unless enrollment is enabled and you have
   a code. Enter any code only at the prompt. Complete login in the official client.

Private offline packages are distributed separately by the deployment owner.
Launcher self-update uses the signed checksums and platform binary, not an offline archive.
Gitee is enabled by default. For a new public installation, set `launcher_repo`
to `YZCJWDS/ccd-launcher` in the existing `~/.ccd/config.json` to enable GitHub
as a backup. Preserve other fields. With both sources configured, an unavailable
release API does not prevent checking the other. A verification failure aborts the update.

## Build

```bash
go vet ./... && go test ./...
GOOS=windows GOARCH=amd64 go build ./...
GOOS=linux   GOARCH=amd64 go build ./...
GOOS=linux   GOARCH=arm64 go build ./...
```

Release and offline-package builds use explicit modes. Public mode never opens a deployment file, even if `packaging/deploy.local.env` exists. Private mode requires both `--mode private` and an explicit `--deploy-env`; its defaults support automatic connection and activation-code enrollment for new devices.

```bash
python -B packaging/release.py build --version 1.6.6 --mode public
python -B packaging/release.py build --version 1.6.6 --mode private \
  --deploy-env packaging/deploy.local.env
python -B packaging/build_packages.py --launcher-version 1.6.6 --mode public
python -B packaging/build_packages.py --launcher-version 1.6.6 --mode private \
  --deploy-env packaging/deploy.local.env
```

The output paths include the mode (`dist-public-*`, `release-public-*`, `packages-public-*` and corresponding `private` paths). The public publication gate verifies the build-mode stamp and deployment linker values in the final signed binaries. The package builder extracts launchers from the final ZIP and TAR attachments and applies the same profile check. A private artifact cannot pass the public publication gate.

`release.py build` requires a clean, committed source tree and a version tag that points exactly at `HEAD`. For local development before that release step, use the package builder with the current version and explicit mode.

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
| `ccd -activate` | register this device with an activation code (issued by CCD-Admin 5); the code is typed at a prompt, never passed as an argument |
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
management SSH connection; the one connection it opens itself is `ccd -activate`
to the dedicated enrollment account. For a protocol change, on the management computer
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

## Activation codes (optional, requires administrator setup)

CCD-Admin gains 5)–9): issue a 16-symbol activation code (1 hour / 24 hours /
7 days / permanent), list and revoke codes, and enable or roll back the server
component. A new device types the code in the wizard (or runs `ccd -activate`)
and registers itself; the management computer does not have to be online.

* A code **is** an SSH public key that expires and can run nothing but the
  enrollment script. The device derives a throwaway private key from the code
  locally and signs in to a dedicated enrollment account on the server's
  existing SSH port: no daemon, database or new port.
* One code enrolls one device, and its validity only limits registration. An
  activated device keeps working until it is revoked in CCD-Admin 3); an
  expired, revoked or used code never affects an activated device.
* The server component is installed only after an administrator types a
  confirmation word in CCD-Admin 8): one dedicated account, one `Match` block
  at the end of `sshd_config` that applies to that account only, one sudoers
  rule that allows exactly the enrollment script, and the script itself. The
  account gets no shell, SFTP, SCP or port forwarding of any kind.
* **Existing devices need nothing.** The tunnel account, its `Match` block,
  the lines already in its `authorized_keys` and the `permitopen` limit are
  left as they are; the released v1.6.5 launcher keeps building its tunnel
  (verified against a real sshd), and the manual public-key path stays
  available. 9) removes exactly what 8) added and keeps every authorized
  device.
* Requires OpenSSH 7.7 or later. It has not been enabled on any production
  server.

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
```

The historical command above verifies signatures only; it does not approve
those artifacts for public redistribution. Earlier tooling could inject a local
deployment file into publicly uploaded binaries. Starting with 1.6.6 public
builds do not load that file. Publishing does not enable server enrollment.

For a new clean, committed and tagged 1.6.6 checkout:

```bash
python -B packaging/release.py build --version 1.6.6 --mode public
python -B packaging/release.py verify --dir release-public-1.6.6
python -B packaging/publish_release.py --version 1.6.6 --preflight-only
```

Do not pass `--package` for v1.6.6. The publisher rechecks the actual staging
copy and uploads only the signed inventory. Any future archive publication
also requires full ZIP/TAR, pinned official artifact and installer/document
verification. Public and private binaries need not be
byte-identical. An initialized device retains its connection configuration,
device keys and pinned trust when switching to a public build; activation is
not repeated. Equal-version self-update is a no-op: switching a private build
to a public build of the same version requires offline binary replacement.

The builder requires a clean tree and matching tag, compiles in a fresh
detached checkout, checks Go VCS metadata and live version/commit stamps,
and signs `BUILD_COMMIT` via `SHA256SUMS`. Existing output is not overwritten.
The default publisher mode is local only. After separate publication approval,
both public `main` branches must contain the commit and both tags must peel to it.
Only `--publish` uploads the single staged set to both mirrors. `--verify-only`
checks the public source refs, downloads all attachments and verifies signatures
and byte identity without uploading. Any failure stops verification. The same
requirements apply to new independent compatibility publications. Historical
private releases must fail the current public publication gate.

## Repository layout

| Path | Purpose |
|---|---|
| `main.go`, `args.go` | CLI, configuration, onboarding, diagnostics |
| `tunnel_*.go`, `platform*.go`, `proc_inspect.go` | tunnel lifecycle, ownership proof, probing |
| `update.go`, `release_source.go`, `update_replace*.go`, `signing.go` | launcher self-update, Gitee/GitHub sources, signatures, atomic replacement |
| `compat.go` | official client compatibility manifest and `update --client` |
| `activation.go`, `internal/activation/` | activation codes: code generation and key derivation, the enrollment request and its one SSH connection |
| `config.go` | atomic config writes that preserve unknown fields |
| `deploy.go` | build-time deployment defaults (empty in public builds) |
| `packaging/` | release tooling (`release.py`, `gitee_release.py`, first-upgrade template), offline package builder, install/verify scripts |
| `cmd/ccdgui/`, `cmd/ccdadmin/` | Windows GUI wrapper; device authorization manager (device keys, activation codes, enabling and rolling back self-enrollment) |
| `.github/workflows/release.yml` | read-only tests; no signing or publication |

## Security constraints

* No public port is opened; no HTTP/HTTPS/WebSocket reverse proxy is created.
* Only loopback listeners are accepted; a foreign listener is reported, never
  killed.
* SSH host keys and the server TLS fingerprint are always verified. Nothing is
  auto-accepted.
* No `killall ssh`, no killing by port or PID file: a process is only
  terminated after its identity *and* ownership are proven.
* The official client and server are never modified or upgraded automatically.
* No model request is ever sent by the launcher.
* Self-enrollment is installed on the server only by an administrator's typed
  confirmation in CCD-Admin. It never touches the tunnel account, the device
  lines already there, or any port and firewall setting; SSH host key
  verification stays on for the enrollment connection as well.

## Known limits

* Self-update artifacts are published for `windows/amd64`, `linux/amd64` and
  `linux/arm64`; other platforms fall back to the offline installer.
* When `ccdt` resolves to the desktop copy, update the desktop package only;
  never overwrite the Ubuntu symlink with a standalone client. Existing 0.3.27
  installations do not imply approval for new installs or automatic downgrades.
* `/health` exposes a protocol number only; the exact server release cannot be
  inferred from it.
* macOS is not a supported launcher platform yet.
