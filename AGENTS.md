# AGENTS.md — CCD launcher repository

This repository is the launcher only: a thin Go starter around the **official**
CC Desk Tunnel client. It does not modify, repackage or re-implement official
components. Read `README.md` first.

## Hard rules

- Never commit a server address, TLS fingerprint, SSH host key, private key,
  token, personal path or any real deployment value. Deployment values live in
  the untracked `packaging/deploy.local.env` and are injected at link time.
- Never add a credential, cookie, OAuth material or a full chat transcript to
  the repository, a test fixture or a log.
- Never weaken verification: no `StrictHostKeyChecking=no`, no disabled TLS
  fingerprint check, no `-s`/`--server` passthrough, no auto-accept of host keys.
- Never kill a process without proving both identity and ownership. No
  `killall ssh`, no killing by port or PID file.
- The launcher never upgrades the server, never runs `ccdt upgrade`, never
  executes `ccd -setup` / `ccdt login` on its own, and never sends a model
  request.
- An update must never run while another interactive session is active, must
  keep the previous binary for rollback, and must fail closed on a missing or
  bad signature.
- Unknown configuration fields must survive every write. Never rewrite the
  config from a struct alone.
- Official client versions are selected by **protocol** from the signed
  compatibility manifest, never from `latest`, never by guessing.

## Build and test

```bash
cd launcher            # this repository root
go vet ./...
go test -count=1 ./...
go test -count=1 -race ./...
go test -tags integration -v -timeout 30m .     # real launcher + mock ssh + mock ccdt
GOOS=windows GOARCH=amd64 go build ./...
GOOS=linux   GOARCH=amd64 go build ./...
GOOS=linux   GOARCH=arm64 go build ./...
```

Release (must match `appVersion` in `main.go`):

```bash
python packaging/release.py build --version 1.6.0
python packaging/release.py verify --dir release-1.6.0
python packaging/build_packages.py --launcher-version 1.6.0   # offline packages
```

Status markers in reports are `PASS` / `FAIL` / `NOT_RUN` / `NOT_VERIFIED`.
A successful cross-compile is not a successful run: an unrun platform is
`NOT_RUN`.

## Where things are

| Area | File |
|---|---|
| argument parsing | `args.go` |
| config (atomic, unknown fields preserved) | `config.go`, `main.go` |
| build-time deployment profile | `deploy.go` |
| launcher self-update | `update.go`, `update_replace*.go`, `signing.go` |
| official client manifest | `compat.go`, `packaging/compat.json` |
| release tooling | `packaging/release.py` |
| release workflow | `.github/workflows/release.yml` |

## Test expectations for update code

Every new failure path in the update code needs a test that proves the installed
binary and the credentials are unchanged: missing signature, wrong key, digest
mismatch, truncated download, wrong platform artifact, unknown protocol,
unapproved version, downgrade, active session, concurrent update, failed health
check (must roll back), tampered/expired/rolled-back manifest, and offline use
of the bootstrap manifest.
