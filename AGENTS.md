# AGENTS.md — CCD launcher repository

This repository is the launcher only: a thin Go starter around the **official**
CC Desk Tunnel client. It does not modify, repackage or re-implement official
components. Read `README.md` first.

2026-12-15: v1.6.5 and compat-2026.12.15 share manifest v4. Exact mappings
only (0.3.30 speaks 36). Unknown installed versions require verified independent
metadata, never interpolation. Identification is not approval to install.
The immutable version tag and signed BUILD_COMMIT identify the build.
Verify the existing set from a clean checkout of that
tag with `--verify-only` and `--dir` pointing at the original release directory.
Never rebuild, re-sign or retarget an existing release. v1.6.2 preservation
commit ffb0894 is not proof of a historical binary match. Normal launch only
checks and notifies. Keep operator records outside the public tree. No
production deployment or acceptance is implied.

2026-12-20: v1.6.6 uses the same 11 public attachments on both mirrors.
Keep private offline archives and the standalone admin package local only.
CCD-Admin 1.1.0 adds 5)-9); the launcher adds `ccd -activate` and the default
third step of the wizard. The server component is installed only by an administrator's
typed confirmation in CCD-Admin 8) and removed by 9) without touching any
device. Existing devices, the tunnel account and its key lines are unchanged.
Production enablement is NOT_RUN.

## Hard rules

- Never commit a server address, TLS fingerprint, SSH host key, private key,
  token, personal path or any real deployment value. Deployment values live in
  an untracked deployment file and are injected only with explicit
  `--mode private --deploy-env <file>`. Public builds never open deployment
  files, including `packaging/deploy.local.env`. Keep public/private output
  directories separate. The publication gate must check the actual staged
  binaries and all final package attachments.
- Never add a credential, cookie, OAuth material or a full chat transcript to
  the repository, a test fixture or a log. An activation code is a credential:
  typed at a prompt, never an argument, never written to the config or a log.
  Only its SHA-256 id may appear in a log.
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
- The only server configuration this repository ever changes is the opt-in
  enrollment component, rendered by CCD-Admin and installed after a typed
  confirmation (8): a dedicated enrollment account, one `Match` block for that
  account at the end of `sshd_config`, one sudoers rule allowing exactly the
  enrollment helper, the helper and its code file. Never the tunnel account,
  its `Match` block or the device lines already there. Rollback (9) removes
  exactly that component and keeps every device.

## Build and test

```bash
cd launcher            # this repository root
go vet ./...
go test -count=1 ./...
go test -count=1 -race ./...
go test -tags integration -v -timeout 30m .     # real launcher + mock ssh + mock ccdt
GOOS=windows GOARCH=amd64 go build ./...
GOOS=linux   GOARCH=amd64 go build ./...
GOOS=linux   GOARCH=arm64  go build ./...
bash packaging/enroll/run_sshd_regression.sh    # activation codes against a real sshd in WSL (loopback only)
```

Release (must match `appVersion` in `main.go`):

```bash
python -B -m unittest discover -s packaging -p 'test_*.py'
python -B packaging/release.py build --version 1.6.6 --mode public  # no --package for v1.6.6
python -B packaging/release.py verify --dir release-public-1.6.6
python -B packaging/publish_release.py --version 1.6.6 --preflight-only
```

Only build releases from a clean, fully committed, exactly tagged checkout.
Historical signature verification uses `release.py verify --dir <original-dir>`;
it does not authorize republication. Historical private artifacts must fail
the new public publication gate. Private offline packages do not have to be
byte-identical to public release binaries.
Commit stamps on all four binaries and signed BUILD_COMMIT must match. Use
--publish only after separate approval. The workflow never auto-publishes.
Fault injection requires an owned process handle, matching image, verified
creation time and direct child or registered parent attribution.
The launcher does not read admin.json. CCD-Admin's version observation is
read-only on the server; all VPS maintenance remains outside the launcher.
Beyond device keys, CCD-Admin writes to the server only for the opt-in
enrollment component (8 and 9), after a typed confirmation.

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
| official client manifest | `internal/protocol/`, `compat.go`, signed `compat.bundle` |
| activation codes, device side | `activation.go`, `internal/activation/` |
| activation codes, CCD-Admin and server scripts | `cmd/ccdadmin/activation.go`, `cmd/ccdadmin/enroll_scripts.go`, `cmd/ccdadmin/ccd-enroll.sh` |
| real-sshd regression for activation codes | `packaging/enroll/` |
| release tooling | `packaging/release.py` |
| release workflow | `.github/workflows/release.yml` |

## Test expectations for update code

Every new failure path in the update code needs a test that proves the installed
binary and the credentials are unchanged: missing signature, wrong key, digest
mismatch, truncated download, wrong platform artifact, unknown protocol,
unapproved version, downgrade, active session, concurrent update, failed health
check (must roll back), tampered/expired/rolled-back manifest, and offline use
of the bootstrap manifest.
