"""Build isolated Linux test drivers from v1.6.5 and the working sources."""
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(sys.argv[1]).resolve()
ENV = dict(os.environ, GOOS="linux", GOARCH="amd64", CGO_ENABLED="0",
           GOFLAGS="", GOWORK="off")
TEMPLATE = Path(__file__).with_name("update_harness_test.go.txt").read_bytes()

def run(args, cwd):
    subprocess.run(args, cwd=cwd, env=ENV, check=True)

with tempfile.TemporaryDirectory(prefix="ccd-update-drivers-") as tmp:
    for revision in ("old", "new"):
        source = Path(tmp) / revision
        source.mkdir()
        if revision == "old":
            data = subprocess.check_output(["git", "archive", "v1.6.5"], cwd=ROOT)
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                for member in archive.getmembers():
                    if member.isfile():
                        path = source / member.name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(archive.extractfile(member).read())
        else:
            names = subprocess.check_output(["git", "ls-files", "-z", "--cached",
                                             "--others", "--exclude-standard"], cwd=ROOT)
            for name in set(names.decode().split("\0")) - {""}:
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / name).read_bytes())
        (source / "update_harness_test.go").write_bytes(TEMPLATE)
        run(["go", "test", "-c", "-o", str(OUT / ("update-" + revision)), "."], source)
    run(["go", "build", "-ldflags", "-X main.appVersion=1.6.7 -X main.buildMode=public",
         "-o", str(OUT / "ccd-next-linux-amd64"), "."], ROOT)
