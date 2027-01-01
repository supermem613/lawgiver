import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile


archive, tag = Path(sys.argv[1]), sys.argv[2]
binary = "lawgiver-hook.exe" if os.name == "nt" else "lawgiver-hook"

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    worker = root / binary
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as package:
            if package.namelist() != [binary]:
                sys.exit(f"{archive}: expected only {binary}")
            worker.write_bytes(package.read(binary))
    else:
        with tarfile.open(archive, "r:gz") as package:
            members = package.getmembers()
            if len(members) != 1 or members[0].name != binary or not members[0].isfile():
                sys.exit(f"{archive}: expected only {binary}")
            with package.extractfile(members[0]) as source, worker.open("wb") as dest:
                shutil.copyfileobj(source, dest)
            worker.chmod(members[0].mode)

    version = subprocess.check_output([worker, "-V"], text=True).strip()
    if version != f"lawgiver-hook {tag}":
        sys.exit(f"{archive}: expected lawgiver-hook {tag}, got {version}")

    laws = root / "laws"
    laws.mkdir()
    shutil.copyfile(Path(__file__).resolve().parents[1] / "examples" / "hooks.dl", laws / "hooks.dl")
    payloads = [
        {"toolName": "Bash", "toolArgs": {"command": command}}
        for command in ("git status", "git push --force origin main")
    ]
    result = subprocess.run(
        [worker, "stream", "-p", laws],
        input="".join(json.dumps(payload) + "\n" for payload in payloads),
        capture_output=True,
        check=True,
        cwd=root,
        text=True,
    )
    decisions = [json.loads(line)["permissionDecision"] for line in result.stdout.splitlines()]
    if decisions != ["allow", "deny"]:
        sys.exit(f"{archive}: expected allow then deny, got {decisions}")

print(f"{archive}: verified standalone worker {tag} and stream decisions")
