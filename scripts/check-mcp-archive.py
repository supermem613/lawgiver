import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zipfile


archive, tag = Path(sys.argv[1]), sys.argv[2]
binary = "lawgiver-mcp.exe" if os.name == "nt" else "lawgiver-mcp"


def write_message(server, message):
    server.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
    server.stdin.flush()


def request(server, request_id, method, params):
    write_message(server, {"id": request_id, "method": method, "params": params})
    line = server.stdout.readline()
    if not line:
        sys.exit(f"{archive}: no MCP response to {method}")
    reply = json.loads(line)
    if reply.get("id") != request_id or "result" not in reply:
        sys.exit(f"{archive}: invalid MCP response: {reply}")
    return reply["result"]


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
            with package.extractfile(members[0]) as source:
                worker.write_bytes(source.read())
            worker.chmod(members[0].mode)

    policies = root / "laws"
    policies.mkdir()
    (policies / "prose.dl").write_text(
        '@law smoke/prose\n@lang text\n@message "Found token."\n'
        'violation(File, Line, 1, "token") :- '
        'text_line(File, Line, "prose", Text), contains_ci(Text, "token").\n',
        encoding="utf-8",
    )
    with subprocess.Popen(
        [worker, "-p", policies],
        cwd=root,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    ) as server:
        try:
            hello = request(server, 1, "initialize", {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "archive-check", "version": "1"},
            })
            info = hello["serverInfo"]
            if info["name"] != "lawgiver-mcp" or f"v{info['version']}" != tag:
                sys.exit(f"{archive}: wrong server identity or version: {info}")
            write_message(server, {"method": "notifications/initialized"})
            response = request(server, 2, "tools/call", {
                "name": "check_prose",
                "arguments": {"text": "This draft has a token."},
            })
            findings = response.get("structuredContent", {}).get("findings", [])
            if [item["law_id"] for item in findings] != ["smoke/prose"]:
                sys.exit(f"{archive}: expected a prose finding: {response}")
            server.stdin.close()
            if server.wait() != 0:
                sys.exit(f"{archive}: MCP quit with {server.returncode}")
        finally:
            if server.poll() is None:
                server.kill()

print(f"{archive}: verified standalone prose MCP {tag} and stdio findings")
