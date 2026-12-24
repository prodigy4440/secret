#!/usr/bin/env python3
"""Asks osv.dev about known weaknesses in the libraries inside the Linux program.

The program is one static file, so updates of the system do not reach curl and the others in it. They come
from the static SDK of Swift, which has a list of its parts. Fails for every weakness that is not in
weaknesses-reviewed.txt, and for a part that it cannot look up. Usage: weaknesses.py [LIST_OF_THE_SDK]
"""
import io
import json
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

here = pathlib.Path(__file__).resolve().parent
# Where each part has its versions, and how it names them. For musl a copy, because its own server is often
# not reachable. The SDK has more parts, which the program does not use.
PARTS = {
    "curl": ("https://github.com/curl/curl", lambda version: "curl-" + version.replace(".", "_")),
    "zlib": ("https://github.com/madler/zlib", lambda version: "v" + version),
    "musl": ("https://github.com/kraj/musl", lambda version: "v" + version),
    "mimalloc": ("https://github.com/microsoft/mimalloc", lambda version: "v" + version),
}


def get(url, body=None):
    with urllib.request.urlopen(url, json.dumps(body).encode() if body else None, timeout=600) as reply:
        return reply.read()


def sdk_parts():
    if len(sys.argv) > 1:
        text = pathlib.Path(sys.argv[1]).read_text()
    else:
        # The same SDK as in the container that builds the program.
        dockerfile = (here.parent / "Integration/linux/Dockerfile").read_text()
        url = re.search(r"https://download\.swift\.org/\S+static-linux\S+\.tar\.gz", dockerfile).group()
        with tempfile.TemporaryFile() as file:
            with urllib.request.urlopen(url, timeout=600) as reply:
                while part := reply.read(1 << 20):
                    file.write(part)
            file.seek(0)
            with tarfile.open(fileobj=file) as archive:
                name = next(entry for entry in archive if entry.name.endswith("sbom.spdx.json"))
                text = io.TextIOWrapper(archive.extractfile(name)).read()
    return {part["name"]: part.get("versionInfo") for part in json.loads(text)["packages"]}


def commit(repository, tag):
    lines = subprocess.run(
        ["git", "ls-remote", repository, f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"], text=True,
        stdout=subprocess.PIPE).stdout.splitlines()
    if not lines:
        raise SystemExit(f"FAILED  Cannot find the version {tag} in {repository}")
    return lines[-1].split()[0]


def boringssl():
    """The copy in swift-crypto. The one in the SDK has no version in its list."""
    revision = re.search(r'revision: "(\w+)"', (here.parent / "Package.swift").read_text()).group(1)
    manifest = get(f"https://raw.githubusercontent.com/apple/swift-crypto/{revision}/Package.swift").decode()
    return re.search(r"BoringSSL Commit: (\w+)", manifest).group(1)


found = sdk_parts()
inside = []
for name, (repository, tag) in PARTS.items():
    inside.append((name, found[name], commit(repository, tag(found[name]))))
inside.append(("boringssl (swift-crypto)", "without versions", boringssl()))
if found["boringssl"]:
    inside.append(("boringssl (SDK)", found["boringssl"], found["boringssl"]))
else:
    print("unknown  boringssl (SDK): its list names no version. A new SDK is the only way to renew it")

reviewed = {
    line.split()[0] for line in (here / "weaknesses-reviewed.txt").read_text().splitlines()
    if line.strip() and not line.startswith("#")}
new = 0
for name, version, revision in inside:
    weaknesses = json.loads(get("https://api.osv.dev/v1/query", {"commit": revision})).get("vulns", [])
    # The same one often has a second entry under the name of the project.
    aliases = {alias for weakness in weaknesses for alias in weakness.get("aliases", [])
               if weakness["id"] != alias and not weakness["id"].startswith("CVE-")}
    open_ones = [w for w in weaknesses if w["id"] not in reviewed | aliases
                 and not reviewed & set(w.get("aliases", []))]
    print(f"{name} {version} ({revision[:12]}): {len(weaknesses)} entries, {len(open_ones)} not reviewed")
    for weakness in open_ones:
        print(f"  {weakness['id']}  {weakness.get('summary', '')}")
    new += len(open_ones)
if new:
    raise SystemExit(f"FAILED  {new} known weaknesses are not reviewed. Use a newer SDK, or say in "
                     "weaknesses-reviewed.txt why each one does not matter here")
