#!/usr/bin/env python3
"""Asks osv.dev about known weaknesses in the libraries inside the Linux program.

The program is one static file, so updates of the system do not reach curl and the others in it. They come
from the static SDK of Swift, which has a list of its parts. Fails for every weakness that is not in
weaknesses-reviewed.txt, for another SDK than the one in there, and for everything that it cannot look up.
Usage: weaknesses.py [LIST_OF_THE_SDK]
"""
import hashlib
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
    # The one before the release, because osv.dev knows nothing about the branches of the releases.
    "icu": ("https://github.com/unicode-org/icu", lambda version: f"release-{version}-rc"),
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
        checksum, received = re.search(r"--checksum (\w+)", dockerfile).group(1), hashlib.sha256()
        with tempfile.TemporaryFile() as file:
            with urllib.request.urlopen(url, timeout=600) as reply:
                while part := reply.read(1 << 20):
                    file.write(part)
                    received.update(part)
            if received.hexdigest() != checksum:
                raise SystemExit("FAILED  The SDK is not the one that the Dockerfile names")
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
    """The version of swift-crypto, and the BoringSSL inside."""
    version, revision = re.search(
        r'// ([\d.]+)\n.*?revision: "(\w+)"', (here.parent / "Package.swift").read_text(), re.S).groups()
    manifest = get(f"https://raw.githubusercontent.com/apple/swift-crypto/{revision}/Package.swift").decode()
    return version, re.search(r"BoringSSL Commit: (\w+)", manifest).group(1)


def ask(question):
    """The names of each weakness in osv.dev, and what it is about."""
    entries = {}
    while True:
        reply = json.loads(get("https://api.osv.dev/v1/query", question))
        for entry in reply.get("vulns", []):
            entries[entry["id"]] = ({entry["id"], *entry.get("aliases", [])}, entry.get("summary", ""))
        if not reply.get("next_page_token"):
            break
        question = {**question, "page_token": reply["next_page_token"]}
    # The same one often has a second entry under the name of the project.
    return [entry for name, entry in entries.items()
            if not (name.startswith("CVE-") and any(name in names for other, (names, _) in entries.items()
                                                    if other != name))]


def later_repairs(history, revision):
    """Weaknesses that later changes of BoringSSL name. It has no list of its own, and osv.dev knows few."""
    texts = subprocess.run(
        ["git", "-C", history, "log", "--format=%B", f"{revision}..HEAD"], text=True, check=True,
        stdout=subprocess.PIPE).stdout
    return [({name}, "in a later change of BoringSSL") for name in sorted(set(re.findall(r"CVE-\d+-\d+", texts)))]


lines = [line.split() for line in (here / "weaknesses-reviewed.txt").read_text().splitlines()
         if line.strip() and not line.startswith("#")]
(_, reviewed_sdk, _, sdk_boringssl, _, sdk_icu), *lines = lines
reviewed = {line[0] for line in lines}

found = sdk_parts()
if found["swift"] != reviewed_sdk:
    raise SystemExit(f"FAILED  weaknesses-reviewed.txt is about the SDK {reviewed_sdk}, and this is "
                     f"{found['swift']}. Check every line again")
if found["boringssl"]:
    raise SystemExit("FAILED  The SDK now says which BoringSSL it has. Use that")
found["icu"] = sdk_icu
crypto, crypto_boringssl = boringssl()
inside = [(f"{name} {found[name]}", ask({"commit": commit(repository, tag(found[name]))}))
          for name, (repository, tag) in PARTS.items()]
inside.append((f"swift-crypto {crypto}", ask(
    {"package": {"name": "github.com/apple/swift-crypto", "ecosystem": "SwiftURL"}, "version": crypto})))
with tempfile.TemporaryDirectory() as history:
    # Without the files, which would take much longer.
    subprocess.run(["git", "clone", "-q", "--bare", "--filter=tree:0", "--single-branch",
                    "https://boringssl.googlesource.com/boringssl", history], check=True)
    for owner, revision in ("swift-crypto", crypto_boringssl), ("SDK", sdk_boringssl):
        inside.append((f"boringssl {revision[:12]} ({owner})",
                       ask({"commit": revision}) + later_repairs(history, revision)))

new = 0
seen = set()
for name, weaknesses in inside:
    open_ones = [(names, text) for names, text in weaknesses if not names & reviewed]
    print(f"{name}: {len(weaknesses)} known, {len(open_ones)} not reviewed")
    for names, text in open_ones:
        print(f"  {' '.join(sorted(names))}  {text}")
    new += len(open_ones)
    seen = seen.union(*(names for names, _ in weaknesses))
# An empty answer looks the same as one without weaknesses.
if missing := reviewed - seen:
    raise SystemExit(f"FAILED  Not found any more: {' '.join(sorted(missing))}. Either the answers are not "
                     "complete, or these lines can go")
if new:
    raise SystemExit(f"FAILED  {new} known weaknesses are not reviewed. Use a newer SDK, or say in "
                     "weaknesses-reviewed.txt why each one does not matter here")
