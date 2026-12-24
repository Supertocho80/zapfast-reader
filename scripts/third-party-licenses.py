#!/usr/bin/env python3
"""Regenerate THIRD-PARTY-LICENSES.txt for the statically linked release binaries.

Run from the repository root after changing dependencies:
    python3 scripts/third-party-licenses.py > THIRD-PARTY-LICENSES.txt
"""

import json
import subprocess
from pathlib import Path

FEATURES = ["--no-default-features", "--features", "bundled"]
TARGETS = ("x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc")
MARKERS = ("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")
# Build dependencies whose C sources end up inside the binaries.
C_SOURCES = {"sqlcipher-src", "openssl-src"}


def run(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def license_files(root, nested):
    files = root.rglob("*") if nested else root.iterdir()
    return sorted(
        f for f in files if f.is_file() and f.name.upper().startswith(MARKERS)
        and f.suffix.lower() in ("", ".txt", ".md")
    )


packages = {}
for target in TARGETS:
    meta = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked",
                          "--filter-platform", target, *FEATURES))
    tree = run("cargo", "tree", "--locked", "--target", target, *FEATURES,
               "-e", "normal,build", "--prefix", "none", "--format", "{p}")
    linked = {tuple(line.split()[:2]) for line in tree.splitlines() if line.strip()}
    for p in meta["packages"]:
        if p["source"] is None or (p["name"], "v" + p["version"]) not in linked:
            continue
        packages.setdefault((p["name"], p["version"]), p)

texts = {}
print("Third-party software included in the zapfast-reader release binaries.\n")
for _, p in sorted(packages.items()):
    print(f"{p['name']} {p['version']}  [{p['license']}]  {p['repository'] or ''}".rstrip())
    root = Path(p["manifest_path"]).parent
    for f in license_files(root, p["name"] in C_SOURCES):
        text = f.read_text(encoding="utf-8", errors="replace").strip()
        texts.setdefault(text, []).append(f"{p['name']} {p['version']}: {f.relative_to(root)}")

for text, users in texts.items():
    print("\n" + "=" * 78)
    print("\n".join(users))
    print("=" * 78 + "\n")
    print(text)
