#!/usr/bin/env python3
"""
build-apt-repo.py: the apt repository for pgpony.app/apt/ (4.0.0 plan section 3).

Takes the release's .deb files and writes an unsigned repository tree:

    <out>/pool/main/p/pgpony/pgpony_<version>_<arch>.deb
    <out>/dists/stable/main/binary-<arch>/Packages and Packages.gz
    <out>/dists/stable/Release

Signing is not done here. The release key signs Release twice, as RELEASING.md says:
InRelease (clear-signed) and Release.gpg (detached). apt refuses the repository without them.

Runs on the Mac at release time, so it needs nothing Debian: Python 3 and its standard library,
plus the `zstd` command when a .deb's control archive is zstd-compressed (the CI builds on Ubuntu,
whose dpkg-deb compresses that way; `brew install zstd`). gzip and xz are read by Python itself.

A .deb is an `ar` archive: debian-binary, control.tar.*, data.tar.*. Only the control member is
opened. Each Packages entry is the package's own control fields followed by where the file is
in the pool, its size and its SHA-256.

The output is the same for the same input: entries are sorted, gzip carries no time stamp, and the
Release date comes from SOURCE_DATE_EPOCH when it is set.

Usage:
    tools/build-apt-repo.py --out <folder> <file.deb> [<file.deb> ...]
    tools/build-apt-repo.py --check <folder>        re-hash an existing tree against its own files
"""

import argparse
import email.utils
import gzip
import hashlib
import io
import lzma
import os
import shutil
import subprocess
import sys
import tarfile
import time

SUITE = "stable"
COMPONENT = "main"
ORIGIN = "PGPony"
LABEL = "PGPony"
DESCRIPTION = "PGPony Desktop releases"
AR_MAGIC = b"!<arch>\n"


def fail(message):
    sys.exit("build-apt-repo: " + message)


def ar_member(path, prefix):
    """The (name, bytes) of the first ar member whose name starts with prefix."""
    with open(path, "rb") as f:
        if f.read(len(AR_MAGIC)) != AR_MAGIC:
            fail(f"{path} is not a .deb (no ar header)")
        while True:
            header = f.read(60)
            if len(header) < 60:
                break
            name = header[:16].decode("ascii", "replace").strip().rstrip("/")
            try:
                size = int(header[48:58])
            except ValueError:
                fail(f"{path} has a damaged ar header")
            if name.startswith(prefix):
                return name, f.read(size)
            f.seek(size + (size % 2), os.SEEK_CUR)
    fail(f"{path} has no {prefix} member")


def control_tar(path):
    """The uncompressed control archive of a .deb."""
    name, data = ar_member(path, "control.tar")
    if name.endswith(".gz"):
        return gzip.decompress(data)
    if name.endswith(".xz"):
        return lzma.decompress(data)
    if name.endswith(".zst"):
        if shutil.which("zstd") is None:
            fail(f"{path} is zstd-compressed and the zstd command is not installed (brew install zstd)")
        done = subprocess.run(["zstd", "-dc"], input=data, capture_output=True)
        if done.returncode != 0:
            fail(f"zstd could not read the control archive of {path}")
        return done.stdout
    if name == "control.tar":
        return data
    fail(f"{path} has a control archive this script cannot read ({name})")


def control_text(path):
    with tarfile.open(fileobj=io.BytesIO(control_tar(path))) as tar:
        for member in tar.getmembers():
            if member.name.lstrip("./") == "control":
                return tar.extractfile(member).read().decode("utf-8")
    fail(f"{path} has no control file")


def fields(control):
    """Field names to values, for the single-line fields this script reads."""
    found = {}
    for line in control.splitlines():
        if line[:1] in (" ", "\t") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        found[key.strip()] = value.strip()
    return found


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def gzip_bytes(data):
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0, filename="") as gz:
        gz.write(data)
    return out.getvalue()


def release_text(dists_dir, architectures):
    when = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))
    lines = [
        f"Origin: {ORIGIN}",
        f"Label: {LABEL}",
        f"Suite: {SUITE}",
        f"Codename: {SUITE}",
        f"Date: {email.utils.formatdate(when, usegmt=True).replace('GMT', 'UTC')}",
        f"Architectures: {' '.join(architectures)}",
        f"Components: {COMPONENT}",
        f"Description: {DESCRIPTION}",
        "SHA256:",
    ]
    for arch in architectures:
        for name in ("Packages", "Packages.gz"):
            relative = f"{COMPONENT}/binary-{arch}/{name}"
            path = os.path.join(dists_dir, relative)
            lines.append(f" {sha256_of(path)} {os.path.getsize(path)} {relative}")
    return "\n".join(lines) + "\n"


def build(out, debs):
    if os.path.exists(out) and os.listdir(out):
        fail(f"{out} is not empty; give a new or empty folder")
    entries = {}
    for deb in debs:
        control = control_text(deb).strip("\n")
        info = fields(control)
        for needed in ("Package", "Version", "Architecture"):
            if needed not in info:
                fail(f"{deb} has no {needed} field")
        package, version, arch = info["Package"], info["Version"], info["Architecture"]
        if (package, arch) in entries:
            fail(f"two files for {package} on {arch}")
        pool_relative = f"pool/{COMPONENT}/{package[0]}/{package}/{package}_{version}_{arch}.deb"
        pool_path = os.path.join(out, pool_relative)
        os.makedirs(os.path.dirname(pool_path), exist_ok=True)
        shutil.copyfile(deb, pool_path)
        stanza = "\n".join([
            control,
            f"Filename: {pool_relative}",
            f"Size: {os.path.getsize(pool_path)}",
            f"SHA256: {sha256_of(pool_path)}",
        ]) + "\n"
        entries[(package, arch)] = stanza
        print(f"{os.path.basename(deb)}: {package} {version} {arch}")

    architectures = sorted({arch for (_, arch) in entries})
    dists_dir = os.path.join(out, "dists", SUITE)
    for arch in architectures:
        folder = os.path.join(dists_dir, COMPONENT, f"binary-{arch}")
        os.makedirs(folder, exist_ok=True)
        text = "\n".join(entries[key] for key in sorted(entries) if key[1] == arch)
        data = text.encode("utf-8")
        with open(os.path.join(folder, "Packages"), "wb") as f:
            f.write(data)
        with open(os.path.join(folder, "Packages.gz"), "wb") as f:
            f.write(gzip_bytes(data))
    with open(os.path.join(dists_dir, "Release"), "w", encoding="utf-8", newline="\n") as f:
        f.write(release_text(dists_dir, architectures))
    print(f"wrote {out}: {len(entries)} package file(s) for {' '.join(architectures)}; Release is unsigned")


def check(out):
    """Every hash in Release and in each Packages file, against the files in the tree."""
    dists_dir = os.path.join(out, "dists", SUITE)
    release = os.path.join(dists_dir, "Release")
    if not os.path.isfile(release):
        fail(f"{release} is missing")
    problems = 0
    listed = 0
    in_hashes = False
    with open(release, encoding="utf-8") as f:
        for line in f:
            if line.startswith("SHA256:"):
                in_hashes = True
                continue
            if in_hashes and line.startswith(" "):
                digest, size, relative = line.split()
                path = os.path.join(dists_dir, relative)
                listed += 1
                if not os.path.isfile(path) or os.path.getsize(path) != int(size) or sha256_of(path) != digest:
                    print(f"MISMATCH {relative}")
                    problems += 1
            elif in_hashes:
                in_hashes = False
    packages = 0
    for root, _, names in os.walk(dists_dir):
        if "Packages" not in names:
            continue
        with open(os.path.join(root, "Packages"), encoding="utf-8") as f:
            for stanza in f.read().strip("\n").split("\n\n"):
                info = fields(stanza)
                path = os.path.join(out, info.get("Filename", ""))
                packages += 1
                if (not os.path.isfile(path) or os.path.getsize(path) != int(info.get("Size", -1))
                        or sha256_of(path) != info.get("SHA256")):
                    print(f"MISMATCH {info.get('Filename')}")
                    problems += 1
    for name in ("InRelease", "Release.gpg"):
        if not os.path.isfile(os.path.join(dists_dir, name)):
            print(f"not signed yet: {name} is missing")
    if problems:
        fail(f"{problems} file(s) do not match")
    print(f"ok: {listed} index file(s) and {packages} package file(s) match")


def main():
    parser = argparse.ArgumentParser(description="Build the unsigned apt repository tree for pgpony.app/apt/")
    parser.add_argument("--out", help="a new or empty folder to write the tree into")
    parser.add_argument("--check", metavar="FOLDER", help="check an existing tree against its own files")
    parser.add_argument("debs", nargs="*")
    args = parser.parse_args()
    if args.check:
        check(args.check)
    elif args.out and args.debs:
        build(args.out, args.debs)
    else:
        parser.error("give --out <folder> and the .deb files, or --check <folder>")


if __name__ == "__main__":
    main()
