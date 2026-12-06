"""Checks each enabled desktop target for a new build and records it.

    python -I extract/poll.py [--target ID] [--package FILE] [--commit] [--refresh]

For each enabled target with source "updates", fetches the update manifest.
If its package_sha256 differs from latest/<target>/build.json, downloads the
.distro (or reads --package), unpacks it to a temporary directory, rewrites
latest/<target>/ and, with --commit, commits "<target> <build>" and tags
"<target>-<build>" (with the package's short sha256 appended if that tag
exists). Prints one line per target. Never pushes.

A poll of every enabled target then records the installer download route
(installers.py).

With --refresh, each target's recorded build is extracted again instead,
after a change to the extractor, and committed as "Re-extract <target>
<build>" without a tag. A target whose manifest names a newer build is
left for the next poll.

Every run then merges the targets' message catalogs into
latest/i18n-merged.json (strings.py) and, with --commit, commits it if it
changed.

A table the previous build of a target has but this one's reader didn't
find is kept as it was, and the run exits with an error after committing,
so a reader that broke on a new build fails the run instead of deleting
its table.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import brotli  # noqa: E402

import desktop  # noqa: E402
import installers  # noqa: E402
import strings  # noqa: E402

ROOT = desktop.ROOT
MANIFEST = "https://updates.discord.com/distributions/phoenix/manifests/latest?channel={channel}&platform={os}&arch={arch}"
UA = {"User-Agent": "phoenix-tracker"}


class Brotli:
    """A read()-able stream over a brotli-compressed file."""

    def __init__(self, f):
        self.f, self.d = f, brotli.Decompressor()
        self.buf, self.pos = b"", 0

    def read(self, n=-1):
        parts = []
        while n:
            if self.pos == len(self.buf):
                chunk = self.f.read(1 << 20)
                if not chunk:
                    break
                self.buf, self.pos = self.d.process(chunk), 0
                continue
            take = len(self.buf) - self.pos if n < 0 else min(n, len(self.buf) - self.pos)
            parts.append(self.buf[self.pos:self.pos + take])
            self.pos += take
            if n > 0:
                n -= take
        return b"".join(parts)


def fetch_manifest(t):
    url = MANIFEST.format(**t)
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as r:
        return json.load(r)


def recorded_sha(target_id):
    d = os.path.join(ROOT, "latest", target_id)
    try:
        with open(os.path.join(d, "build.json"), encoding="utf-8") as f:
            return json.load(f).get("package", {}).get("sha256")
    except FileNotFoundError:
        pass
    # A target last written before build.json.
    try:
        with open(os.path.join(d, "build.txt"), encoding="utf-8") as f:
            for line in f:
                k, _, v = line.rstrip("\n").partition("\t")
                if k == "package-sha256":
                    return v
    except FileNotFoundError:
        pass
    return None


def download(url, path, sha, size):
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=600) as r, open(path, "wb") as f:
        for chunk in iter(lambda: r.read(1 << 20), b""):
            h.update(chunk)
            f.write(chunk)
    if h.hexdigest() != sha or os.path.getsize(path) != size:
        raise SystemExit(f"{url}: sha256 {h.hexdigest()}, size {os.path.getsize(path)}; manifest says {sha}, {size}")


def check_package(path, sha):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != sha:
        raise SystemExit(f"{path}: sha256 {h.hexdigest()}, manifest says {sha}")


def unpack(package, dest):
    """Unpacks delta_manifest.json and files/ into dest. Returns each file's sha256."""
    hashes = {}
    with open(package, "rb") as f, tarfile.open(fileobj=Brotli(f), mode="r|") as tar:
        for m in tar:
            if not m.isfile():
                continue
            parts = m.name.split("/")
            if any(p in ("", ".", "..") for p in parts) or not (
                    m.name == "delta_manifest.json" or (parts[0] == "files" and len(parts) > 1)):
                raise SystemExit(f"{package}: unexpected member {m.name!r}")
            path = os.path.join(dest, *parts)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            h = hashlib.sha256()
            src = tar.extractfile(m)
            with open(path, "wb") as out:
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    h.update(chunk)
                    out.write(chunk)
            if parts[0] == "files":
                hashes["/".join(parts[1:])] = h.hexdigest()
    return hashes


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], check=True, capture_output=True, text=True).stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", action="append", help="only these target ids (default: every enabled one)")
    ap.add_argument("--package", help="a local .distro to use instead of downloading (one target)")
    ap.add_argument("--commit", action="store_true", help="commit and tag each new build")
    ap.add_argument("--refresh", action="store_true", help="extract each target's recorded build again")
    args = ap.parse_args()

    targets = [t for t in desktop.load_targets().values()
               if t["source"] == "updates" and (t["id"] in args.target if args.target else t["enabled"])]
    if args.package and len(targets) != 1:
        raise SystemExit("--package needs exactly one target")
    failed = False
    for t in targets:
        try:
            update = fetch_manifest(t)
        except OSError as e:
            # Channels without a build answer 500 ("could not build manifest").
            print(f"{t['id']}: no manifest ({e})")
            continue
        full = update["full"]
        if args.refresh and full["package_sha256"] != recorded_sha(t["id"]):
            print(f"{t['id']}: a new build, left for the next poll")
            continue
        if not args.refresh and full["package_sha256"] == recorded_sha(t["id"]):
            print(f"{t['id']}: unchanged")
            continue
        with tempfile.TemporaryDirectory(prefix="phoenix-tracker-") as tmp:
            package = args.package
            if package:
                check_package(package, full["package_sha256"])
            else:
                package = os.path.join(tmp, "full.distro")
                download(full["url"], package, full["package_sha256"], full["package_size"])
            unpacked = os.path.join(tmp, "x")
            hashes = unpack(package, unpacked)
            try:
                tabs = desktop.tables(unpacked, t, update, hashes)
            except SystemExit as e:
                print(f"{t['id']}: {e}")
                failed = True
                continue
        out = os.path.join(ROOT, "latest", t["id"])
        # A reader that finds nothing in a new build keeps the previous build's table, and fails the run.
        kept = desktop.carry_over(out, tabs, t["id"])
        desktop.write(out, tabs)
        build = tabs["build.json"]["build"]
        print(f"{t['id']}: {'re-extracted' if args.refresh else 'new build'} {build}")
        if kept:
            print(f"{t['id']}: no table found for {', '.join(kept)}; kept the previous build's")
            failed = True
        if args.commit and args.refresh:
            git("add", "-A", "--", out)
            if git("status", "--porcelain", "--", out).strip():
                git("commit", "-q", "-m", f"Re-extract {t['id']} {build}")
        elif args.commit:
            message = f"{t['id']} {build}"
            if kept:
                message += f"\n\nKept from the previous build: {', '.join(kept)}."
            git("add", "-A", "--", out)
            git("commit", "-q", "-m", message)
            tag = f"{t['id']}-{build}"
            if git("tag", "-l", tag).strip():
                # The same build republished as a new package.
                tag += "-" + full["package_sha256"][:8]
            git("tag", tag)
    # The targets' message catalogs merged, committed when they changed.
    try:
        if strings.write(strings.merge()):
            print(f"strings: {strings.PATH} changed")
            if args.commit:
                git("add", "--", strings.PATH)
                git("commit", "-q", "-m", "Merge the i18n catalogs")
    except Exception as e:  # noqa: BLE001 - the builds stay committed; the next run merges again
        print(f"strings: failed ({type(e).__name__}: {e})")
        failed = True
    if not (args.target or args.refresh or args.package):
        try:
            installers.update(args.commit)
        except Exception as e:  # noqa: BLE001 - the installer route never fails the poll
            print(f"installers: failed ({type(e).__name__}: {e})")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
