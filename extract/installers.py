"""Records what Discord's installer download route gives for Phoenix.

    python -I extract/installers.py [--commit]

The route is the one the download page uses, with the distribution
"phoenix" instead of "app":

    https://discord.com/api/downloads/distributions/phoenix/installers/latest?channel=development&platform=win&arch=x64

poll.py runs it after the targets. For each channel and installer it asks
the route, and where the route redirects, fetches the installer's first
byte. Each entry of latest/installers.json is in one of three states:

    no build      the route answers 500, as the manifests of a channel
                  without a build do
    not uploaded  the route redirects, but the installer answers 403
    available     the installer downloads; its size is recorded

An answer that is none of these (a timeout, another status) keeps the
entry's previous state. With --commit, a changed file is committed.
announce.py posts the entries whose state changed.
"""

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "latest", "installers.json")
ROUTE = ("https://discord.com/api/downloads/distributions/phoenix/installers/latest"
         "?channel={channel}&platform={os}&arch={arch}")
UA = {"User-Agent": "phoenix-tracker"}
CHANNELS = ["stable", "ptb", "canary", "development"]
# The combinations the route accepts. Linux arm64 and macOS x86 are refused
# as invalid for every channel, and Windows x86 answers 500 for Phoenix.
INSTALLERS = [("win", "x64", None), ("win", "arm64", None), ("win", "x86", None),
              ("osx", "x64", None), ("osx", "arm64", None)] + [
    ("linux", "x64", f) for f in ("deb", "rpm", "tar.gz", "pkg.tar.zst")]
LABELS = {"none": "no build", "missing": "not uploaded", "available": "available"}
# A state further down this list is further along.
ORDER = ["none", "missing", "available"]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def key(channel, os_, arch, fmt):
    return "/".join([channel, os_, arch] + ([fmt] if fmt else []))


def label(k):
    """'development/linux/x64/deb' as 'linux x64 deb'."""
    return " ".join(k.split("/")[1:])


def _route(channel, os_, arch, fmt, tries):
    """The installer URL the route redirects to, None for a 500, or raises."""
    url = ROUTE.format(channel=channel, os=os_, arch=arch) + (f"&format={fmt}" if fmt else "")
    for attempt in range(tries):
        try:
            with _opener.open(urllib.request.Request(url, headers=UA), timeout=30) as r:
                raise OSError(f"answered {r.status} without a redirect")
        except urllib.error.HTTPError as e:
            if e.code in (301, 302, 307, 308) and e.headers.get("Location"):
                return e.headers["Location"]
            if e.code != 500:
                raise OSError(f"answered {e.code}") from None
        if attempt + 1 < tries:
            time.sleep(2)
    return None


def _file(url):
    """(True, size) if the file downloads, (False, None) for a 403 or 404, or raises."""
    req = urllib.request.Request(url, headers={**UA, "Range": "bytes=0-0"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            total = (r.headers.get("Content-Range") or "").rpartition("/")[2]
            return True, int(total) if total.isdigit() else int(r.headers.get("Content-Length") or 0)
    except urllib.error.HTTPError as e:
        if e.code in (403, 404):
            return False, None
        raise OSError(f"answered {e.code}") from None


def check(previous):
    """{key: entry} for every channel and installer. An entry that can't be
    read keeps its previous state, and is left out if it has none."""
    out = {}
    for channel in CHANNELS:
        for os_, arch, fmt in INSTALLERS:
            k = key(channel, os_, arch, fmt)
            try:
                # A 500 where the route redirected before is asked again, so one
                # failed request doesn't read as a channel losing its build.
                had = previous.get(k, {}).get("state", "none") != "none"
                url = _route(channel, os_, arch, fmt, 3 if had else 1)
                if url is None:
                    out[k] = {"state": "none"}
                    continue
                version = url.rstrip("/").split("/")[-2]
                ok, size = _file(url)
                out[k] = ({"state": "available", "version": version, "url": url, "size": size} if ok else
                          {"state": "missing", "version": version, "url": url})
            except (OSError, ValueError) as e:
                print(f"installers: {k}: {e}; kept as it was")
                if k in previous:
                    out[k] = previous[k]
    return out


def load(text=None):
    if text is None:
        try:
            with open(PATH, encoding="utf-8") as f:
                text = f.read()
        except FileNotFoundError:
            return None
    return json.loads(text)


def write(entries):
    with open(PATH, "w", encoding="utf-8", newline="\n") as f:
        json.dump(entries, f, indent=1, sort_keys=True)
        f.write("\n")


def flips(old, new):
    """[(key, old entry, new entry)] for the entries whose state changed."""
    if old is None:
        return []
    return [(k, old.get(k), new[k]) for k in sorted(new)
            if old.get(k, {}).get("state") != new[k]["state"]]


def update(commit=False):
    """Checks the route, rewrites latest/installers.json and, with commit,
    commits it if it changed. Prints a line per changed state."""
    old = load()
    new = check(old or {})
    if new == old:
        print("installers: unchanged")
        return
    write(new)
    changed = flips(old, new)
    for k, a, b in changed:
        print(f"installers: {k}: {LABELS[a['state']] if a else 'first recorded'} → {LABELS[b['state']]}")
    if old is None:
        print(f"installers: first recorded, {len(new)} entries")
    elif not changed:
        print("installers: versions changed")
    if commit:
        def git(*args):
            subprocess.run(["git", "-C", ROOT, *args], check=True, capture_output=True)
        git("add", "--", PATH)
        body = "\n".join(f"{k}: {LABELS[a['state']] if a else 'first recorded'} -> {LABELS[b['state']]}"
                         for k, a, b in changed)
        git("commit", "-q", "-m", "Installer route" + (f"\n\n{body}" if body else ""))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--commit", action="store_true", help="commit latest/installers.json if it changed")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    update(args.commit)


if __name__ == "__main__":
    main()
