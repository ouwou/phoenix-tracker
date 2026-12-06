"""Merges every target's message catalog into latest/i18n-merged.json, and diffs two merged catalogs.

    python -I extract/strings.py [--rev REV] [--out FILE]
    python -I extract/strings.py --diff OLD NEW

The first form merges the i18n/en-GB.json and i18n/en-US.json of each
target in latest/ (at REV with --rev) and writes the result, by default to
latest/i18n-merged.json. --diff prints the changes between the merged
catalogs of two revisions, merging a revision's targets where it has no
merged catalog.

A key's entry holds its en-GB text, its en-US text if an x64 target's code
has one, and the OSes and channels it ships in. An OS counts if any of its
targets has the key. Targets with a newer build (by build_timestamp) win
when their texts disagree, so a target that lags on an older build doesn't
bring back an older text.
"""

import argparse
import json
import os
import subprocess
import sys

sys.dont_write_bytecode = True

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = "latest/i18n-merged.json"
OSES = ("win", "osx", "linux")
CHANNELS = ("development", "canary", "ptb", "stable")


def _git(*args):
    r = subprocess.run(["git", "-C", ROOT, *args], capture_output=True)
    return r.stdout.decode("utf-8") if r.returncode == 0 else None


def _reader(rev):
    """A function from a path under the repository to its text (None if absent), at rev or in the working tree."""
    if rev:
        return lambda path: _git("show", f"{rev}:{path}")

    def read(path):
        try:
            with open(os.path.join(ROOT, path), encoding="utf-8") as f:
                return f.read()
        except FileNotFoundError:
            return None
    return read


def _targets(read):
    text = read("targets.json")
    return [t for t in json.loads(text) if t.get("source") == "updates"] if text else []


def merge(rev=None):
    """The merged catalog of every desktop target in latest/, at rev or in the working tree."""
    read = _reader(rev)
    order = {t["id"]: i for i, t in enumerate(_targets(read))}
    found = []
    for tid in order:
        base = f"latest/{tid}"
        build, gb = read(f"{base}/build.json"), read(f"{base}/i18n/en-GB.json")
        if not build or not gb:
            continue
        info = json.loads(build)
        us = read(f"{base}/i18n/en-US.json")
        found.append((tid, info, json.loads(gb), json.loads(us) if us else {}))
    # Oldest first, so a newer build's text overwrites an older one's.
    found.sort(key=lambda x: (x[1].get("build_timestamp") or "", -order[x[0]]))
    keys, targets = {}, {}
    for tid, info, gb, us in found:
        targets[tid] = {"build": info.get("build"), "channel": info.get("channel"),
                        "build_timestamp": info.get("build_timestamp")}
        for k, text in gb.items():
            e = keys.setdefault(k, {"en-GB": text, "os": set(), "channels": set()})
            e["en-GB"] = text
            e["os"].add(info.get("os"))
            e["channels"].add(info.get("channel"))
        for k, text in us.items():
            if k in keys and text:
                keys[k]["en-US"] = text
    for e in keys.values():
        e["os"] = sorted(e["os"], key=lambda o: (OSES.index(o) if o in OSES else 9, o))
        e["channels"] = sorted(e["channels"], key=lambda c: (CHANNELS.index(c) if c in CHANNELS else 9, c))
    return {"targets": dict(sorted(targets.items(), key=lambda t: order[t[0]])), "keys": dict(sorted(keys.items()))}


def render(cat):
    """The catalog as JSON with one line per target and per key, so git diffs read by key."""
    def one(v):
        return json.dumps(v, ensure_ascii=False)
    lines = ["{", '  "targets": {']
    lines += [f"    {one(k)}: {one(v)}," for k, v in cat["targets"].items()]
    if cat["targets"]:
        lines[-1] = lines[-1][:-1]
    lines += ["  },", '  "keys": {']
    lines += [f"    {one(k)}: {one(v)}," for k, v in cat["keys"].items()]
    if cat["keys"]:
        lines[-1] = lines[-1][:-1]
    lines += ["  }", "}", ""]
    return "\n".join(lines)


def write(cat, path=None):
    """Writes the catalog. Returns True if the file changed."""
    path = path or os.path.join(ROOT, PATH)
    text = render(cat)
    try:
        with open(path, encoding="utf-8") as f:
            if f.read() == text:
                return False
    except FileNotFoundError:
        pass
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    return True


def load(rev=None, fallback=True):
    """The merged catalog stored at rev (or in the working tree). Without one,
    the targets' tables merged, or None if fallback is False."""
    text = _reader(rev)(PATH)
    if text:
        return json.loads(text)
    return merge(rev) if fallback else None


# The diff


def display(e):
    return e.get("en-US") or e.get("en-GB") or ""


def diff(old, new):
    """{"added": [(key, entry)], "removed": [(key, entry)], "changed": [(key, field, old text, new text)],
    "builds": [(channel, build, [target ids])]}. A change of OS or channel alone isn't a change.
    An en-US text counts only where both sides have one, since the reader misses some keys on some builds."""
    a, b = old["keys"], new["keys"]
    added = [(k, b[k]) for k in sorted(b) if k not in a]
    removed = [(k, a[k]) for k in sorted(a) if k not in b]
    changed = []
    for k in sorted(set(a) & set(b)):
        x, y = a[k], b[k]
        if x.get("en-US") and y.get("en-US") and x["en-US"] != y["en-US"]:
            changed.append((k, "en-US", x["en-US"], y["en-US"]))
        elif x.get("en-GB", "") != y.get("en-GB", ""):
            changed.append((k, "en-GB", x.get("en-GB", ""), y.get("en-GB", "")))
    builds = {}
    for tid, t in new["targets"].items():
        if old["targets"].get(tid, {}).get("build") != t.get("build"):
            builds.setdefault((t.get("channel"), t.get("build")), []).append(tid)
    return {"added": added, "removed": removed, "changed": changed,
            "builds": [(c, v, ts) for (c, v), ts in builds.items()]}


def empty(d):
    return not (d["added"] or d["removed"] or d["changed"])


SHORT = {"development": "dev"}


def tags(e):
    return f"{' '.join(e['os'])} · {' '.join(SHORT.get(c, c) for c in e['channels'])}"


def one_line(text):
    return " ".join((text or "").split())


def diff_lines(d, text=one_line, tagged=False):
    """The diff as diff-format lines: a changed key as a "-" line with its old text and a
    "+" line with the new one, then "+" for each added key and "-" for each removed one.
    text formats a catalog text, and an empty one shows as "". With tagged, added and removed
    keys carry their OSes and channels."""
    def key(k, e):
        return f"{k} [{tags(e)}]" if tagged else k

    def show(t):
        return text(t) if t else '""'
    out = []
    for k, f, o, n in d["changed"]:
        out.append([f"- {k}: {show(o)}", f"+ {k}{' (en-GB)' if f == 'en-GB' else ''}: {show(n)}"])
    out += [[f"+ {key(k, e)}: {show(display(e))}"] for k, e in d["added"]]
    out += [[f"- {key(k, e)}: {show(display(e))}"] for k, e in d["removed"]]
    return out


def text_report(d):
    """The full diff in diff format, one line per key (two for a changed key)."""
    return "".join(line + "\n" for group in diff_lines(d, tagged=True) for line in group)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rev", help="merge the targets' tables at this revision")
    ap.add_argument("--out", help=f"write here instead of {PATH}")
    ap.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"), help="print the changes between two revisions")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    if args.diff:
        print(text_report(diff(load(args.diff[0]), load(args.diff[1]))) or "No string changed.")
        return
    cat = merge(args.rev)
    changed = write(cat, args.out)
    print(f"strings: {len(cat['keys'])} keys from {len(cat['targets'])} targets"
          f"{'' if changed else ', unchanged'}")


if __name__ == "__main__":
    main()
