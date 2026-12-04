"""Prints a changelog between two builds' tables.

    python -I extract/diff.py OLD NEW [--path latest/win-x64] [--repo .]

OLD and NEW are two directories of tables, or two git revisions (tags,
commits, HEAD~1), in which case the tables are read from --path at each
revision.
"""

import argparse
import json
import os
import subprocess
import sys

# Tables of "id<TAB>name" lines, diffed by name and by id.
ID_TABLES = {"propids.tsv", "host-calls.txt", "events.txt", "atoms.tsv", "kinds.txt", "ui-events.tsv",
             "cache-tables.txt"}
# Tables whose ids other code depends on: a changed id is called out.
RENUMBER_WARN = {"propids.tsv": "PropId", "host-calls.txt": "method id", "events.txt": "event id",
                 "atoms.tsv": "id", "kinds.txt": "kind index", "cache-tables.txt": "table index"}


def _flatten(v, path, out):
    """A JSON value as "path<TAB>value" lines: one per scalar in an object,
    and one per item of a list, with a list inside a list joined by /."""
    if isinstance(v, dict) and v:
        for k, x in v.items():
            _flatten(x, f"{path}/{k}" if path else k, out)
    elif isinstance(v, list) and v:
        for x in v:
            if isinstance(x, list):
                x = "/".join(map(str, x))
            if isinstance(x, (dict, list)):
                _flatten(x, path, out)
            else:
                out.append(f"{path}\t{x}" if path else str(x))
    else:
        out.append(f"{path}\t{v if isinstance(v, str) else json.dumps(v)}")


def _proto(text):
    """A .proto file as "message<TAB>field" lines, comments left out."""
    out, stack = [], []
    for x in text.splitlines():
        x = x.strip()
        if not x or x.startswith("//"):
            continue
        if x.endswith("{"):
            stack.append(x.split()[1])
        elif x == "}":
            stack.pop()
        elif stack:
            out.append(".".join(stack) + "\t" + x)
        else:
            out.append(x)
    return out


def lines(text, name=""):
    """The entries of one table file: lines for a text table, flattened
    entries for JSON (each list item and object member on its own) and
    fields by message for .proto."""
    if name.endswith(".json"):
        out = []
        _flatten(json.loads(text), "", out)
        return out
    if name.endswith(".proto"):
        return _proto(text)
    return [x for x in text.splitlines() if x and not x.startswith("#")]


def read_dir(root):
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            path = os.path.join(dirpath, f)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, encoding="utf-8") as fh:
                out[rel] = lines(fh.read(), rel)
    return out


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True).stdout.decode("utf-8")


def read_rev(repo, rev, path):
    prefix = path.rstrip("/") + "/"
    out = {}
    for name in git(repo, "ls-tree", "-r", "--name-only", rev, "--", prefix).splitlines():
        out[name[len(prefix):]] = lines(git(repo, "show", f"{rev}:{name}"), name)
    return out


def diff_ids(name, old, new):
    def parse(ls):
        by_name, by_id = {}, {}
        for x in ls:
            i, n = x.split("\t", 1)
            by_name[n] = i
            by_id.setdefault(i, []).append(n)
        return by_name, by_id

    oname, oid = parse(old)
    nname, nid = parse(new)
    added = {n: nname[n] for n in nname if n not in oname}
    removed = {n: oname[n] for n in oname if n not in nname}
    renamed = []
    for n, i in sorted(removed.items(), key=lambda r: r[1]):
        cand = [m for m in nid.get(i, []) if m in added]
        if len(cand) == 1:
            renamed.append((i, n, cand[0]))
    for i, a, b in renamed:
        removed.pop(a)
        added.pop(b)
    renumbered = [(n, oname[n], nname[n]) for n in oname if n in nname and oname[n] != nname[n]]
    out = []
    key = lambda r: (len(r[1]), r[1], r[0])  # noqa: E731
    for n, i in sorted(added.items(), key=key):
        out.append(f"  added    {i}\t{n}")
    for n, i in sorted(removed.items(), key=key):
        out.append(f"  removed  {i}\t{n}")
    for i, a, b in renamed:
        out.append(f"  renamed  {i}\t{a} -> {b}")
    if renumbered:
        what = RENUMBER_WARN.get(name, "id")
        out.append(f"  RENUMBERED: {len(renumbered)} {what}s changed")
        for n, a, b in sorted(renumbered, key=lambda r: (len(r[1]), r[1])):
            out.append(f"  renumbered {n}\t{a} -> {b}")
    return out


def _unique_keys(entries):
    keys = [x.split("\t", 1)[0] for x in entries if "\t" in x]
    return len(keys) == len(entries) == len(set(keys))


def diff_lines(old, new):
    o, n = set(old), set(new)
    out = [f"  added    {x}" for x in new if x not in o]
    out += [f"  removed  {x}" for x in old if x not in n]
    if not out and old != new:
        out.append("  order changed")
    return out


def diff_keyed(old, new, width):
    """Lines keyed by their first `width` tab-separated fields."""
    def parse(ls):
        return {tuple(x.split("\t")[:width]): x for x in ls}
    o, n = parse(old), parse(new)
    out = [f"  added    {n[k]}" for k in n if k not in o]
    out += [f"  removed  {o[k]}" for k in o if k not in n]
    out += [f"  changed  {o[k]}\n        -> {n[k]}" for k in o if k in n and o[k] != n[k]]
    return out


def diff_ordered(old, new):
    """An "index<TAB>name" list whose order is the build's, not an id:
    names added and removed, and how many kept names moved."""
    o = [x.split("\t", 1)[1] for x in old]
    n = [x.split("\t", 1)[1] for x in new]
    os_, ns = set(o), set(n)
    out = [f"  added    {x}" for x in new if x.split("\t", 1)[1] not in os_]
    out += [f"  removed  {x}" for x in old if x.split("\t", 1)[1] not in ns]
    kept_o = [x for x in o if x in ns]
    kept_n = [x for x in n if x in os_]
    moved = sum(1 for a, b in zip(kept_o, kept_n) if a != b)
    if moved:
        out.append(f"  reordered: {moved} of {len(kept_n)} kept entries changed position")
    return out


def diff_types(old, new):
    """propid-types.tsv: a changed type per PropId, and only a count for
    changes in the reading classes, whose names are minified."""
    def parse(ls):
        return {tuple(x.split("\t")[:2]): x for x in ls}
    o, n = parse(old), parse(new)

    def kind(line):
        return line.split("\t")[2]

    out = [f"  added    {n[k]}" for k in n if k not in o]
    out += [f"  removed  {o[k]}" for k in o if k not in n]
    out += [f"  changed  {k[0]}\t{k[1]}\t{kind(o[k])} -> {kind(n[k])}"
            for k in o if k in n and kind(o[k]) != kind(n[k])]
    where = sum(1 for k in o if k in n and kind(o[k]) == kind(n[k]) and o[k] != n[k])
    if where:
        out.append(f"  {where} props read by other classes (jadx names; usually renaming)")
    return out


def diff_trees(old, new):
    report = []
    for name in sorted(set(old) | set(new)):
        if name not in new:
            report.append((name, ["  table removed"]))
            continue
        if name not in old:
            report.append((name, [f"  table added ({len(new[name])} entries)"]))
            continue
        a, b = old[name], new[name]
        if a == b:
            continue
        base = name.rsplit("/", 1)[-1]
        if base in ID_TABLES:
            out = diff_ids(base, a, b)
        elif base == "wire.txt":
            out = diff_keyed(a, b, 2)
        elif base == "gateway-events.txt":
            out = diff_ordered(a, b)
        elif base == "drawables.tsv":
            out = diff_keyed(a, b, 2)
        elif base == "propid-types.tsv":
            out = diff_types(a, b)
        elif base in ("libs.tsv", "build.txt"):
            out = diff_keyed(a, b, 1 if base == "libs.tsv" else 2)
        elif base.endswith(".json") and all(_unique_keys(x) for x in (a, b)):
            # Each key names one value: a changed value is reported as changed.
            out = diff_keyed(a, b, 1)
        else:
            out = diff_lines(a, b)
        report.append((name, out))
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("old")
    ap.add_argument("new")
    ap.add_argument("--path", default="latest/win-x64", help="table directory inside the repository (revision mode); the tags up to android-357206 keep their tables in latest/")
    ap.add_argument("--repo", default=".", help="git repository (revision mode)")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    if os.path.isdir(args.old) and os.path.isdir(args.new):
        old, new = read_dir(args.old), read_dir(args.new)
    else:
        old = read_rev(args.repo, args.old, args.path)
        new = read_rev(args.repo, args.new, args.path)
    report = diff_trees(old, new)
    if not report:
        print("no changes")
    for name, out in report:
        print(f"{name}")
        for x in out:
            print(x)
        print()


if __name__ == "__main__":
    main()
