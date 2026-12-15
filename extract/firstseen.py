"""Prints when entries first showed up in the tables, and when they went.

    python -I extract/firstseen.py PATTERN [--target win-x64-canary] [--table hosts.txt] [--repo .]

PATTERN is a regular expression, matched without case against each entry of
every table: a message's key and text, a route, a host, an experiment. The
tables are read from the repository's history. Each line gives the first
build an entry was in, the last one if it's gone, the table and the entry.

"by" before a date means the entry can be older than that build: it came
with the target's first tables, with a new table or with a build extracted
again, not with a new build. Without --target, every target is read and the
earliest one counts. An entry is gone once no target has it.
"""

import argparse
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import diff

PATH = re.compile(r"latest/([a-z0-9]+(?:-[a-z0-9]+)*)/(.+)")


def history(repo):
    """{target: [(commit time, subject, [(table, blob)])]}, oldest first, with no
    blob for a table the commit removes."""
    log = diff.git(repo, "-c", "core.quotePath=false", "log", "--first-parent", "--reverse", "--raw", "--no-abbrev",
                   "--no-renames", "--format=%x01%cI%x09%s", "--", "latest/")
    out = {}
    for commit in log.split("\x01")[1:]:
        head, *changes = commit.strip().split("\n")
        date, subject = head.split("\t", 1)
        tables = {}
        for x in filter(None, changes):
            info, path = x.split("\t", 1)
            if m := PATH.fullmatch(path):
                blob = info.split()[3]
                tables.setdefault(m.group(1), []).append((m.group(2), blob if blob.strip("0") else None))
        for target, t in tables.items():
            out.setdefault(target, []).append((date, subject, t))
    return out


class Blobs:
    """The entries of a table file by its blob id."""

    def __init__(self, repo):
        self.p = subprocess.Popen(["git", "-C", repo, "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.p.stdin.close()
        self.p.wait()

    def lines(self, blob, name):
        self.p.stdin.write(blob.encode() + b"\n")
        self.p.stdin.flush()
        size = int(self.p.stdout.readline().split()[2])
        text = self.p.stdout.read(size + 1)[:-1].decode("utf-8")
        if name.endswith(".json") and (v := json.loads(text)) and isinstance(v, dict) and all(
                isinstance(x, str) for x in v.values()):
            # A message table: diff.lines() gives the same, slower.
            return [f"{k}\t{x}" for k, x in v.items()]
        return diff.lines(text, name)


def keyed(commits, blobs):
    """The tables whose newest version names one value per key. Their entries
    are the keys, so a changed value is the same entry."""
    newest = {table: blob for _, _, tables in commits for table, blob in tables if blob}
    return {t for t, b in newest.items() if t.endswith(".json") and diff._unique_keys(blobs.lines(b, t))}


def seen(target, commits, blobs, rx, only):
    """{(table, entry): (first, last, text)} for the entries rx matches in any
    build. first is (time, whether it can be older, build), and last is (time,
    build), or None for an entry the newest tables have."""
    commits = [(d, s, [(t, b) for t, b in ts if only is None or t == only]) for d, s, ts in commits]
    by_key = keyed(commits, blobs)
    now, first, last, text, hits = {}, {}, {}, {}, set()
    build = date = None
    for day, subject, tables in commits:
        m = re.fullmatch(rf"(Re-extract )?{re.escape(target)} (\S+)", subject)
        before = date, build
        if m:
            build = m.group(2)
        if m and not m.group(1):
            date = day
        for table, blob in tables:
            ls = {x: x.split("\t", 1)[0] if table in by_key else x for x in blobs.lines(blob, table)} if blob else {}
            had = now.get(table)
            for x in ls.keys() - (had or {}).keys():
                e = table, ls[x]
                first.setdefault(e, (day, had is None or not m or bool(m.group(1)), build))
                text[e] = x
                if rx.search(x):
                    hits.add(e)
            names = set(ls.values())
            for x in names:
                last.pop((table, x), None)
            for x in set((had or {}).values()) - names:
                last[table, x] = before
            now[table] = ls
    return {e: (first[e], last.get(e), text[e]) for e in hits}


def merge(targets):
    """One {entry: (target, first, last, text)} from every target's: the
    earliest first, and the latest last unless a target still has it."""
    out = {}
    for target, found in targets.items():
        for e, (first, last, text) in found.items():
            if e not in out:
                out[e] = target, first, last, text
                continue
            t, f, la, x = out[e]
            if first[:2] < f[:2]:
                t, f = target, first
            out[e] = t, f, None if la is None or last is None else max(la, last), x if la is None else text
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("pattern", help="regular expression, matched without case")
    ap.add_argument("--target", help="read this target only, such as win-x64-canary")
    ap.add_argument("--table", help="read this table only, such as hosts.txt or i18n/en-US.json")
    ap.add_argument("--repo", default=".", help="git repository")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    log = {t: c for t, c in history(args.repo).items()
           if any(re.fullmatch(rf"(Re-extract )?{re.escape(t)} \S+", s) for _, s, _ in c)}
    if args.target and args.target not in log:
        raise SystemExit(f"no target {args.target}: {', '.join(sorted(log))}")
    rx = re.compile(args.pattern, re.I)
    with Blobs(args.repo) as blobs:
        found = merge({t: seen(t, c, blobs, rx, args.table) for t, c in log.items() if args.target in (None, t)})
    rows = []
    for (table, _), (target, (day, older, build), last, text) in found.items():
        rows.append((day, f"{'by ' if older else ''}{day[:10]} {target} {build}",
                     f"gone after {last[1]}" if last else "", table, text.replace("\t", ": ", 1)))
    rows.sort(key=lambda r: (r[0], r[3], r[4]))
    widths = [max((len(r[i]) for r in rows), default=0) for i in (1, 2, 3)]
    for _, *cells, text in rows:
        print("  ".join([f"{c:<{w}}" for c, w in zip(cells, widths) if w] + [text]))
    if not rows:
        print("no entry matches")


if __name__ == "__main__":
    main()
