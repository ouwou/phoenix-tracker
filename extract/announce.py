"""Announces recorded desktop builds on a Discord webhook.

    python -I extract/announce.py --since REV
    python -I extract/announce.py --tag win-x64-2.0.3 [--tag win-arm64-2.0.3]
    python -I extract/announce.py --dirs OLD NEW --target win-x64

--since announces every build tagged on a commit after REV, up to HEAD:
poll.yml runs it after the push, with the HEAD the run started from. --tag
announces the builds of the given tags again, and --dirs compares two
table directories. Each build is compared with the target's tables on the
commit before its tag: the previous build, re-extracted if a refresh has
run since, so a reader fix doesn't read as a change in the client.
The builds of one run go in one message: one embed, a line per build
(builds with the same changes share one), and a PNG grid of the changes.
--failure announces that the workflow run failed. --since also posts the
installer entries (latest/installers.json) whose state changed, and --demo
posts a test message of that kind. With --strings, --demo marks the
strings message as a test.

--since also posts one message for the strings, when the merged catalog
(latest/i18n-merged.json, strings.py) changed between REV and HEAD: the
keys added, removed and whose text changed, across every target. Nothing
is posted when REV has no merged catalog yet, or with --no-strings (a
re-extraction). --strings OLD NEW makes that message for two revisions,
merging the targets' tables where a revision has no merged catalog.
--dry-run prints every message instead of posting it.

The webhook URL is read from DISCORD_WEBHOOK_URL. Without it nothing is
posted, and --out writes the message and the image to a directory instead.
A failed post is reported and never fails the run.
"""

import argparse
import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import diff  # noqa: E402
import installers  # noqa: E402
import strings  # noqa: E402
import wintables  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.environ.get("GITHUB_REPOSITORY", "superempyrean/phoenix-tracker")
UA = f"phoenix-tracker (https://github.com/{REPO}, 1)"
# Discord's embed limits.
DESCRIPTION = 4096
# Set by --dry-run: print messages instead of posting them.
DRY_RUN = False


def _first(x):
    return x.split("\t", 1)[0]


def _second(x):
    return x.split("\t")[1] if "\t" in x else None


def _field(line):
    """'Msg<TAB>type name = 3;' as Msg.name."""
    msg, _, rest = line.partition("\t")
    m = re.search(r"(\w+) = \d+;", rest)
    return f"{msg}.{m.group(1)}" if m else None


# Each category: its label and, per file name that holds it (the current
# formats and the ones up to 2.0.3), a function from an entry to (key,
# value), or None to skip the entry. Entries with the same key and another
# value are counted as changed.
def _kv(key, value=None):
    return lambda x: (key(x), value(x) if value else None)


CATEGORIES = [
    ("Experiments", {"experiments.txt": _kv(str)}),
    ("Gateway opcodes", {
        "gateway-opcodes.json": _kv(_first, _second),
        "gateway.txt": _kv(lambda x: x.split("\t")[2], lambda x: x.split("\t")[1])}),
    ("Gateway events", {
        "gateway-events.json": _kv(lambda x: _second(x) or x),
        "gateway-events.txt": _kv(_first)}),
    # Tables up to 2.0.100809 also hold strings that aren't routes; both sides are compared without them.
    ("Routes", {"routes.txt": lambda x: None if wintables.NOT_ROUTE.fullmatch(x) else (x, None)}),
    ("Hosts", {"hosts.txt": _kv(str)}),
    ("Settings keys", {
        "settings.json": _kv(lambda x: _first(x).split("/")[0]),
        "settings.tsv": _kv(_first)}),
    ("Settings proto fields", {
        "proto/": _kv(_field, lambda x: x.partition("\t")[2]),
        "settings-proto.tsv": _kv(lambda x: ".".join(x.split("\t")[:2]), lambda x: x.split("\t", 2)[2])}),
    ("Flags", {
        "flags.json": _kv(lambda x: _first(x).replace("/", "."), _second),
        "flags.tsv": lambda x: None if x.startswith("channel-type\t") else (
            f"{x.split(chr(9))[0]}.{x.split(chr(9))[2]}", x.split("\t")[1])}),
    ("Channel types", {
        "channel-types.json": _kv(_first, _second),
        "flags.tsv": lambda x: (x.split("\t")[2], x.split("\t")[1]) if x.startswith("channel-type\t") else None}),
    ("Keybinds", {
        "keybinds.json": _kv(_first, _second),
        "commands.txt": lambda x: (x.split("\t")[2], x.split("\t")[1]) if x.startswith("keybind\t") else None}),
    ("Slash commands", {
        "slash-commands.txt": _kv(str),
        "commands.txt": lambda x: (x.split("\t")[1], None) if x.startswith("slash\t") else None}),
    ("Analytics events", {
        "analytics.json": lambda x: (_second(x), None) if x.startswith("events\t") else None,
        "analytics.txt": _kv(str)}),
    # Strings are announced once per run, merged across targets (strings.py), not per build.
    ("Crates", {"crates.txt": _kv(str)}),
    ("First-party crates", {"first-party-crates.txt": _kv(str)}),
    ("Vendored crates", {"vendored-crates.txt": _kv(str)}),
    ("GPUI sources", {"gpui-sources.txt": _kv(str)}),
    ("Sources", {"sources.txt": _kv(str)}),
    ("Components", {"components.txt": _kv(str)}),
    ("Design tokens", {
        "tokens.json": lambda x: (_first(x).split("/")[0], _second(x)) if "/offset\t" not in x else None,
        "tokens.tsv": _kv(_first, lambda x: x.split("\t", 2)[2])}),
    ("Assets", {"assets.txt": _kv(str)}),
    ("Locales", {"locales.txt": _kv(str)}),
    ("Imports", {
        "imports.json": _kv(lambda x: x.replace("\t", "!")),
        "imports.tsv": _kv(lambda x: x.replace("\t", "!"))}),
]


def _entries(tables, files):
    """{key: value} of a category in one build, or None if the build has none of its files."""
    out, seen = {}, False
    for name, entries in tables.items():
        fn = next((f for prefix, f in files.items() if name == prefix or
                   (prefix.endswith("/") and name.startswith(prefix))), None)
        if fn is None:
            continue
        seen = True
        for x in entries:
            kv = fn(x)
            if kv and kv[0]:
                k, v = kv
                # A token's dark and light values are two entries of one key.
                out[k] = v if k not in out or v is None else f"{out[k]} {v}"
    return out if seen else None


def build_info(tables):
    """{key: value} from build.json or build.txt, with the rustc commits as a list."""
    info, rustc = {}, []
    for x in tables.get("build.json", []) + tables.get("build.txt", []):
        k, _, v = x.partition("\t")
        k = k.replace("-", "_")
        if k == "rustc_commits":
            rustc.append(v)
        elif "/" not in k:
            info[k] = v
    for x in tables.get("rustc.txt", []):
        rustc.append(x.split("\t")[-1])
    info["rustc"] = rustc
    files = {_first(x)[len("files/"):].rsplit("/", 1)[0] for x in tables.get("build.json", [])
             if x.startswith("files/")}
    files |= {x.split("\t")[1] for x in tables.get("build.txt", []) if x.startswith("file\t")}
    info["files"] = files
    return info


def changes(old, new):
    """[(label, added, removed, changed)] for every category with a change.
    A category missing from either build isn't compared."""
    out = []
    for label, files in CATEGORIES:
        a, b = _entries(old, files), _entries(new, files)
        if a is None or b is None:
            continue
        added = sorted(k for k in b if k not in a)
        removed = sorted(k for k in a if k not in b)
        changed = sorted(k for k in b if k in a and a[k] != b[k])
        if added or removed or changed:
            out.append((label, added, removed, changed))
    return out


# Git


def git(*args):
    return subprocess.run(["git", "-C", ROOT, *args], check=True, capture_output=True,
                          text=True, encoding="utf-8").stdout


def target_ids():
    with open(os.path.join(ROOT, "targets.json"), encoding="utf-8") as f:
        return [t["id"] for t in json.load(f)]


def target_of(tag):
    ids = [t for t in target_ids() if tag.startswith(t + "-")]
    return max(ids, key=len) if ids else None


def previous_tag(tag, target):
    """The target's latest tag on an ancestor of the tag's commit's parent."""
    refs = git("for-each-ref", "--sort=-creatordate", "--format=%(refname:short)",
               "--merged", f"{tag}^", "refs/tags/").split()
    return next((r for r in refs if target_of(r) == target), None)


def tags_since(rev):
    out = []
    for c in git("rev-list", "--reverse", f"{rev}..HEAD").split():
        out += [t for t in git("tag", "--points-at", c).split() if target_of(t)]
    return out


def build_from_tag(tag):
    target = target_of(tag)
    prev, prev_target = previous_tag(tag, target), target
    if not prev and "-" in target.split("-", 1)[1]:
        # A channel's first build is compared with the platform's development build.
        prev_target = target.rsplit("-", 1)[0]
        prev = previous_tag(tag, prev_target)
    new = diff.read_rev(ROOT, tag, f"latest/{target}")
    old = diff.read_rev(ROOT, f"{tag}^", f"latest/{prev_target}") if prev else {}
    return {"target": target, "tag": tag, "prev": prev, "sha": git("rev-list", "-n1", tag).strip(),
            "old": build_info(old), "new": build_info(new), "changes": changes(old, new) if prev else []}


# The message


def _short(sha):
    return sha[:7] if sha else "?"


def _counts(added, removed, changed):
    parts = [f"+{len(added)}" if added else "", f"−{len(removed)}" if removed else "",
             f"~{len(changed)}" if changed else ""]
    return " ".join(p for p in parts if p)


def groups(builds):
    """Builds with the same versions and the same changes, as lists, in order."""
    out = {}
    for b in builds:
        key = (b["old"].get("build"), b["new"].get("build"), bool(b["prev"]),
               tuple((c[0], tuple(c[1]), tuple(c[2]), tuple(c[3])) for c in b["changes"]))
        out.setdefault(key, []).append(b)
    return list(out.values())


SHORT = {"development": "dev"}


def _versions(b):
    new = b["new"].get("build", "?")
    if not b["prev"]:
        return f"{new}, first recorded"
    old = b["old"].get("build", "?")
    if b["old"].get("channel") not in (None, b["new"].get("channel")):
        old = f"{SHORT.get(b['old']['channel'], b['old']['channel'])} {old}"
    return f"{old} → {new}"


def message(builds):
    """One embed for every build of the run: a line per group of builds, the
    rustc and file changes, the links, and the synopsis image."""
    lines = []
    for g in groups(builds):
        b = g[0]
        link = (f" · [compare](https://github.com/{REPO}/compare/{b['prev']}...{b['tag']})" if b["prev"] else "")
        same = " · same code" if b["prev"] and b["old"].get("git_sha") == b["new"].get("git_sha") else ""
        lines.append(f"**{', '.join(x['target'] for x in g)}** · {_versions(b)}{same}{link}")
    rustc = {(tuple(b["old"].get("rustc", [])), tuple(b["new"].get("rustc", []))) for b in builds if b["prev"]}
    for old, new in sorted(rustc):
        if old != new:
            lines.append(f"rustc `{', '.join(map(_short, old))}` → `{', '.join(map(_short, new))}`")
    added = sorted(set().union(*(b["new"]["files"] - b["old"]["files"] for b in builds if b["prev"])))
    removed = sorted(set().union(*(b["old"]["files"] - b["new"]["files"] for b in builds if b["prev"])))
    if len(added) + len(removed) > 3:
        lines.append(f"Files +{len(added)} −{len(removed)}")
    elif added or removed:
        lines.append("Files " + " ".join([f"+`{os.path.basename(x)}`" for x in added] +
                                         [f"−`{os.path.basename(x)}`" for x in removed]))
    last = builds[-1]
    lines.append(f"[Commit](https://github.com/{REPO}/commit/{last['sha']}) · "
                 f"[Tables](https://github.com/{REPO}/tree/{last['tag']}/latest/{last['target']})")
    channels = {b["new"].get("channel", "?") for b in builds}
    versions = {b["new"].get("build", "?") for b in builds}
    title = ("Phoenix " + "/".join(sorted(channels)) + " " +
             (versions.pop() if len(versions) == 1 else f"· {len(builds)} builds"))
    e = {"title": title[:256], "url": f"https://github.com/{REPO}/commit/{last['sha']}",
         "description": "\n".join(lines)[:DESCRIPTION], "color": 0x5865F2,
         "image": {"url": "attachment://synopsis.png"}, "footer": {"text": "phoenix-tracker"}}
    stamps = [b["new"]["build_timestamp"] for b in builds if b["new"].get("build_timestamp")]
    if stamps:
        e["timestamp"] = max(stamps)
    return {"embeds": [e], "attachments": [{"id": 0, "filename": "synopsis.png"}],
            "allowed_mentions": {"parse": []}}


def installer_flips(rev):
    """[(key, old entry, new entry)] for the installer entries whose state
    changed between rev and HEAD. Nothing when either has no installers.json."""
    def at(r):
        try:
            return installers.load(git("show", f"{r}:latest/installers.json"))
        except subprocess.CalledProcessError:
            return None
    old, new = at(rev), at("HEAD")
    return installers.flips(old, new) if new is not None else []


def installer_message(changed, sha=None, test=False):
    """One embed with a line per channel and change of state, naming the installers."""
    out = {}
    for k, a, b in changed:
        g = (k.split("/")[0], (a or {}).get("state"), b["state"], b.get("version"))
        out.setdefault(g, []).append((k, b))
    lines = []
    for (channel, old, new, version), entries in out.items():
        names = []
        for k, b in entries:
            name = installers.label(k)
            if new == "available":
                size = f" {b['size'] / 1e6:.0f} MB" if b.get("size") else ""
                name = f"[{name}]({b['url']}){size}"
            names.append(name)
        was = installers.LABELS.get(old, "not recorded")
        lines.append(f"**{channel}**{' ' + version if version else ''} · {was} → **{installers.LABELS[new]}**"
                     f"\n{', '.join(names)}")
    forward = any(installers.ORDER.index(b["state"]) > installers.ORDER.index((a or {"state": "none"})["state"])
                  for _, a, b in changed)
    e = {"title": ("Test: " if test else "") + "Phoenix installers",
         "description": "\n".join(lines)[:DESCRIPTION], "color": 0x23A55A if forward else 0xF0B232,
         "footer": {"text": "phoenix-tracker" + (" · test message, nothing changed" if test else "")}}
    e["url"] = (f"https://github.com/{REPO}/commit/{sha}" if sha else
                f"https://github.com/{REPO}/blob/main/latest/installers.json")
    return {"embeds": [e], "allowed_mentions": {"parse": []}}


def demo_flips(state):
    """Changes that show both kinds of line, made from the recorded state:
    stable's route starting to answer, and development's installers uploaded."""
    out = []
    for k, e in sorted(state.items()):
        channel = k.split("/")[0]
        if channel == "stable" and e["state"] == "none":
            out.append((k, e, {"state": "missing"}))
        elif channel == "development" and e["state"] == "missing":
            out.append((k, e, {**e, "state": "available", "size": None}))
    return out


def failure_message():
    """A red embed linking the failed run of this workflow."""
    run = (f"{os.environ.get('GITHUB_SERVER_URL', 'https://github.com')}/{REPO}"
           f"/actions/runs/{os.environ.get('GITHUB_RUN_ID', '')}")
    e = {"title": "phoenix-tracker: a poll run failed", "url": run, "color": 0xF23F43,
         "description": f"[Open the run's log]({run})", "footer": {"text": "phoenix-tracker"}}
    return {"embeds": [e], "allowed_mentions": {"parse": []}}


def _md(text, limit=90):
    """A catalog text for an embed: one line, cut to limit, with Discord's markdown escaped."""
    if not text:
        return "*(empty)*"
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[:limit - 1].rstrip() + "…"
    return re.sub(r"([\\*_~`|\[\]<>])", r"\\\1", text)


def _string_lines(d):
    """[(header, [line])] of the diff's sections, a line per key."""
    out = []
    if d["changed"]:
        out.append((f"**Changed** ({len(d['changed'])})", [
            f"`{k}`{' (en-GB)' if f == 'en-GB' else ''} ~~{_md(o, 60)}~~ → {_md(n)}" for k, f, o, n in d["changed"]]))
    if d["added"]:
        out.append((f"**Added** ({len(d['added'])})", [
            f"`{k}` · {strings.tags(e)} · {_md(strings.display(e))}" for k, e in d["added"]]))
    if d["removed"]:
        out.append((f"**Removed** ({len(d['removed'])})", [
            f"`{k}` · {_md(strings.display(e))}" for k, e in d["removed"]]))
    return out


def _fit_sections(sections, budget):
    """How many lines of each section fit in budget characters, shared out a line at a time
    so a long section doesn't crowd out the others."""
    n = [0] * len(sections)
    used = sum(len(h) + 2 for h, _ in sections)
    grew = True
    while grew:
        grew = False
        for i, (_, ls) in enumerate(sections):
            if n[i] < len(ls):
                # Room for this line and a "…and N more" line.
                cost = len(ls[n[i]]) + 1 + (0 if n[i] + 1 == len(ls) else 40)
                if used + cost <= budget:
                    used += len(ls[n[i]]) + 1
                    n[i] += 1
                    grew = True
    return n


def strings_message(d, old_sha, new_sha, test=False):
    """One embed for the strings a run changed, a line per key, and the full
    diff as strings-diff.txt when the lines don't all fit."""
    builds = [f"{strings.SHORT.get(c, c)} {v} ({', '.join(ts)})" for c, v, ts in d["builds"]]
    head = []
    if builds:
        head.append("Builds: " + "; ".join(builds))
    head.append(f"[Compare](https://github.com/{REPO}/compare/{old_sha}...{new_sha}) · "
                f"[Catalog](https://github.com/{REPO}/blob/{new_sha}/{strings.PATH})")
    sections = _string_lines(d)
    top = "\n".join(head)
    n = _fit_sections(sections, DESCRIPTION - 200 - len(top))
    lines = [top]
    for (h, ls), k in zip(sections, n):
        lines += ["", h] + ls[:k]
        if k < len(ls):
            lines.append(f"…and {len(ls) - k} more")
    full = any(k < len(ls) for (_, ls), k in zip(sections, n))
    if full:
        lines += ["", "The full list is in strings-diff.txt."]
    counts = " ".join(p for p in (f"+{len(d['added'])}" if d["added"] else "",
                                  f"−{len(d['removed'])}" if d["removed"] else "",
                                  f"~{len(d['changed'])}" if d["changed"] else "") if p)
    e = {"title": ("Test: " if test else "") + f"Phoenix strings {counts}",
         "url": f"https://github.com/{REPO}/compare/{old_sha}...{new_sha}",
         "description": "\n".join(lines)[:DESCRIPTION], "color": 0xF0B232,
         "footer": {"text": "phoenix-tracker" + (" · test message, nothing changed" if test else "")}}
    payload = {"embeds": [e], "allowed_mentions": {"parse": []}}
    files = []
    if full:
        payload["attachments"] = [{"id": 0, "filename": "strings-diff.txt"}]
        files.append(("strings-diff.txt", strings.text_report(d).encode("utf-8"), "text/plain; charset=utf-8"))
    return payload, files


def announce_strings(old_rev, new_rev, fallback, out=None, test=False):
    """Posts the strings message for two revisions, if their merged catalogs differ.
    Without fallback, nothing is posted when old_rev has no merged catalog."""
    old = strings.load(old_rev, fallback)
    if old is None:
        print(f"announce: no merged catalog at {old_rev[:7]}, so no strings message")
        return
    d = strings.diff(old, strings.load(new_rev))
    if strings.empty(d):
        print("announce: no string changed")
        return
    old_sha, new_sha = (git("rev-parse", r).strip() for r in (old_rev, new_rev))
    payload, files = strings_message(d, old_sha, new_sha, test)
    if out:
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "strings.json"), "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        for name, data, _ in files:
            with open(os.path.join(out, name), "wb") as f:
                f.write(data)
    if send(payload, files):
        print(f"announce: posted {payload['embeds'][0]['title']}")


# The synopsis image

BG, CARD, TEXT, MUTED, GREEN, RED, AMBER, ACCENT, LINE = (
    "#1e1f22", "#2b2d31", "#f2f3f5", "#b5bac1", "#23a55a", "#f23f43", "#f0b232", "#5865f2", "#3f4147")
FONT_DIRS = ["/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu", "/usr/share/fonts/TTF"]


def _font_paths():
    dirs = list(FONT_DIRS)
    try:
        import importlib.util
        spec = importlib.util.find_spec("matplotlib")
        if spec and spec.submodule_search_locations:
            dirs.append(os.path.join(spec.submodule_search_locations[0], "mpl-data", "fonts", "ttf"))
    except (ImportError, ValueError):
        pass
    return dirs


def _font(size, bold=False, mono=False):
    from PIL import ImageFont
    name = "DejaVuSansMono.ttf" if mono else "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
    for d in _font_paths():
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return ImageFont.truetype(p, size)
    return ImageFont.load_default(size)


def _fit(draw, text, font, width):
    if draw.textlength(text, font=font) <= width:
        return text
    while text and draw.textlength(text + "…", font=font) > width:
        text = text[:-1]
    return text + "…"


ROWS = 13


def synopsis(builds):
    """A PNG grid of the run's changes: a row per table, a column per group of
    builds, and in each cell what was added, removed and changed. Wide, with
    large type, so it reads at the size Discord shows an embed's image."""
    from PIL import Image, ImageDraw
    cols = groups(builds)[:6]
    totals = {}
    for g in cols:
        for label, a, r, c in g[0]["changes"]:
            totals[label] = totals.get(label, 0) + len(a) + len(r) + len(c)
    labels = sorted(totals, key=lambda k: -totals[k])
    more = len(labels) - ROWS
    labels = labels[:ROWS - 1] if more > 0 else labels
    W, PAD, ROW, LABEL = 1600, 48, 58, 430
    big = len(cols) <= 3
    f_title, f_head, f_ver = _font(54, True), _font(30 if big else 25, True), _font(25 if big else 21)
    f_label, f_cell, f_note = _font(31), _font(31 if big else 26, True), _font(27)
    head_h = 96 if any(len(g) > 1 for g in cols) else 80
    H = PAD + 76 + 24 + head_h + max(1, len(labels) + (more > 0)) * ROW + PAD
    H = max(H, W * 9 // 16 - 200)
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((PAD // 2, PAD // 2, W - PAD // 2, H - PAD // 2), 22, fill=CARD)
    x0, y = PAD + 12, PAD
    channels = "/".join(sorted({b["new"].get("channel", "?") for b in builds}))
    d.text((x0, y), f"Phoenix {channels}", font=f_title, fill=TEXT)
    stamp = max((b["new"].get("build_timestamp", "") for b in builds), default="")
    if stamp:
        t = "built " + stamp.replace("T", " ").rstrip("Z")[:16] + " UTC"
        d.text((W - PAD - 12 - d.textlength(t, font=f_note), y + 22), t, font=f_note, fill=MUTED)
    y += 76 + 24
    cw = (W - 2 * PAD - 24 - LABEL) // max(1, len(cols))
    for i, g in enumerate(cols):
        cx = x0 + LABEL + i * cw
        names = ", ".join(re.sub(r"-(?:canary|ptb|stable)$", "", b["target"]) for b in g)
        d.text((cx, y), _fit(d, names, f_head, cw - 16), font=f_head, fill=TEXT)
        d.text((cx, y + (42 if big else 36)), _fit(d, _versions(g[0]), f_ver, cw - 16), font=f_ver, fill=MUTED)
    y += head_h
    d.line((x0, y - 12, W - PAD - 12, y - 12), fill=LINE, width=2)
    if not labels:
        d.text((x0, y + 10), "No table changed.", font=f_label, fill=MUTED)
    for label in labels:
        d.text((x0, y + 10), _fit(d, label, f_label, LABEL - 24), font=f_label, fill=TEXT)
        for i, g in enumerate(cols):
            cx = x0 + LABEL + i * cw
            row = next((c for c in g[0]["changes"] if c[0] == label), None)
            if not g[0]["changes"]:
                if label == labels[0]:
                    same = g[0]["prev"] and g[0]["old"].get("git_sha") == g[0]["new"].get("git_sha")
                    d.text((cx, y + 10), "same code" if same else "no table changed", font=f_label, fill=MUTED)
                continue
            if not row:
                d.text((cx, y + 10), "·", font=f_cell, fill=LINE)
                continue
            for sign, items, colour in (("+", row[1], GREEN), ("−", row[2], RED), ("~", row[3], AMBER)):
                if items:
                    t = f"{sign}{len(items)}"
                    d.text((cx, y + 10), t, font=f_cell, fill=colour)
                    cx += d.textlength(t, font=f_cell) + 16
        y += ROW
    if more > 0:
        d.text((x0, y + 10), f"…and {more + 1} more tables", font=f_label, fill=MUTED)
    buf = io.BytesIO()
    img.save(buf, "PNG", optimize=True)
    return buf.getvalue()


# Posting


def send(payload, files=()):
    """Posts the message to DISCORD_WEBHOOK_URL, or prints it with --dry-run.
    Returns True if it was posted."""
    if DRY_RUN:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        for name, data, _ in files:
            print(f"[attachment {name}, {len(data)} bytes]")
        return False
    url = os.environ.get("DISCORD_WEBHOOK_URL")
    return bool(url) and post(url, payload, files)


def post(url, payload, files=(), tries=5):
    """Posts the message with its files, each (name, bytes, content type). Returns True on success. Never raises."""
    boundary = uuid.uuid4().hex
    parts = [f"--{boundary}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n"
             f"Content-Type: application/json\r\n\r\n".encode(), json.dumps(payload).encode(), b"\r\n"]
    for i, (name, data, ctype) in enumerate(files):
        parts += [f"--{boundary}\r\nContent-Disposition: form-data; name=\"files[{i}]\"; filename=\"{name}\"\r\n"
                  f"Content-Type: {ctype}\r\n\r\n".encode(), data, b"\r\n"]
    body = b"".join(parts + [f"--{boundary}--\r\n".encode()])
    sep = "&" if "?" in url else "?"
    for _ in range(tries):
        req = urllib.request.Request(url + sep + "wait=true", data=body, method="POST", headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                r.read()
                return True
        except urllib.error.HTTPError as e:
            text = e.read().decode("utf-8", "replace")
            if e.code == 429:
                try:
                    wait = float(json.loads(text).get("retry_after", 1))
                except ValueError:
                    wait = float(e.headers.get("Retry-After", 1))
                print(f"announce: rate limited, retrying in {wait:.1f}s")
                time.sleep(min(wait, 60) + 0.25)
                continue
            print(f"announce: the webhook answered {e.code}: {text[:300]}")
            return False
        except (urllib.error.URLError, OSError) as e:
            print(f"announce: posting failed ({type(e).__name__})")
            return False
    print("announce: still rate limited, gave up")
    return False


def announce(builds, out=None):
    if not builds:
        return
    payload, png = message(builds), synopsis(builds)
    if out:
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "message.json"), "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        with open(os.path.join(out, "synopsis.png"), "wb") as f:
            f.write(png)
        print(f"announce: wrote {out}")
    if send(payload, [("synopsis.png", png, "image/png")]):
        print(f"announce: posted {payload['embeds'][0]['title']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--since", help="announce the builds tagged after this revision, up to HEAD")
    ap.add_argument("--tag", action="append", help="announce the build of this tag (repeatable)")
    ap.add_argument("--dirs", nargs=2, metavar=("OLD", "NEW"), help="compare two table directories")
    ap.add_argument("--target", help="the target of --dirs")
    ap.add_argument("--out", help="also write message.json and synopsis.png here")
    ap.add_argument("--failure", action="store_true", help="announce that this workflow run failed")
    ap.add_argument("--demo", action="store_true",
                    help="post a test installer message made from latest/installers.json, "
                         "or with --strings, mark the strings message as a test")
    ap.add_argument("--strings", nargs=2, metavar=("OLD", "NEW"),
                    help="announce the strings that changed between two revisions")
    ap.add_argument("--no-strings", action="store_true", help="with --since, don't announce the strings")
    ap.add_argument("--dry-run", action="store_true", help="print the messages instead of posting them")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    global DRY_RUN
    DRY_RUN = args.dry_run
    if args.failure:
        if send(failure_message()):
            print("announce: posted the failure")
        return
    if args.strings:
        announce_strings(*args.strings, fallback=True, out=args.out, test=args.demo)
        return
    if args.demo:
        payload = installer_message(demo_flips(installers.load() or {}), test=True)
        if args.out:
            os.makedirs(args.out, exist_ok=True)
            with open(os.path.join(args.out, "installers.json"), "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
        if send(payload):
            print("announce: posted the test message")
        return
    try:
        if args.dirs:
            old, new = (diff.read_dir(d) for d in args.dirs)
            info = build_info(new)
            builds = [{"target": args.target or info.get("target", "?"), "tag": f"{args.target}-{info.get('build')}",
                       "prev": f"{args.target}-{build_info(old).get('build')}", "sha": git("rev-parse", "HEAD").strip(),
                       "old": build_info(old), "new": info, "changes": changes(old, new)}]
        else:
            tags = args.tag or (tags_since(args.since) if args.since else [])
            builds = [build_from_tag(t) for t in tags]
        announce(builds, args.out)
    except Exception as e:  # noqa: BLE001 - an announcement never fails the poll
        print(f"announce: failed ({type(e).__name__}: {e})")
    if args.since and not args.no_strings:
        try:
            announce_strings(args.since, "HEAD", fallback=False, out=args.out)
        except Exception as e:  # noqa: BLE001
            print(f"announce: strings failed ({type(e).__name__}: {e})")
    if args.since:
        try:
            changed = installer_flips(args.since)
            if changed:
                payload = installer_message(changed, git("rev-parse", "HEAD").strip())
                if send(payload):
                    print("announce: posted the installer changes")
        except Exception as e:  # noqa: BLE001
            print(f"announce: installers failed ({type(e).__name__}: {e})")


if __name__ == "__main__":
    main()
