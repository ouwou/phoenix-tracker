"""Announces recorded desktop builds on a Discord webhook.

    python -I extract/announce.py --since REV
    python -I extract/announce.py --tag win-x64-2.0.3 [--tag win-arm64-2.0.3]
    python -I extract/announce.py --dirs OLD NEW --target win-x64

--since announces every build tagged on a commit after REV, up to HEAD:
poll.yml runs it after the push, with the HEAD the run started from. --tag
announces the builds of the given tags again, and --dirs compares two
table directories. Each build is compared with the target's previous tag.
The builds of one run go in one message: an embed per build and a PNG
synopsis of the changes.

The webhook URL is read from DISCORD_WEBHOOK_URL. Without it nothing is
posted, and --out writes the message and the image to a directory instead.
A failed post is reported and never fails the run.
"""

import argparse
import io
import json
import math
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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.environ.get("GITHUB_REPOSITORY", "superempyrean/phoenix-tracker")
UA = f"phoenix-tracker (https://github.com/{REPO}, 1)"
# Discord's embed limits.
TOTAL, DESCRIPTION, FIELDS, FIELD_VALUE, EMBEDS = 6000, 4096, 25, 1024, 10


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
    ("Routes", {"routes.txt": _kv(str)}),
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
    ("i18n keys", {
        "i18n/en-GB.json": _kv(_first, _second),
        "i18n-keys.tsv": _kv(_first, _second)}),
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
    prev = previous_tag(tag, target)
    new = diff.read_rev(ROOT, tag, f"latest/{target}")
    old = diff.read_rev(ROOT, prev, f"latest/{target}") if prev else {}
    return {"target": target, "tag": tag, "prev": prev, "sha": git("rev-list", "-n1", tag).strip(),
            "old": build_info(old), "new": build_info(new), "changes": changes(old, new) if prev else []}


# The message


def _short(sha):
    return sha[:7] if sha else "?"


def _lines(label, added, removed, changed, n):
    na = min(len(added), n - min(len(removed), n // 2))
    out = [f"+ {x}" for x in added[:na]] + [f"- {x}" for x in removed[:n - na]]
    rest = len(added) + len(removed) - len(out)
    if rest > 0:
        out.append(f"…and {rest} more")
    if changed:
        out.append(f"~ {len(changed)} changed" + (f": {', '.join(changed[:3])}" if n else ""))
    return out


def _value(lines):
    body = "\n".join(x if len(x) <= 90 else x[:89] + "…" for x in lines)
    v = f"```diff\n{body}\n```"
    while len(v) > FIELD_VALUE:
        lines = lines[:-2] + ["…"]
        body = "\n".join(x[:90] for x in lines)
        v = f"```diff\n{body}\n```"
    return v


def _counts(added, removed, changed):
    parts = [f"+{len(added)}" if added else "", f"−{len(removed)}" if removed else "",
             f"~{len(changed)}" if changed else ""]
    return " ".join(p for p in parts if p)


def describe(b):
    old, new = b["old"], b["new"]
    lines = []
    if b["prev"]:
        compare = f"https://github.com/{REPO}/compare/{b['prev']}...{b['tag']}"
        lines.append(f"Build **{new.get('build', '?')}**, previous **{old.get('build', '?')}** · [compare]({compare})")
    else:
        lines.append(f"Build **{new.get('build', '?')}**, the first recorded for {b['target']}")
    if new.get("build_timestamp"):
        lines.append(f"Built {new['build_timestamp'].replace('T', ' ').rstrip('Z')} UTC · git `{_short(new.get('git_sha'))}`")
    if old.get("rustc") != new.get("rustc") and b["prev"]:
        lines.append(f"rustc `{', '.join(map(_short, old.get('rustc', [])))}` → `{', '.join(map(_short, new['rustc']))}`")
    elif new.get("rustc"):
        lines.append(f"rustc `{', '.join(map(_short, new['rustc']))}`")
    if b["prev"]:
        files_added = sorted(new["files"] - old["files"])
        files_removed = sorted(old["files"] - new["files"])
        if files_added:
            lines.append("Files added: " + ", ".join(f"`{x}`" for x in files_added[:5]))
        if files_removed:
            lines.append("Files removed: " + ", ".join(f"`{x}`" for x in files_removed[:5]))
    return lines


# Categories shown in the synopsis image but left out of the embed's fields.
IMAGE_ONLY = {"Analytics events", "Imports"}


def links(b):
    """The build's commit, its compare with the previous tag and its tables, as one line."""
    parts = [f"[Commit](https://github.com/{REPO}/commit/{b['sha']})"]
    if b["prev"]:
        parts.append(f"[Compare with {b['prev']}](https://github.com/{REPO}/compare/{b['prev']}...{b['tag']})")
    parts.append(f"[Tables](https://github.com/{REPO}/tree/{b['tag']}/latest/{b['target']})")
    return " · ".join(parts)


def embed(b, n, same_as=None, same=()):
    fields = []
    rest = []
    for label, added, removed, changed in b["changes"]:
        if label in same or label in IMAGE_ONLY:
            continue
        if len(fields) < FIELDS - 2:
            fields.append({"name": f"{label}  {_counts(added, removed, changed)}",
                           "value": _value(_lines(label, added, removed, changed, n))})
        else:
            rest.append(f"{label} {_counts(added, removed, changed)}")
    if rest:
        fields.append({"name": "Also changed", "value": ", ".join(rest)[:FIELD_VALUE]})
    fields.append({"name": "Links", "value": links(b)})
    desc = describe(b)
    if same:
        desc.append(f"Same changes as {same_as} in: {', '.join(same)}")
    if not b["changes"] and b["prev"]:
        desc.append("No table changed.")
    e = {"title": f"{b['target']} {b['new'].get('build', b['tag'])}"[:256],
         "url": f"https://github.com/{REPO}/commit/{b['sha']}",
         "description": "\n".join(desc)[:DESCRIPTION],
         "color": 0x5865F2, "fields": fields, "footer": {"text": "phoenix-tracker"}}
    if b["new"].get("build_timestamp"):
        e["timestamp"] = b["new"]["build_timestamp"]
    return e


def _size(e):
    return (len(e["title"]) + len(e["description"]) + len(e["footer"]["text"])
            + sum(len(f["name"]) + len(f["value"]) for f in e["fields"]))


def message(builds):
    """The webhook payload for builds: an embed each, within Discord's limits.
    A build whose category changed exactly as the first build's names it
    instead of repeating it."""
    builds = builds[:EMBEDS]
    first = builds[0]
    for n in (8, 5, 3, 1, 0):
        embeds = []
        for i, b in enumerate(builds):
            same = ()
            if i:
                mine = {c[0]: c[1:] for c in b["changes"]}
                same = tuple(label for label, *rest in first["changes"]
                             if label not in IMAGE_ONLY and mine.get(label) == tuple(rest))
            embeds.append(embed(b, n, first["target"], same))
        if sum(map(_size, embeds)) <= TOTAL - 200:
            break
    while sum(map(_size, embeds)) > TOTAL - 200:
        e = max(embeds, key=_size)
        if len(e["fields"]) < 2:
            break
        e["fields"].pop(-2)
    embeds[0]["image"] = {"url": "attachment://synopsis.png"}
    names = ", ".join(f"{b['target']} {b['new'].get('build', '?')}" for b in builds)
    return {"content": f"New Phoenix build: {names}"[:2000], "embeds": embeds,
            "attachments": [{"id": 0, "filename": "synopsis.png"}], "allowed_mentions": {"parse": []}}


# The synopsis image

BG, CARD, TEXT, MUTED, GREEN, RED, AMBER, ACCENT = (
    "#1e1f22", "#2b2d31", "#f2f3f5", "#b5bac1", "#23a55a", "#f23f43", "#f0b232", "#5865f2")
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


def synopsis(builds):
    """A PNG of each build's changes: per category, bars for what was added
    and removed, and the first additions."""
    from PIL import Image, ImageDraw
    W, PAD, ROW = 1200, 40, 46
    f_title, f_sub, f_label, f_num, f_ex = _font(40, True), _font(21), _font(22), _font(20, True), _font(18, mono=True)
    panels = []
    for b in builds[:3]:
        rows = b["changes"][:14]
        h = PAD + 52 + 34 * 2 + 20 + max(1, len(rows)) * ROW + PAD
        panels.append((b, rows, h))
    img = Image.new("RGB", (W, sum(h for *_, h in panels) + PAD * (len(panels) + 1)), BG)
    d = ImageDraw.Draw(img)
    y0 = PAD
    for b, rows, h in panels:
        d.rounded_rectangle((PAD, y0, W - PAD, y0 + h), 18, fill=CARD)
        d.rounded_rectangle((PAD, y0, PAD + 8, y0 + h), 4, fill=ACCENT)
        x, y = PAD + 36, y0 + 30
        d.text((x, y), f"{b['target']} {b['new'].get('build', '?')}", font=f_title, fill=TEXT)
        y += 58
        old, new = b["old"], b["new"]
        sub = [f"from {old.get('build', '?')}" if b["prev"] else "first recorded build"]
        if new.get("build_timestamp"):
            sub.append("built " + new["build_timestamp"].replace("T", " ").rstrip("Z") + " UTC")
        d.text((x, y), _fit(d, " · ".join(sub), f_sub, W - 2 * x), font=f_sub, fill=MUTED)
        y += 32
        if b["prev"] and old.get("rustc") != new.get("rustc"):
            line = f"rustc {', '.join(map(_short, old.get('rustc', [])))} → {', '.join(map(_short, new['rustc']))}"
        else:
            line = f"rustc {', '.join(map(_short, new.get('rustc', [])))} · git {_short(new.get('git_sha'))}"
        d.text((x, y), line, font=f_sub, fill=AMBER if "→" in line else MUTED)
        y += 52
        if not rows:
            d.text((x, y), "No table changed." if b["prev"] else "Nothing to compare with yet.", font=f_label, fill=MUTED)
        top = max([len(a) + len(r) + len(c) for _, a, r, c in rows] + [1])
        bar_x, full = x + 250, 260
        num_x = bar_x + full + 24
        ex_x = num_x + 200
        for label, added, removed, changed in rows:
            d.text((x, y + 8), _fit(d, label, f_label, bar_x - x - 16), font=f_label, fill=TEXT)
            # The bar's length grows with the log of the total; the colours split it by count.
            parts = [(len(added), GREEN), (len(removed), RED), (len(changed), AMBER)]
            total = sum(c for c, _ in parts)
            length = max(12, int(full * math.log1p(total) / math.log1p(top)))
            bx = bar_x
            for count, colour in parts:
                if count:
                    w = max(6, round(length * count / total))
                    d.rounded_rectangle((bx, y + 10, bx + w - 2, y + 34), 5, fill=colour)
                    bx += w
            nx = num_x
            for sign, items, colour in (("+", added, GREEN), ("−", removed, RED), ("~", changed, AMBER)):
                if items:
                    t = f"{sign}{len(items)}"
                    d.text((nx, y + 9), t, font=f_num, fill=colour)
                    nx += d.textlength(t, font=f_num) + 12
            ex = added[0] if added else (f"− {removed[0]}" if removed else f"~ {changed[0]}")
            d.text((ex_x, y + 11), _fit(d, ex, f_ex, W - PAD - 30 - ex_x), font=f_ex, fill=MUTED)
            y += ROW
        y0 += h + PAD
    buf = io.BytesIO()
    img.save(buf, "PNG", optimize=True)
    return buf.getvalue()


# Posting


def post(url, payload, png, tries=5):
    """Posts the message with the image. Returns True on success. Never raises."""
    boundary = uuid.uuid4().hex
    body = b"".join([
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n"
        f"Content-Type: application/json\r\n\r\n".encode(),
        json.dumps(payload).encode(), b"\r\n",
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"files[0]\"; filename=\"synopsis.png\"\r\n"
        f"Content-Type: image/png\r\n\r\n".encode(),
        png, f"\r\n--{boundary}--\r\n".encode()])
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
    url = os.environ.get("DISCORD_WEBHOOK_URL")
    if url and post(url, payload, png):
        print(f"announce: posted {payload['content']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--since", help="announce the builds tagged after this revision, up to HEAD")
    ap.add_argument("--tag", action="append", help="announce the build of this tag (repeatable)")
    ap.add_argument("--dirs", nargs=2, metavar=("OLD", "NEW"), help="compare two table directories")
    ap.add_argument("--target", help="the target of --dirs")
    ap.add_argument("--out", help="also write message.json and synopsis.png here")
    args = ap.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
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


if __name__ == "__main__":
    main()
