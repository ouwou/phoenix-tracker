"""Extracts the tracked tables from one Phoenix desktop build.

    python -I extract/desktop.py --dir UNPACKED --target win-x64 [--manifest latest.json] [--out latest/win-x64]

UNPACKED is a .distro unpacked: delta_manifest.json and files/. The files
are untrusted. They are parsed as bytes; nothing from them is executed.
"""

import argparse
import hashlib
import json
import os
import plistlib
import posixpath
import re
import shutil
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import analytics  # noqa: E402
import assets  # noqa: E402
import commands  # noqa: E402
import elf  # noqa: E402
import components  # noqa: E402
import flags  # noqa: E402
import i18n  # noqa: E402
import injected  # noqa: E402
import macho  # noqa: E402
import pe  # noqa: E402
import settingsproto  # noqa: E402
import sources  # noqa: E402
import tokens  # noqa: E402
import wintables  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The client's executable in each OS's package, and macOS's Info.plist.
EXES = {"win": "Discord.exe", "linux": "bin/discord-phoenix", "osx": "Discord Phoenix.app/Contents/MacOS/Discord"}
PLIST = "Discord Phoenix.app/Contents/Info.plist"

SEP = rb"[/\\]"
CRATE = re.compile(rb"(?:index\.crates\.io-[0-9a-f]+" + SEP + rb"|_crates__)([A-Za-z0-9_.-]+?)-"
                   rb"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?(?:\+[0-9A-Za-z.]+)?)" + SEP)
FIRST_PARTY = re.compile(rb"crates" + SEP + rb"([a-z0-9][a-z0-9_-]*)" + SEP + rb"src" + SEP)
VENDORED = re.compile(rb"desktop" + SEP + rb"vendor" + SEP + rb"([A-Za-z0-9][A-Za-z0-9_.-]*)" + SEP + rb"src" + SEP)
RUSTC = re.compile(rb"/rustc/([0-9a-f]{40})/")
EXPERIMENT = re.compile(r"20\d\d-\d\d-[a-z][a-z0-9_-]*[a-z0-9]")


# Every table file the extractor writes, apart from the .proto files under proto/.
TABLES = (
    "build.json", "crates.txt", "first-party-crates.txt", "vendored-crates.txt", "sources.txt",
    "gpui-sources.txt", "experiments.txt", "imports.json", "exports.txt", "routes.txt", "hosts.txt",
    "gateway-opcodes.json", "gateway-events.json", "settings.json", "crash-reporter.json",
    "analytics.json", "flags.json", "channel-types.json", "keybinds.json", "slash-commands.txt",
    "assets.txt", "components.txt", "tokens.json", "i18n/en-GB.json", "locales.txt",
)
# JSON files whose entries hold containers that are themselves tables, written one entry per line.
INLINE = {"imports.json": 2, "analytics.json": 2, "flags.json": 2}

# Tables whose reader misses or misreads entries in a target's code shapes. README.md, "Targets".
LEFT_OUT = {
    "linux-x64": {"keybinds.json", "slash-commands.txt"},
    "linux-arm64": {"routes.txt", "i18n/en-GB.json", "components.txt"},
    "osx-arm64": {"routes.txt", "i18n/en-GB.json", "components.txt"},
}


def load_targets():
    with open(os.path.join(ROOT, "targets.json"), encoding="utf-8") as f:
        return {t["id"]: t for t in json.load(f)}


def str_slices(img):
    """Every &str whose pointer lands in .rdata, read from .rdata and .data."""
    d = img.data
    rdata = img.section(".rdata")
    out = set()
    for lo, hi in pe.spans(rdata) + pe.spans(img.section(".data")):
        for m in pe.slice_re(img).finditer(d, lo, hi):
            if (m.start() - lo) % 8:
                continue
            rva = struct.unpack_from("<Q", d, m.start())[0] - img.base
            if rva not in rdata:
                continue
            o = rva - rdata.va + rdata.raw
            try:
                out.add(d[o:o + m.group(2)[0]].decode())
            except UnicodeDecodeError:
                pass
    return out


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def runtime_executable(files_dir):
    """The client's executable as discord-packaging.json names it, relative to
    files/, or None for a package without one or naming a missing file. From
    2.0.2 the Windows exe is named after the channel (DiscordDevelopment.exe)."""
    try:
        with open(os.path.join(files_dir, "discord-packaging.json"), encoding="utf-8") as f:
            name = json.load(f).get("runtime_executable")
    except (OSError, ValueError):
        return None
    if not name or not os.path.isfile(os.path.join(files_dir, *name.split("/"))):
        return None
    # From 2.0.100809 Linux names a launcher script that execs bin/discord-phoenix.
    with open(os.path.join(files_dir, *name.split("/")), "rb") as f:
        head = f.read(512)
    m = re.search(rb'exec "\$\(dirname "\$0"\)/([^"]+)"', head) if head.startswith(b"#!") else None
    if m:
        target = posixpath.normpath(posixpath.join(posixpath.dirname(name), m.group(1).decode()))
        if os.path.isfile(os.path.join(files_dir, *target.split("/"))):
            return target
    return name


def mac_app(files_dir):
    """The macOS package's bundle as {"exe": path under files/, "plist": dict},
    or None. The bundle's name changes between releases ("Discord Phoenix.app"
    up to 2.0.1), so it is found as the one .app in files/."""
    try:
        apps = [d for d in os.listdir(files_dir) if d.endswith(".app")]
    except OSError:
        return None
    if len(apps) != 1:
        return None
    try:
        with open(os.path.join(files_dir, apps[0], "Contents", "Info.plist"), "rb") as f:
            plist = plistlib.load(f)
    except (OSError, ValueError):
        return None
    return {"exe": f"{apps[0]}/Contents/MacOS/{plist['CFBundleExecutable']}", "plist": plist}


def win_build_number(version, update):
    """The build's name on Windows: the last part of the FileVersion
    (0.1.0.2498) while it carries one, otherwise the manifest's host version.
    From 2.0.2 the FileVersion is the host version (2.0.2.0)."""
    parts = version.split(".")
    if len(parts) == 4 and parts[3] != "0":
        return parts[3]
    if update:
        return ".".join(map(str, update["full"]["host_version"]))
    return version


def load(path, arch):
    """The executable at path as a pe.Pe, elf.Image or macho.Image."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:2] == b"MZ":
        return pe.Pe(data)
    if data[:4] == b"\x7fELF":
        return elf.Image(data)
    return macho.Image(data, arch)


def tables(unpacked, target, update=None, hashes=None):
    """The tables of one build as {path: table}. A .txt table is (header lines,
    lines), a .json one the object to write and a .proto one its text.
    `hashes` maps a file to the sha256 measured while unpacking; without it
    the files are hashed here."""
    with open(os.path.join(unpacked, "delta_manifest.json"), encoding="utf-8") as f:
        files = json.load(f)["files"]
    files_dir = os.path.join(unpacked, "files")
    app = mac_app(files_dir) if target["os"] == "osx" else None
    path = runtime_executable(files_dir) or (app and app["exe"]) or EXES[target["os"]]
    EXE = os.path.basename(path)
    img = load(os.path.join(files_dir, *path.split("/")), target["arch"])
    data = img.data
    if img.arch != target["arch"]:
        raise SystemExit(f"{EXE} is {img.arch}, target {target['id']} is {target['arch']}")

    out = {}
    code = wintables.Reader(img)
    identity = dict(x.split("\t", 1) for x in wintables.build_identity(code))
    build = {"target": target["id"], "os": target["os"], "arch": target["arch"], "channel": target["channel"]}
    if target["os"] == "win":
        version = img.file_version()
        build["build"] = win_build_number(version, update)
        build["file_version"] = version
    elif target["os"] == "osx":
        plist = app["plist"] if app else None
        if plist is None:
            with open(os.path.join(files_dir, *PLIST.split("/")), "rb") as f:
                plist = plistlib.load(f)
        build["build"] = plist["CFBundleVersion"]
        build["bundle_version"] = plist["CFBundleShortVersionString"]
    else:
        # The Linux package names no build number, so the build is named by its build timestamp.
        stamp = identity.get("build-timestamp")
        if stamp is None:
            raise SystemExit(f"{EXE} has no version string to name the build by")
        build["build"] = re.sub(r"\D", "", stamp)
    if "git-sha" in identity:
        build["git_sha"] = identity["git-sha"]
    if "build-timestamp" in identity:
        build["build_timestamp"] = identity["build-timestamp"]
    build["rustc_commits"] = sorted({m.group(1).decode() for m in RUSTC.finditer(data)})
    if update:
        full = update["full"]
        build["host_version"] = ".".join(map(str, full["host_version"]))
        build["package"] = {"sha256": full["package_sha256"], "size": full["package_size"]}
    build["files"] = {}
    for name in sorted(files):
        entry = files[name]
        want = entry.get("New", {}).get("Sha256")
        if want is None:
            raise SystemExit(f"delta_manifest.json: {name} is not a New entry: {entry}")
        path_ = os.path.join(files_dir, *name.split("/"))
        got = (hashes or {}).get(name) or sha256_file(path_)
        if got != want:
            raise SystemExit(f"{name}: sha256 {got}, delta_manifest.json says {want}")
        build["files"][name] = {"sha256": want}
        if target["os"] == "win" and name.lower().endswith((".exe", ".dll")):
            with open(path_, "rb") as f:
                build["files"][name]["file_version"] = pe.Pe(f.read()).file_version()
    # The build's identity (git_sha and build_timestamp from the version string the build embeds,
    # rustc_commits from its /rustc/<commit>/ paths), the update manifest's host version and
    # package, and every file with its sha256 and, on Windows, each executable's FileVersion.
    out["build.json"] = build

    out["crates.txt"] = (
        [f"Vendored crates (name@version) from {EXE}'s source paths."],
        sorted({f"{m.group(1).decode()}@{m.group(2).decode()}" for m in CRATE.finditer(data)}))
    out["first-party-crates.txt"] = (
        [f"Every first-party crate named by a crates/<name>/src/ path in {EXE}."],
        sorted({m.group(1).decode() for m in FIRST_PARTY.finditer(data)}))
    out["vendored-crates.txt"] = (
        [f"Crates the desktop build keeps in its own vendor/ directory (gpui-pre and the rest), from {EXE}'s paths."],
        sorted({m.group(1).decode() for m in VENDORED.finditer(data)}))
    own, fork = sources.split(sources.files(img))
    out["sources.txt"] = (
        [f"Discord's own source files, from the file &str of each panic location and tracing callsite in {EXE}."],
        own)
    out["gpui-sources.txt"] = (
        [f"Source files of the GPUI fork and the other crates in desktop/vendor/, from the same records in {EXE}."],
        fork)

    slices = str_slices(img)
    out["experiments.txt"] = (
        [f"Date-prefixed experiment names, from &str slices in {EXE}."],
        sorted(s for s in slices if EXPERIMENT.fullmatch(s)))
    # The executable's import table: each library with the functions (Windows, macOS) or
    # versioned symbols (Linux, keyed by the version's library, "-" for unversioned) imported from it.
    imports = {}
    for dll, fn in set(img.imports()):
        imports.setdefault(dll, []).append(fn)
    out["imports.json"] = {dll: sorted(fns) for dll, fns in sorted(imports.items())}
    out["exports.txt"] = ([f"{EXE}'s exports, names only."], sorted(set(img.exports())))

    if "routes.txt" not in LEFT_OUT.get(target["id"], ()):
        out["routes.txt"] = (
            [f"Routes: the format strings and plain literals in {EXE} that start with / and read as a path, each argument as {{}}."],
            wintables.routes(code))
        for rva, lens in sorted(code.literals()[1].items()):
            print(f"routes.txt: left out the literal at {rva:#x}, its uses pass lengths {lens}", file=sys.stderr)
    out["hosts.txt"] = (
        [f"Host names in {EXE}'s URLs, and bare host names under a domain those URLs name."],
        wintables.hosts(code))
    ops = wintables.opcodes(code)
    if ops is not None:
        # Gateway opcodes, name to number, from the client's opcode-indexed name table.
        out["gateway-opcodes.json"] = {name: int(op) for _, op, name in (x.split("\t") for x in ops)}
    # Gateway dispatch event names, from both of the client's tables that register them.
    out["gateway-events.json"] = sorted({x.split("\t")[0] for x in wintables.gateway_events(code)})
    keys = wintables.settings(code)
    if keys is not None:
        # Setting keys in the order of the client's list of them. A bool setting has its id in the
        # client's table of boolean setting names; the other kinds aren't named in the build (null).
        out["settings.json"] = {k: ({"kind": "bool", "id": int(i)} if kind == "bool" else None)
                                for k, kind, i in (x.split("\t") for x in keys)}
    schema = settingsproto.read(code.code)
    if schema is not None:
        # Discord's user-settings protobuf schema, reconstructed from the prost code that decodes it.
        out.update(settingsproto.protos(schema, EXE))
    found = injected.read(code)
    if found is not None:
        entries, dlls = found
        # The crash reporter's known injected mods, each with its patterns by kind (thread: thread-name
        # patterns, module: module file names, dir: parent-directory names, path: directory components,
        # glob: file-name globs), and its dll-proxy list of DLL names.
        report = {"injected": {name: {kind: ps for kind, ps in fields if ps} for name, fields in entries}}
        if dlls:
            report["dll_proxy"] = dlls
        out["crash-reporter.json"] = report
    tracked = analytics.read(code)
    if tracked is not None:
        names, always = tracked
        # Analytics events, from the literals passed to the check the client runs before it tracks
        # one, and the ones that check lets through while tracking is restricted.
        out["analytics.json"] = {"events": names, "allowed_while_restricted": always}
    bits = flags.read(code)
    if bits is not None:
        # Flag bits (name to bit number) of the permission, message, user and channel bitflags tables,
        # and the channel types (name to value) from the enum's value-indexed name table.
        tabs, types = {}, {}
        for table, v, name in (x.split("\t") for x in bits):
            if table == "channel-type":
                types[name] = int(v)
            else:
                tabs.setdefault(table, {})[name] = int(v)
        out["flags.json"] = tabs
        out["channel-types.json"] = types
    cmds = commands.read(code)
    if cmds is not None:
        # Keybind actions (name to value) from the protobuf enum's name table.
        out["keybinds.json"] = {x[2]: int(x[1]) for x in (c.split("\t") for c in cmds) if x[0] == "keybind"}
        out["slash-commands.txt"] = (
            ["Built-in slash commands, from the &[&str] tables a typed command is checked against."],
            [x.split("\t")[1] for x in cmds if x.startswith("slash\t")])
    embedded = assets.read(code)
    if embedded is not None:
        out["assets.txt"] = (
            ["Files in the client's embedded asset table (SVG icons, Lottie animations and the rest),",
             "apart from the translation files."], embedded)
    types = components.read(code)
    if types is not None:
        out["components.txt"] = (
            ["UI component types: the type names the code passes as &str under mana-html, the components",
             "modules of mana-gpui and mana-foundation, and discord-desktop-kit."], types)
    colours = tokens.read(code)
    if colours is not None:
        # Design tokens in the token file's order, each with its dark and light value and its offset
        # in each theme's table of 0xRRGGBBAA words (four times its index in the file).
        out["tokens.json"] = {name: {"dark": dark, "light": light, "offset": off}
                              for name, off, dark, light in (x.split("\t") for x in colours)}
    msgs = i18n.read(code)
    if msgs is not None:
        keys, locales, entries = msgs
        # Message keys with their en-GB text ("" where en-GB has none yet): the messages of the
        # client's table that a key the code passes names.
        out["i18n/en-GB.json"] = keys
        header = ["Locales with a translation file in the build. en-US is compiled in and has none."]
        if "i18n/en-GB.json" not in LEFT_OUT.get(target["id"], ()):
            header.append(f"{len(keys)} of the {entries} messages are named by a key the code passes (i18n/en-GB.json).")
        out["locales.txt"] = (header, locales)
    for name in LEFT_OUT.get(target["id"], ()):
        out.pop(name, None)
    return out


def _json(v, depth, inline):
    """v as JSON: containers at depth `inline` or deeper on one line when they
    hold only scalars and fit, everything else one entry per line."""
    flat = json.dumps(v, ensure_ascii=False)
    if not isinstance(v, (dict, list)) or not v:
        return flat
    if depth >= inline and len(flat) <= 100 and not any(
            isinstance(x, (dict, list)) and x for x in (v.values() if isinstance(v, dict) else v)):
        return flat
    pad = "  " * (depth + 1)
    if isinstance(v, dict):
        items = [f"{pad}{json.dumps(k, ensure_ascii=False)}: {_json(x, depth + 1, inline)}" for k, x in v.items()]
        return "{\n" + ",\n".join(items) + "\n" + "  " * depth + "}"
    items = [f"{pad}{_json(x, depth + 1, inline)}" for x in v]
    return "[\n" + ",\n".join(items) + "\n" + "  " * depth + "]"


def render(name, table):
    """The text of one table file."""
    if name.endswith(".json"):
        return _json(table, 0, INLINE.get(name, 1)) + "\n"
    if name.endswith(".proto"):
        return table
    header, lines = table
    return "".join(f"# {h}\n" for h in header) + "".join(f"{x}\n" for x in lines)


def carry_over(out_dir, tabs, target_id):
    """Tables a reader found in the build out_dir holds but not in this one.
    Each is put back into tabs from out_dir as it is, so a reader that broke
    on a new build doesn't delete its table, and the names are returned for
    the caller to report. A table is only carried over under a name this
    extractor writes."""
    names = set(TABLES) - set(LEFT_OUT.get(target_id, ()))
    # The .proto files come and go together.
    if not any(n.startswith("proto/") for n in tabs):
        for dirpath, _, files in os.walk(os.path.join(out_dir, "proto")):
            names |= {os.path.relpath(os.path.join(dirpath, f), out_dir).replace(os.sep, "/") for f in files}
    missing = []
    for name in sorted(names - set(tabs)):
        path = os.path.join(out_dir, *name.split("/"))
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as f:
                tabs[name] = KEPT(f.read())
            missing.append(name)
    return missing


class KEPT(str):
    """A table's previous text, written back unchanged."""


def write(out_dir, tabs):
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    for name, table in sorted(tabs.items()):
        path = os.path.join(out_dir, *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(table if isinstance(table, KEPT) else render(name, table))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dir", required=True, help="the unpacked .distro: delta_manifest.json and files/")
    ap.add_argument("--target", required=True, help="a target id from targets.json")
    ap.add_argument("--manifest", help="the update manifest (JSON) the package came from")
    ap.add_argument("--out", help="default latest/<target>")
    args = ap.parse_args()
    target = load_targets()[args.target]
    update = None
    if args.manifest:
        with open(args.manifest, encoding="utf-8") as f:
            update = json.load(f)
    tabs = tables(args.dir, target, update)
    out = args.out or os.path.join(ROOT, "latest", args.target)
    kept = carry_over(out, tabs, args.target)
    write(out, tabs)
    for name, table in sorted(tabs.items()):
        n = render(name, table).count("\n") if not isinstance(table, KEPT) else "kept"
        print(f"{name}: {n}")
    if kept:
        print(f"WARNING: no table found for {', '.join(kept)}; kept the previous build's", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
