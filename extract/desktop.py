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


# Tables whose reader misses or misreads entries in a target's code shapes. README.md, "Targets".
LEFT_OUT = {
    "linux-x64": {"commands.txt"},
    "linux-arm64": {"routes.txt", "i18n-keys.tsv", "components.txt"},
    "osx-arm64": {"routes.txt", "i18n-keys.tsv", "components.txt"},
}
IMPORTS = {
    "win": "DLL and function.",
    "linux": "the library the symbol's version names (- for an unversioned symbol) and the symbol.",
    "osx": "dylib and symbol, from the chained fixups.",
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
    if name and os.path.isfile(os.path.join(files_dir, *name.split("/"))):
        return name
    return None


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
    """The tables of one build as {name: [lines]}. `hashes` maps a file to the
    sha256 measured while unpacking; without it the files are hashed here."""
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
    identity = wintables.build_identity(code)
    if target["os"] == "win":
        version = img.file_version()
        number, versions = win_build_number(version, update), [f"file-version\t{version}"]
    elif target["os"] == "osx":
        plist = app["plist"] if app else None
        if plist is None:
            with open(os.path.join(files_dir, *PLIST.split("/")), "rb") as f:
                plist = plistlib.load(f)
        number = plist["CFBundleVersion"]
        versions = [f"bundle-version\t{plist['CFBundleShortVersionString']} ({number})"]
    else:
        # The Linux package names no build number, so the build is named by its build timestamp.
        stamp = next((x.split("\t")[1] for x in identity if x.startswith("build-timestamp\t")), None)
        if stamp is None:
            raise SystemExit(f"{EXE} has no version string to name the build by")
        number, versions = re.sub(r"\D", "", stamp), []
    build = [
        f"target\t{target['id']}",
        f"os\t{target['os']}",
        f"arch\t{target['arch']}",
        f"channel\t{target['channel']}",
        f"build\t{number}",
        *versions,
    ]
    build += identity
    if update:
        full = update["full"]
        build += [
            f"host-version\t{'.'.join(map(str, full['host_version']))}",
            f"package-sha256\t{full['package_sha256']}",
            f"package-size\t{full['package_size']}",
        ]
    for name in sorted(files):
        entry = files[name]
        want = entry.get("New", {}).get("Sha256")
        if want is None:
            raise SystemExit(f"delta_manifest.json: {name} is not a New entry: {entry}")
        got = (hashes or {}).get(name) or sha256_file(os.path.join(files_dir, *name.split("/")))
        if got != want:
            raise SystemExit(f"{name}: sha256 {got}, delta_manifest.json says {want}")
        build.append(f"file\t{name}\tsha256:{want}")
    out["build.txt"] = (["Build identity (git-sha and build-timestamp from the version string the build embeds),",
                         "the update manifest and every file with its sha256."], build)

    if target["os"] == "win":
        pes = []
        for name in sorted(files):
            if name.lower().endswith((".exe", ".dll")):
                with open(os.path.join(files_dir, *name.split("/")), "rb") as f:
                    v = pe.Pe(f.read()).file_version() or "none"
                pes.append(f"{name}\t{v}")
        out["file-versions.tsv"] = (["Each executable and DLL with its FileVersion."], pes)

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
    out["rustc.txt"] = (
        [f"The /rustc/<commit>/ paths in {EXE}."],
        sorted({f"rustc-commit\t{m.group(1).decode()}" for m in RUSTC.finditer(data)}))

    slices = str_slices(img)
    out["experiments.txt"] = (
        [f"Date-prefixed experiment names, from &str slices in {EXE}."],
        sorted(s for s in slices if EXPERIMENT.fullmatch(s)))
    out["imports.tsv"] = (
        [f"{EXE}'s imports: {IMPORTS[target['os']]}"],
        sorted(f"{dll}\t{fn}" for dll, fn in set(img.imports())))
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
        out["gateway.txt"] = (
            ["Gateway opcodes (op, number, name), from the client's opcode-indexed name table."], ops)
    out["gateway-events.txt"] = (
        ["Dispatch events the client registers a handler for (event, table, domain). reducer: the",
         "32-byte domain records; handler: the 40-byte ones. An event can be in both."],
        wintables.gateway_events(code))
    keys = wintables.settings(code)
    if keys is not None:
        out["settings.tsv"] = (
            ["Setting keys in the client's list of them (key, kind, id). bool settings have their id",
             "in the client's table of boolean setting names; the other kinds aren't named in the build."],
            keys)
    schema = settingsproto.read(code.code)
    if schema is not None:
        out["settings-proto.tsv"] = (
            ["Discord's user-settings protobuf schema (message, field, number, type), read from the prost",
             "code that decodes it. varint32 and varint64 are any varint type of that width."],
            ["\t".join(map(str, row)) for row in schema])
    found = injected.read(code)
    if found is not None:
        entries, dlls = found
        out["injected.txt"] = (
            ["The crash reporter's known injected mods, one record each: the name, then each pattern as",
             "kind:pattern. thread: thread-name patterns, module: module file names, dir: parent-directory",
             "names, path: directory components joined by /, glob: file-name globs."],
            injected.lines(entries))
        if dlls:
            out["dll-proxy.txt"] = (
                ["The crash reporter's dll-proxy list of DLL names, a table of its own."], dlls)
    events = analytics.read(code)
    if events is not None:
        names, always = events
        out["analytics.txt"] = (
            ["Analytics events, from the literals passed to the check the client runs before it tracks one.",
             f"While tracking is restricted, the check lets through only {', '.join(always)}."], names)
    bits = flags.read(code)
    if bits is not None:
        out["flags.tsv"] = (
            ["Flag bits (table, bit, name) from the permission, message, user and channel bitflags tables,",
             "and the channel types (channel-type, value, name) from the enum's value-indexed name table."], bits)
    cmds = commands.read(code)
    if cmds is not None:
        out["commands.txt"] = (
            ["Keybind actions (keybind, value, name) from the protobuf enum's name table, and the built-in",
             "slash commands (slash, name) from the &[&str] tables a typed command is checked against."], cmds)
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
        out["tokens.tsv"] = (
            ["Design tokens from the client's token file (token, offset, dark, light). The offset is the",
             "token's in each theme's table of 0xRRGGBBAA words, four times its index in the file."], colours)
    msgs = i18n.read(code)
    if msgs is not None:
        keys, locales, entries = msgs
        out["i18n-keys.tsv"] = (
            [f"Message keys, each with its en-GB text (empty where en-GB has none yet). {len(keys)} of the",
             f"{entries} messages in the client's table are named by a key the code passes. Tabs, newlines",
             "and backslashes in the text are escaped."], keys)
        out["locales.txt"] = (
            ["Locales with a translation file in the build. en-US is compiled in and has none."], locales)
    for name in LEFT_OUT.get(target["id"], ()):
        out.pop(name, None)
    return out


def write(out_dir, tabs):
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir)
    for name, (header, lines) in sorted(tabs.items()):
        with open(os.path.join(out_dir, name), "w", encoding="utf-8", newline="\n") as f:
            f.write("".join(f"# {h}\n" for h in header) + "".join(f"{x}\n" for x in lines))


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
    write(args.out or os.path.join(ROOT, "latest", args.target), tabs)
    for name, (_, lines) in sorted(tabs.items()):
        print(f"{name}: {len(lines)}")


if __name__ == "__main__":
    main()
