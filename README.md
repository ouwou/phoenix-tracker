# phoenix-tracker

The vocabulary of each Discord Phoenix build: crate versions, first-party
crates, experiment names, imports and file hashes for the desktop client, and the wire's constants, the PropId table,
host methods and the guest's data models for Android. Each table is
written in the form its source has: the settings schema as `.proto` files,
enums, flags and keyed tables as JSON, plain lists as text. Every file has
one entry per line, so `git diff` between two builds reads as a
changelog. Addresses, disassembly and struct offsets don't belong here, and
neither does any Discord binary or code.

## Targets

A target is an OS, an architecture and a release channel, listed in
`targets.json`. Its tables are in `latest/<target>/`.

| Target | Channel | Source | Polled |
|--------|---------|--------|--------|
| `win-x64` | development | update manifest | yes |
| `win-arm64` | development | update manifest | yes |
| `linux-x64`, `linux-arm64` | development | update manifest | yes |
| `osx-arm64`, `osx-x64` | development | update manifest | yes |
| `<os>-<arch>-canary`, all six | canary | update manifest | yes |
| `win-x64-ptb`, `win-x64-stable` | ptb, stable | update manifest | no |
| `android` | alpha | APKs, by hand | no, paused |

Canary has builds from 2.0.100809 (2026-12-05), except on linux-arm64,
whose manifest still answers 500 ("could not build manifest"). A target
without a build is skipped. The manifests for ptb and stable answer 500. To track another target, set `enabled` to `true` in
`targets.json`.

`extract/desktop.py` reads the client's executable as a PE (`extract/pe.py`),
an ELF (`extract/elf.py`) or a Mach-O (`extract/macho.py`, thin or
universal). The ELF and Mach-O readers lay the file out as it sits in
memory, with its relative relocations or chained fixups applied, so the
table readers find a pointer's target the same way on every OS. On Linux
the &str tables are in `.data.rel.ro` and the bytes they point at in
`.rodata`. The readers treat the two as one `.rdata`.

`win-arm64` has every `win-x64` table except `analytics.json`, the
settings schema (`proto/`) and `i18n/en-US.json`, whose readers only know the x64 code. Its code is read in `extract/pearm64.py`:
an address is an adrp and an add, and a literal's length is the constant
stored or passed beside it. The same build gives a few routes on one
architecture that the other's code shapes hide, so `routes.txt` differs
between the two targets by about 1 to 5 percent. The other tables match, apart from what
each architecture compiles in (`fearless_neon.rs`, a few crates).

The Linux and macOS targets read `bin/discord-phoenix` and
`Discord Phoenix.app/Contents/MacOS/Discord`. A macOS build takes its number
from `CFBundleVersion` in the app's `Info.plist`. The Linux package has no
build number anywhere, so a Linux build is named by the timestamp in its
version string: `linux-x64 20261202182935` is the build Windows calls 2498.
x64 code on both follows the System V calling convention, and the x64
readers know its argument registers.

None of the four has FileVersions in `build.json` or `dll_proxy` in
`crash-reporter.json`, which are Windows things, or `analytics.json`,
`flags.json`, `channel-types.json`, `gateway-opcodes.json` and `proto/`,
whose readers only know the Windows code and table shapes. The arm64 ones
have no `i18n/en-US.json`, which is only read from x64 code. `tokens.json` is
only on Linux, and `osx-arm64` has no `settings.json`, `keybinds.json` or
`slash-commands.txt` either. Beyond those, these tables are left out
because their readers miss or misread entries in that target's code:

| Target | Left out |
|--------|----------|
| `linux-x64` | `keybinds.json` and `slash-commands.txt` (12 of the 30 entries, 3 of them wrong) |
| `linux-arm64`, `osx-arm64` | `routes.txt` (a fifth of the routes), `components.txt` (type names cut short) |

`assets.txt`, `experiments.txt`, `gateway-events.json`,
`crash-reporter.json`, `locales.txt`, the rustc commit, `settings.json` and
`tokens.json` match `win-x64` 2498 entry for entry where a target has them.
`i18n/en-GB.json` differs by the 30 to 40 keys whose name is only in one
OS's code, such as `AUDIO_MACOS_DEFAULT`, and `i18n/en-US.json` by the
texts of those keys. `routes.txt` differs by up to 12 percent and
`hosts.txt` by 2 to 4. Most of it is code only one OS has, such as
`dbus.freedesktop.org` in Linux's hosts and `media.discord.com` in
Windows'. The rest is code shapes, as between the two Windows targets. The crate and source lists differ by what each OS
compiles in: `accesskit_atspi_common`, `gpui-pre-linux` and `cosmic-text` on
Linux, `accesskit_macos` and `gpui-pre-macos` on macOS, and `crash-wer`,
`hook-inject`, `overlay-proto` and `wumpus-hook` only on Windows.

Every build is one commit that rewrites `latest/<target>/`, with a message
naming the target and build (`win-x64 2498`), and a tag of the same name
with a dash (`win-x64-2498`). If Discord republishes a build number as a new
package, the tag gets the package's short sha256 appended. There is no
per-build copy of the tables. A tag already freezes them. To read an older
build, run `git show win-x64-2498:latest/win-x64/crates.txt`.

At the tags up to `android-357206`, the Android tables are in `latest/`
itself, not `latest/android/`. The desktop tables were tab-separated text
(`build.txt`, `flags.tsv`, `settings-proto.tsv` and so on) up to the
`win-x64` and `win-arm64` 2.0.3 tags. A target keeps that layout until its
next build is recorded.

## Polling

`.github/workflows/poll.yml` runs every 15 minutes and on demand. It runs
`extract/poll.py --commit`, which fetches the update manifest of each
enabled target:

```
https://updates.discord.com/distributions/phoenix/manifests/latest?channel=development&platform=win&arch=x64
```

If the manifest's `package_sha256` equals the one in
`latest/<target>/build.json`, the run stops there. Otherwise it downloads the
`.distro`, checks its sha256 and size, unpacks it to a temporary directory,
writes the tables, then commits and tags the build and pushes. Runs never
overlap.

GitHub starts scheduled runs hours late, so a chain of runs keeps the 15
minutes. The last job of each run in the chain dispatches the next with
`tick` set. Its first job waits 14 minutes on the wait timer of the
`poll-interval` environment, which holds no runner. A scheduled run
restarts the chain if it has stopped, and a run dispatched by hand polls
once. To stop the chain, disable the workflow.

If a reader finds nothing in a new build but the previous build has its
table, the previous file is kept as it is and the run fails after
committing, so a table never disappears because its reader broke. The
commit message names the kept tables. `desktop.py` does the same and exits
with status 2.

A full poll also runs `extract/installers.py`, which records in
`latest/installers.json` what the installer download route gives for each
channel and installer:

```
https://discord.com/api/downloads/distributions/phoenix/installers/latest?channel=development&platform=win&arch=x64
```

Linux takes `&format=` with `deb`, `rpm`, `tar.gz` or `pkg.tar.zst`. An
entry is `none` when the route answers 500, `missing` when it redirects to
an installer that answers 403, and `available` when the installer
downloads. In December 2026 development and canary redirect, but none of
their installers has been uploaded, and stable and ptb answer 500. Any
other answer keeps the entry as it was. A changed file is committed as
`Installer route`.

After a change to the extractor, run the workflow with `refresh` set to the
target ids (space-separated). It runs `poll.py --refresh`, which extracts
each target's recorded build again and commits the tables as
`Re-extract <target> <build>`, without a tag. A target with a newer build
is left for the next poll.

To run it locally, install `requirements.txt` (brotli, capstone, Pillow) and leave out
`--commit` to only rewrite the tables. `--package` reads a `.distro` that is
already on disk instead of downloading it, and `--target` checks a target
that isn't enabled.

```sh
python -I extract/poll.py --package full.distro
```

### Announcements

After the push, `extract/announce.py --since <the run's starting commit>`
posts the builds the run tagged to the Discord webhook in the
`DISCORD_WEBHOOK_URL` secret, as one embed that fits on a screen. It has
a line per build with its versions and a compare with the target's
previous tag, the rustc and file changes, and links to the commit and
the tables. Builds with the same versions and changes share a line. The
embed's image is a grid with a row per table and a column per build,
giving the counts of what was added, removed and changed. A failed post is
printed and never fails the run, and without the variable nothing is
posted.

Strings aren't in the per-build embed. After the run's builds are
committed, `poll.py` merges the message keys of every target and channel
into `latest/i18n-merged.json`: for each key the OSes and channels it ships
in, and its en-US text where an x64 target's code has one. The keys come
from each target's `i18n/en-GB.json`, but its en-GB text isn't kept. An OS
counts if any of its targets has the key. Where targets disagree on the
en-US text, the one with the newest `build_timestamp` wins, so
a target lagging on an older build doesn't bring back old text. When
the run added or removed keys, the same announce step posts one more
embed for them, a `diff` code block with a `+` line for each key no
target had before and a `-` line for each key gone from every target.
Each line gives the key's en-US text, or the key alone if no target has
one. A changed text, OS or channel isn't posted. Long texts are cut
short. If the lines don't fit in the embed, the block ends with
`... N more` and the whole diff is attached as `strings.diff`. The first
run, with no merged catalog to compare with, writes it and posts nothing,
and a `--refresh` run posts nothing either.

If any step of the run fails, `announce.py --failure` posts a red embed
linking the run's log.

When an entry of `latest/installers.json` changes state, the same run
posts a second embed, with a line per channel and change ("not uploaded
→ available") and the installers it applies to, linked once they
download. The `demo` workflow posts a test message of this kind, marked
as one, to check the webhook.

To announce a recorded build again, or to look at a message without
posting it:

```sh
python -I extract/announce.py --tag win-x64-2.0.3 --tag win-arm64-2.0.3
python -I extract/announce.py --tag win-x64-2.0.3 --out preview
```

To look at the strings message for two revisions, which merges the
targets' tables where a revision has no merged catalog, and to print
messages instead of posting them:

```sh
python -I extract/announce.py --strings win-x64-2.0.100825^ win-x64-2.0.100825 --dry-run
python -I extract/strings.py --diff win-x64-2.0.100825^ win-x64-2.0.100825
```

`--out` writes `message.json` and `synopsis.png`, and `strings.json` with
`strings.diff` for the strings message. The image uses DejaVu,
which the Ubuntu runner has, and Pillow's own font where it doesn't.

## Desktop tables

A `.distro` is a brotli-compressed tar of `delta_manifest.json`, which
lists each file with its sha256, and `files/`. Up to build 2498 the build
number is the last part of `Discord.exe`'s FileVersion (`0.1.0.2498`), and
from 2.0.2 it's the host version. From host 2.0.2 the Windows exe is named after the channel (`DiscordDevelopment.exe`); the extractor takes the name from the package's `discord-packaging.json` (`runtime_executable`) when it has one. Every file is checked
against `delta_manifest.json` before anything is written.

| File | Contents |
|------|----------|
| `build.json` | target, channel, build and FileVersion, the git sha, build timestamp and rustc commit, the host version, the package's sha256 and size, and every file with its sha256 and, on Windows, its FileVersion |
| `crates.txt` | crates.io crates as `name@version`, from the executable's source paths |
| `first-party-crates.txt` | every `crates/<name>` the source paths name |
| `vendored-crates.txt` | the crates under the desktop build's own `vendor/` (`gpui-pre` and the rest) |
| `sources.txt` | Discord's own source files, from `libdiscord/` |
| `gpui-sources.txt` | the source files of the GPUI fork and the other crates in `desktop/vendor/` (`gpui-pre/src/window/discord_surfaces.rs`) |
| `experiments.txt` | date-prefixed experiment names |
| `imports.json` | the executable's imports, functions by DLL |
| `exports.txt` | the executable's exports, if any |
| `routes.txt` | route templates with their arguments as `{}` (`/channels/{}/messages`), and routes without arguments (`/users/@me`) |
| `hosts.txt` | host names in URLs, and the bare host names the code holds |
| `paths.txt` | the environment variables the client reads (`LIBDISCORD_DATA_DIR`), and folder names with Phoenix in them (`-PhoenixData`) |
| `gateway-opcodes.json` | gateway opcodes, name to number |
| `gateway-events.json` | dispatch events the client registers a handler for, sorted by name |
| `settings.json` | setting keys in the client's order, or sorted from 2.0.101396, with the id of each boolean setting |
| `proto/discord_protos/discord_users/v1/*.proto` | the user-settings protobuf schema |
| `i18n/en-GB.json` | message keys of both message catalogs, with their en-GB text |
| `i18n/en-US.json` | message keys with the English text the code holds for each |
| `locales.txt` | the locales with a translation file |
| `crash-reporter.json` | the crash reporter's known injected mods with their patterns, and its dll-proxy list of DLL names |
| `analytics.json` | analytics event names, and the ones let through while tracking is restricted |
| `flags.json` | permission, message, user and channel flags, name to bit number |
| `channel-types.json` | the channel types, name to value |
| `keybinds.json` | keybind actions, name to value |
| `slash-commands.txt` | the built-in slash commands |
| `assets.txt` | the files in the embedded asset table, apart from the translation files |
| `tokens.json` | design tokens with their dark and light values and their offset in the theme table |
| `components.txt` | UI component types from mana-html, mana-gpui, mana-foundation and discord-desktop-kit |

The formats follow the sources. The settings schema is protobuf, so it's
written as `.proto` files in the package the build's generated code names
(`discord_protos.discord_users.v1`), one file per top-level message and
`common.proto` for `Versions`, which both use. They compile with `protoc`.
Enums, flags and anything keyed are JSON objects in the build's order, the
message keys are a JSON messages file like the client's own locale files,
and `build.json` follows the update manifest. Lists of names, paths and
routes stay text, one per line, with no header. JSON is written with one
entry per line, and a short record of scalars on one line, so a diff shows
each changed entry.

Source files are read from the file `&str` of each panic location and
tracing callsite, with `/` separators and no line numbers, since lines move
every build. Crates.io crates and the standard library are left out.

Experiment names are read from `&str` slices in `.rdata` and `.data`, each
a pointer into `.rdata` and a length. Rust packs its string literals
without separators, so a plain string search would run neighbouring names
together. The slices give each name's exact extent.

The other tables are read the same way, from what the code points at:

- `routes.txt` holds the `format!` templates that start with `/`. rustc
  1.98 stores a template as one byte string, literal runs prefixed by their
  length and `0xc0` for each argument, so each template is exact. A route
  without arguments is a plain literal with no length in `.rdata`, so its
  length is read from the code that uses it. Each use is disassembled with
  capstone and the length is followed through registers and stack slots
  to where it meets the pointer: the next argument register of a call, the
  slot 8 bytes after a stored pointer, or the size of a buffer the literal
  is copied into. 2208 copies about 150 of them inline, where 2498 passes
  them to a call. A literal is listed only if every use gives the same length, and
  the extract prints the ones whose uses disagree (none in 2208 or 2498).
  Path-shaped strings that aren't routes are left out (`NOT_ROUTE` in
  `extract/wintables.py`): file system paths (`/proc/{}/maps`, `/bin/sh`),
  D-Bus object paths, JSON pointers (`/d/token`, `/max_resolution/type`),
  source paths, file names and fragments of longer strings.
  Literals that read as a path but aren't routes are listed too
  (`/bin/sh`, `/thumbnails/high/url`).
- `hosts.txt` (`extract/hosts.py`) takes the host of every URL the code
  holds, in each form rustc leaves one in: a template, a stored slice, an
  enum's table of names or a message's en-GB text; a literal at an
  address the code loads, or that a table of addresses or of 32-bit
  offsets holds; a literal passed in registers; and a string the code
  compares with or writes from constants, 8 or 16 bytes at a time
  (`extract/compares.py`). Intel macOS builds write whole URLs that way
  (`wss://gateway.discord.gg`). A literal with no length beside it ends
  where a `/`, `:`, `?` or `#` follows the host. Otherwise it ends at the
  next literal the code loads or at the next URL, and it can run on into
  a literal whose address isn't known. Such a host counts only if its
  top-level domain is one a certain host has, and so does one from a
  literal whose length can belong to something else. A name with no URL
  around it, such as `tenor.com` or `.discordsays.com`, counts if it's
  under a domain a URL names, if URLs name two domains or more under its
  top-level domain, or if a host stands next to it in a stored list. That
  leaves out the OAuth2 scopes (`guilds.members.read`), source files
  (`main.rs`) and class names (`referral.invalid`).
- `gateway-opcodes.json` is the client's opcode-indexed table of names: a
  pointer per opcode, null for unused numbers, after a table of their
  lengths. From 2.0.3 the lengths are bytes and the table starts with
  `UNKNOWN` for opcode -1, which isn't listed.
- `gateway-events.json` comes from two tables of domain records. Each
  record holds a domain name and a slice of `{name, handler}` entries. The
  records are 32 or 40 bytes. The file lists each event name once, from
  both tables.
- `paths.txt` takes the literals passed in registers that read as a
  `DISCORD_` or `LIBDISCORD_` variable and aren't a message key. A few enum
  names such as `DISCORD_RTC_DEBUG_POPOUT` read the same and are listed too.
  Other file and folder names are left out. The
  compiler inlines some of them in one build and not in the next, so they
  would come and go without a change in Discord.
- `settings.json` lists the static `&[&str]` of setting keys. From
  2.0.101396 the build has no such array. The keys are then the names that
  the function that sets a setting compares its argument with, read by
  `extract/compares.py`. From 2.0.101587 that function first searches a
  static table of 32-byte records, each a key and its handler, which holds
  49 of the keys. The reader adds them to the names it compares. If a boolean
  setting is missing from both, or the length of a key
  can't be told, the reader returns nothing and the run fails. The ids of the
  boolean settings come from the function that maps that enum to its key,
  compiled to a table of lengths (u64 up to 2.0.2, bytes from 2.0.3) and a
  table of offsets. A key of another kind is `null`. Build 2498's
  `status.show_current_game` is 22, as on Android.
- `proto/` is the schema of `PreloadedUserSettings` and
  `FrecencyUserSettings` and every message they reach. The build has no
  descriptor for them, so it's read from prost's generated decoders. Each
  message's `merge_field` matches on the field number, and each arm passes
  its message and field name to `DecodeError::push` on error. The number
  is the match value on the path to that push, read through the jump table
  or compare chain. The type comes from what the arm calls: a message's own
  decoder, a map entry's (whose key and value are arms 1 and 2), a Vec
  push for `repeated`, or a scalar decoder told apart by the wire type it
  accepts and the value it stores. int32, uint32 and enums decode the same
  way, as do int64 and uint64, so the files write `int32` and `int64` for
  either, and `Int32Value` and `Int64Value` for the wrappers. The build
  doesn't name a oneof's members, so they're `<oneof>_<number>`. Whether a
  scalar field is proto3 `optional` isn't recovered. From 2.0.3 the compiler
  outlines parts of some decoders, and the copies of a decoder can read as
  different types. The type with the strongest evidence wins: `bytes` loses
  to anything else, a varint to a float or a wrapper, and `int32` to
  `int64`. The numbers are protobuf field numbers, a different space from
  the ids in `settings.json`:
  `status.show_current_game` is field 3 of `StatusSettings`, which is
  field 11 of `PreloadedUserSettings`.
- `i18n/en-GB.json` and `locales.txt` come from the client's two
  message catalogs. A catalog is a list of module names, the number of
  messages in each module, and a table of records sorted by the xxh64 of
  each key, which maps the key to a module and slot. The tables hold no
  names. The reader hashes every substring of every run of key
  characters in `.rdata`, so a key is named however the code refers to
  it. In 2498 this names the same keys as hashing every substring of the
  whole file: 19737 of the main catalog's 19895 on Windows. About 115
  have no name in any build.
  The main catalog's translations are embedded files,
  `locales/<module>/<locale>.slots`: each module's messages as
  NUL-terminated strings in slot order. 2208 compresses them with zstd
  and a shared dictionary, 2498 stores them as they are. The text is
  en-GB's, empty where en-GB has no translation yet. The second catalog
  has 6871 messages in 111 modules in 2498 (`a11y`, `settings_search`,
  `tui` and others), 4094 of them under keys the main one also has. Its
  translations are `<module>/<locale>` files and it has no en-GB file,
  so its other keys are listed with an empty text. `locales.txt` lists
  the locales of both, which adds `id`.
- `i18n/en-US.json` is the English text the code holds for each key,
  since neither catalog has a US English file. Before a call passes a
  key and its hash, it stores a 32-byte record (the text's pointer and
  length, 1, then 0) and passes the record's address too. Some builds,
  such as Intel macOS 2.0.101557 to 2.0.101582, call a small function to
  store it instead. The reader counts a call as one of those when the
  function only stores its second and third arguments, 1 and 0 at the
  address in its first. It takes the last record made before each
  hash and after the previous call's. A record made before a jump away
  belongs to another arm, so the reader then follows the record's
  address through the function instead. It does the same where the
  record is stored through another register, or in a `match` arm that
  jumps to a shared call or runs into one. Messages declared statically
  are `{&str key, &str text, u64 hash}` in `.rdata`. For a key neither
  of these gives a text, the reader also takes a static
  `{&str key, &str text}` whose text follows the key's bytes or that
  sits in an array of such pairs, a call that passes the key and the
  text with their lengths as consecutive arguments, code that stores
  the two `&str` 16 to 32 bytes apart, and the lookup tables the
  compiler builds for a `match` that returns a key and a text. The code
  is followed along each jump, so an arm that loads the arguments and
  jumps to a call it shares with other arms counts. Without a hash, a
  text only counts for a key in capitals, if it isn't an identifier, a
  path or another key, and a one-word key's text has to spell the key.
  Where a key also has a hashed text, the two agree on every such key
  in 2.0.1's Windows, Linux and macOS builds, and the three agree on the
  text of every key they share. A key whose texts disagree is left out,
  unless one text is more common than the others. win-x64-canary
  2.0.101675 gives the text of 22172 of its 22602 keys. 327 of the other
  430 have no en-GB text either. Intel macOS 2.0.101557 to 2.0.101582
  miss about 35 more, where the code picks one of two keys and texts with
  `cmov` and works out the lengths from the condition. On 2.0.1's
  Windows build, 44 keys have an en-GB text but no English, and 25 of
  them appear nowhere in the code. If fewer than 90 percent of the keys
  get a text, the code has changed shape and the reader returns nothing.
  On arm64 an outlined helper builds the record, and only x64 code is
  read.
- `crash-reporter.json` reads the crash reporter's table of known mods
  (`crash-reporter/src/injected.rs`), found as the run of records a
  function holding one of that file's panic locations loads. In 2498 a
  record is 96 bytes: a name, then five slices of patterns (thread,
  module, dir, path, glob). A path is a `&[&[&str]]` of directory
  components, written as a list. 2208's records are 48 bytes and stop
  after module. The directory names the matcher checks besides these
  (`systemroot`, `system32` and others) are single literals, not a table,
  and aren't listed. `dll_proxy` is a separate `&[&str]`, loaded by code
  among that file's other statics.
- `analytics.json` lists the names passed to the function the client
  calls before it tracks an event. Each call site loads the name and its
  length as constants. The function is the callee whose body also loads a
  `&[&str]` of five names (`app_opened`, `gateway_connected` and three
  more), the only ones it lets through while tracking is restricted. Those
  five are listed too. An event whose name reaches the check any other way
  isn't listed.
- `flags.json` reads the `bitflags!` tables of the four flag types. Each
  is a run of 24-byte entries, a name and a value with one bit set, and
  carries no type name. The table is picked by a flag only it has:
  `ADMINISTRATOR`, `CROSSPOSTED`, `STAFF` or `REQUIRE_TAG`.
- `channel-types.json` holds the channel type enum's variant names
  (`GuildText`). Up to 2.0.2 they come from a table indexed by the wire
  value, null for the unused 7 to 9. From 2.0.3 the names are one string
  separated by spaces, and a byte table indexed by the value holds each
  name's offset in it.
- `keybinds.json` lists the keybind actions, a protobuf enum whose names
  compile to a table of lengths (u64, or bytes from 2.0.3) and a table of
  offsets from the second table's start, indexed by value. Some macOS x64
  builds, such as 2.0.101582, only have a table of absolute addresses. It
  ends where the next table the code loads begins.
- `slash-commands.txt` comes from
  every `&[&str]` in `.rdata` that holds `tableflip`. 2498 has two: the
  one a typed command is checked against (`gif`, `tts`, `me` and five
  more) and the same list without `gif`.
- `assets.txt` lists the names in the asset table that holds the
  translation files: SVG icons, Lottie animations, JSON and the
  Windows icons, 515 in 2498. A descriptor gives the table's start and
  length, since a struct beside it can read as one more entry.
- `tokens.json` reads the client's token file, the one JSON document in
  `.rdata` with a `themes` array, each theme holding `colors` by token.
  The client parses it into one table per theme of `0xRRGGBBAA` words in
  the file's sorted order, so a token's offset is four times its index.
  The slider thumb's `white` is token 748, loaded from `+0xbb0`. The file
  also has `midnight` and `darker`, which aren't listed. 2208 and 2498
  have the same 749 tokens and values.
- `components.txt` lists the type names the code passes as `&str`
  (`mana_html::hosted::Switch`), for GPUI's entity map and debug labels.
  A type is listed under `mana_html`, `mana_gpui::components`,
  `mana_foundation::components` or `discord_desktop_kit`. A component
  whose type name the code never passes isn't listed. Between 2208 and
  2498 the badges moved from `mana_gpui::components::badge` to
  `mana_html::badge::native`.
- `git_sha` and `build_timestamp` in `build.json` come from the version
  string the build embeds (`0.1.0-dev.20261202182935.gd033504`) and the
  full sha it abbreviates.

`extract/desktop.py` writes the tables from a `.distro` unpacked by hand.
It takes about 34 seconds on build 2498:

```sh
python -I extract/desktop.py --dir unpacked --target win-x64 --manifest latest.json
```

## Diffing two builds

```sh
python -I extract/diff.py HEAD~1 HEAD
python -I extract/diff.py win-x64-2498 win-x64-2510
python -I extract/diff.py android-356207 android-357206 --path latest
python -I extract/diff.py some/dir other/dir
```

Two revisions are read from `latest/win-x64/` at each (`--path` changes
that). Two directories are compared as they are. The report lists added and
removed entries per table. For the Android id tables it also lists renames
(an id whose name changed) and calls out renumbering, a name whose PropId,
method id or kind index moved. `git diff HEAD~1 -- latest/` shows the same changes line by line.

## When an entry first showed up

```sh
python -I extract/firstseen.py 'overlay'
python -I extract/firstseen.py 'mcp' --target win-x64-canary --table routes.txt
```

`firstseen.py` matches a regular expression, without case, against every
entry of every table in the history, such as a message's key and text, a
route or a host. Each matching entry gets a line with the build it first
showed up in and the day the tracker recorded that build, and the last
build that had it if it's gone. A JSON table whose keys are unique is
followed by key, so a message whose text changed is one entry. Without
`--target` every target is read, and the earliest counts.

A date reads `by 2026-12-05` when the entry can be older than that build.
That is when it came with the target's first tables or with a new table,
or when a build was extracted again, after a reader fix. A reader fix
pushed while a new build was waiting shows the fixed entries under that
build instead, as if they were new.

## Android (paused)

Android isn't polled because no public source lists new alpha version codes without a login, and CI can't find a new build without one. Its builds come from the APKs, fetched by hand, and
the last one recorded is 357206. `extract/extract.py` still works. Pass it
`--out latest/android`.

| File | Contents |
|------|----------|
| `build.txt` | package, version name and code, libdiscord version, each APK with its sha256, and the libraries each ABI ships |
| `propids.tsv` | PropId and name, all of them |
| `kinds.txt` | the element kinds the platform interns, by index |
| `wire.txt` | turn version and ops, value tags, the host frame header and kinds, UI event ops |
| `host-calls.txt` | host modules and methods (`KeyCommands`, `KeyCommands.set`) and their ids |
| `events.txt` | platform events (`@frame`, `@screenReader`) and their ids |
| `atoms.tsv` | every other name in the same id table, mostly record keys |
| `ui-events.tsv` | the UI event names a node lists in `on`, with their PropIds |
| `exports.txt` | the host's dynamic exports, names only |
| `models/<Name>.txt` | the guest's serde fields for User, Member, Message, Channel, Role, Attachment, the cosmetics and the rest |
| `experiments.txt` | date-prefixed experiment names, and whether the host, the Hermes bundle or the dex names them |
| `guest-modules.txt` | the `wasm-app*` feature crates |
| `first-party-crates.txt` | every `crates/<name>` the host's source paths name |
| `gateway-events.txt` | the gateway dispatch events the host registers a handler for, in registry order |
| `reducers.tsv` | the per-domain gateway reducers behind `LIBDISCORD_REDUCERS_TABLE`: domain and event |
| `cache-tables.txt` | the tables of the host's cache store, in enum order |
| `drawables.tsv` | every drawable resource in the base APK: name, qualifiers and type, with the `ic_mana_*` count |
| `propid-types.tsv` | each PropId with the type the Android platform reads it as, and the classes that read it |
| `abi/<abi>/libs.tsv` | native libraries in the split: name, size, sha256 |
| `abi/<abi>/rustc.txt` | each library's `.comment` lines, `/rustc/<commit>/` paths and toolchain paths |
| `abi/<abi>/crates.txt` | vendored crates as `name@version`, from the host's source paths |

`host-calls.txt`, `events.txt` and `atoms.tsv` come from one id table of
1839 names that the guest and the platform share. They are split
into three files because they change for different reasons.

Tables are written once when every ABI that ships the host agrees on them.
Only genuinely per-ABI data goes under `abi/<abi>/`. `crates.txt` is there
because the dependencies differ: build 356207 links `chacha20`, `poly1305`
and `rand_chacha` on x86_64 only. If any other table differs between ABIs,
the extractor writes each ABI's copy under `abi/<abi>/`, lists the table in
`ABI-DIFFERENCES.txt` and exits with an error. Pass
`--allow-abi-differences` once you have looked at it.

The x86 split carries no Phoenix host (`liblibdiscord_wasm_host.so`), so
Phoenix doesn't ship for 32-bit x86. Only its `libs.tsv` and `rustc.txt` are
written.

A build with no Phoenix host in any split (357202) changes only
`build.txt`, the ABI tables, `drawables.tsv` and `experiments.txt`. The
extractor deletes the Phoenix tables and rewrites `wire.txt` for it.
Before staging anything, restore them with `git ls-files -d | xargs git
checkout --` and `git checkout -- latest/android/wire.txt`, so the next Phoenix
build diffs against the last one that had them.

### Running the extractor

The extractor needs Python 3.10 or later and nothing outside the standard
library. Pass the base APK and every ABI split:

```sh
python -I extract/extract.py \
  --apk discord-356207-base.apk \
  --apk discord-356207-config.arm64_v8a.apk \
  --apk discord-356207-config.armeabi_v7a.apk \
  --apk discord-356207-config.x86.apk \
  --apk discord-356207-config.x86_64.apk \
  --out latest/android
```

It reads the APKs as zip files, parses their members as bytes and never
runs anything from them, so keep `-I`. The one exception is
`propid-types.tsv`, which needs Java. `--jadx` names a jadx install
(`lib/*.jar`); the extractor copies the base APK's dex to a temporary
directory and runs jadx's command-line entry point on it
(`java -cp ... jadx.cli.JadxCLI --no-res --no-replace-consts --show-bad-code`),
never the GUI. That adds about a minute and a half. `--jadx-sources`
reuses an earlier jadx output made with the same flags. Without either
option the table is skipped, and `diff.py` reports it as removed. It replaces everything in `--out`.
A run over the five APKs of 356207 takes about 16 seconds, most of it in
reading code literals out of the two 64-bit hosts. The output is
deterministic. Never commit an APK, a `.so`, a dex or a bundle;
`.gitignore` refuses the usual names.

The extractor prints its cross-checks, and a failed one fails the run:

- the host's PropId table equals its own id->name array, and the platform's
  name array in `classes.dex`;
- the host's id table equals the platform's method table;
- every kind the platform interns occurs in the host.

### What is extracted and what comes from the spec

Everything except `wire.txt` and the names in `ui-events.tsv` is read from
the build. In `wire.txt` each line says `extracted` or `spec`, and a check
column says what the build confirmed:

- The turn's version byte, the op codes 1 to 10 and the names of ops 1 to 9
  are read from the platform's turn decoder in `classes.dex`.
- The value tags 0 to 12 are confirmed by the platform value decoder's
  switch. Their names are the spec's.
- The 16-byte host frame header and kinds 1 to 4 are confirmed by the
  platform's `GuestHost.invoke`. The kind names are the spec's.
- The UI event ops are the spec's. The names of ops 1 and 3 to 8 are
  confirmed by the guest's event-name run in the host. The op numbers have
  no cheap check and are manual.

The spec is a reconstruction of the wire protocol kept outside this
repository.

How the other tables are found, briefly:

- PropIds: the host's sorted `(&str, id)` table whose ids are exactly
  0..n-1, found by shape and by three known names, not by address.
- Host calls, events and atoms: the host's sorted `(&str, id)` table that
  starts with `-` and holds `@` names. The platform's copy is the method
  whose 1839 strings read `"<name> <id>"`.
- Kinds and op names: string arrays built in the platform's static
  initializers, picked by their contents.
- Models from Serialize impls (User, Member, Message, Channel and its
  parts, Role, Attachment, Embed and its parts, Emoji, PollMedia,
  SnapshotMessage, MemberRoles): a function that loads the struct's name
  and then one field name per call. The fields are in declaration order.
- Models from Deserialize visitors (CurrentUser, DisplayNameStyles,
  PrimaryGuild, AvatarDecorationData, NameplateData, RoleColors, RoleTags):
  a visitor names no struct, so the extractor takes the smallest one whose
  fields include a few anchor fields set in `extract.py`. The fields are
  sorted. If a build adds a field to one of these, it shows up. If a build
  renames an anchor field, the model goes missing with a warning.
- Experiments: `&str` slices in the host's data, and strings in the Hermes
  bundle and the dex, matching a `YYYY-MM-name` pattern.
- Gateway events: the host's array of `{name ptr, name len, handler}`
  entries. The extractor finds the one entry named `MESSAGE_CREATE` and
  walks both ways until an entry stops holding an upper-case name in
  `.rodata` and a handler in `.text`. The pointers are read through the
  relocations (RELA, Android's packed APS2 and RELR). The technique is
  phoenix-unlock's registry walk.
- Reducers: the exported `LIBDISCORD_REDUCERS_TABLE` is a slice of
  `(&str domain, &[entry])` with the same entry shape. The extractor reads
  it through the symbol and checks it against the walk from the
  `READY_SUPPLEMENTAL` entry, which covers the same entries back to back.
- Cache tables: the store's table enum. Its `as_str` compiles to an i32
  offset table and a length table in `.rodata`; the extractor finds the
  pair from the variant `guild_versions`, not by scanning strings. On
  32-bit ARM the names are a pointer array that starts right after
  another enum's, so where it begins can't be told from data alone, and
  armeabi-v7a contributes no cache tables.
- Drawables: `resources.arsc`'s drawable type chunks give each entry's
  configuration and value. An XML drawable's type is its root element,
  read from the file's binary XML.
- Prop types: the platform keeps one handler per prop name in a registry
  class (the one that throws `prop <name> handled twice`), each wrapped in
  a class that its dispatch loop maps to one typed accessor. The extractor
  reads the registry's methods, the dispatch loop, the accessors and every
  registration call from jadx's Java, so no class or method name is
  hard-coded. Nested objects (span pieces, `forceValue`, motion specs) use
  PropIds as keys too; their reads through the platform's map class are
  listed as `key:<type>`.

Models come from the arm64-v8a and x86_64 hosts. The extractor doesn't
decode 32-bit ARM code, so armeabi-v7a contributes no models. On 356207
its host lacks one experiment name the 64-bit hosts have
(`2026-10-android-seamless-pip`), most likely because that build inlines
the string. The extractor warns about it and records the union.

The value variant the guest writes for each PropId isn't recorded. Reading
it takes disassembly of the guest's setter calls, which this extractor
avoids. `propid-types.tsv` records the reading side, which accepts a
narrower set of tags than the guest could send.
