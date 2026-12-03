# Roadmap

The tables to add to each desktop target, in the order they're built. Every
table is read from something structured in `Discord.exe`: `&str` slices
the code references, serde variant tables, match arms or version
resources. A raw dump of every string fills the diffs with noise, so the
tracker doesn't use one. The Android tables use the same file names where
both platforms have the data, so the two can be compared.

## Done

| Table | Contents |
|-------|----------|
| `routes.txt`, `hosts.txt` | route templates with their arguments, routes without arguments, and host names |
| `gateway.txt` | gateway opcodes |
| `gateway-events.txt` | dispatch events, from the client's two tables of `{name, handler}` entries per domain |
| `settings.tsv` | setting keys, with the ids of the boolean ones |
| `build.txt` additions | git sha and build timestamp |
| `i18n-keys.tsv`, `locales.txt` | message keys with their en-GB text, and the locales with a translation file |
| `injected.txt`, `dll-proxy.txt` | the crash reporter's known injected mods and its dll-proxy names |
| `analytics.txt` | the names of tracked analytics events |
| `flags.tsv` | permission, message, user and channel flag names with their bits, and the channel types |
| `commands.txt` | keybind actions and built-in slash commands |
| `assets.txt` | the files in the embedded asset table |
| `sources.txt`, `gpui-sources.txt` | Discord's own source files and the GPUI fork's, from panic locations and tracing callsites |
| `tokens.tsv` | design tokens, their offsets in the theme table and their dark and light values |
| `components.txt` | UI component types from mana-html, mana-gpui, mana-foundation and discord-desktop-kit |

Left out, for now:

- The gateway version, encoding, compression and identify capability flags: the code builds them from immediates, with no names or table to read.
- Setting kinds other than bool: the build has no table naming them.
- `actions.txt`: the client has no dispatcher or store action names apart from the gateway events.
- `element-ids.txt`: element ids are literals passed one call site at a time, with no table. The reader the routes without arguments use (`extract/peflow.py`) could list them.
- The build expiry: nothing in the build states it. The build info block holds the sha, the timestamp, the version and the build number.
- `error-codes.tsv`: each JSON error code is an immediate compared at its own call site (`cmp rdx, 50001`), with no table. The gateway close reasons are an enum whose names are a table (`AuthenticationFailed`, `InvalidSeq` and eight more), but the close codes reach it through code with no table either.
- `configs.txt`: the build names no dynamic configs. `phoenix-access` is a crate, in `first-party-crates.txt`, and `phoenix-testing-controls` is the experiment `2026-11-phoenix-testing-controls`, in `experiments.txt`.
- `discord://` deep-link routes and the in-app shortcuts (`mod+shift+m`): each is a literal at its own call site, with no table.
- Shader, font and sound names: they aren't in the asset table. Sound paths are built with `format!` (`sounds/{}.mp3`), and the few shader and font names are single literals.
- `media.txt`: WebRTC and the codecs are C and C++ in `discord_media.exe`, with no version in a table or a version resource. Its FileVersion is the build's, in `file-versions.tsv`, and its crates.io crates are `Discord.exe`'s apart from `pico-args`.
- `models.txt`: serde's `&[&str]` of field names survives only where `deserialize_struct` isn't inlined, 1837 tables in 2208 and 985 in 2498, while each build names about 1960 types (`struct User`). A diff would mostly list inlining changes.
- `guild-features.txt`: the client keeps guild features as strings. Each name (`COMMUNITY`, `VANITY_URL`) is a literal at its own call site or in a short list such as the boost perks, with no enum table.
- `experiments.tsv`: the build stores no experiment kind and no treatment names. The records that name an experiment hold the treatment numbers the client checks (`0,1`), and some also the web client's `.tsx` file and a location.
- `settings-proto.tsv`: the build carries no descriptor for Discord's protos, only ONNX's and `google/protobuf/descriptor.proto`. The message and field names are literals of the generated code in `crates/proto/src/gen/`, with no numbers or types beside them.
