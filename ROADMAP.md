# Roadmap

The tables to add to each desktop target, in the order they're built. Every
table is read from something structured in `Discord.exe`: `&str` slices
the code references, serde variant tables, match arms or version
resources. A raw dump of every string fills the diffs with noise, so the
tracker doesn't use one. The Android tables use the same file names where
both platforms have the data, so the two can be compared.

## First

| Table | Contents |
|-------|----------|
| `routes.txt`, `hosts.txt` | REST route templates (`/channels/{}/messages`) and every hostname: API, gateway, CDN, media, updates, `dl2`, crash and bug reporting |
| `gateway.txt` | gateway opcodes, the gateway version, encoding and compression, and the identify capability flags |
| `gateway-events.txt` | dispatch event names (`MESSAGE_CREATE`), read from the serde variant names and the dispatcher's string match, one event at a time |
| `actions.txt` | the client's internal dispatcher and store action names, which plugin events map onto |
| `settings.tsv` | setting keys with their kind (bool, int, enum) and id, such as `status.show_current_game` |
| `element-ids.txt` | GPUI element ids and view names, the strings rekindle's element paths and selectors depend on |
| `build.txt` additions | git sha, build timestamp and build expiry date |

## Next

| Table | Contents |
|-------|----------|
| `check-build.txt` | rekindle's check-build report: which integration points resolve. Run once the resolvers find build 2498 |
| `error-codes.tsv` | JSON error codes and gateway close codes |
| `configs.txt` | dynamic configs and access names (`phoenix-access`, `phoenix-testing-controls`), apart from the experiments |
| `analytics.txt` | the names of tracked analytics events |
| `flags.tsv` | permission, message, user and channel flag names with their bits, and the channel types |
| `commands.txt` | keybind and command actions, built-in slash commands and `discord://` deep-link routes |
| `i18n-keys.txt`, `locales.txt` | message keys and the shipped locales. A key often shows up before its UI ships |
| `sources.txt` | source files named by panic locations, including Discord's own GPUI modules (`discord_surfaces.rs`) |
| `assets.txt` | embedded shader, font, icon and sound names |
| `media.txt` | libdiscord, WebRTC and codec versions |
