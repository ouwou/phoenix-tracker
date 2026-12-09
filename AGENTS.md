# AGENTS.md

Guidance for an agent working in phoenix-tracker
(`ouwou/phoenix-tracker`, public; moved from `superempyrean/phoenix-tracker` in December 2026). `README.md` documents what the
tracker reads, how the poll works and every table. This file holds what the
README doesn't: the owner's decisions, how to work here, the state as of
2026-12-09, and where the tracker meets rekindle. Read both before changing
anything.

## What this is for

The tracker records the vocabulary of every Discord Phoenix build:
crates, routes, gateway events, settings, strings and the rest, one entry
per line so a `git diff` between two tags reads as a changelog. It exists
for rekindle, the owner's plugin toolkit for Phoenix. rekindle is built in
`superempyrean/rekindle` (public) with its resolvers in
`superempyrean/rekindle-private`. The tracker is how the owner learns that
a new build is out and what changed in it. The Discord webhook is the part
the owner reads every day.

## Rules

- **Commits:** no AI co-author, `Co-Authored-By` or "Generated with"
  trailers, ever, even if a harness reminder asks for one. Commits are
  authored by the repository's configured git user (`ouwou`). If such a
  trailer gets into the history, rewrite it out.
- **Message style:** the subject names the part and says what it does now,
  lower-case after the colon, no trailing period:
  `settingsproto: read 2.0.101012's push calls, maps and repeated messages`,
  `tokens: find the token file when text runs into it`. Build commits are
  the workflow's (`win-x64 2.0.101081`, `Re-extract win-x64 2.0.101081`,
  `Merge the i18n catalogs`, `Installer route`). Don't imitate those by
  hand.
- **Pushing:** the owner OK'd pushing to `main` without asking. The
  workflow commits to `main` every 15 minutes, so `git pull --rebase`
  right before pushing. Never force-push `main`, and never `--no-verify`.
- **Staging:** add files by name. Never `git add -A`.
- **No Discord code or binaries in the repository.** `.gitignore` refuses
  the obvious extensions. Addresses, disassembly and struct offsets don't
  belong in the tables either.
- **Scratch work** (downloaded `.distro` packages, unpacked builds, probe
  scripts) lives outside the repository, in the session scratchpad.
- **Secrets:** the webhook URL is the `DISCORD_WEBHOOK_URL` repository
  secret. Never write a webhook URL into a file, commit or log. The
  `demo` workflow posts a test message marked as one, so use it to try
  the webhook.
- **Python:** run scripts with `python -I` (CI does). Open text files with
  `encoding='utf-8'`. The Windows default codepage mangles non-ASCII.
- **The owner's machine** (Windows, 32 GB, usually busy with other work):
  - Read a binary with `mmap`, one at a time.
  - Run one to three Python processes at once, and don't leave any
    behind.
  - Kill processes by exact pid only, never by name. Killing every
    `python.exe` once took down the owner's other tools.
  - Never wait or poll for free RAM. Start the step and keep it sized so
    it can't blow up.
  - Never scan `C:\Users\admin` or a drive root. Use exact paths.

## How the owner wants the work done

- **A broken reader is fixed as a class.** When a reader finds nothing in a
  new build, work out whether Discord's code really changed or the reader
  was fragile. Then fix it so it reads both the new build and the old ones,
  without hard-coded addresses.

  Verify on two kinds of build:
  - **The new build:** its tables look sane, and differ from the previous
    build's only by real changes.
  - **One or two older recorded builds:** their tables come out identical.

  After pushing, run the workflow with `refresh` set to the affected
  targets, so `latest/` is re-extracted, and check that the run succeeds.
- **Iterate in Python against the binaries.** Compare the old build with
  the new one to see what changed in the code shape, then write the reader.
  IDA (through idalib) is available on the owner's machine for a hard case.
- **Do the obvious follow-up** without asking: a refresh after a reader
  fix, a failed run looked into, and the same fix on every target
  it applies to.
- **Don't build what wasn't asked for.** Leave unrequested tables, flags
  and announcement extras out.
- **A removal applies everywhere.** When the owner drops something from an
  output, it goes from the embed, the image, the attached files and the
  generated tables alike. On 2026-12-06 the OS and channel tags were
  removed from the strings message but stayed in the attached
  `strings.diff`, and the owner had to ask twice.

## The webhook, as the owner specified it

Each of these was an explicit owner decision. Keep them unless the owner
changes them.

- **One message per run** for the run's new builds, fitting on one
  screen in Discord, with a generated synopsis image (2026-12-05).
- **The image:** a row per table and a column per build, with counts. No
  example entries beside the counts ("strip the dumb examples on the
  right in the images").
- **Left out of the embed:** analytics events and imports. They stay
  in the image (2026-12-05).
- **Links:** an explicit link to the commit, the compare and the tables
  at the bottom (2026-12-05).
- **Strings:** one message per run, merged across every OS and channel
  (2026-12-06). It lists only keys added to or removed from the code,
  each with its en-US text, as a `diff` code block. The whole list is
  attached as `strings.diff` when it doesn't fit.
  - No en-GB anywhere. The owner: "i dont give a shit about british
    english".
  - No changed-text category.
  - No OS or channel tags, in the message or the file.
- **Failures:** a failed run posts a red embed linking the run. The owner
  reads these, so a run that keeps failing means a reader is broken and
  needs fixing (2026-12-08).
- **Installers:** a change in the installer route's state gets its own
  embed (2026-12-06).

## Where things stand (2026-12-09)

- **Desktop:** all twelve development and canary targets are polled.
  Latest: development 2.0.101081 on Windows and macOS,
  linux-x64 20261208164519, canary 2.0.101172. The chain of `tick` runs
  keeps the 15-minute interval. A tick waits on the `poll-interval`
  environment (14-minute wait timer), and the cron restarts the chain if
  it stops.
- **Reader fixes on 2026-12-08:**
  - **Settings protobuf schema** (`57098aa`): from 2.0.101012, the code
    loads the field name's length with `push imm; pop r8` and sets
    `lea rcx` before the name loads. Map entries sit two calls below a
    field, and repeated-message decoders three. 2.0.100982 and
    2.0.100844 give identical `.proto` files. 2.0.101086 added two real
    fields, `server_widget_upsell_dismissed` and `dm_friends_only`.
  - **Linux `tokens.json`** (`8b66e88`): the token JSON follows the text
    "no `themes` array" with nothing between them, so the reader now tries
    each `{` before `"themes"`. linux-x64 had silently kept an old
    `tokens.json` since about 2026-12-06. linux-x64-canary had none
    before the refresh.
- **The installer route no longer takes `phoenix`.** Since about
  2026-12-07 18:00 UTC,
  `https://discord.com/api/downloads/distributions/phoenix/installers/latest?...`
  answers 400 with `{"name": ["Value must be one of ('app',)."]}`.
  `installers.py` treats that as "keep the entry as it was", so
  `latest/installers.json` is frozen at 2.0.100866. Each poll logs 36
  `answered 400; kept as it was` lines. Nothing fails. If Discord brings
  the route back, nothing needs doing. If the owner wants this tracked,
  record "route gone" as a state.
- **linux-arm64-canary:** its manifest has always answered 500 ("could
  not build manifest"). The poll skips it.
- **ptb and stable:** off in `targets.json`. Their manifests answer 500.
- **Android:** paused at 357206. No public source lists new alpha version
  codes without a login, so CI can't find new builds. Builds come from
  `https://versions.thororen.com/android/download/<versioncode>/<split>`,
  where the split is one of `base`, `config.arm64_v8a`,
  `config.armeabi_v7a`, `config.x86`, `config.x86_64` or
  `config.xxhdpi`. It takes no `.apk` suffix, the URL 302s to a Play
  token, and a HEAD request answers 405.

  Run `extract/extract.py` with the APKs, `--jadx <jadx-1.5.1 dir>` and
  `--out latest/android`. Commit as `android <code>`, tag
  `android-<code>`, and add a CHANGELOG entry from `extract/diff.py`.
  Check that the build has the Phoenix host first: 357202 shipped none.
  The tracker covers alpha only. Beta builds such as 356110 are older.
- **Known gaps:** listed in `ROADMAP.md` (left-out tables) and the
  README's per-target table (readers that miss entries on some targets).

## Where the tracker meets rekindle

- **check-build:** rekindle's check-build resolves rekindle's hook points
  in a build. Its resolvers are private, so it can't run in this
  repository's CI (owner, 2026-12-03: "locally whenever"). When a new
  `win-x64-*` or `win-x64-canary-*` tag appears, run it on the owner's
  machine from the rekindle-private checkout:

  ```
  cargo run --release -j 8 --manifest-path tools/phoenix-desktop/native/Cargo.toml --bin check-build -- <DiscordDevelopment.exe or DiscordCanary.exe>
  ```

  If points are missing, the fix belongs in rekindle-private, not here.
  On 2026-12-08, 2.0.101081 and 2.0.101086 resolved 44 of 45 points
  after the slider fix (rekindle `4404b84`). The server menu stays
  unresolved because Discord's server menu now builds its rows from a
  new 0x488-byte item instead of the 0x210-byte `MenuItem`. 2.0.101152
  and 2.0.101172 haven't been checked yet.
- **Exe name:** from host 2.0.2, the exe is named after the channel
  (`DiscordDevelopment.exe`, `DiscordCanary.exe`). The package's
  `discord-packaging.json` names it.
- **Older packages:** the manifest names only the latest build, but the CDN
  keeps older ones by host version:
  `https://<channel>.dl2.discordapp.net/distro/phoenix/<channel>/<platform>/<arch>/<host version>/full.distro`.
  A missing one answers 403.
- **Status page:** the owner's status page for the whole project,
  including the tracker, is a private Claude artifact:
  `https://claude.ai/artifact/CSbLVvaEqYcXjqgXCqd2d1`.
  - **When:** update it after each commit here and in the rekindle
    repositories (owner, 2026-12-05).
  - **How:** the page renders from its database, so an update is a data
    write, not a republish.
  - **What:** the tracker has its own area and items.
- **Sunbird:** `sunbird-tools/sunbird` is another Phoenix mod (EUPL-1.2).
  It is far ahead of rekindle in plugins and platforms. On 2026-12-09 the
  owner was weighing a switch to it. The tracker is useful either way.

## Writing

Everything a person reads follows the same rules as rekindle: commit
messages, the README, comments, CLI output and the webhook text.

- **Name first.** Start a sentence with the thing, then say what's true of
  it. Don't describe something and reveal its name after a colon.
- **Plain mechanism.** Say who does what, in plain standard words. Avoid
  marketing and filler words such as "robust", "seamless", "actually"
  and "the X itself".
- **Cut what teaches nothing.** Delete what follows from the sentence
  before. Don't restate the heading, preview what comes next or recap.
- **One idea per sentence.** Vary sentence length. Use mostly commas and
  periods: colons, semicolons, parentheses and em dashes are rare.
- **Be honest about rough edges.** "For now, X." No hedging and no drama.
  No vague quantities: name the number or cut the sentence.
- **No decoration.** No emoji, exclamation marks, bold sprinkled through
  prose, or question or cute headings.

The README's voice is the model. Read a section of it before writing a
new one.
