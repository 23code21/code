# UI surface contract — which backend command backs which control

Scope: `apps/desktop/ui/` (the canonical desktop surface) and the Tauri
command layer in `apps/desktop/src-tauri/src/main.rs`.

Purpose: every visible control must map to exactly one real IPC command and
one real backend state. This file is the lookup table for that mapping, so a
reviewer can check a button without reading the whole frontend. It is a
documentation-only artifact: no behaviour, no new command, no second
registry.

Truth rule used throughout: an empty result renders as empty, an unmeasured
number renders as "not measured", an unreachable daemon renders as
"unreachable". Nothing is defaulted to a healthy-looking value.

**The five files this contract reads** are `ide.html` (markup), `ide.css`,
`ide.js`, `ide-engineering.js` and `video-studio.js`. The window loads two
more module scripts besides `ide.js` — `milo-studios.js` in the markup
(`ide.html:481`–`482`) and, through `ide.js`, the imports `ide-engineering.js`
(`ide.js:5813`), `video-studio.js` (`ide.js:5821`) and
`milo-studios-launch.js` (`ide.js:5838`). Five stylesheets are linked, in
order: `ide.css`, `ide-engineering.css`, `milo-studios-rail.css`,
`milo-studios.css`, `video-studio.css` (`ide.html:10`–`30`). `index.html` is
only an entry shim that forwards to `ide.html` (`index.html:12`); `app.js` and
`style.css` are legacy and loaded by nothing (`index.html:9`–`11`).

**Status: command and stub counts checked on 23.10.2026 against
`crates/core/src/command_registry.rs` (and the surface against
`apps/desktop/ui/ide.js`).** The registry knows **41** commands: `CommandId`
(`command_registry.rs:189`–`242`), the same number in `SPECS`
(`command_registry.rs:617`–`905`) and one arm per `CommandId` in the desktop
dispatch (first arm `main.rs:5078`, last arm `main.rs:7034`). Of those, **7**
are honest stubs — `CommandStatus::Unavailable`, each with its own reason:
`/approve` (`command_registry.rs:448`), `/pause` (`:459`), `/resume` (`:470`),
`/cancel` (`:473`), `/pr` (`:489`), `/handoff` (`:492`), `/voice` (`:495`) —
and **34** are available (`status()`, `command_registry.rs:411`–`499`).
`/test` is one of the available ones: it was a stub until the desktop arm
started driving the test runner (`command_registry.rs:483`–`488`), so any
count that still says "8 stubs" is stale on this tree. `/memory` is available
(`command_registry.rs:444`, section *Inventory* at `command_registry.rs:389`).
None of these numbers exists as a constant in the frontend: `ide.js:4740`
reads `c.ok === false`, and the backend supplies the truth itself
(`command_registry::unavailable()`, `command_registry.rs:990`).

## Views (rail → panel)

| View | Panel id | Reads | Writes |
|---|---|---|---|
| Chat | `view-chat` | `select_chat`, `ide_snapshot`, `get_workspace`, `model_catalog`, `voice_status`, `list_chats`, `get_effort` | `send_message`, `ide_respond_approval`, `consent_response`, `tts_speak`, `tts_stop`, `voice_listen`, `create_chat`, `delete_chat`, `rename_chat`, `set_effort`, `read_attachment` |
| Files | `view-files` | `list_dir_tree`, `read_file_ipc`, `create_file_ipc`, `agent-event:diagnostics` | `write_file_ipc` |
| Models | `view-models` | `model_catalog`, `check_ollama` | `model_pull`, `model_pull_cancel`, `set_local_model`, `set_provider` |
| Benchmarks | `view-bench` | `bench_overview` | — (read-only by design) |
| Tools | `view-tools` | `connect_status` | `connector_add`, `connector_remove`, `mcp_reload` |
| Plugins | `view-plugins` | `plugins_status` | — (read-only by design) |
| Plan | `view-plan` | `account_status`, `billing_status` | `account_signin_url`, `account_complete_signin`, `account_signout`, `billing_checkout`, `billing_confirm` |
| Setup | `view-setup` | `workspace_rights`, `list_chats`, `workspace_clone` | `set_workspace`, `clear_workspace`, `set_mode`, `workspace_rights_set`, `logout` |

The table above is the **nine** destinations in `ide.html`. The shipped
surface has **sixteen**: `installEngineeringViews` (`ide-engineering.js`)
creates `#view-tasks`, `#view-changes`, `#view-verify`, `#view-evidence`,
`#view-security`, `#view-terminal` plus a rail tab for each, and pushes the
ids into `VIEWS`. It is optional — the call sits in a `try`/`catch` that
leaves `state.eng = null` — so "nine" is the floor, not the product.
MYLO Studios is the ninth base destination and lives in the markup.

| View | Rail label | Panel id | Reads | Writes |
|---|---|---|---|---|
| `tasks` | Tasks | `view-tasks` | `ide_snapshot`, `list_commands` | `send_message` |
| `changes` | Changes | `view-changes` | `list_commands`, inline `command-result` | `send_message` (`/diff`) |
| `verify` | Review | `view-verify` | `ide_snapshot`, `list_commands` | `send_message` |
| `evidence` | Evidence | `view-evidence` | `ide_snapshot`, `list_commands` | `send_message` |
| `security` | Security | `view-security` | `ide_snapshot`, `list_commands` | `send_message` |
| `terminal` | Terminal | `view-terminal` | — | `pty_spawn`, `pty_write`, `pty_resize`, `pty_kill` |

The Video Studio mounts the same way, as its own module
(`video-studio.js` -> `installVideoStudio`). The studio is inserted after
`#view-setup` and `#tab-setup`. Sixteen destinations ship — nine from the
markup, six from the engineering module, one from the Video Studio.

| View | Rail label | Panel id | Reads | Writes |
|---|---|---|---|---|
| `video` | Video Studio | `view-video` | `video_overview`, `video_quote`, `video_project_open`, `video_jobs`, `video_assets`, `video_asset_location`, `video_reconcile` | `video_message_post`, `video_upload`, `video_generate`, `video_cancel`, `video_project_create`, `video_project_rename`, `video_project_delete`, `video_asset_rename`, `video_asset_delete`, `video_asset_export` |

MYLO Studios is a VIEW, not a second window. It sits in the rail directly
under Chat, its panel is `#view-studios`, and the module that fills it is
`milo-studios.js` — the same module that used to own the standalone
window. The window is still there, and still reachable: it is the
FALLBACK for a panel that could not be mounted, so a broken module costs a
window rather than a dead button.

| View | Rail label | Panel id | Reads | Writes |
|---|---|---|---|---|
| `studios` | MYLO Studios | `view-studios` | `milo_studio_overview`, `milo_studio_projects_archived`, `milo_studio_project_get` | `milo_studio_project_new`, `milo_studio_plan_apply`, `milo_studio_control`, `milo_studio_shot_decide`, `milo_studio_shot_lock`, `milo_studio_shot_regenerate`, `milo_studio_export` |

Beside it, the **Director chat**: a real chat with its own row in the
session table, its own run slot, its own transcript and its own approvals.
It is not a second rendering of the workbench chat — the run events are
stamped with the chat that owns them, so two surfaces writing into one
transcript would make "who answered that?" unanswerable.

Two properties this mounting preserves, both checked by gates:

* **`VIEWS` position and rail position agree.** The studio inserts its id
  right after `setup` in `VIEWS` and its button right after `#tab-setup`.
  `viewShortcut()` derives the digit from the `VIEWS` position, so a rail
  order that disagreed with the array would produce a tooltip naming a
  chord the key handler does not implement. The bound range is nine
  (`VIEW_KEY_MAX`, `ide.js:1636`; the handler is `/^[1-9]$/` ->
  `VIEWS[n-1]`, `ide.js:5711`): the nine markup destinations carry
  `Ctrl+1` … `Ctrl+9` (`ide.html:61`–`115`), and the seven that follow in
  `VIEWS` — Video Studio, Tasks, Changes, Review, Evidence, Security,
  Terminal — carry no digit. Video Studio takes **no** digit at all: its
  tooltip asks `viewShortcut` *before* the id is spliced in
  (`video-studio.js:1577` vs. `:1588`), so it gets 0 and says nothing.
* **A failure costs one view, not the shell.** The call is in a
  `try`/`catch` that sets `state.studio = null` and notices the reason,
  the same shape `installEngineeringViews` uses. `setView` calls
  `state.studio.onView(name)` guarded, so an unmounted studio costs the
  video workspace and nothing else.

`docs/VIDEO_STUDIO.md` is the contract for the view; this table is only
the mapping.

The first table above names views by their English key (`Chat`, `Files`,
…) because those are the `VIEWS` entries `ide.js` owns. This one names them
by both, because an add-on's ids are the only place its labels appear.

Three things this table does not show, all true and all load-bearing:

* **There are no command bars.** The commands are reached from ONE place
  and two ways: the palette (`Ctrl+K`) and the slash menu (`/` in the
  composer). A strip of buttons across the top of every page was a third
  way to reach them, and the loudest one - a row of controls on a page
  that had nothing to do with them. The engineering module says so itself
  in its header (`ide-engineering.js:13`): the `.cmdbar` classes in
  `ide-engineering.css` are dead CSS, no JavaScript renders them. The
  slash menu is the better of the two, because it says what each command
  DOES: the command's own help text, under its name, as a bullet. An
  unavailable command is still listed, marked, with the backend's reason -
  hiding it would make the surface look complete when it is not.
  `test-sections.js` proves the reachability property by running the real
  code against a synthetic registry.
* **The four snapshot views share one fetch.** `refreshSnapshotViews` calls
  `ide_snapshot` once and renders tasks, verify, evidence and security from
  it. A missing snapshot — or one whose `schema` is not 1 — puts "Kein
  Laufsnapshot" in each of the four rather than an empty panel.
* **`changes` routes its own channel.** `/diff` is answered inline on
  `command-result`, and that view claims that answer for itself instead of
  letting it land in whichever transcript the user wandered into.

## The design system

The surface has **one** material and **one** accent, and a hard rule
governs both.

**The material.** Every surface that floats above the canvas — the
composer, the popovers, the sheets, the cards — is the same thing: a
translucent white fill, a hairline edge, a 1px specular highlight along
the TOP edge only, and one long soft shadow. A highlight on all four
sides reads as a button; a highlight on the top reads as a surface lit
from above. There is no second material in the app.

**The accent.** The mark's own gold (`#ECBA43`) and nothing else, used
in exactly six places: the marker that says which destination is
current, the focus ring, the credit ring, the ring that turns while a
model works, the running dot on a chat, and the "free" tag. Everywhere
else is a warm grey. That restraint is what lets a gold read as an
accent instead of as a colour.

**Three scales**, and every measurement comes from one of them:

| Scale | Steps |
|---|---|
| type | 11 · 12 · 13 · 14.5 · 16 · 19 · 24 · 30 · 42 px |
| radius | 6 · 8 · 10 · 12 · 16 · 20 · 26 px |
| elevation | three levels, and nothing between them |

A surface with two radii, three shadows and four font sizes is a surface
that looks assembled. One scale is what makes a hundred separate pieces
look like one thing.

**The three text steps.** `--fg`, `--muted` and `--dim` are three
DISTINCT steps, and every one of them clears WCAG AA 4.5:1 against every
surface it lands on — `--panel-solid` (17.4 / 6.7 / 5.4) and `--raised`
(16.1 / 6.2 / 5.0). `--dim` carries real content at 11-12 px, all far
under the 18.66 px large-text threshold, so 4.5:1 is the bar and not 3:1.
If you re-tune one tier, re-check the other two.

**One column.** The transcript, the composer, the control bar and the
history all share the same measure and the same left and right edges,
and the composer and the control bar share their insets, so the first
control sits under the plus button and the work ring sits under the send
button.

## The window MYLO draws

The window has no native frame. `tauri.conf.json` sets
`"decorations": false`, so the three small buttons in the top right ARE
the caption - and they are drawn by the surface, in the mark's gold,
because the native ones were square, Windows-blue and somebody else's.

| Control | What it does |
|---|---|
| `#win-min` | `getCurrentWindow().minimize()` |
| `#win-max` | `getCurrentWindow().toggleMaximize()` - the icon becomes a restore square and the label becomes "Restore" while the window is maximized |
| `#win-close` | `getCurrentWindow().close()` |
| `#bar-drag` | the drag handle: the empty stretch between the chat tabs and the tools. It is an element with no content rather than a rule on the whole bar, because a drag region over the tabs would move the window when a tab is clicked |
| `.rail-top` | the other drag handle: the mark and the word MYLO |

The window is **transparent** (`"transparent": true`) and the app is
inset 14px inside it, so:

* the corners are really rounded - the desktop shows through them;
* the shadow has room to exist. A shadow drawn at the very edge of the
  window is a shadow with its outer half cut off, and a cut shadow looks
  like a bug;
* nothing stands at the edge in a box. The rail's padding is 22px at
  the top, where the corner is a CURVE and the mark is the first thing
  the eye lands on.

The splash wears the same shape and the same inset, so the app does not
change size when it arrives under it.

The window starts at **1180 x 760** and can be resized from 900 x 560.

## The chat surface, 20.10.

The chat was rebuilt around four controls and one rail.

### One window, and the rail carries the history

The chat is a destination like every other one: the rail and the top bar
stay, the chat fills the space between them, and the window is ONE
window — a rail on the left, a bar on top, a conversation in the middle.

An earlier revision hid the chrome while the chat was open. That was
wrong: the rail is the map of the app and the top bar carries the open
chats, and a person works here by moving between them. The fix for "two
windows in one" was the LAYOUT — one column, one conversation, one list
of conversations in the rail — not hiding the chrome.

### The rail: destinations, projects, history

The left rail is one column, in this order:

| Block | What it is |
|---|---|
| the mark | the brand, and the word MYLO |
| **New chat** | the first thing a person does here |
| Chat, MYLO Studios | the two people-facing destinations |
| — a hairline — | |
| **Projects** (+ a plus) | a project is a NAME and a PLACE: one project holds many chats, and they all work in the same folder |
| — a hairline — | |
| Files, Models, Benchmarks, Tools, Plugins, Plan, Setup | the rest of the destinations |
| **Chats** | the history: every chat this installation knows, scrolling with the rail |
| the agent head, the theme | |

The destinations are fixed and the history takes what is left and
scrolls inside it. That is what keeps the rail a column that FITS the
window: a rail that grows past the bottom pushes the foot off the screen.

"Scrolling inside it" is a flex contract, and one half of it is easy to
get wrong. The history block needs `flex-basis: auto` and a `min-height`
that fits its HEAD. With a basis of zero the block has nothing to shrink
FROM, so a short window collapses it to nothing - and a block that is
zero tall still PAINTS its children, so the "Chats" head landed on top
of the agent button and stole its click. The destinations list above it
keeps `min-height: 0`, because that is what lets it shrink and scroll
instead of pushing the foot off the screen.

The **agent head** is still while nothing runs and scans while
something does, and it opens the list of what is working and what is
not. It is the only element in the interface that moves on its own.

### The model picker (`#model-pop`)

There is **no model strip above the conversation**. The model is chosen
from ONE place: the button under the composer (and the same button in the
top bar), which opens a popover anchored to the control that opened it.
A long list — one row per model in the registry, grouped by provider —
belongs in a panel that covers the transcript, not in a strip that pushes
the transcript up every time it opens.

Each row carries the facts that decide it: the name, the provider, the
context window, the price per Mtok, whether it is free, whether it is
installed, and the reasoning levels the model itself declares
(`model_catalog` → `reasoning_levels`, straight from the registry). A
local model that is not on the disk offers **Download**, which is
`model_pull` — never a side effect of "use this".

The picker has a **search field**, because a list with a filter is worth
more than a list without one, and the field takes the focus so the
first thing a person can do is type.

**In MYLO Studios the picker offers the STUDIO models** — the Seedance
2.5 tiers from `milo_studio_overview` → `capabilities.models` — and not
the coding catalogue, because the chat in the studios is a chat about a
film. The tier that is actually submitted is the one the process was
started with (`MILO_VIDEO_MODEL`); the picker MARKS it and says where
the other comes from rather than pretending to switch it.

### The slash menu

Typing `/` in the composer opens the command list above the composer,
where the eye already is. Every command the registry knows is a row, and
every row carries the command's name with **what it does underneath** —
the registry's own help text, so a row cannot describe a command
differently from the way the command behaves.

| ↑↓ | move |
|---|---|
| ↵ | put the command into the composer, with a space to type the rest |
| Tab | the same as ↵ |
| Esc | close the menu |

The menu is capped at 40 rows and says so in its footer when it hides
anything ("N of M commands"), the same rule every other capped list in
the surface follows. The palette (Ctrl+K) still reaches everything,
including the view switches; the slash menu is the way in FROM the
conversation.

### The working strength (`#effort-pop`)

The dial next to the model has five levels — `none`, `low`, `balanced`,
`deep`, `maximum` — named after the registry's own vocabulary. It is not
a label: `set_effort` stores it per chat, and the run path applies it to
the agent snapshot at the single choke point where the mode is applied
too.

| Level | `max_iterations` | `auto_test` | system prompt |
|---|---|---|---|
| Instant | 12 | off | — |
| Light | 24 | off | — |
| Balanced | 40 (the default) | on | — |
| Deep | 64 | on | "verify each step before you claim it" |
| Maximum | 96 | on | "verify each step, prefer the thorough path" |

`auto_test` is the agent running the project's own tests after it wrote
something, so the difference between Light and Maximum is a difference in
what the run does, not in what the button says.

### Attachments

A file the user picked or dropped becomes a chip above the composer and
travels with the message. `read_attachment` reads at most 1 MiB and
inlines at most 256 KiB of text; a file above that is shown with its real
name and size, and the message says that its content was **not** inlined.
Nothing is copied into the workspace and nothing is truncated silently.

Dropping works anywhere over the window: the composer lights up before
the drop, and the files land in the strip. The window's
`dragDropEnabled` is `false`, because the OS-level handler would swallow
the drop before the page ever sees it.

### No login

`vault_open_local` opens the vault with a 32-byte device key held in
`<data_dir>/device.key`, so the app opens and works. The vault itself is
unchanged: it is still encrypted, still sealed, still hash-chained. What
changed is where the key comes from — a file next to the data, on this
machine, instead of a human memory. A vault that was created with a real
master password keeps requiring it, and the command refuses rather than
taking it over; the password dialog is the fallback for that case, not
the way in.

### The entrance

The window opens on the mark, alone. The surface is not painted until the
app has booted, and then it ARRIVES — the rail from the left, the top bar
from above, the conversation from below, staggered by 45 ms. Only
`transform` and `opacity` are animated, because the one moment that must
not stutter is the one that opens the app. The reveal runs on a timer and
not on a frame callback: a hidden window has no frames, and a splash that
waits for one never goes away.

### MYLO Studios, in the surface

The studios are a VIEW, not a second window: the panel is `#view-studios`,
directly under Chat in the rail, and the module that fills it is
`milo-studios.js` — the same module that used to own the standalone
window. The window is still there, and still reachable: it is the
FALLBACK for a panel that could not be mounted, so a broken module costs
a window rather than a dead button.

There is **ONE chat**. The workbench chat is MOVED into the studios
panel while that view is open — moved, not copied, because two copies of
one conversation would be two transcripts and "who answered that?" would
have two answers.

## Feature → backend truth

**Voice (in/out).** `voice_status` reports capability presence only
(`output`, `input`, `input_note`); the mic control is disabled when input is
absent and says why in its tooltip. Dictation is one `voice_listen` call per
press. Read-aloud is `tts_speak` for one utterance; muting calls `tts_stop`,
which aborts the task so the child process is reaped — it is not a silent
flag. Mute state persists in `localStorage`, not in the backend.

**Multiple projects in parallel.** The backend keeps a run slot **per
chat** (`running: HashSet<ChatId>`, one `Agent::snapshot_for_run()` per run),
so two projects can run at the same time and the surface treats that as the
normal case, not an exception:

- Switching tabs is a view change and is allowed while a run is in flight.
  The transcript of a background tab keeps receiving its own events because
  every `agent-event` is stamped with the owning chat; the tab is marked
  instead of the focused transcript being polluted.
- The run indicator follows the focused tab (`chat_running`), never the
  process — `is_running()` (any chat busy) is not used by the surface at all.
- The composer reflects the focused tab only: while *this* tab runs, send is
  disabled; while another tab runs, sending here stays possible.
- Approvals, consent and the file view are all keyed to the focused chat, so
  a gate opened in tab A cannot be answered from tab B.
- The 5 s safety net re-reads `chat_running` for the focused chat, so a
  lost completion event cannot leave a tab stuck — and cannot be masked by
  a different tab still running.

**Model bar with one-click downloads.** `model_catalog` is generated from
the canonical `model_fabric::ModelRegistry::builtin()` — it is not a second,
hand-kept catalog. Two flags are computed once, in the command:

- `free` — the descriptor's cost profile is zero on both sides.
- `local` — the descriptor's provider is `ollama`, i.e. the tag can be
  fetched with one click.

`installed` comes from the live Ollama daemon (`/api/tags`). An unreachable
daemon returns `daemon: false` with an empty list; it never fabricates an
installed set, and the Models view then names the endpoint that was tried
(`check_ollama`) — a failed local download is nearly always that address
being wrong. `model_pull` refuses any tag that is not a registry-backed
`ollama` descriptor, refuses duplicates, and refuses when the daemon is down;
the tag is passed to `ollama pull` as one argv element, never as shell text.
`model_pull_cancel` aborts the tracked task so the child dies with it.

Local models are free by construction (`cost_in == cost_out == 0`), so the
"free" marker and the download button always describe the same rows.

**Benchmarks.** `bench_overview` returns three distinct things and never
conflates them: `suite` (the versioned task set), `priors` (registry
descriptors, labelled as priors, not measurements) and `records` (reports
actually present under `.milo/bench`, loaded through `BenchReport::load`).
A model without a record renders as "nicht gemessen" — never as zero. The
competitor columns (`cursor`, `claude`, `chatgpt`, `grok`) ship with no
measurement at all and say so; the payload carries
`competitors_measured: false`.

One case needed care: a report written for a model id that is *not* a
registry id (an overridden `MILO_DEEPSEEK_MODEL`, for example) cannot be
attached to any model row. Dropping it would hide a measurement that really
happened, so those records get their own "Nicht im Register" list, shown
under the label they were recorded with.

**Credits and subscription.** `billing_status` returns packs whose
`base_label`, `fee_label` and `total_label` are computed from the same
`CreditPack` constant (`CREDIT_FEE_BPS = 500`, i.e. 5.00%, integer-cent
ceil-div), so the three numbers cannot disagree on screen. Checkout is a
two-step loop: `billing_checkout` opens a Stripe session, and credits are
only granted by `billing_confirm` after a live session check. The confirm
control replaces the buy control rather than re-labelling it, so one click
can never open a second checkout. Without `MILO_STRIPE_SECRET_KEY` every
buy control is disabled and labelled, not hidden.

**Workspace and rights.** `set_workspace` binds a directory (native folder
picker) or `workspace_clone` clones an allowlisted GitHub URL. Fine-grained
rights are the one `team_policy::PolicyStore` scoped to the workspace
directory name; `workspace_rights` reads it (or reports "not configured"
with the defaults that would apply) and `workspace_rights_set` publishes a
new version, so every change is attributable. Kinds are exactly
`RuleKind::all()` — network, filesystem, secrets, commands, models, mcp,
git, approval. A kind the user has not set is shown as "Standard", never as
a decision.

Two details that decide whether a toggle does anything at all:

- The catch-all pattern is `**`, not `*`. `glob_match` stops a single star
  at `/`, so a `*` rule would never match a path like `src/main.rs` — a
  rights toggle that looks saved and grants nothing.
- Saving rewrites **only the kinds the user toggled**. A kind that already
  had an operator's finer pattern keeps that pattern; a new kind gets the
  catch-all. The effective pattern is shown next to the switch, so what the
  policy actually matches is visible before and after saving.

**Tools, apps and plugins.** `connect_status` reads the bound workspace's
MCP configuration through the canonical loader (`.milo/mcp.json`, else
`.mcp.json`) and reports the live tool list from the running manager.
`connector_add` / `connector_remove` are its only writers: they validate
every field against the loader's own caps, write atomically, re-parse the
file with the canonical loader, and restore the previous bytes if the result
does not load back. Nothing is started from the UI; the caller runs
`mcp_reload`. `plugins_status` reports what exists on disk under
`.milo/skills` and `.milo/extensions`, and reports a missing directory as
absent rather than as an empty working set.

There is deliberately **no install button**. The backend has no plugin
installer, so the Plugins and Tools views offer the one thing that is real:
a jump into the folder the loader actually reads (`list_dir_tree` with
`subpath`), with a "Wurzel" button back. `safe_join` accepts `.milo/...`
(dot-only components other than `.` and `..` are legal), and the paths in
that folder can be opened and edited like any other workspace file.

**Events the surface renders.** `AgentEvent` carries 43 variants; the
surface prints the ones that are facts about the work and drops the rest
(cache statistics, index rebuilds, prefetches) rather than filling the
transcript with telemetry:

| Event | Rendered as |
|---|---|
| `message`, `thinking` | streamed text / collapsible "Denkprozess" |
| `action`, `result`, `test_run`, `diff` | one compact system line each |
| `capability_denied` | "gesperrt - <tool>: <requirement> <reason>" |
| `scope_blocked` | "blockiert - <tool>: <reason>" |
| `critic_blocked` | "Kritik blockiert - <summary> (N Befund(e))" |
| `consent_required`, `plan_proposed` | modal, fail-closed on Escape |

The three `*_blocked` cases were the important addition: a refused
capability or a policy block is a security fact about the run, and a
surface that swallows it makes the gate invisible.

## Copy contract: say what the backend does

Every sentence on screen has to survive the question "is that true today?".
Three claims were corrected after reading the implementation:

| Was stand | War falsch | Was jetzt steht |
|---|---|---|
| „Jeder Werkzeugaufruf wird bestätigt" (Modus *Paar*) | `apply_mode_to_agent` setzt genau ein Flag (`ghost_mode`). Modi gate **nie** Mutationen — das tut Consent/Policy. | „Derzeit ohne Wirkung – Freigaben laufen über Consent und Rechte" |
| „Milo fragt vor jeder Änderung an deinen Dateien nach" | Gates hängen an der Aktion, nicht an der Datei; ein Schreibvorgang ist nicht pauschal bestätigungspflichtig. | „Freigaben entscheidest du im Chat. Was ein Gate blockiert, steht dort als gesperrt oder blockiert" |
| „Gestartet wird ein Server erst nach deiner Freigabe" (Tools) | `mcp_reload` startet die in `.milo/mcp.json` gelisteten Prozesse; die Freigabe ist das Vertrauen in die Datei, nicht ein Gate. | „Ein Neu laden startet genau die dort gelisteten Prozesse – die Datei im Arbeitsbereich ist die Vertrauensentscheidung" |

The same rule applies to numbers: a benchmark without a report says
"nicht gemessen", an unconfigured key disables the button *and names the
variable*, a truncated file says it is a snippet, and a capped list says how
many of how many.

## Argument casing: two different rules

Tauri v2 converts **command parameters** from camelCase on the JS side, but a
command that takes a **struct** deserialises that struct with the serde
attributes the struct declares. Both spellings appear in this surface, and
mixing them up fails silently rather than loudly:

| Call | Key used | Why |
|---|---|---|
| `bench_overview`, `select_chat`, `set_workspace`, `workspace_rights`, … | `chatId` | plain command parameter — Tauri camelCases it |
| `send_message`, `confirm_review_exec`, `consent_response`, `ide_respond_approval`, `connector_add/remove`, `workspace_rights_set`, `list_dir_tree`, `read/write_file_ipc` | `chatId`, `reviewId`, `requestId`, `ticketId`, `maxDepth`, `expectedMtime` | struct has `#[serde(rename_all = "camelCase")]` |
| `workspace_rights_set` → `resources` | `max_tokens_per_run`, `max_cost_micros_per_run`, `max_wall_secs_per_run`, `max_tool_calls_per_run` | `RightsLimitsIn` has **no** `rename_all` — nested struct keeps snake_case |

A wrong key here is not an exception: the field simply falls back to its
default (`chat_id: Option<ChatId> = None` → the run binds to the focused
chat; `review_id: String = ""` → the approval fails closed). Both are safe
by design and silent by design, which is exactly why the casing was
verified field-by-field against the current `serde` attributes rather than
from memory.

## Accessibility

- Dialogs (consent, vault, clone, connector, palette) are `role="dialog"`
  or `alertdialog` with `aria-modal`, a label, and a Tab focus trap.
- Each dialog remembers the element that opened it and returns focus there
  on close, so closing a dialog never drops the user at the top of the
  document.
- Escape is fail-closed: a consent dialog answers "deny", others just close.
- Active state is never colour-only: navigation uses weight plus a marker
  rail, pressed chips invert, and a measured benchmark uses a filled tag.
  Below 900 px the rail labels are hidden, so the marker moves to the
  bottom edge of the button rather than disappearing — otherwise the
  current destination would be signalled by weight and a surface tint
  alone, and under `forced-colors` a surface tint is nothing at all.
- `prefers-reduced-motion` disables transitions and the download animation;
  `forced-colors` keeps focus rings and the run indicator visible.
- Model chips carry provider, context window and "kostenlos" in their
  `aria-label`, not only in a tooltip. A tooltip is not reliably announced,
  and the visible chip shows just the name and the `free` tag, so without
  the `aria-label` a screen-reader user would get strictly less than a
  sighted one.
- The Tab trap runs in the capture phase against the topmost open dialog,
  and focus returns to the element that opened it. Dialogs opened from an
  event rather than a click (the consent card) capture their origin only
  once: a second `consent_required` while the card is open would otherwise
  record a node inside the dialog, and the restore would try to focus a
  control in a hidden subtree — which browsers refuse silently, dropping
  the user at the top of the document.

**Approvals and consent.** `ide_snapshot` supplies open tickets for the
active chat only; the poll runs while a run is active and stops otherwise.
The payload is versioned (`IdeSnapshot.schema`, `SNAPSHOT_SCHEMA = 1`), so a
surface that meets an unknown schema stops *interpreting* approvals and says
so once, instead of reading fields it no longer understands. The
run-release check deliberately keeps running in that case — losing a
`completed` signal would strand the tab on "working".
Terminal states are matched against the backend's own terminal set
(`TaskState::is_terminal` → `completed`, `failed`, `rolled_back`), nothing
looser.

`consent_required` and `plan_proposed` open the consent dialog, which fails
closed on Escape. A ticket for a background tab is never answerable from the
focused tab — but it is not lost either: the request is parked on the tab
that raised it and the card re-opens there when the user switches back.

**Rendering cost (why the surface stays responsive).** Two rules, both
observable in the code:

- Streamed deltas append to one text node and never rebuild the transcript.
  The follow-the-bottom distance is measured on *user scroll*, not on every
  token, so a fast stream does not force a layout read per delta.
- `model-pull-progress` fires per output line. The model strip repaints once
  per animation frame (`scheduleModelBar`), not once per line; the visible
  state is the real line text, not a synthetic percentage.

Long lists are bounded at the source, not by hiding rows: the tree caps at
600 entries and says so, the tool list at 60, the session list at 60, the
palette at 60, the plugin warnings at 10 and the benchmark orphans at 10,
the transcript at 400 nodes with pending approval cards never trimmed.

The palette was the one that did not, and it is listed here as the fifth
because the rule now has six instances rather than five. `out.slice(0, 60)`
hid the tail with no message, while the other five all report what they
dropped. It was latent, not active: 16 views + 9 actions + 33 live registry
entries is 58 of 60, so two to spare — which is precisely why it deserved
fixing rather than a note, because a cap that starts lying once three
commands are added is a cap that ships. (The 16 palette views are the eight
of `viewItems()` (`ide.js:4676`) plus the studios launcher, the six
engineering `EXTRA_VIEWS` (`ide-engineering.js:52`) and the Video Studio;
the 33 live registry entries are the 41 commands minus the 8 stubs, see the
Stand note at the top.) It now carries `paletteCap` as the one number
to change and `paletteTotal` as the uncapped count, and says
`… 60 von 74 Treffern. Weiter eintippen.`

`check-silent-truncation.js` pins the rule and not the site: a new capped
list that fails to disclose turns it red, and so does a disclosure being
removed from one of the six. Twelve of its twelve planted defects are
proven to do that (`prove-silent-truncation.js`), which matters because two
of its six markers were initially one word wide — `/Sitzungen\.'/` also
matches the *empty state* "Noch keine Sitzungen.", so deleting the real
disclosure left the check green. Markers are now the `N von M` shape, because
an empty list has no N.

**Timer inventory** (every timer in the surface, and why it exists):

| Timer | Purpose | Faked progress? |
|---|---|---|
| `notice` auto-hide (one per notice) | dismiss a toast | no |
| `setTimeout(pollApprovals, 700)` | first approval poll after a run starts | no — it reads `ide_snapshot` |
| `setInterval(pollApprovals, 2500)` | approval/machine poll while a run is active | no |
| `setInterval(run net, 5000)` | releases the run state if a completion event is lost | no |

There is no sleep, no staged progress and no artificial delay anywhere: the
splash is dismissed on boot completion, progress is whatever the backend
emitted, and every poll is gated on a real run being active.

**Injection surface:** the surface contains no `innerHTML`, no `eval`, no
`new Function`, no `console.*`, no inline handler and no external resource.
Every value reaches the DOM through `textContent` or an attribute, which is
why an untrusted model reply, a repo file name or a connector summary
cannot become markup.

## Security boundaries that the UI must not soften

- CSP in `tauri.conf.json` stays `script-src 'self'` with no `unsafe-eval`,
  no remote origins, `object-src 'none'`. No inline event handlers and no
  inline `style=` attributes anywhere in the surface — visual state is
  applied through classes so a CSP violation cannot be "fixed" by weakening
  the policy.
- The updater stays fail-closed (`createUpdaterArtifacts: false`) and is not
  offered as an action anywhere in the surface.
- Secret values are never rendered. Env key *names* of a connector are shown
  as a count; `connector_add` writes values it never echoes back.
- Any feature without a real handler is shown disabled with a reason, or
  not shown at all. There are no placebo buttons.

### Project binding: a tab names its project, it does not ask which one is in front

Every path that reads or mutates a workspace is bound to a **named** chat.
The rule is uniform and it is enforced at the IPC boundary, not by
convention:

| Layer | Rule |
|---|---|
| Mutating payloads | `chat_id: ChatId`, **required**. `send_message`, `consent_response`, `ide_respond_approval`, `confirm_review_exec`. A payload without `chatId` does not deserialize — serde refuses it, so the mistake is an error the caller sees. |
| Terminal | `PtySpawnArgs`, `PtyWriteArgs`, `PtyResizeArgs`, `PtyIdArgs` all carry `chat_id`, and `PtyManager::get_owned` / `remove` refuse an id owned by another chat. The terminal events carry `chatId` too, so output routes to the pane that opened it. |
| Slash commands | Each workspace-bound arm binds `Some(args.chat_id)`. Sixteen arms used to derive the chat from `current_chat_id`, i.e. *whichever tab was in front* — `/diff` typed in tab A returned **tab B's** working tree, file list and changed paths, formatted exactly like a correct answer. |
| Read-only exception | `ide_snapshot` keeps `Option<ChatId>`: with no chat it describes the **session**, which is a true answer rather than a dangerous guess. Pinned by a test so the tightening cannot be applied uniformly. |

Why the read-only exception is stated rather than quietly allowed: a
fallback is only safe when the fallback value is *true for the request*.
"Session-wide" is; "the other project" is not.

`current_chat_id` now survives in exactly two places — the `DesktopSession`
field itself, and `ide_snapshot`. `main.rs` pins that with a count, so a
second reader anywhere in the file fails the build.
`docs/verification/command-registry-check.js` re-checks all of it without a
compiler, so a regression is visible in seconds rather than after a build.

### Write gate: all five mutating file IPCs are equal

`guard_workspace_write` is the single gate that refuses a file mutation
while the agent is running in that chat or while the chat is sealed. It
must be present in **every** mutating file IPC, or the UI's rights story
is only true for the paths someone remembered:

| Command | Gate | Boundary |
|---|---|---|
| `write_file_ipc` | yes | `safe_join` + `ensure_no_symlink_ancestor` |
| `create_file_ipc` | yes *(added this pass)* | `safe_join` + `ensure_no_symlink_ancestor` |
| `create_dir_ipc` | yes | `safe_join` + `ensure_no_symlink_ancestor` |
| `delete_path_ipc` | yes | `safe_join` + `ensure_no_symlink_ancestor` |
| `rename_path_ipc` | yes | `safe_join` + `ensure_no_symlink_ancestor`, **both** ends |

`create_file_ipc` was the one exception: it resolved the workspace and
joined the path safely, but never asked the gate, so a file could be
created during a live run and into a sealed chat. The surface could not
observe the difference — it never called the command — which is exactly
why it survived. The fix is one line matching its four siblings; the
boundary note in `workspace_for` now lists it too, so the enumeration
cannot drift again.

Two commands that *look* like exceptions and are not: `set_workspace`
performs the same running check inline, inside the session lock, so it is
atomic with the mutation it guards; `pty_write` is addressed by an opaque
session handle rather than a chat and is held behind that handle, so the
chat-scoped gate does not apply to it.

## Deliberately not in the surface

The rail has **sixteen** destinations — and seven of them arrived later,
from the two add-ons (six engineering views plus the Video Studio; see
*Resolved: the engineering views are mounted*, below). The capabilities
below have **no view of their own**, because a view implies a first-class
workflow and the existing surface already carries it. Three rows are marked
**[now has a view]**: they did not when this list was written, and the
add-on gave them one.

| Capability | Where it is reachable today |
|---|---|
| Run/ticket state | the chat transcript (`action`, `result`, `test_run`, `diff` events) and the approval cards from `ide_snapshot` |
| Verification records | **[now has a view]** `verify` ("Prüfung"), reading `ide_snapshot`; `/verify` through the palette still calls the real `Phase1Proof` path |
| Evidence / review queue | **[now has a view]** `evidence` ("Nachweise"), reading `ide_snapshot`; `/evidence` and `/reviews` remain reachable through the palette. `/export` writes that persisted provenance (the review queue with its evidence refs) as a JSON bundle into Milo's own data directory — never into the user's repository, never sent anywhere — and the chat gets the exact path and size it wrote. |
| Terminal / PTY | **[now has a view]** `terminal`, calling `pty_spawn` / `pty_write` / `pty_resize` / `pty_kill`. They stay behind the execution gate and are **chat-scoped**: every one of them carries `chatId`, and the backend refuses an id owned by another chat. The terminal resizes with its pane, so the shell's idea of the window matches what is on screen. |
| Filesystem mutations | the file view edits and saves (`write_file_ipc`), creates files and folders (`create_file_ipc`, `create_dir_ipc`), renames (`rename_path_ipc`) and deletes (`delete_path_ipc`). All four go through the same backend gate — they refuse while the agent runs in this chat or while the chat is sealed — so the operations cannot disagree about when the workspace is writable. Delete replaces its row with an explicit confirmation naming the exact path; a one-shot destructive verb gets two clicks, not a modal the rest of the surface has no budget for. These three IPCs were implemented, gated and registered with **no caller at all**; an unreachable backend capability is not a feature, it is an overcount. |
| Run abbrechen | `/cancel` is an honest stub in `milo_core::command_registry` (`CommandStatus::Unavailable` with a reason naming the missing cancel channel), so there is no run-cancellation path in this build. The surface therefore shows no Stop button at all, and the palette omits the command while `/help` lists it with its reason. A stop control that only *looked* like one would be worse than its absence. |
| Verlauf eines Laufs | `/replay` reads the trajectory store the desktop writes every run into: the newest runs, or one run's recorded events. It replays recorded bytes, never re-executes the run, and the report says so. The store is written by the run path itself, so the history exists without a second subsystem. |
| Agent-Arbeit rueckgaengig machen | `/rollback` restores the previous content of the files the agent changed, from the agent's own undo stack. It is the only mechanism allowed to write those files, and because it writes into the workspace it goes through the same workspace-write gate as the file view. |
| Zwei Dateien vergleichen | `/compare` reads two workspace files with core's semantic-diff engine (declaration level: added, removed, changed, with the impact of each change). The engine was a staged module behind a Cargo feature no surface enabled; wiring it dropped its ledger row and its gate, so it is now part of the default build. |
| Agent-Arbeit committen | `/commit` stages exactly the files the agent changed — its undo stack knows them, so it is not a `git add -A` — and commits them with the user's message. It refuses without an author identity: a commit authored by the tool is a false record of who made the change. |
| Deployment, updater | not offered at all — `createUpdaterArtifacts` is `false` and no signed path exists |

The rule that produced this list: **a view is added when a control needs a
home, not because a module exists.** A second, parallel set of panels for
the same commands (per-view command bars, duplicate run views, a second
palette path) is a shadow architecture and is removed rather than kept —
one canonical renderer per concern.

### Resolved 18.10.: the engineering views are mounted

**Superseded. This subsection described a state that no longer exists.** It is
kept because the reasoning below is what made mounting the right call, and
because "the contract says it is off" is exactly the kind of sentence that
would otherwise be believed.

`apps/desktop/ui/ide-engineering.js` used to be **imported but not
mounted**: the call site was guarded by
`const MOUNT_ENGINEERING_VIEWS = false;` in `ide.js`. That is no longer the
case. Verified against the source (18.10.):

| claim here | source today |
|---|---|
| `MOUNT_ENGINEERING_VIEWS = false` | `MOUNT_ENGINEERING_VIEWS = true;` (`ide.js` L5866), the call is guarded at L6031–L6048, `install()` called at L6044 |
| "imported but not mounted" | mounted; `install()` creates `#view-tasks`, `#view-changes`, `#view-verify`, `#view-evidence`, `#view-security`, `#view-terminal` and one rail tab each |
| "its stylesheet block was removed … 21 class names the stylesheet no longer defines" | `apps/desktop/ui/ide-engineering.css` exists (8,114 bytes), is the **second** `<link>` in `ide.html`, and defines **12 of 12** of the names listed here (`cmdbar`, `cmdbar-row`, `cmdbar-title`, `cmdbar-group`, `diff-head`, `term-in`, `term-out`, `ev-row`, `task`, `kv`, `rows`, `note`) |
| "the cascade reason below: it redefined `.row-item` … double borders" | `ide-engineering.css` does **not** define `.row-item`. The names it does share with the host (`.note`, `.kv`, `.rows`, `.task`) are its own, and it is linked after `ide.css`, so nothing in the host surface is overridden |
| "Turning it on requires the module to bring its own styles back first" | done — that is what `ide-engineering.css` is |

So the precondition written here was met, and the mount is legitimate. The
`ide.css` comment above `.rail-nav` (L355) describes the mounted product
and the rule that goes with it ("The destinations are FIXED. They never
scroll away, because they are the map of the app, not a list."), and
`.rail-nav` carries `min-height: 0; overflow-y: auto` (L368–`369`),
because a sixteen-button rail that cannot scroll clips its own footer off
the bottom.

One guard that changed meaning: `fix-integrity-check.js` used to assert
`engineering mount still off` and caught the flag being flipped. It now
asserts `const MOUNT_ENGINEERING_VIEWS = true;` (`fix-integrity-check.js`
L321). That is the right direction for a flag this deliberate, but it means
nothing in the tooling would object if the mount came back without the
stylesheet. If the stylesheet is ever removed again, that check needs to
look at `ide-engineering.css`, not at the flag.

**The import is a hard dependency, not a soft one.** `import` is resolved
before any code in the module runs, so deleting or renaming
`ide-engineering.js` breaks the entire surface, not just these views. The
flag decides whether the module is *mounted*; it has nothing to say about
whether the file must *exist*. An earlier version of this document and the
comment above the import both claimed the opposite ("keeping the import
alive means a surface that does mount it never breaks on a missing file"),
which is exactly inverted and would have led someone to delete the file.
Flipping the one flag mounts it deliberately, and only deliberately.

**It is wired but not styled, and that is why it is still off.** The
concurrent process set the flag to `true` with the comment that the extra
views "are wired, guarded and checked". The first two halves are true
and the third is not. The module builds its own `role="tabpanel"`
sections and pushes into `VIEWS`, so the DOM would be valid — but its
stylesheet block was removed from `ide.css` and never restored, for the
cascade reason below. Mounting it now renders views and command bars out
of **21 class names the stylesheet no longer defines**: `cmdbar`,
`cmdbar-row`, `cmdbar-title`, `cmdbar-group`, `diff-head`, `term-in`,
`term-out`, `ev-row`, `task`, `kv`, `rows`, `note`, and others.

Structurally valid, visually broken. The flag is back to `false` and the
comment above it now names styling rather than wiring as the reason, so
the next reader does not have to rediscover it. The static checker's
`engineering mount still off` assertion caught the flip — the second
time it has caught a concurrent overwrite. Turning it on requires the
module to bring its own styles back first.

**Both of those reasons are now history** (see the table at the top of this
subsection): the flag is `true`, and `ide-engineering.css` is linked and
defines all twelve names. The two paragraphs below explain why the mount was
wrong then, and both hazards are still worth not reintroducing.

Its stylesheet block was **removed**, not merely left unused: it redefined
`.row-item` (different padding, gap, font size and `border-bottom` instead
of `border-top`). Sitting later in the file it silently won the cascade and
put double borders into every row of this surface. Dead CSS is not neutral —
it is a live stylesheet with no owner. The current `ide-engineering.css`
does not define `.row-item`; that is the part that has to stay true.

### Defects found and fixed while auditing the surface

Each of these was found by reading, not by running; none has been executed.

- **`isStubCommand` was called once and defined nowhere.** The command
  palette filtered stub commands through a function that does not exist,
  so `buildPalette()` threw a `ReferenceError` on every open - and
  `state.commands` is populated at boot with about fifty entries, so the
  path was unconditional. `Strg+K` was simply broken. This is the third
  instance of exactly this failure mode here (`pane-tree`, `tree-path`,
  `isStubCommand`): an identifier used but never defined. `node --check`
  cannot see it, because `foo(x)` parses perfectly well.
- **Both stub checks now read the structured field.** Availability is a
  field on the wire, not a section name and not a sentence.
  `milo_core::command_registry` is the single table; `list_commands`
  returns its rows verbatim, so a command carries its real `section`
  always, plus `ok` and — when `ok` is false — a `reason`. Both
  `isStubCommand` in `ide.js` and `isStub` in the engineering module read
  `c.ok === false` and show `c.reason`.
  Three wrong ways to decide this shipped in sequence, and each one failed
  silently: reading `c.group` (a UI grouping label that stopped being a
  field in the rename to `section`, so the read returned `undefined` and
  every stub rendered as a live button); matching the
  `(unavailable in this build)` suffix inside the help *string*, which
  parses English prose to decide whether a button is `disabled` — reword
  that sentence and sixteen controls light up; and a hardcoded list of the
  sixteen names, which is a fourth copy of a fact that already had three.
  `docs/verification/command-registry-check.js` now fails the build if any
  surface goes back to reading `c.group` or to matching the help text, and
  its `--self-test` proves the check bites.
- **Six mounted tabs promised shortcuts that were never bound.** The
  module titled its tabs `Strg+9` ... `Strg+14` by counting `VIEWS`,
  while the key handler bound `/^[1-8]$/`. Six tooltips, six dead
  chords. The count now lives in one place - `viewShortcut(id)` in
  `ide.js`, which the module asks - so a tooltip and the handler cannot
  disagree. Nine of sixteen views have a digit; the other seven say
  nothing rather than lie. `test-shortcuts.js` executes both sides.
- **Mounted tabs were missing the ARIA the eight static ones carry.** No
  `aria-controls` on the tab, no `aria-labelledby` on the panel, so the
  tab and panel had no declared relationship and the panel had no
  accessible name. Added in `install()`.
- **`send()` refused `/`-commands during a run, and the backend had
  already promised the opposite.** `send_message` documents the contract
  it implements: *"Slash arms never touch the run guard
  (`try_start_run` / `end_run`): they answer inline without claiming the
  mission run slot, which is what lets `/status` and `/diff` work while a
  run"*. The composer blocked everything while running, so exactly those
  two commands were refused for a reason the backend does not share - and
  the refusal read as *"everything is busy"*, which is not what was true.
  The guard is now `isRunning && !isCmd`, and the run placeholder says
  so (`Milo arbeitet … / geht weiter`); a capability nobody can discover
  is indistinguishable from one that does not exist. The four workspace
  and vault **mutations** that block during a run - `pickFolder`,
  `unbindWorkspace`, both `Sperren` entries - keep blocking, and
  `test-run-command-gate.js` pins both halves. This was triaged on 15.10.
  as a product question (MIN-48) and left open; it had an answer sitting
  in the backend the whole time.
- **`#brand-logo` was unreachable markup.** An `id` promises a hook.
  Nothing in the JavaScript, the stylesheet or the markup referenced it;
  `.mark` does the styling. It survived from the legacy rail shell. A
  dead id is the same claim as dead CSS - that something addresses this
  element - and there was nothing behind it. (Restored after an edit of
  mine replaced this bullet instead of adding next to it: the `oldString`
  of the edit *was* this entry, so inserting one silently removed the
  other. Worth remembering that "anchor on a unique paragraph" is only
  safe when you do not intend to consume it.)
- **`SECTION_ORDER` existed twice, and the copy decided membership.**
  `main.rs` owns an eight-entry section order with a release-gate test
  holding it to `COMMAND_SECTIONS`. `ide-engineering.js` carried a second
  copy, in the same order, with nothing joining them - and it *filtered*
  by it. A section added on the Rust side, which its own test permits, put
  every command in it beyond the reach of any bar, any palette entry and
  any error. The list is now an ordering hint: a group the registry has
  and the hint does not is appended rather than dropped, and a section
  with no view to live on is named once, out loud, instead of vanishing.
- **The Tools view counted what arrived and called it the total.**
  `connect_status` truncates to `MAX_CONNECT_TOOLS` (200) and reported
  neither the pre-cap count nor that the cap had bitten, so the surface's
  "60 von 200 Werkzeugen" asserted a total the backend had never claimed.
  The tree (`tree.truncated`) and the benchmark reports carry the same
  information for the same reason; this view had neither and so had to
  either lie quietly or say nothing. `connect_status` now reports
  `tools_total` and `tools_truncated`, and the view says plainly when
  what is on screen is what the backend chose to send.

- **`create_file_ipc` bypassed the write gate.** It was the only mutating
  file IPC that resolved the workspace and joined the path safely but
  never called `guard_workspace_write`, so a file could be created while
  the agent was running in that chat, and into a sealed chat. Fixed with
  the same one-line gate its four siblings use.
- **`drawTreePath` had two destroyed accessors.** `const pane = pane-tree;`
  and `const existing = tree-path;` — a lost `$('…')` from a shell-quoting
  accident. `node --check` passes on both, because `pane-tree` parses as a
  subtraction; they only fail at runtime, and only when a `.milo` subfolder
  is open. Restored.
- **Late LSP answers destroyed in-progress edits.** The first version of
  the diagnostics block called `drawFile()`, which rebuilds the textarea —
  so a diagnostic arriving a second after opening a file would discard what
  was being typed into it. Diagnostics now own a `#file-diag` container and
  paint only that.
- **The palette advertised 16 commands that cannot work.** They are honest
  stubs in the backend (the literal `STUB_COMMANDS` is gone; the backend
  answers `ok = false` with a `reason` from
  `milo_core::command_registry` today). Sixteen disabled rows are noise in
  a surface that is supposed to
  be empty; `/help` prints the same list under "Unavailable in this build".
- **`get_provider` / `set_provider` reported `local_available: true` as a
  constant.** Three of the five availability flags in `ProviderInfo` are
  real probes (`env_key_present` for turbo/moonshot/spark); the two local
  ones were literals, so the API claimed a reachable local endpoint on
  every machine. Both now call the existing `ollama_installed_models()`
  probe, which fails when the daemon is down. Cost: that probe has a 2 s
  client timeout, so `get_provider` can take up to 2 s on a host with no
  daemon. The surface does not call it today — `model_catalog` carries the
  same truth — so the latency is not currently paid anywhere.
- **The benchmark detail line mislabelled a counter.** `timed_out` was
  rendered as "abgebrochen" while the actual `aborted` counter was never
  shown, so a timed-out task and a cancelled task were reported as the
  same thing. Both are now named correctly, and each only appears when it
  is non-zero.
- **The competitor comparison was hardcoded in the view.** It said
  "nicht gemessen" from the frontend while the backend already ships
  `competitors_measured`. The view now reads the flag, so whoever can
  actually produce the evidence owns the claim.
- **Five agent events were silently dropped, and three of them were
  refusals.** `AgentEvent` has 43 variants; the transcript handled 16.
  `capability_denied`, `scope_blocked` and `critic_blocked` were
  rendered as security facts, while `authorization_refused` and
  `role_rejected` — the same kind of event — vanished. `invariants_violated`
  (which reports a rollback) and `context_compacted` (which changes what
  the model can still see) were dropped too. All five now render. The
  remaining unhandled variants are telemetry (`cache_stats`, `prefetch`,
  `usage`, `symbol_graph_rebuilt`, …) and stay silent on purpose.
- **Diagnostics were probed on file open, against an explicit decision
  not to.** The first version of the language-server panel called
  `lsp_diagnostics` every time a file was opened. The command works, but
  it puts a real round trip (up to 1.5 s, waited for in the backend, not
  simulated) into the path of every file click, and the backend had
  already ruled that out: "`lsp_diagnostics` stays backend-only by
  decision (Block SQ: no per-open/per-save probing; the status slot is
  fed by backend `diagnostics` events instead)". The panel now consumes
  the pushed `AgentEvent::Diagnostics` instead — same server, same text,
  zero latency, and it covers the files the agent actually worked on
  rather than whichever one happens to be on screen. Findings live on the
  tab, not in global state: two projects can contain the same relative
  path, and one workspace's findings must never be shown against another
  workspace's file.
- **The Plugins tab advertised a capability that cannot fire.** It
  rendered `N Regeln` beside `hooks`, presenting both as active. Neither
  is. The backend had already disclaimed hooks — `hooks_enforced:
  false`, with a comment explaining that the only bridge from a manifest
  to a runnable hook spec has no caller — and the surface was ignoring
  that flag while still printing the bare word `hooks`. Rules turned out
  to be identical: `ExtensionRegistry` has exactly one non-test consumer
  in the entire workspace (`plugins_status` itself), `combined_rules()`
  has none outside its own tests, and `extra_writable` is likewise
  test-only. So the same placebo was being sold twice. The backend now
  ships `rules_enforced: false` alongside the existing flag, and the row
  states `3 Regeln (nicht aktiv)` and omits `hooks` entirely. When either
  subsystem is wired, the flag flips and the surface starts claiming it.
- **Two more pieces of per-project state lived in globals.** Both were
  reachable from a plain tab switch:
  - The inline "new file" row kept its typed name in `state.newPath`, so
    opening the row in project A, typing a name, switching to B and
    pressing Enter created A's file in B's workspace — the same leak as
    the composer draft, one action further along.
  - The two-step workspace unbind was armed in `state.confirmUnbind`, so
    the *first* click in the new tab was spent as the confirmation and
    silently unbound a folder the user had only just looked at.

  Both now live on the tab. Unlike the draft they are not worth carrying
  across a switch, so they reset with the rest of the per-tab view state.
  The per-tab surface is now: `messages`, `running`, `updated`,
  `workspace`, `diagnostics`, `draft`, `pendingConsent`, `confirmUnbind`,
  `newPath`. `state.pendingDelete` stays global — it is keyed by chat
  id, so a switch cannot make it delete the wrong row — but keying is
  not enough, and treating it as sufficient here was what let the defect
  stand. Keying answers *which* row; it says nothing about *how long ago
  the user asked*. An arm with no lifetime is completed by the next click
  on that row whenever that click happens to be — including minutes later,
  by someone who has stopped thinking about the delete at all, and reads
  the click as "arm". (17.10.) The window is now `DELETE_ARM_MS`, 3200ms,
  equal to the notice that announces it so the message and the state end
  together; Escape disarms it next to `confirmUnbind`, which the file
  already did for the unbinding; and the trash button's title reads
  "Erneut klicken zum Löschen · Esc bricht ab" while armed, so the state
  is on screen instead of only in a toast that is already gone.
  `test-delete-arm.js` pins all of it.
- **The skill search stopped early, in silence, and the surface called
  the result "no skills".** `SkillRegistry::load` walks `.milo/skills`
  recursively and stops at `MAX_SKILL_DEPTH` (3) or `MAX_SKILL_DIRS`
  (4096). The pack cap warns when it truncates; these two just
  `break 'walk`. So a pack nested deeper than the limit produced an
  empty list, and the plugins view rendered `Keine Skills unter
  .milo/skills.` as though the question had been answered. Two fixes:
  the walk now warns (and that warning arrives through the "Hinweise"
  section the surface already renders), and the empty state names how
  many directories were actually scanned, so it matches the search
  rather than naming the one directory it happened to start from.
- **Clicking a model chip silently started a multi-gigabyte download.**
  `selectModel` treated "not installed" as "download it", so a click on
  what reads as *use this model* invoked `model_pull` — no size, no
  confirmation, for weights measured in gigabytes — while a dedicated
  download button sat directly beside it. The full Models view already
  got this right (it swaps *Nutzen* for *Laden*); only the compact bar
  had drifted from that pattern. The chip is now disabled until the
  model is on disk and says why, the download button remains the way in,
  and `selectModel` keeps a guard rather than the side effect.
- **A rights toggle with an unrecognised effect would have switched a
  capability off in silence.** The surface only publishes an effect that
  is exactly `allow` or `deny`, and skipped anything else. The backend
  is *more* lenient — `rights_effect` lower-cases before matching, so it
  would have accepted `ALLOW`. The gap is not the mismatch itself but
  the consequence of skipping: a kind absent from the payload is not
  "left alone", it is **denied by the backend's default rule**. So a
  draft value the surface did not recognise would have published a
  policy that switched off the capability the operator was trying to
  allow, with no error anywhere. `buildRightsRules` now reports those
  kinds and `saveRights` refuses the save by name instead.
- **The most consequential logic in the surface had no test seam.** The
  rule-building inside `saveRights` was inline, so the properties that
  matter could only be read: an untouched kind keeps the operator's own
  pattern, a toggled kind keeps its pattern rather than being flattened
  to the catch-all, and a kind with no prior rule gets `**` and never
  `*`. That last one rests on a backend fact, confirmed by reading
  `glob_match`: `StarKind::Single` refuses to advance past `/`, so `*`
  really does stop at a directory boundary while `**` does not. The
  builder is now a pure function and is asserted directly — sixteen
  cases, including the three above, the "untouched kinds are absent on
  purpose" property, and the degenerate null inputs.
- **The most consequential message in the app could be overwritten by a
  routine one.** `notice()` replaced its text unconditionally. Saving
  rights names the capabilities that were just turned off and holds for
  nine seconds; a routine "Milo arbeitet gerade" — which fires on any
  guarded action while a run is active — inside that window took it away
  at exactly the moment the user needed to read it. A shorter notice is
  now refused while a longer one is still on screen; longer or equal
  still replaces, so a fresh urgent message is never held back by a
  stale one.

  This is the only piece of surface logic in the whole pass that was
  **executed** rather than read: the function body is spliced verbatim
  into a harness with a fake clock and driven through the scenario. Four
  assertions, all passing — the nine-second notice survives two routine
  notices, a short notice works again once the window closes, and the
  notice still hides on its own timer. That is still not a UI test; it
  is a check of the ordering semantics, and it says nothing about how
  the toast looks.
- **`ChatRow.sealed` was computed per row and never read.** `list_chats`
  calls `is_chat_sealed` for every chat and fails closed on a read error,
  with a comment saying it is there so "a sealed-state read failure must
  never display a sealed chat as writable". The surface used `id`,
  `title` and `workspace_path` and ignored the fourth field. So the only
  way to discover a session was read-only was to write a message into it
  and read the storage error back. Sealed sessions are now marked in the
  session list, carried onto the tab, and refused in `send()` with the
  reason — before anything is attempted.
- **Tool results were rendered as system lines, and empty turns became
  empty bubbles.** `Message.role` is `system | user | assistant | tool`;
  the transcript mapped everything that was not user or assistant to
  `system`, so a tool result claimed to be something it is not. And an
  assistant turn that consisted only of a tool call carries no `content`
  at all — after every reload of such a chat, those turns reappeared as
  blank bubbles, which is a rendering artefact presented as content.
  Roles now map one-to-one (`tool` has its own dimmer, dotted treatment)
  and a turn with no text is skipped rather than drawn empty.
- **Five silent truncations, one of them actively misleading.** A list
  cap that does not say so looks like a complete list, but a *text*
  cap looks like a complete result. The file tree and the session list
  already disclosed theirs ("… 600 von 1200 Einträgen"); these did not:
  the tools view dropped rows past 60 with no trace while the backend
  allows 200, the benchmark view showed at most 10 orphan reports, the
  plugin warnings showed 10 of N, the `result` event cut output at 400
  characters, and the `diff` event cut at 8000. The diff was the worst:
  half a diff, possibly cut mid-hunk, read as the whole change, which is
  exactly the kind of thing a reader will judge code against. All five
  now disclose. Separately, `tts_speak` was cut at 1200 characters here
  while the backend truncates at 2000 — the surface was imposing a
  stricter rule of its own and then speaking a fragment as if it were
  the answer; the cut now matches the backend's.
- **Nothing told the user why a run forgot something.** `set_context`
  runs at every run start and the compiled context carries
  `total_tokens`, `effective_budget`, and three counters that say what
  was *lost* to fit the budget: `dropped_count`,
  `deduplicated_count`, `truncated_count`. The surface showed the
  compaction event's token delta and nothing else, so "Milo hat das
  vergessen" had no answer at all. Those counters are now shown — but
  only when one of them is non-zero, so an ordinary run costs no line.
  Keyed on the attestation's `run_id`, the same run the context belongs
  to; with no run id, nothing is claimed.
- **The run cost line claimed unmetered runs were free.** `usage`
  carries `cost_micros`, and the surface printed it as `0 €` when it was
  zero. The backend is explicit that this is a misreading: the honesty
  note on `with_usage` says `cost_micros = 0` means UNMETERED, not
  "free", because "the `u64` type cannot express 'unknown' — readers
  must not interpret 0 as a measured zero". So the line now says
  "Kosten unvermessen" for a zero and shows a figure only when there is
  one. This one was introduced by this pass, two turns back, in the same
  spirit as the rest of the honesty work — which is exactly why the
  audit keeps reading the surrounding contract rather than stopping at
  the field name.
- **Every finished run is attested, and the transcript showed none of
  it.** `main.rs` builds an attestation unconditionally at run end — a
  content hash, a *computed* SLSA level, real artifact and evidence
  counts, and `signed` only when a signer key existed. That is the
  product's own proof of what it did, and `IdeSnapshot.attestation` was
  one of the twelve fields the surface never read. One line per run now,
  keyed on the run id so the 2.5 s poll cannot repeat it. `signed` is
  rendered as "signiert" or "nicht signiert" rather than omitted, so an
  unsigned run says so instead of looking identical to a signed one.
- **The surface polled a snapshot twice a second and threw away its
  warnings.** `IdeSnapshot.warnings` is the channel the backend uses for
  run-level facts — a failed dependency audit, env discovery that failed,
  a context that would not compile, "phase-1 proof did not pass",
  adversarial findings — and `ide_snapshot` deliberately merges
  installation-level warnings into *every* snapshot so they cannot be
  lost to a tab switch. `pollApprovals` read the same object on a 2.5 s
  interval and used three of its twelve fields. So a run could end with a
  failed proof and a clean-looking transcript. Warnings are shown now,
  each one once, gated on the same `schema === 1` check as the
  approvals: under an unknown snapshot version the surface does not
  interpret fields it cannot vouch for, and a warning is as much a field
  as a ticket is.
- **The project strip claimed tab semantics it does not have.** Each
  project was a `div role="tab"` inside a `role="tablist"`, with no
  `aria-controls` and no arrow-key navigation — because a project
  switcher does not control a panel of its own; it changes which
  project the whole workbench shows. A screen reader announced "tab"
  and waited for a view that never arrived. The rail above keeps real
  tab semantics, because its eight views really are panels, and it
  already had the matching behaviour (Up/Down to move focus, manual
  activation). The strip is now a `role="toolbar"` of two real buttons
  per project — one to open, one to close — with `aria-current="page"`
  on the active one. No nested interactive content, and each control is
  reachable by keyboard on its own, which the old `role="tab"` div with
  a manual Enter/Space handler only approximated.
- **A focus ring referenced a CSS token that does not exist.**
  `.tree-new-input:focus { border-color: var(--fg-3); }` — there is no
  `--fg-3` in either theme. An undefined custom property does not fail:
  it falls back to the property's initial or inherited value, so the
  focus ring silently became `currentColor` on a field whose text is
  already `currentColor` — i.e. invisible. It now uses `--edge-2`, which
  exists. The check that would have caught it is now part of the static
  list (item 5b), and note the trap: searching the stylesheet text for
  the token name does **not** find this, because the usage contains the
  name too. The check has to distinguish definition from use.
- **A consent raised in a background tab was unrecoverable.** Routing
  sent any event whose `chat_id` is not the focused one to `markTabUpdated`
  and dropped it. For deltas and results that is right. For
  `consent_required` and `plan_proposed` it stranded the run: the dialog
  can only be answered from the owning tab, nothing was stored, and
  `IdeSnapshot` carries approval *tickets*, not consent requests — so
  there was no second route to the prompt. The run stayed blocked with
  nothing on screen. Consent is now the one exception to background
  routing: the request is parked on the tab and the card re-opens when
  that tab regains focus. Answering now also clears the record only
  *after* the backend accepts, so a failed send can be retried instead
  of leaving a card with nothing behind it.
- **The composer draft was a single global slot in a per-tab surface.**
  One `milo-draft` key held whatever was being typed, `activateTab`
  never touched the input, and the restore ran once at module load.
  So: type half an instruction in project A, switch to project B, press
  Enter — and A's text lands in B's transcript. After a reload it was
  the same, minus the switch. Everything else about tabs is per-chat by
  design (messages, running flag, workspace, diagnostics); the composer
  was the one place the isolation leaked. Drafts are now per tab, parked
  on switch, adopted from storage when a tab is opened after a reload,
  and cleared on send. The old single-slot key is removed on load rather
  than left to seed a project with someone else's text.
- **The footer button titled "rights for this workspace" displayed the
  autonomy mode.** `footRights` was only ever written with
  `MODE_LABELS[mode]` — "Standard" / "Leise" / "Paar" — under a tooltip
  reading `Rechte in diesem Arbeitsbereich`, so "Paar" appeared where a
  policy count belonged, and the actual rights state was nowhere in the
  footer. It now shows what it promises: the policy version and how many
  kinds are allowed out of how many are decided ("4/8", or "Standard"
  when no policy is configured), with a tooltip naming the version and
  both counts. The mode has no footer slot, so Ghost's visible
  consequence — the backend suppresses `Message` events while still
  emitting `Thinking`, so deliberation streams in and no answer arrives —
  is stated in the composer placeholder, which is where the user is
  looking when nothing comes back.
- A third wording confusion sat next to it: the mode switch's tooltip
  said "rights can only be changed while idle" about a control that
  changes the *mode*.
- **A rights save silently turned capabilities off.** `workspace_rights_set`
  writes an explicit `deny` for every kind the user did not decide — the
  comment in the backend is explicit about why: "Tell the caller exactly
  which kinds this publish turned off, so the UI can say so instead of
  letting the user discover it when the agent stops being able to do
  anything." It returns that list as `defaulted_denied`. The surface read
  `out` into `state.rights` and threw the list away, then showed a green
  "Rechte gespeichert" while four capabilities went dark. It is now
  named, in German labels, for nine seconds. Relatedly, those backend-written
  rules carry the id `default-<kind>` and the note "not configured - denied
  by default", and `loadRights` was folding them in as if the operator had
  chosen them; rows backed by one are now marked "Vorgabe".
- **A comment and a doc sentence claimed the opposite of the truth.**
  Both said of the `ide-engineering.js` import: "keeping the import alive
  means a surface that does mount it never breaks on a missing file".
  `import` resolves before any code runs, so deleting that file breaks
  the *entire* surface, not just the six unmounted views. Someone
  following either sentence would have deleted the wrong file. Both now
  state that the import is a hard dependency and that the flag governs
  mounting only.
- **The rights list showed machine keys as headlines.** The backend ships
  `network`, `filesystem`, … ; the row title was the key and the German
  name was the subtitle — inverted — and the switch announced "network
  erlauben" while a sighted user read "Netzwerkzugriff". The human label
  is the title now, and `allow`/`deny` read "erlaubt"/"gesperrt".
- **The credits view claimed packs that were not on screen, and then
  denied they existed.** The fee sentence ("every pack costs the base
  price plus 5.00 % fee") rendered unconditionally, with `'5.00'` as a
  hardcoded fallback when `billing_status` could not be read — a
  duplicated backend constant that would silently go stale, printed as
  fact about a feature that was unreachable. And because
  `billing_status_for` always fills `packs` from `CreditPack::all()`, the
  empty state `Keine Credit-Packs.` was only ever reachable *when the
  read had failed* — i.e. it stated the opposite of the truth. Same for
  `Keine Pläne.` The fee sentence now renders only when packs are
  visible, and the two empty states distinguish "billing unavailable"
  from "no packs". The three numbers per pack (`base_label`,
  `fee_label`, `total_label`) were already backend-owned, so base, fee
  and total cannot disagree on screen.
- **Approval cards dropped three of the five facts they were given.**
  `ApprovalSnapshot` carries `policy` (which rule demanded the
  approval), `deadline_unix` and `required_roles`; the card read only
  `kind`, `risk`, `summary`. A ticket whose deadline had lapsed and a
  ticket waiting on a second role therefore looked identical to one
  waiting on a human — which is precisely the failure mode where a user
  clicks repeatedly and concludes the app is broken. All three render
  now, and the deadline renders as expired rather than as a 1970 date.
- **Three more facts the transcript was dropping.** Of the 43
  `AgentEvent` variants, `usage` (gated on `complete`, so exactly one
  line per run) carries the run's real `cost_micros` — the same figure
  the credits view charges, which makes the invoice checkable against
  the conversation. `authorized` carries `uses_remaining`, so a granted
  capability says how much of it is left; the approval cards do not show
  that. `model_routed` names the provider that actually answered, which
  can differ from the selected one. All three render as one short line.
  What stays silent is genuinely telemetry: `cache_stats`, `cache_hit`,
  `prefetch`, `index_built`, `symbol_graph_rebuilt`, `audited`,
  `provenance_recorded`, `mcp_servers`, `memory_injected`,
  `impact_analysis`, `invariants_checked`, `graph_complete`,
  `graph_accepted`, `graph_task_started`, `graph_task_done`,
  `role_started`, `role_finished`, `done`.
- **A refused MCP reload was reported as a failed write.** Adding or
  removing a connector ran `connector_add`/`connector_remove` *and*
  `mcp_reload` inside one `try`. The backend writes the config file
  first and only then respawns the servers, so a refused reload left the
  server in the config while the surface reported the whole thing as
  failed, kept the dialog open, and invited a resubmission of a server
  that already existed. The two facts are now separate calls and separate
  messages.
- **`mcp_reload` restarted every server process under a live run.** It is
  `shutdown_all()` followed by `start_for()`: it kills and respawns every
  MCP child, and a running agent is holding those tool handles — so an
  in-flight tool call becomes a transport error that reads like a model
  failure. `set_mode` and `set_workspace` already refuse under exactly
  this reasoning ("the one shared agent is mid-write"); `mcp_reload` now
  refuses too, with the same process-global scope, because
  `shutdown_all` affects every tab regardless of which one asked.
- **The `/execute` confirmation hid its own deadline.** The backend ships
  `expires_in_secs` (600 s) and fails the slot closed when it lapses; the
  dialog threw the field away, so a user who sat on the card got an error
  with no way to tell "I waited too long" from "the app broke". The card
  now states its validity.
- **Palette commands were sent to the focused chat by accident.** The
  palette invoked `send_message` without the chat argument, so a command
  launched from a non-chat view would have run against whatever chat the
  session happened to have focused. The per-chat run slot only helps if the
  caller passes the tab.

## Change log (the surface pass, 20.10.2026)

| File | Change |
|---|---|
| `apps/desktop/ui/ide.html` | The shell, rebuilt: a single window with a left rail (MYLO -> New chat -> Chat -> MYLO Studios -> hairline -> Projects (+) -> hairline -> destinations -> Chats -> robot head + theme), a chat panel, the studios view, the three popovers (model, working strength, attachments) and the project dialog. No inline handlers, no inline styles. |
| `apps/desktop/ui/ide.css` | The design system: warm white canvas, one glass material, one gold accent (`--accent #8a6a12` for text, `--accent-brand #ecba43` for fills, used in six places), three type scales, seven radii, three elevations. Every colour pair is AA or better on every surface it lands on. |
| `apps/desktop/ui/ide.js` | The surface logic: the popover system, the model picker (search, name, facts line, groups, keyboard hints, one-click Use/Download), the working-strength picker, attachments (pick + drag and drop of any size), the rail history and projects, the agent panel, the studios chat move, the passwordless vault. |
| `apps/desktop/ui/milo-studios.js` | Mounted INSIDE the surface (`ensureRoot` fetches and imports the nodes) rather than in a second window. English throughout. The studios chat is the workbench chat, moved between `#view-chat` and `#studio-chat` and never copied. |
| `apps/desktop/ui/video-generator.js` | Deleted. The Video Generator tab is gone. |
| `apps/desktop/src-tauri/src/main.rs` | `rename_chat`, `read_attachment`, `vault_open_local`, `set_effort`/`get_effort`, the `Effort` enum, `env_file::load()`, and the `ModelTierWire` wire type. |
| `apps/desktop/src-tauri/src/studio.rs` | `capabilities.models`, so the studios view can show the Seedance 2.5 tiers. |
| `apps/desktop/src-tauri/tauri.conf.json` | `dragDropEnabled: false`, so the HTML5 drop path owns the drag and drop. |
| `crates/core/src/model_fabric/registry.rs` | Three additional free open-weight local descriptors (`qwen3-coder:30b`, `gpt-oss:20b`, `devstral:24b`). Same `base()` shape as their siblings, conservative priors, zero cost, so they carry the `free` marker and the one-click download like every other local model. No adapter, provider or capability changed. |
| `README.md` | "Desktop surface" section: view to command table, multi-tab contract, link to this file. |
| `docs/UI_SURFACE.md` | This document. |

Behaviour fixes made while wiring the surface, each verified by reading the
backend rather than by running it:

- Rights toggles use the catch-all pattern `**`; `*` never matches across
  `/` in `glob_match`, so a `*` toggle would have looked saved and granted
  nothing. Existing operator patterns are preserved, not flattened.
- Run state is per chat everywhere in the surface: the composer, the tab
  indicator, the safety net and the send button follow the focused chat, and
  `is_running()` (any chat busy) is not used by the UI at all.
- The delete guard contradicted that. `removeChat` read the focused chat's
  run state whenever the row being deleted had no open tab, and "no tab" is
  the normal case in the session list: `list_chats` returns the whole history
  and only chats opened in this window have a tab. So a run in the focused
  project refused to delete every other chat, idle ones included — the
  opposite of what the comment directly above the guard promises, and
  stricter than the backend, which refuses only `is_chat_running(chat_id)`.
  "No tab" does mean "not running" (a run needs a focused chat, and
  `closeTab` refuses to close a running one), and the backend still owns the
  per-chat check; the guard now reads the tab of the row and only that.
  `test-delete-arm.js` pins it.
- Workspace-scoped caches (benchmarks, connectors, plugins) are dropped when
  the bound workspace actually changes, so a new project cannot show the
  previous repository's numbers.
- The approval poll refuses to interpret `ide_snapshot` payloads of an
  unknown schema, but keeps the machine-state check so a tab cannot get
  stuck on "working".
- A file the backend truncated on read (`FileReadResponse.truncated`) opens
  read-only and cannot be saved: writing the excerpt back would destroy the
  part that was never loaded. The header says "gekürzt geladen".
- The tree announces its own cap ("… 600 von N Einträgen") separately from
  the backend's truncation, so a short list is never silently a filtered one.
- Download progress repaints once per animation frame; the transcript no
  longer reads layout on every streamed token.

### A check that was written and then removed

A "is every button wired" assertion was added to the static list and
taken out again in the same pass, for a reason worth recording: it could
not fail on a real defect. Every button id occurs in the JavaScript
whether or not anything is bound to it, because the `els` map looks it
up — so "the id appears in the file" is true for every control the `els`
map names (82 entries today) regardless. Wiring a control built by a loop
(`'tab-' + v`, as the eight
rail buttons are) cannot be attributed per id without real parsing.

A check that always passes is worse than no check, because it reads as
assurance. The buttons were verified by hand instead: 44 in the markup,
35 `button(...)` and 3 `iconButton(...)` call sites, and all six
documented shortcuts bound with an observable effect.

### What was executed rather than read

Three harnesses splice real function bodies out of `ide.js` verbatim and
run them against a fake clock or a table of inputs. They are not UI
tests — no DOM, no render, no layout — but they are the only assertions
in this pass that are about behaviour rather than shape:

- **`notice()` ordering** — four assertions, including the nine-second
  rights notice surviving two routine notices inside its window.
- **buildRightsRules** - eighteen assertions, on the logic that decides
  what a rights save publishes: an untouched kind keeps the operator's
  pattern, a toggled kind is never flattened to the catch-all, untouched
  kinds are absent on purpose because the backend denies them, and an
  unrecognised effect is reported rather than dropped.
- **Pure helpers** — thirty assertions. The money pair round-trips
  (`euroToMicros` → `microsEuro` → `euroToMicros` is stable at nine
  amounts, and negatives, `NaN` and non-numeric input clamp rather than
  producing `NaN`); the new-file validator rejects six escaping paths and
  accepts six ordinary ones; `clipped` marks a truncation, states the
  character count in both variants, and never turns `undefined` into
  the word `undefined`; `pct` and `num` never print `NaN`.

Writing them found two things reading had not: `clipped` stated the
missing character count only in the code-block variant, so a truncated
result line said "gekürzt" without saying how much was gone — both
variants carry the count now — and the first harness could not resolve
`num` from `clipped`, which is how a harness bug is usually found.

## External verification list (for the separate tool, not run here)

Items 1–2 are *static* and were re-derived mechanically on every edit of
this pass; items 3–9 need a toolchain that this pass deliberately did not
use, and every one of them is still **unverified**.

### Static — derivable without building

1. Parse the frontend: `node --check apps/desktop/ui/ide.js`.
2. A hyphenated bare token outside a string is always broken code.
   `node --check` cannot see it: `pane-tree` parses as a subtraction and
   only throws at runtime. This caught two destroyed `$(...)` accessors
   and both were invisible to the parse.
3. Every `$(id)` in the JS resolves to markup, or to one of the derived
   ids (`view-*`, `tab-*`, the four `limit-*` inputs, `pane-tree`,
   `tree-path`, `file-diag`, `tree-new-input`).
4. Every `invoke('x')` names a `#[tauri::command] fn x`. Today 98 of 109
   are wired; the other 11 are backend-only (gezaehlt aus dem
   `generate_handler!`-Block in `main.rs` und den `invoke(...)`-Aufrufen
   der geladenen Module; `app.js` ist Legacy und nicht geladen. Nur
   `ide.js` gezaehlt sind es 66 — so zaehlt es `ui-surface-check.js`).
5. Every `state.X` is declared in the `state` literal, and every declared
   key is used. Dead keys are a finding — three of them turned up this
   pass (`diagnostics`, `pendingConsent`, `newPath`/`confirmUnbind`).
6. Every `AgentEvent` variant the view switches on exists in the enum.
   Today 25 of 43; the rest are deliberately silent telemetry.
7. No CSS class is used without a rule; no selector is defined twice.
7b. Every `var(--x)` in the stylesheet has a matching definition, in
    both themes. An undefined custom property does not error — it
    falls back to the inherited or initial value, so a typo degrades a
    colour instead of failing. Searching the text for the token name is
    *not* this check: the usage contains the name too.
7c. Every `slice(0, N)` either goes through `clipped()` or is followed
    by a `.length > N` disclosure. **This rule caught the palette.** The
    checker (`check-silent-truncation.js`) lists all six capped lists and
    asserts each one discloses; one exception is declared with its reason
    written down (speech, matching the backend's own 2000-char cap). This
    check is not an oracle: a disclosure can be phrased many ways, so it
    catches a *new* silent truncation and not the removal of an old
    disclosure. Treat a green run as necessary, not sufficient.
7d. Every `catch` branch that **appends** into a panel empties that panel
    first. A panel that shows an error on top of the previous workspace's
    list is showing stale numbers as current, and the message reads as a
    caption rather than as a replacement. Two idioms do the emptying and both
    are accepted: `els.X.textContent = ''` before `els.X.appendChild`, and
    `const body = resetBody(id)` - which empties the panel and rebuilds a
    fresh `.sheet` body, `ide-engineering.js` L134. Assigning
    (`x.textContent = '…'`) and `replaceChildren(…)` REPLACE and are
    therefore exempt: they cannot leave stale content behind. An earlier
    version of the checker flagged both shapes and was wrong twice, on a
    button label and on a quote label. `check-stale-panel.js` asserts the
    relation on every failure branch that appends, and separately asserts
    that `resetBody` itself still empties what it returns - a helper that
    quietly stopped clearing would otherwise be trusted by all of its callers.
8. CSP: no inline `on*=` handlers, no `style="`, no `innerHTML`, no
   `eval(`, no `console.`; `tauri.conf.json` still carries the strict CSP.
8b. Every class the script puts on `<body>` has a rule. A shortcut that
   flips a class nothing styles does nothing visible — a control that
   only looks like one. This is the same shape as the `hooks` and
   `Regeln` placebos, caught mechanically this time. All six documented
   shortcuts (1-9, T, K, B, Shift+M, Shift+V) are implemented and have
   an observable effect. Digits 1-9 are bound to the first nine of
   `VIEWS`; mounted, that is nine of sixteen views, and the seven
   remainder advertise no digit at all - see 9e.
9. Markdown tables are rectangular and free of U+FFFD in this file and
   in `README.md` (count only unescaped pipes - `\|` is cell content).
9a. Every called identifier is declared, in both `ide.js` and
    `ide-engineering.js` (`lint-undefined.js`). Three identifiers have been
    used-but-never-defined in this project, and a parse check cannot see
    any of them. Not a scope analyser: it collects declared names plus a
    browser allowlist and reports call-position identifiers found in
    neither, excluding anything preceded by `.`.
9b. No dead functions. "Dead CSS is not neutral" applies to code too: a
   function that is defined and never called is a claim that something
   happens which nothing triggers. Three turned up this pass (state keys
   that could only ever be null), so it is checked rather than trusted.
9c. No stray control bytes anywhere in the surface or the docs. Twice in
   this project's history a PowerShell backtick escape ate the character
   after it - `` `a `` became BEL, `` `b `` a literal backspace inside the
   documentation. Both are invisible in a console and both survive a
   UTF-8 validity check, because 0x07 and 0x08 are legal UTF-8.
9d. No class applied without a rule, in the surface or the engineering
    module, and the module's stylesheet linked after `ide.css`. This is
    what makes mounting safe; the stylesheet it needs was once deleted
    from `ide.css`, and because the module mounts conditionally the loss
    could not show itself until someone flipped the flag. The extractor
    reads `el(tag, cls)` positionally - looking only at `className =`
    finds zero applied classes and then reports zero orphans, which is a
    clean run for a reason unrelated to the code. It also asserts it
    found classes at all, so a broken extractor fails rather than passes.
9e. No tab tooltip promises a digit the key handler does not bind
    (`test-shortcuts.js`). Both sides are spliced out of the real files
    and executed, not reimplemented: a check that re-implements the rule
    proves only that it agrees with itself.
9f. Every DOM id the script asks for by literal exists in the markup
    (`check-dom-ids.js`), except the four it creates after load, and every
    `els.` key it reads is one the literal assigns. `pane-tree` and
    `tree-path` were ids renamed in one file and not the other; both
    returned null and threw on click, not on load. Runtime-created ids
    have to be recognised or the check reports four phantom failures -
    which is the other way a check like this talks itself out of finding
    anything real.
9g. Every `invoke('cmd', { ... })` argument key answers to a Rust
    parameter or, one level in, to a field of the command's argument
    struct (`ipc-args-struct-check.js` for the `args` payload and
    `ipc-arg-case-check.js` for top-level parameters, both pre-existing in
    `docs/verification/`). This is the quietest failure in the
    surface: Tauri drops an unrecognised key rather than erroring, so a
    typo produces a command that runs and does nothing. Five detection
    paths are each proven by planting the defect they exist for: a
    renamed plain parameter, a renamed shorthand field, a camelCase field
    sent snake_case, a renamed nested field, and a nested field of a
    struct with no `rename_all`.

    It took six attempts to stand up, and every earlier version
    **passed** while checking nothing or almost nothing - which is worth
    recording, because the pattern is the reason the planting step is not
    optional. In order: it parsed 26 of 66 commands and reported
    seventeen defects in a file with none; it matched the first inner `}`
    and read struct fields as top-level keys; it required `Serialize` and
    so missed every argument struct, since arguments are *deserialized*;
    it read `rename_all` from a look-behind window an earlier `#[derive]`
    had claimed, marking all 45 structs snake_case; it validated a field
    only when the value was an object literal, so `chatId: state.chatId`
    was never checked; and it compared JS keys against Rust *field* names
    rather than wire names, flagging twenty-four correct keys. The last
    two only surfaced once whitespace after `key:` was skipped - every
    call site is wrapped, so `t[valueStart] === '{'` was false for all
    fifteen struct arguments and the check reported clean.
9h. Section order is a hint, membership is the registry's, and an
    unrouted section is disclosed (`test-sections.js`). Both functions are
    spliced out of `ide-engineering.js` and executed. The wiring is
    asserted too: the first version called the disclosure directly, so it
    proved the function works while saying nothing about whether anything
    calls it - deleting the single call site in `mountAll` left the suite
    green. Splice markers must match real indentation too; anchoring on
    `\n}` ran past a function closing with `\n  }` and produced a syntax
    error that read like a fault in the module.
10. Re-read the Rust changes and confirm they are still present. Another
    process has been editing `main.rs` concurrently during this pass,
    and it has overwritten work before. There are six now: the write
    gate on `create_file_ipc`, the `local_available` probe, the
    `mcp_reload` refusal, `rules_enforced`, the boundary note in
    `workspace_for`, and this documentation.
11. Re-run the two behaviour harnesses described above. They are the
    only executable assertions in this pass, and they are about
    behaviour rather than shape.

### Build and behaviour — not run here

12. Workspace check: `cargo check --workspace --all-targets --locked`.
13. Tests: `cargo test --workspace --all-targets --locked --no-fail-fast`,
    then `cargo test --workspace --doc --locked`.
14. Registry: `cargo test -p milo-core --lib model_fabric --locked`
    (the added local descriptors must validate: `builtin_validates`,
    `every_descriptor_has_streaming`, `scores_are_clamped`).
15. Desktop shell: `cargo check -p milo-desktop --locked` and
    `cargo test -p milo-desktop --locked` (`updater_and_csp_stay_fail_closed`,
    `command_registry_stays_honest`).
16. WebView click path: voice toggle (mute really stops playback), model
    download → progress → cancel, benchmark row selection, rights toggles
    + save + version bump, connector add/remove/reload, Stripe checkout →
    confirm, workspace switch per tab, Escape cascade in every dialog.
17. Write gate: creating a file in a tab that has a live run, and in a
    sealed chat — both must refuse, and the refusal must reach the surface
    as text rather than as a silent no-op.
18. Tab isolation, with two projects open: type a draft in A and switch
    to B (must not carry); raise a consent in A's background and switch
    back (the card must be there and answerable); open the inline new-file
    row in A, type a name, switch to B (must not carry); arm the workspace
    unbind in A, switch to B, click once (must re-arm, not unbind).
19. No benchmark run, no deployment, no release signing in this pass.