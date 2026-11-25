# Desktop UI — "rail shell" (the shipped surface)

These two files are **snapshots of the shipped desktop surface**, kept
verbatim for history so nothing from the parallel work session that
produced them is lost.

> **Correction, 17.10.2026.** This file previously claimed the rail
> shell was *not shipped*, that the shipped surface was a
> "Mission-Control workbench" with the V5 §9.3 modular sidebar
> (`MILO / ENGINEERING / OPERATIONS / SYSTEM`), and that the rail shell
> was archived as a design reference. That was true of a migration
> window, and it is no longer true. The migration was reverted: no
> modular-sidebar markup exists anywhere in this repository, and the
> rail shell is what `tauri.conf.json` actually serves. The archived
> copy and `apps/desktop/ui/ide.html` are the same design — 234 lines,
> eight rail buttons, the same eight `view-*` sections, the same 30
> classes. The only difference is the file revision.

## What ships

`tauri.conf.json` sets `frontendDist: "../ui"`. `apps/desktop/ui/index.html`
is a one-line shim that forwards to `ide.html`, which loads `ide.css` and
`ide.js`. Those three files are the product surface:

* `apps/desktop/ui/ide.html` — rail shell markup
* `apps/desktop/ui/ide.css` — rail shell styles
* `apps/desktop/ui/ide.js` — rail shell client

The files in this directory are byte-near-identical snapshots of an
earlier revision of that same markup and stylesheet (see
`ide.rail-shell.html` / `ide.rail-shell.css`). They are **not** a second
UI and are not loaded by any entry point — `docs/verification/ui-surface-check.js`
resolves every id against `apps/desktop/ui/`, not against this directory.

## The information architecture that ships

Eight rail destinations, each backed by a real IPC command:

| rail tab | view | command surface |
| --- | --- | --- |
| Chat | `view-chat` | `send_message`, `select_chat`, `create_chat`, `chat_running` |
| Files | `view-files` | `list_dir_tree`, `read_file_ipc`, `write_file_ipc`, `plugins_status`, `connect_status`, `connector_add` |
| Models | `view-models` | `model_catalog`, `model_pull`, `model_pull_cancel`, `set_local_model`, `voice_status`, `voice_listen` |
| Benchmarks | `view-bench` | `bench_overview` |
| Tools | `view-tools` | `connect_status`, `connector_add`, `connector_remove`, `mcp_reload` |
| Plugins | `view-plugins` | `plugins_status` |
| Abo | `view-plan` | `billing_status`, `billing_checkout`, `billing_confirm` |
| Setup | `view-setup` | `get/set/clear_workspace`, `workspace_rights`, `workspace_rights_set`, `workspace_clone`, `list_projects` |

## What the gate enforces

`docs/verification/ui-surface-check.js` is the contract for this
surface. It asserts, among other things:

* `dom:every-view-has-a-panel-and-a-rail-button` — every view has both
  `id="view-<name>"` markup and an `id="tab-<name>"` rail button.
* no panel exists that the rail cannot reach.
* ids built by prefix (`'view-' + v`, `'limit-' + key`) are recognised
  as dynamic rather than reported as dead.
* `gate:review-execution-is-confirmed` — `/execute` still routes
  through `confirm_review_exec`.

The surface is German (`lang="de"`). That is the shipped decision, not
a mixed-language defect; any change to it is a product change, not a
cleanup.

## Backend contributed by that session, and where it is reachable

None of it was removed. Every command below has a home in the shipped
workbench:

| command | surfaced in |
| --- | --- |
| `model_catalog`, `model_pull`, `model_pull_cancel`, `set_local_model` | Models |
| `voice_status`, `voice_listen` | Models |
| `workspace_rights`, `workspace_rights_set` | Setup |
| `connect_status`, `connector_add`, `connector_remove` | Tools / Files |
| `plugins_status` | Plugins |
| `bench_overview` | Benchmarks |
| `workspace_clone` | Setup |
| `chat_running` | rail tab state |
| `model-pull-progress`, `workspace-clone` events | Models / Setup |

## Related

* `docs/UI_SURFACE.md` — the surface contract and its verification steps.
* `docs/verification/ui-surface-check.js` — the gate itself.