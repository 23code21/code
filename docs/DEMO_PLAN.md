# MILO End-to-End Demo Plan (reproducible, offline-first)

> Status: PLAN (no results recorded here). Every step below names an
> exact command, the expected artifacts, and the pass criteria.
> Nothing here claims a benchmark, a comparison, or production
> readiness — see `STATUS.md` §5/§7 for the honest boundaries.
> All steps run WITHOUT model keys and WITHOUT network (Ollama
> down is fine; steps needing a model are marked MANUAL and are
> not required for the offline pass).
>
> **Stand: Befehlszahl/Stubzahl geprueft am 22.10.2026 gegen
> `crates/core/src/command_registry.rs`.** Die Registry kennt **41**
> Slash-Befehle (`CommandId`, `command_registry.rs:189`–`242`; dieselbe
> Zahl in `SPECS`, `command_registry.rs:602`–`879`), davon **8** ehrliche
> Stubs (`/approve` `:442`, `/pause` `:453`, `/resume` `:464`, `/cancel`
> `:467`, `/test` `:477`, `/pr` `:480`, `/handoff` `:483`, `/voice` `:486`)
> und **33** lauffaehige Befehle (`command_registry.rs:408`–`440`).

## Prerequisites

* Pinned toolchain (`rust-toolchain.toml`, currently 1.99.0).
* Checkout at a known commit (`git rev-parse HEAD` recorded below).
* Windows PowerShell or POSIX shell; `cargo`, `jq`, `node` on PATH.
* No `MILO_*_KEY` set (prove the offline posture).

Record before starting:

```powershell
git rev-parse HEAD
cargo --version
rustc --version
node --version
```

## Part A — CLI, offline (must all pass)

### A1. Version and schema

```powershell
milo --version
```

Pass: prints `milo <version>` + `command_schema_version`.

### A2. Dependency inventory (SBOM)

```powershell
milo sbom --workspace .
```

Pass: exit 0; writes `docs/verification/sbom-<stamp>.cyclonedx.json`
(CycloneDX 1.5, deterministic serial, 0 invented licenses).
Inventory only — exit 0 is NOT a health verdict.

### A3. IaC validation, negative control included

```powershell
milo iac --workspace .
mkdir $env:TEMP/milo-demo-iac; Set-Content $env:TEMP/milo-demo-iac/Dockerfile "FROM ubuntu"
milo iac --workspace $env:TEMP/milo-demo-iac; echo "exit=$LASTEXITCODE"
```

Pass: clean tree → exit 0; Dockerfile-only dir → findings listed
with rule ids, exit 1 on errors (warnings never fail). Temp dir
deleted afterwards.

### A4. Governance bundle

```powershell
milo docs --workspace .
```

Pass: exit 0; writes `docs/verification/docs-<stamp>.md` with the
threat model (25 threats) + review queue sections.

### A5. Review lifecycle (temp dir, deleted afterwards)

```powershell
$w = Join-Path $env:TEMP "milo-demo-rv"; git init $w 2>$null
milo review --workspace $w --branch milo/demo/x --title "Demo" --diff-stat "1 file changed, 10 insertions(+)"
milo review --workspace $w
milo review --workspace $w --show rv-1
milo review --workspace $w --decide rv-1 --accept --note ok
milo review --workspace $w --decide rv-1 --accept --note again # must FAIL (terminal)
```

Pass: submit/list/show/decide exit 0; second decide exits 1
(terminal immutability). Queue file: `<w>/.milo/reviews.json`.
Prune check: `milo prune --workspace $w --keep 128` exits 0,
removes 0 (nothing decided-old), pending untouched.

### A6. Scheduler lifecycle (temp dir, deleted afterwards)

```powershell
$w = Join-Path $env:TEMP "milo-demo-sched"
milo sched --workspace $w list
milo sched --workspace $w add --cron "0 2 * * *" --task nightly
milo sched --workspace $w run-once
milo sched --workspace $w remove sch-1
milo sched --workspace $w add --cron "bad cron" --task x # must FAIL with field error
```

Pass: add/list/run-once/remove exit 0 (`rv-1<=sch-1` fired);
bad cron exits 1 naming the field.

### A7. Requirements coverage (fixtures, temp dir)

Needs a valid `Mission` JSON and an `EvidenceSnapshot` JSON (see
`crates/core/src/mission.rs` + `EvidenceStore::save` for the
schemas — hand-written fixtures must validate via
`mission.validate()` semantics or the command fails closed):

```powershell
milo coverage --mission <mission.json> --evidence <evidence-snapshot.json>
milo coverage --mission "" --evidence "" # must FAIL naming --mission
```

Pass: exit 0 + `coverage-<stamp>.json` (`requirements`,
`supported_or_probable`, `refuted`, `rows`); missing inputs are
errors, never empty success.

### A8. Phase-1 gate (crate dir, Windows network gap documented)

```powershell
Push-Location crates/core; milo doctor; Pop-Location
```

Pass: PASS 7/8 with 1 documented Windows-network skip (see
`STATUS.md`). From the workspace root the threat-model suite
expects `./src` — known layout assumption, run from the crate dir.

### A9. Regression gate (workspace root, slow)

```powershell
milo regress --workspace . --json > regress.json
```

Pass: exit 0 on a green suite (deterministic detector, no model
calls despite the accepted `--provider` flag); exit 1 names
failing suites. Full `cargo test --workspace --locked
--no-fail-fast` underneath — allow wall-clock time (minutes),
60 min CI timeout applies. `regress.json` carries `verdict`,
`new_failures/new_test_failures/still_failing/flaky` with ids.

## Part B — Desktop (human or harness, WebView required)

No WebView exists in headless CI; these are click paths with
observable outcomes, not automated asserts.

> NOTE (10/2026, minimal surface): the panel workbench described in
> B1–B3 (file tree, workspace bar, inspector/bottom panels, titlebar
> provider switches, interactive terminal, timeline) was replaced by
> a chat-centric surface: sidebar (New chat, Recent, Folder, Theme),
> one composer (slash works during runs), status line, the action
> surface (Ctrl+K), inline approval/exec-confirm cards, masked vault
> modal. Equivalent demo path: vault create/unlock → New session →
> Choose folder → send message → consent/approval cards inline →
> click Status / Diff / Verify / Evidence / Coverage in the action
> surface; each answers inline with real bounded data. Stubs sit in
> their own `Unavailable` section and answer `ok=false` with a reason.
> No terminal panel (PTY IPCs remain); no provider switch (status text
> only); no timeline panel (events inline). Steps below kept for history.

> ACTION SURFACE (AAA-9), corrected 22.10.2026: every working command is
> reachable from two places, and neither of them is a row of buttons on the
> page. The backend sends each registry entry with a `section` (not a
> `group`) and a one-word `label`; the palette (`Ctrl+K`) lists the live
> commands as launcher entries, and the slash menu (`/` in the composer)
> groups them under the section names the backend sent — Session, Plan,
> Changes, Quality, Security, Inventory, System, Unavailable — without the
> UI knowing what a command does, and without a second IPC. Clicking an
> entry sends the command; typing a slash remains possible but is never
> required. A command that needs an argument (`/plan <goal>`) focuses the
> composer prefilled instead of firing a call that would only bounce a
> usage error. A stub is not in the palette at all and is dimmed in the
> slash menu, with the backend's own reason as its tooltip.

### B1. Launch and bind

Start `milo-desktop` → first run offers vault creation (double
prompt, backend minimum length, mismatch aborts visibly) →
choose folder → file tree populates, workspace bar shows the path,
`snapshot: fresh` (or STALE with a count when the vault is locked).

### B2. Honest panels

* Sidebar: Mission / Files (Explorer + Chats + Projects, Chats
  per Projekt filterbar, neue Chats im aktiven Projekt) / Search /
  Sessions / Changes / Verification / Source Control / Agent /
  Deployments / Security / Evidence / Model / Settings — every panel
  shows backend data or an explicit UNVERIFIED empty state.
* `/security`, `/sbom`, `/iac`, `/reviews`, `/docs`, `/plan`,
  `/diff`, `/verify`, `/branch`, `/log`, `/context`, `/evidence`,
  `/coverage`, `/sched`, `/agents`, `/skills` answer with
  real bounded data; every registered stub answers `ok=false` with
  a reason and is listed under `Unavailable`.
* Theme toggle dark/light; the action surface lists every working
  command (labels come from the backend, not the UI);
  terminal spawns, shows exit codes, kills cleanly.
* Vault: Lock (terminal dies too) → `vault is locked` +
  STALE snapshot; Unlock with wrong/empty/cancelled password
  fails visibly.
* Provider honesty: before the backend answers, the status bar reads
  `provider: ?` and both provider switches (titlebar + Settings) are
  disabled; after `get_provider` succeeds the confirmed provider shows
  and switches enable. No switch ever displays an unconfirmed provider.
* Chat delete: hover a chat row (sidebar or Sessions) → `×` →
  confirm deletes via `delete_chat` (refused with a typed error while
  a run is active); deleting the active chat clears selection, open
  files and its shell.

### B3. Consent flow

Start a mission on a bound workspace → mutating steps raise the
consent dialog → Deny/Esc mutates nothing → Approve proceeds →
timeline shows the real events (`consent_auto_denied`,
`role_started/finished`, `graph_task_rolled_back` as they occur).

### B4. Review execution with consent

`/reviews` → `/execute <id>` → approval dialog shows the exact
request plus its TTL (~10 min, then fail-closed with re-issue
instruction) → Approve merges (2-parent commit, hash evidence) →
second Approve is refused (single-use); a second `/execute` in between
unbinds the older dialog (approve then fails closed on slot mismatch);
Deny/Esc mutates nothing; stale approvals (>10 min) expire with
re-issue instruction.

## Non-goals (explicitly NOT in this demo)

* No model calls, no benchmarks, no competitor comparison.
* No MicroVM proof (mock backend in CI), no updater/signing,
  no SSO/cloud, no scheduler daemon, no cost-ceiling demo.
* `milo bench` / `milo bench-real` need a model or Ollama and
  are excluded from the offline pass.

## Artifact checklist (what "done" leaves behind)

* `docs/verification/sbom-*.json`, `docs-*.md`
  (A2/A4, committed only if the operator wants them).
* `regress.json`-style outputs stay in temp dirs (deleted).
* This file unchanged by the run (plan, not log).
