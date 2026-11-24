# Milo

**Local-first autonomous engineering system.**

> **Current status: pre-release, developer access only.** This repository is
> real, buildable software — not a prototype sketch. It is *not* yet a
> production release, and it has not been validated against market leaders
> on a reproducible benchmark. See [STATUS.md](STATUS.md) for an honest
> accounting of what works, what is proven, and what is not.

> **Isolation claim — re-verified against source, 19.10.2026.** An
> earlier revision of this file recorded three caveats here. Two of them
> are **stale and have been retracted**; one still stands. All three
> were re-checked by reading the call graph, not by trusting this
> paragraph.
>
> * **RETRACTED — "`sandbox::apply` has no production caller."** It has.
>   The single enforcement point is `crates/core/src/isolation.rs`
>   (`IsolationEnforcer::enforce` / `enforce_once`, which calls
>   `sandbox::apply` at `isolation.rs:1500`). It is reached from three
>   production surfaces: `crates/cli/src/lib.rs:942` and `:1233`, and
>   `apps/desktop/src-tauri/src/main.rs:1447`. On refusal the CLI stops
>   and the desktop aborts the run with the reason pushed to the UI
>   (`main.rs:5517-5533`).
> * **RETRACTED — "`microvm_firecracker.rs` has zero call sites."** It is
>   imported by the production boot path in `isolation.rs:1854`
>   (`FirecrackerClient` / `ClientState`), which is what
>   `IsolationEnforcer::new` installs as the default `MicroVmRuntime`.
>   It is `#[cfg(target_os = "linux")]` and fails closed on every other
>   host (`availability()` returns `Unavailable` outside Linux), so on
>   Windows/macOS the tier is refused rather than simulated.
> * **STILL TRUE — "a Job Object is not a filesystem sandbox."** Windows
>   offers no filesystem confinement at user privilege.
>   `sandbox/windows.rs` records `windows_fs_isolation` as a **required**
>   mechanism that does not install, which makes every Windows proof
>   `is_verified() == false` and caps the signed attestation at SLSA L2.
>   Operators who need L3 run the CLI on Linux or in WSL.
>
> What is true in general: subprocess execution is bounded by
> `tools::HARD_COMMAND_TIMEOUT_SECS` and an environment allowlist, and
> process-tree limits on Windows come from a Job Object. What is *not*
> true: that a Windows run confines the filesystem.

---

## 1. What Milo is

Milo takes a natural-language instruction and runs the full engineering
cycle around it: plan, implement, test, repair, and evidence. It is a Rust
engine (`milo-core`) with two front-ends — a terminal CLI (`milo-cli`) and a
Tauri desktop app (`milo-desktop`) — that share one implementation so the two
cannot drift.

The design centre is **verification**. A run is not "done" because a model
said so; it is done when an acceptance gate, evidence bundle, and signature
chain agree. Every production code-execution path goes through one
enforcement point (`isolation::IsolationEnforcer`), which applies the
strongest isolation the host can actually provide — Landlock + seccomp on
Linux, `sandbox_init` on macOS, a Job Object on Windows — and **refuses the
run** rather than degrading silently when the requested tier cannot be
established; run attestations are signed, while release-artifact signing keys
are still pending (see STATUS.md §5). Read the box above the repository
layout before describing what a given platform does and does not confine.

## 2. Repository layout

```
.
Cargo.toml                 Workspace root. SINGLE source of truth for
                           membership, shared deps, lint policy, and release
                           profiles. Explains why each profile setting
                           exists — read it before changing one.
Cargo.lock                 Committed. Reproducible builds.
LICENSE                    Proprietary. See APPENDIX A inside the file for
                           why it resolved this way.
Makefile                   every recurring command (`make ci`, `make help`)
deny.toml                  cargo-deny policy: advisories, bans, licence
                           allow-list, source allow-list.
rust-toolchain.toml        toolchain pin + reasons for pinning.
rustfmt.toml               formatter config, enforced in CI.
.editorconfig              cross-editor whitespace consistency.

crates/
  core/                    milo-core — the engine (~150 modules, see
                           `src/lib.rs` for the canonical list).
  cli/                     milo-cli  — `milo`. Thin translation layer over
                           `milo_core::commands`; contains no business
                           logic, so the CLI and the programmatic API share
                           one implementation. Zero `unsafe`.

docs/
  HARDENING.md             Production gates: the `unsafe` allowlist, the
                           kill-switch execution gate, secret redaction, and
                           release-artifact signing. What each one actually
                           guarantees, what it deliberately does not, and
                           which test proves it.
  STALENESS_FENCE.md       When a cached tool result may be served, and what
                           proves it is still true: the three-layer fence
                           (revision / path epoch / stat-or-digest), scope
                           and invalidation rules, configuration, and the
                           limits stated plainly.

apps/
  desktop/
    ui/                    Frontend. Plain HTML/CSS/JS — no build step, no
                           node_modules, no bundler. files:
                             ide.html    (canonical surface: 8 rail views)
                             index.html  (redirect shim onto ide.html)
                             ide.js      (canonical frontend logic)
                             ide.css     (canonical stylesheet, monochrome)
                             app.js      (legacy, retained on disk, unloaded)
                             style.css   (legacy, retained on disk, unloaded)
    src-tauri/             milo-desktop — the Tauri shell. THE canonical
                           desktop package.

scripts/
  gen-icons.ps1            Renders milo.png into the full Tauri icon set.
  verify-icons.ps1          Independently re-parses and validates the
                           generated icon containers. 34 checks.
  reconcile.sh             Legacy Bash variant of the check-report
                           (unreferenced — canonical is `make reconcile`
                           via `crates/core/xtask`).

.github/workflows/         CI. See section 6.
```

> **There is exactly one desktop package.** `apps/desktop/src-tauri/` is the
> only workspace member under `apps/`. An older duplicate surface
> (`apps/desktop/Cargo.toml`, `apps/desktop/src/`, and a Tauri config file
> misnamed `apps/desktop/Cargo.json`) was removed — it was not referenced by
> the workspace, by CI, or by any source file. If you are looking for the
> desktop entrypoint, it is `apps/desktop/src-tauri/src/main.rs`.

### Desktop surface

`ide.html` is a rail plus a workbench. The rail has eight destinations, and
each one is a real view fed by real IPC — not a tab that only looks
switchable:

| View | Source of truth |
|---|---|
| Chat | `send_message`, `ide_snapshot`, `agent-event` (stamped per chat) |
| Dateien | `list_dir_tree`, `read_file_ipc`, `write_file_ipc`, `create_file_ipc`, `agent-event:diagnostics` |
| Modelle | `model_catalog` (the canonical `model_fabric` registry, not a second list) |
| Benchmarks | `bench_overview` (recorded reports only) |
| Tools | `connect_status`, `connector_add`, `connector_remove`, `mcp_reload` |
| Plugins | `plugins_status` |
| Abo | `account_*`, `billing_*` |
| Setup | `set_workspace`, `workspace_clone`, `workspace_rights*`, `set_mode` |

Several projects can run side by side: every chat is its own tab with its own
workspace, and each `agent-event` carries the chat that owns it. The model
strip downloads any `ollama`-backed descriptor with one click and marks the
zero-cost ones `free`; a model without a benchmark record is shown as "not
measured", never as zero. Every mutating file operation goes through one
backend gate (`guard_workspace_write`), so the file view cannot write during
a live run or into a sealed chat - and says so in words when it refuses.
The full mapping and the honesty rules are in
[`docs/UI_SURFACE.md`](docs/UI_SURFACE.md).

## 3. Requirements

| Dependency | Version | Notes |
|---|---|---|
| Rust | **1.99.0** (pinned by `rust-toolchain.toml`) | MSRV is 1.75 but the pinned toolchain is what builds and tests the tree. Use `rustup show`. |
| Cargo | 1.99.0 (ships with rustc) | |
| components | `rustfmt`, `clippy` | CI enforces both. `rustup component add rustfmt clippy`. |
| Git | any | `git2` is linked in. |
| Node.js | 20+ | **Optional.** Only for `node --check` on the frontend. No `npm install` — there is no package.json and no dependency tree. |
| System linker | MSVC or GNU | `git2` and `reqwest` build native code. On Windows, install "Desktop development with C++" in the VS Build Tools. |

Optional, for isolated execution rather than the mock backend:

* Linux: Firecracker + KVM for real MicroVMs.
* A local model endpoint on `http://localhost:11434` for offline coding.
* Docker or Kubernetes for `milo deploy`.

### 4. Build and test

```bash
# Fast dev loop — default-members only (core + cli). The desktop shell is
# excluded because it takes minutes to build and needs system WebView.
cargo check --workspace --locked

# The full workspace, including the desktop shell and ALL test targets.
# THIS is what CI runs and what the exit gate requires.
cargo test  --workspace --all-targets --locked --no-fail-fast

# Documentation tests — run separately because --all-targets excludes them.
cargo test  --workspace --doc --locked

# Release build with the hardened profile (fat LTO, overflow-checks, panic
# on overflow, no symbols).
cargo build --workspace --release --locked

# Everything at once, in order, stopping at the first failure.
make ci
```

Run a single file's tests:

```bash
cargo test -p milo-core --lib execution_ticket
cargo test -p milo-core --lib -- --nocapture phase1
```

### 5. Test tiers

| Tier | Command | Notes |
|---|---|---|
| Unit | `cargo test --workspace --all-targets` | ~5000 tests. |
| Doc | `cargo test --workspace --doc` | Every doc comment example is compiled and run. |
| Integration | `cargo test -p milo-core --lib phase1` | cross-module contract and integration suites. |
| Slow/Ignored | `cargo test --workspace --tests --locked -- --ignored` | Long-running benches and fault-injection. Not part of `make ci`. |

### 6. CI

Six workflows live in `.github/workflows/`:

| Workflow | Runs | Fails on |
|---|---|---|
| `ci.yml` | fmt, clippy `-D warnings`, test matrix, MSRV 1.75, dist build, audit, deny | any job |
| `phase1.yml` | Security boundary: threat model, injection, cross-platform, slow tests | any job |
| `phase1-exit-gate.yml` | The documented exit gate (see below) | any job |
| `release.yml` | cargo-dist build, sign, attest, publish | any job |
| `continuous-eval.yml` | Benchmark, regression, critic-self, mutation | scheduled |
| `dependabot.yml` | weekly dependency bumps | — |

**The Phase-1 exit gate** (`phase1-exit-gate.yml`) is the authoritative list of
what must pass, and it is the closest thing in the tree to a definition of
"done":

```bash
cargo check  --workspace --all-targets --locked
cargo test   --workspace --all-targets --locked
cargo test   --workspace --doc             --locked
cargo build  --workspace --release         --locked
```

### 7. Configuration

Copy the template and set values. `.env` is gitignored and must never be
committed.

```bash
cp .env.example .env
```

| Variable | Meaning |
|---|---|
| `MILO_DEEPSEEK_KEY` | API key for the primary provider. Never commit. |
| `MILO_DEEPSEEK_MODEL` | Model id, read by two layers with different contracts: transport (CLI twins + desktop) defaults to `milo_core::llm::DEFAULT_DEEPSEEK_MODEL` (`deepseek-chat`); unknown ids warn and send as asked, never silently substituted. Fabric routing (`CanonicalKeys`) defaults to `deepseek-v4-flash` and builds NO adapter for unknown ids (fail-closed). Live API id unverified — see STATUS. |
| `RUST_LOG` | `error` \| `warn` \| `info` \| `debug` \| `trace`. Structured logs go to **stderr**; machine output goes to **stdout**. |

### 8. Security model in brief

* **Fail closed.** A missing capability is a denial, not a fallthrough.
* **Isolation at three levels**, in increasing strength: mocked backend
  (tests) → Linux namespaces + seccomp → Firecracker MicroVM + KVM.
* **Provenance.** Signed attestation chains with dependency hashes,
  builder identity, toolchain fingerprint, and environment digest.
* **Least privilege.** Named capabilities, not ambient authority.
* **Secrets.** `.env` gitignored; secret brokering and scanning built in.

Read [SECURITY.md](SECURITY.md) for the full model and the threat list.

### 9. Licensing

**Proprietary, all rights reserved.** Copyright (c) Milo. See [LICENSE](LICENSE),
including its Appendix A explaining how this was decided and how to reverse it.

Dependency licences are allowed only if they appear in `deny.toml`. A
dependency outside that allow-list fails the build.

### 10. Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
