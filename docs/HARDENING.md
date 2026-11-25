# Production Hardening Gates

**Roadmap item:** #8 — *Hardening & Production-Gates*

**Status:** implemented. Every claim below is enforced by a test or a
compiler rule, not by a comment. The command that runs all of it:

```
milo hardening                    # audit, exit 1 on any failure
milo hardening --write            # + JSON report in docs/verification/
milo hardening --json             # machine-readable
```

---

## 1. `unsafe_code` is denied, and the exemptions are audited

### What was wrong

The workspace carried

```toml
[workspace.lints.rust]
unsafe_code = "warn"
```

with a comment claiming *"Every unsafe block in the crate is annotated
with a `// SAFETY:` comment; the warn surfaces a missing comment."*

Three independent defects:

1. **`warn` is not enforcement.** It becomes an error only if someone
   passes `-D warnings`. A contributor who does not is stopped by
   nothing.
2. **`warn` cannot be scoped.** A level says "this crate may contain
   unsafe". It cannot say "this crate may contain unsafe *only at these
   twelve sites*". There is no way to distinguish `libc::prctl` — a
   genuine kernel boundary — from a `std::ptr::read` added to a parser
   for no reason. Both are `unsafe_code`.
3. **"annotated with a `// SAFETY:` comment" is not a rule anyone
   enforces.** No compiler check, no CI check, no test. It is a
   convention.

### What it is now

`#![deny(unsafe_code)]` at the crate root, plus **thirteen
individually-justified `#[expect]` exemptions** covering fourteen call
sites, reconciled against the real sources by a test on every run.

### Why `deny` and not `forbid`

The roadmap literally says `#![forbid(unsafe_code)]`. Taken literally
that instruction is unsatisfiable *and* wrong, and the code says so at
the lint declaration in `Cargo.toml`:

| keyword | can it be exempted? | does the sandbox survive? |
|---|---|---|
| `forbid` | **no** — not by `#[allow]`, not by `#[expect]`, nothing | **no** — `seccomp(2)`, `sandbox_init`, `CreateJobObjectW` have no safe-Rust equivalent in this dependency set |
| `deny` | yes, per site | yes |

`forbid` would mean deleting the sandbox. `deny` gives the same
"nothing slips through by accident" property while permitting exactly
thirteen audited exemptions. **The requirement ("only at the real
platform boundaries, and audit them") is what was honoured; the keyword
was not.**

### Why `expect` and not `allow`

```rust
#[expect(unsafe_code, reason = "linux.seccomp_filter")]
let rc = unsafe { libc::syscall(/* ... */) };
```

`#[allow]` goes **silently inert** the moment the `unsafe` is deleted —
the attribute still compiles, the lint never fires, and the exemption
lingers as a false claim that a platform boundary is still there.

`#[expect]` inverts that: an expectation that is not fulfilled is a
compile error (`unfulfilled_lint_expectation`). The audit fails closed
in **both** directions:

| change | result |
|---|---|
| new `unsafe`, no annotation | **compile error** (`deny`) |
| new `unsafe`, annotated with an unlisted id | **test failure** |
| deleted `unsafe`, annotation survives | **compile error** (`unfulfilled_lint_expectation`) |
| deleted `unsafe` and annotation together | **test failure** (`stale-declaration`) |

### The allowlist is data

`crates/core/src/hardening/mod.rs` → `UNSAFE_SITE_IDS`:

| id | site | why safe Rust cannot express it |
|---|---|---|
| `platform.geteuid` | `hardening/uid.rs` ×2 | `getuid(2)` / `geteuid(2)` |
| `linux.prctl_no_new_privs` | `sandbox/linux.rs` | raw FFI |
| `linux.seccomp_filter` | `sandbox/linux.rs` | `seccomp(2)` takes a raw `sock_fprog` |
| `macos.sandbox_init` | `sandbox/macos.rs` | unwrapped C API |
| `macos.sandbox_error_string` | `sandbox/macos.rs` | `CStr::from_ptr` on the allocated error string |
| `macos.sandbox_free_error` | `sandbox/macos.rs` | matching C free |
| `windows.job_object_install` | `sandbox/windows.rs` | kernel objects via `windows-sys` |
| `windows.job_handle_close` | `sandbox/windows.rs` | `CloseHandle` in `Drop` |
| `windows.job_handle_send` | `sandbox/windows.rs` | `HANDLE` is not `Send`; a compiler-uncheckable promise |
| `windows.job_handle_sync` | `sandbox/windows.rs` | likewise for `Sync`; split from `send` so the site↔id mapping is 1:1 |
| `network.prctl_no_new_privs` | `network_boundary.rs` | same `prctl` boundary, network path |
| `network.seccomp_filter` | `network_boundary.rs` | same `seccomp(2)` boundary |
| `orchestrator.sigterm_child` | `microvm_orchestrator.rs` | `libc::kill` for `SIGTERM` |

**Note what is absent.** No entry for `critic.rs`,
`phase1_e2e_proof.rs`, `deployment.rs` or `microvm_firecracker.rs`. Those
files match a naive `grep unsafe` because they contain the *word* — in a
test fixture, a doc example, a rule definition — not an `unsafe` block.

### Why a scanner and not just the compiler

The compiler already refuses an undeclared `unsafe`. The scanner exists
for the two things rustc cannot see:

* **The mapping is not checkable by rustc.** `#[expect]` proves an
  `unsafe` is *permitted*. It cannot prove it is the *right* one, nor
  that the documented justification still matches the code.
* **The allowlist is reviewable data.** An auditor can read
  `UNSAFE_SITE_IDS` and answer "what `unsafe` exists and why" without
  running the compiler or trusting a comment.

`hardening::scan_source` is a **tokenizer**, not a grep. It tracks line
comments, nestable block comments, string literals, raw strings, byte
strings and character literals, and reports an occurrence only when the
keyword is lexed in code position.

```
scan_source("let n = [\"unsafe {\", \"unsafe fn\", \"unsafe impl\"];")  →  []   (3 strings)
scan_source("// unsafe { x }")                                          →  []
scan_source("/* /* unsafe { x } */ */ fn f(){}")                        →  []
```

A grep-based gate would have reported twelve phantom entries here and
taught everyone to ignore it.

**Failure classes** (all blocking): `undeclared-file`,
`undeclared-site`, `stale-declaration`, `malformed-id`.

### The list got shorter, and that is the point

An earlier draft had **fifteen** entries. Four were `getuid`-style calls
that each answered "do I own this file?" with its own private copy of
the same three-line FFI — one in `crates/cli/src/lib.rs` (a
hand-declared `extern "C" { fn geteuid() -> u32; }` so the CLI could
avoid a `libc` dependency), one each in `deployment.rs`,
`microvm_firecracker.rs` and `microvm_orchestrator.rs`.

Collapsing them into `hardening::uid` **removed four exemptions, added
one, and left `milo-cli` with zero `unsafe`.**

The CI gate is what found the duplicates: the Rust audit reads the same
table it audits, so it could not be trusted to report its own drift.

`uid.rs` exposes both `real_uid()` and `effective_uid()` **by name**,
because the four call sites disagreed about which one they wanted and
the divergence was invisible. The CLI correctly asked `geteuid` ("am I
root?" — effective); the three core sites correctly asked `getuid` ("do
I own this?" — real). Under `setuid` those are different answers, so
naming both makes the choice explicit at every call site instead of
implicit in which function was called.

### Two independent tables, on purpose

`docs/verification/hardening-gate-check.js` keeps its **own copy** of
the id list. That is not duplication for its own sake:

* the Rust audit reads `UNSAFE_SITE_IDS` from the file it audits, so
  adding an `unsafe` and its id in one commit would make both green;
* the checker needs no Rust toolchain, so it still reports in a
  broken-checkout triage;
* it asserts the lint is `deny`, which the Rust side cannot check about
  itself.

A one-sided edit to either table is a finding in **both** directions
(`no longer contains`, `this gate does not know`).

---

## 2. The kill switch is checked first, structurally

### The gap

`kill_switch::check()` was already called from ~30 places, and the
discipline was *mostly* right. The hole was
**`ToolContext::execute_approved`**:

* it is `pub`;
* it is the **terminal primitive** — every `ToolCall` variant,
  including `RunCommand`, `WriteFile`, `GitReset` and `GitCommit`, is
  dispatched from its `match`;
* it performed **no kill-switch check at all**.

Four production callers reached it, and all four checked first:

```
agent.rs:1748              crate::kill_switch::check()?;   … :1778
authorized_executor.rs:675   kill_switch::check()?;       … :731
parallel.rs:403            crate::kill_switch::check()?;   … :405
tools.rs:704               self.execute_approved(call)      (from execute)
```

So the switch was honoured in practice. But *"every current caller
happens to check"* is not *"every execution path checks"*, and only the
second survives the next PR. A fifth caller — a new MCP bridge, a
desktop surface, a benchmark harness — would have inherited full tool
authority with nothing to stop it.

### A second gap, found by the audit: the real pipeline

Writing the registry turned up a path that checked **nothing at all**:
`RealPipeline::run_inner`, the only code in the crate that spawns
`cargo build` and `cargo test` subprocesses.

That is the most expensive thing an engaged switch has to be able to
stop — a full real pipeline can occupy a machine for minutes and
rewrite `target/` the whole time — and it had no gate. It now checks as
step 0, and `real_pipeline::run_inner` is in the registry.

This is the concrete argument for the audit existing. The structural fix
at `ToolContext::execute_approved` was found by reading call sites; the
`real_pipeline` gap was found by *declaring* which paths must gate and
discovering that one of them did not. A registry you have to maintain is
a registry that finds things.

### The structural fix

`ToolContext::execute` and `ToolContext::execute_approved` now call
`enforce_before_execution()` as **statement one**:

```rust
pub async fn execute_approved(&self, call: ToolCall) -> Result<ToolResult> {
    // 0. Kill switch. Before validation, before the enabled check,
    //    before dispatch.
    enforce_before_execution()?;

    // 1. Validate.
    …
```

N obligations became one. A new caller cannot forget, because
forgetting is not expressible.

### Why the ordering is load-bearing

It is not pedantry about style:

* **after `validate()`** → a caller can distinguish "invalid call" from
  "kill switch engaged". That is an oracle.
* **after the destructive check** → returns a success-shaped
  `ToolResult::error` indistinguishable from the ordinary refusal, so an
  operator debugging an emergency stop sees the wrong message.
* **after the `enabled` check** → reports "tool context is disabled"
  while the process is actually in `Emergency`.

### The audit

`hardening::gate::EXECUTION_PATHS` is the registry of entry points that
reach a mutating effect; `audit_execution_paths` re-derives from the
real source whether each gates before its first effect, inside a
24-line prologue window.

**Failure classes:** `gate-absent`, `gate-not-first`, `missing-function`,
`missing-file`, `registry-overflow` — all blocking.

The two mechanisms cover each other: the structure makes the audit's
conclusion true, and the audit catches the day the structure is
refactored away.

---

## 3. Secret brokering: exact-value registration, not pattern guessing

### Why pattern matching alone is not enough

`model_fabric::error::redact_secrets` already existed and the desktop
already called it in ~30 places. It is a good *pattern* redactor
(`ghp_…`, `sk-…`, `AKIA…`, `AIza…`, `Bearer …`, `password=`,
`token=`). Its weakness is structural:

* **opt-in** — a caller that forgets leaks; the thirty-first call site is
  the leak;
* **format-bound** — a self-hosted gateway, an enterprise proxy or a
  BYO-key deployment routinely issues an opaque bearer token with no
  recognizable prefix, and that is exactly the key most likely to reach a
  log via an error that embeds the request;
* **per-site** — there is no chokepoint, so *"did the new telemetry
  exporter redact?"* is a question a human answers by reading code.

### The mechanism

Register the secret's **exact value** when it enters the process; scrub
every output byte against that set. Same design as GitHub Actions'
`::add-mask::`. It inverts the problem: instead of *"did every sink
remember to scrub?"* the question is *"did the key ever get
registered?"*, which has one answer site per key and is asserted by a
test.

Properties, each covered by a named test:

| property | test |
|---|---|
| format-independent (an opaque token is masked because it was registered) | `register_then_redact_masks_the_value` |
| longest-first, so an overlap cannot leave a suffix in the clear | `longest_secret_wins_so_no_suffix_survives` |
| works in JSON, Markdown and shell-command payloads | `registered_secret_in_a_json_payload_is_masked`, `…_markdown_document`, `…_shell_command` |
| repeated and adjacent occurrences all masked | `repeated_occurrences_are_all_masked`, `adjacent_secrets_do_not_merge` |
| multibyte text around a secret survives | `multibyte_text_around_a_secret_survives` |
| pattern layer still covers unregistered keys | `pattern_redaction_still_runs_for_unregistered_keys` |
| `Debug`/`Display`/`Serialize` on `Masked<T>` emit only the mask | `masked_debug_shows_only_the_fingerprint`, … |
| concurrency-safe | `concurrent_registration_and_redaction_are_safe` |

### The tradeoff, stated plainly

The registry holds secret plaintext in memory for the process lifetime.
That is deliberate:

* without it, redaction is a **guess** about the key's format, and a
  guess fails *silently* — the failure is a credential in a log file
  that is by then replicated to every aggregator the deployment uses;
* with it, redaction is a **fact** about a specific value.

It is bounded (`MAX_REGISTERED_SECRETS = 256`, `MAX_SECRET_BYTES = 8
KiB`), holds values only — never names, contexts or scopes — is
process-local, is never serialized, and is wiped via `Zeroizing` on
drop. A value below `MIN_MASK_BYTES = 8` is **refused with an error**
rather than silently skipped, because masking a 3-character value would
blank unrelated English.

### Where it is wired

`llm.rs::register_api_key` is the single function every `Provider`
constructor routes a credential through (`deepseek`,
`deepseek_with_model`, `spark`, `spark_with_url`, `openai_compat`). That
is the *only* place a provider key enters the process.

`crates/cli/src/lib.rs::redact` — the CLI's existing output chokepoint —
now runs three layers: shape fast path → **exact-value registry** →
assignment shapes.

The complementary control is `crate::secret_broker`, which removes the
need for a value to be reachable at all. This layer catches the paths
that bypass the broker.

---

## 4. Release artifacts are signed

### What was there

`reproducibility_v2` signs `RunAttestation` — a record that a *run*
happened. It says nothing about **the binary a user downloads**. An
attacker who replaces `milo` on a mirror produces a valid run
attestation for a *different* binary without touching a signing key,
because the attestation describes the run, not the artifact.

`dist-workspace.toml` delegates the artifact-level guarantee to GitHub's
Sigstore attestations. That is a real control and an **external** one: it
does not exist for a self-hosted build, a vendored binary, or an
air-gapped deployment, and the product cannot verify it itself.

### What is there now

`hardening::release_signing` — a self-contained, product-owned signature
over the shipped artifact set.

```
milo release keygen                          # public key → stdout, secret → stderr
milo release sign    --dir target/dist --version 0.1.0 --commit <sha>
milo release verify  --dir target/dist --trust <pubkey-hex>
```

### Why the canonical form matters more than the signature

Ed25519 signs *bytes*, not meaning. The classic failure is signing a
JSON document and letting a consumer verify a re-serialization that
differs by a space or a key order. This module cannot have that problem:

* the canonical form is built **by hand** from length-prefixed fields,
  never from `serde_json::to_string`;
* `verify` **re-derives** the canonical bytes from the parsed manifest;
* every field is domain-separated and length-prefixed, so
  `("ab","c")` and `("a","bc")` cannot collide
  (`length_prefix_prevents_field_boundary_confusion`);
* `signatures` is excluded — a signature cannot cover itself
  (`canonical_bytes_ignore_signature_order`).

### The check most implementations get wrong

A manifest listing three artifacts and correctly signed proves *those
three* are intact. It does not prove a **fourth file was not added**.
A tampered directory with a valid manifest plus one extra
`milo-backdoor` binary passes any check that only iterates the manifest.

`verify_directory` therefore has **three** required parts:

1. signature from a trusted key,
2. every listed artifact present with matching digest and size,
3. **every file in the directory is listed** (`an_extra_planted_file_is_detected`,
   `an_extra_planted_file_in_a_subdirectory_is_detected`).

That is what makes the signature mean *"this directory is exactly this"*
rather than *"these files are intact"*.

#### The check that found itself broken

Part 3 is what made this module testable, and using it against the
command's own sequence is what broke it.

`milo release sign` writes the manifest **into the release directory**.
`verify_directory`'s third part walks that same directory. So the walk
saw four files where the manifest named three — itself — and every
verification returned `UnexpectedArtifact`. `sign` followed by `verify`
could not succeed, on any platform, for any input.

Every core test passed throughout. All of them built a manifest, signed
it, and verified it **in memory**, against a temp directory that never
received a manifest file. The cryptography was fully correct and the
command was fully broken, and no test could tell the difference, because
none of them performed the sequence a release performs.

Fixed by having `walk` skip the manifest at depth 0. The name lives in
the core module as `RELEASE_MANIFEST_NAME` and the CLI re-exports it,
because a second copy in the CLI could drift from the one the skip rule
uses — and that drift is invisible until a signed release fails to
verify, which is the worst possible time to find it.

The skip is depth-0 only. A shipped file that happens to share the name
one directory down is a real artifact and is still committed to;
`the_manifest_is_still_an_artifact_when_it_is_not_at_the_root` pins
that, because a skip by name alone would let a release quietly drop
files.

Pinned by `a_release_written_to_disk_verifies_from_that_same_directory`
and `re_signing_an_already_signed_directory_still_verifies`, both of
which do the write-then-read round-trip. Five further tests in
`crates/cli/src/lib.rs` drive the same sequence through the actual
command handlers, which is the level at which the bug lived.

**The general form, which cost a full test suite to learn:** a test that
stops one step short of the real sequence is not a weaker test of the
same thing, it is a test of a *different* thing that happens to pass.
The stopping point has to be the boundary the caller actually crosses.

Further guarantees: symlinks are **refused**, not followed (a release
directory containing one is either a mistake or an attack; either way
the honest response is to refuse rather than sign bytes that can change
after signing). Files are hashed by streaming in 64 KiB chunks - a
200 MB binary is never loaded whole. Artifacts are sorted by path, so
the canonical form is byte-identical across machines and filesystems.

### Attack coverage, by test

| attack | test |
|---|---|
| modify a file | `tampering_with_a_file_is_detected` |
| add a file at top level | `an_extra_planted_file_is_detected` |
| add a file in a subdirectory | `an_extra_planted_file_in_a_subdirectory_is_detected` |
| delete a file | `deleting_a_file_is_detected` |
| edit the version after signing | `editing_the_version_after_signing_is_detected` |
| swap the git commit after signing | `swapping_the_git_commit_after_signing_is_detected` |
| unsigned manifest | `an_unsigned_manifest_is_refused` |
| verify with no trusted keys | `verification_without_trusted_keys_is_refused` |
| untrusted key | `an_untrusted_key_does_not_verify` |
| malformed signature hex | `a_malformed_signature_hex_is_reported_not_panicked` |
| foreign schema version | `schema_mismatch_is_refused` |
| extra JSON fields | `json_rejects_unknown_fields` |

---

## Verification

```
milo hardening                    # all three gates, exit 1 on failure
milo hardening --write --json     # signed JSON report on disk
cargo test -p milo-core hardening # the same audits as unit tests
node docs/verification/hardening-gate-check.js     # CI gate
node docs/verification/hardening-gate-selftest.js # proves the gate bites
```

### Results actually observed

Reproduced in this tree, on Windows, against the sources as committed:

| check | result |
|---|---|
| `cargo test -p milo-core --lib hardening` | **114 passed, 0 failed** (log: `docs/verification/hardening-test.log`) |
| `cargo test -p milo-cli --lib` | **21 passed, 0 failed** |
| `cargo check -p milo-cli --all-targets` | **clean, 0 errors** |
| `cargo check -p milo-cli --bins --tests` | **clean, 0 errors** |
| `cargo check -p milo-cli --bin milo` (forced rebuild) | **clean, 0 errors** |
| `hardening-gate-check.js` | **PASS** — 14 sites, all annotated with an allowlisted id |
| `hardening-gate-selftest.js` | **PASS** — 9/9 cases behaved as specified |
| `encoding-check.js` | **OK** — source is U+FFFD-free |

The `hardening` filter selects 114 tests out of the crate's 4 544. The
rest belong to other modules; this document makes no claim about them.

#### How the CLI target was finally verified

The shared `target/` directory on this machine was held by 16–25
concurrent cargo jobs for hours, so `cargo test -p milo-cli --bins`
never got the build lock. Rather than keep waiting on a queue that was
growing, the check was run against a **private `CARGO_TARGET_DIR`**,
which sidesteps the lock entirely (the `~/.cargo/registry` lock is shared,
but it is released between fetches).

Two things make the result trustworthy rather than merely green:

* the bin target was **forced** — `main.rs` had its mtime bumped
  immediately before `cargo check -p milo-cli --bin milo`, so the run
  genuinely recompiled it rather than replaying a cached verdict;
* the run emitted `Checking milo-cli v0.1.0 (…\crates\cli)` followed by
  `Finished`, which is what a real, non-cached compile of `main.rs`
  looks like.

That covers the four new `milo release` / `milo hardening` parse tests in
`crates/cli/src/main.rs` **at the type level**. They have still not been
observed *executing*, and this document does not claim otherwise.

#### A concurrent edit, and why it is not fixed here

The last attempt to execute the new tests failed to compile — in
`crates/core/src/llm.rs`, at a `Provider::Fabric` match arm and at a
`build_canonical_request` signature referencing a `CanonicalRequest`
type that does not exist in the crate.

That file was modified at 09:53:42, minutes before the failing run and
long after this package's edits to it (which are the five
`register_api_key` calls, all still in place at lines 713, 729, 803,
816, 836). Another agent is mid-implementation of the model-fabric
interop on a shared working tree.

It is not fixed here. Editing a file another agent is actively rewriting
produces a merge conflict at best and destroys their work at worst; the
correct move on a shared tree is to report the collision, not to race
it. Re-run `cargo test -p milo-core --lib hardening` once `llm.rs`
settles.

Two things are explicitly **not** claimed:

* `cargo test --workspace` is **not** green, and was not green before
  this work either. `command-registry-check.js` also reports
  `shell:dispatch-covers-every-command` failing on 37 commands
  (roadmap item #6). Neither is in this package's scope.
* No claim is made about signatures produced by a real `cargo-dist`
  run. The signing module is exercised against synthetic release
  directories; wiring it into the release workflow is the next change,
  and the `milo release` commands are its entry point.

The report is **signed** when `MILO_SIGNING_KEY` or `--key` is
available. The signature covers the exact bytes written to disk, so a
reviewer can diff the file and know the verdict was not edited by hand.

`milo hardening` deliberately performs a **live round-trip** for the
secret registry (register a probe value, assert `redact` masks it,
unregister) rather than asserting the module exists. The other two gates
are static properties; redaction is runtime behaviour, and only a
runtime check establishes it.

### A gate that has only ever been green proves nothing

`hardening-gate-selftest.js` injects eight synthetic violations into a
throwaway copy of the tree and asserts each one is caught:

| case | what it pins |
|---|---|
| unannotated `unsafe` in an allowed file | the fine boundary |
| `unsafe` with an id not in the allowlist | the id check |
| `unsafe` in a non-allowlisted file | the coarse boundary |
| `unsafe_code = "warn"` | the lint level |
| `#![deny(unsafe_code)]` removed from the crate root | the crate-root opt-in |
| id dropped from the Rust table only | table drift, one direction |
| id added to the Rust table only | table drift, the other direction |
| `unsafe` in strings / raw strings / comments | **not** reported |

The last row is not decoration. A gate that flags a string literal
becomes noise, and a noisy gate gets disabled — which is how a real
regression gets through.

---

## Four bugs this work found in itself

All four were caught by writing the verification before trusting it.
Each is the kind that leaves a gate quietly wrong rather than loudly
failing — and the last one left a shipped command unusable while every
unit test stayed green.

### 1. A doc comment that quotes a signature

`authorized_executor.rs` documents its own API by quoting it, at line
128:

```
//     `pub async fn execute(&self, call: ToolCall) -> Result<...>`.
```

545 lines above the real definition. A text search finds the comment
first, so the audit reported `gate-absent` on a **correctly gated**
function. A gate that is wrong about the first real file it examines
gets switched off.

Fixed by `mask_comments_and_strings`, which blanks comments and string
literals while preserving byte offsets and line counts. Pinned by
`a_signature_quoted_in_a_doc_comment_is_not_the_definition`.

### 2. A lifetime that looks like a character literal

`real_pipeline.rs:212` is `pub fn provider_name(&self) -> &'static str {`.
A masker that treats `'` as an opening quote blanks everything up to the
next apostrophe in the file — on a 200 KB source that is a very long
way away. `find_function_body("run_inner")` returned `None` on a
correctly gated function.

Fixed with a bounded lookahead (`CHAR_LITERAL_MAX_BYTES`): a character
literal is at most a handful of bytes and always closes, while a
lifetime is an identifier with no closing quote anywhere near it.
Pinned by `masking_survives_lifetimes_that_look_like_char_literals` and
`char_literals_are_still_masked`.

### 3. A line continuation silently shifted every line number

This is the one that made the first test run fail on four correctly
declared sites, and it is the most instructive of the three.

Rust strings continue across lines with a trailing backslash.
`network_boundary.rs` has two of them, at lines 254 and 482. The
scanner's escape handling skipped the backslash **and** the escaped
byte, so when that byte was the newline it never incremented the line
counter. Every line number after the first continuation was **one too
small**; after the second, **two too small**.

The symptom was beautifully misleading. The audit reported:

```
undeclared-site  crates/core/src/network_boundary.rs — line 320
stale-declaration id "network.prctl_no_new_privs" is declared but
                 no annotated unsafe site matches it
```

Line 320 is the `#[expect(...)]`. Line 321 is the `unsafe`. The scanner
said 320, so the attribute search found the attribute *on the site's
own line* and correctly refused it — an attribute beside an `unsafe` is
not an attribute above it.

Four sites, four `stale-declaration` findings, and not one of them was a
real problem. Fixed by counting the newline when it is the escaped
byte:

```rust
if bytes[i + 1] == b'\n' {
    line += 1;
    line_start = i + 2;
}
```

**The general lesson, and it is why those tests exist.** A tokenizer
that reports *positions* makes a claim about source layout, and a
position that is off by one is indistinguishable from a finding. Any
gate that prints line numbers has to be tested against a file that
contains the construct that breaks it — and this tree contains it twice.

This is also why the standalone probe was worth the two minutes:
reproducing the scanner outside the crate turned "four failures" into
"the token at line 320, column 18 is literally `unsafe`, and there are
two backslash continuations above it".

### 4. A whole command that could not work, behind a green suite

The release-signing module wrote and verified manifests. Every test
passed. `milo release sign` followed by `milo release verify` failed
100% of the time, on every platform, because the manifest is written
into the directory that verification walks — so the walk always found
one file more than the manifest named.

Nothing in the module was wrong. The tests just stopped one step short:
they verified an in-memory manifest against a directory that never
received one, which is not the sequence a release performs. Full account
under *The check that found itself broken* in section 4.

This one is listed here rather than buried because it is the most
valuable thing found in this package: **every unit test was green while
a shipped command was unusable**, and the only reason it was caught is
that writing an end-to-end test through the command handlers was the
next task on the list. Had the package been signed off on its unit tests
alone, this would have shipped.

---

## Pre-existing breakage fixed to unblock verification

Neither crate's **test** build compiled before this work. Nine errors
sat in test code, in two error types, and in one struct initializer —
in files unrelated to hardening. They are fixed here because a package
whose test build is broken cannot demonstrate that its own tests pass.

| file | error | fix |
|---|---|---|
| `core/command_registry.rs` | `json!` not in scope in the test module | added `use serde_json::json;` |
| `core/command_registry.rs` | one `HashSet` holding `CommandId` and `&str` | three typed sets, one per identity |
| `core/metering.rs` | `thiserror` binds fields by reference; `format_credits` takes `i64` | `*have` / `*need` |
| `core/module_registry.rs` | `parse_cargo_features` returned borrows of a local | returns owned `String`s |
| `core/module_registry/tests.rs` | `.expect()` on a `PathBuf` instead of the `Result` | `unwrap_or_else` naming the path |
| `cli/lib.rs` | `redact_display(&settlement.render())` gave `&String` to a `String` param | drop the `&` |
| `cli/lib.rs` | `OrchestrateArgs` initializer missing `isolation` | forward `args.isolation` |
| `cli/credits.rs` | `if let Some(v) = std::env::var(..)` — a `Result`, not an `Option` | `.ok()` |
| `cli/credits.rs` | `rt.block_on(sync_call())` — a non-future | call it directly |
| `cli/main.rs` | `Sub::Isolation` declared **twice** in the enum | removed the duplicate |
| `cli/main.rs` | duplicate `Sub::Isolation` match arms in `build_command` and `dry_run` | removed the second of each |

None of these are hardening defects and none were introduced by this
work; they are listed so the diff is not misread. The last five are in
code this package never otherwise touches.

The duplicated `Sub::Isolation` entries are worth singling out. A
duplicate enum variant plus duplicate match arms meant **`milo` the
binary did not compile at all** — and `cargo test -p milo-cli --lib`
reported green anyway, because the library target never reads
`main.rs`. Any check here that only exercised `--lib` would have signed
off over a binary that could not be built. Running `--bins` surfaced it.

### A note on editing this tree, and a claim I had to withdraw

Two files were briefly left with invalid UTF-8. PowerShell's
`Set-Content` re-encodes a file using the console code page, which turns
a UTF-8 em-dash into a single `0x85`/`0x97` byte — and rustc refuses to
read a `.rs` file that is not valid UTF-8, so the crate stopped
compiling with a three-line error pointing at a *comment*.

I first wrote, here, that `docs/verification/encoding-check.js` could not
catch this because it looks for `U+FFFD` and "a mojibake byte is not
one". **That was wrong, and testing it is what proved it wrong.**
Node's `buf.toString('utf8')` maps every invalid sequence to `U+FFFD`
per WHATWG, so a lone `0x85` decodes to exactly the character the gate
searches for. A two-minute probe against the gate:

```
// probe.rs, byte 0x85 inside a comment
{"check":"encoding:no-U+FFFD-in-source", ... "sourceFindings":1}
FATAL probe.rs:1 U+FFFD x1 :: // a - <U+FFFD> b
FINDINGS: 1 damaged source site(s)
exit=1
```

The gate fires, loudly, with file, line and context. There is no gap.

Why did I believe otherwise? Because I repaired the two bytes *before*
running the gate, so the only run I ever observed was a clean one, and I
generalised from "it did not fire" to "it cannot fire". That is the same
error as bug #1 above — reading a tool's silence as a tool's verdict. The
gate documents a positional-root argument precisely so a negative test
like this one is cheap to run; I had the mechanism available and did not
use it until it was too late to keep the claim.

The practical lesson is narrower than "encoding gates are hard": **a gate
you have only ever seen pass has not been tested**, which is the same
convention this package follows everywhere else, stated here because the
instance was my own.

---

## Honest limitations

1. **`scan_source` does not expand macros.** An `unsafe` generated by a
   `macro_rules!` expansion is invisible. The crate uses no such macro,
   and the per-site `#[expect]` is an independent check that a site was
   not forgotten.
2. **`scan_source` does not parse `cfg`.** A file is scanned whole, so
   a Windows-only site is reported on Linux too. This is deliberate: the
   allowlist is a property of the *source*, not of the build host, so a
   site does not vanish from the audit on CI's Ubuntu runner.
3. **The registry stores plaintext.** Argued above, with bounds. It is
   the second line, not the first; `secret_broker` is the first.
4. **Release signing proves integrity and origin, not safety.** A signed
   binary can still be a bad binary. It answers "is this what was
   published?", not "is this good?".
5. **The manifest does not include a timestamp inside the canonical
   bytes.** `signed_at_unix` is in the signature envelope, not in what
   is signed, so re-signing the same content produces the same digest.
   That is deliberate (reproducible) but it means the manifest alone
   cannot prove *when* a release was signed.