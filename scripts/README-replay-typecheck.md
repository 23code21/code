# scripts/replay-typecheck.ps1

> Type-checks (and optionally builds) `milo-core` **without cargo**.
>
> Run:
> - `powershell -NoProfile -File scripts\replay-typecheck.ps1` — type-check the crate
> - `... -Test` — also compile the `#[cfg(test)]` tree
> - `... -LinkTest` — build the test binary and run it
>
> Written 18.10.2026 because `cargo` was unusable in this tree — see
> "Why this exists" below.

## What it is

Invokes `rustc` directly on `crates/core/src/lib.rs` with `--emit=metadata`,
resolving every `--extern` against the artifacts already in
`target/debug/deps`. rustc takes no locks, so it runs while cargo is queued
out.

## Why this exists

This repository is worked on by several sessions at once. Cargo takes two
exclusive locks — the **package cache** and the **build directory** — and
while other sessions plus editor LSPs are hammering them, a `cargo check`
can sit on `Blocking waiting for file lock` indefinitely. A private
`CARGO_TARGET_DIR` avoids the build-directory lock but not the package-cache
one, and a from-scratch target directory does not survive this box either:
`libgit2-sys`, `tree-sitter` and `libsqlite3-sys` finish their build scripts
without writing their output files, and the compile then fails on a missing
`git2/common.h` or `stdlib-symbols.txt`.

The dependency *artifacts*, however, are already on disk — other sessions
have successfully built this crate here. So the check does not need cargo; it
needs rustc plus the `--extern` list.

## What it proves, and what it does not

**Proves:** a real, whole-crate **type-check** of `milo-core` — every module
is compiled, name-resolved and borrow-checked, including code behind `#[cfg]`
attributes that this platform selects, and (with `-Test`) the whole
`#[cfg(test)]` tree. Errors in any module of the crate are reported.

**Does not prove:** linking, code generation, `clippy`, or `rustfmt`. A
green run here is not a substitute for `make ci`; it is a substitute for
*not having any signal at all*.

### `-LinkTest` is not reachable, and it is worth saying why

The obvious next step is to build the test binary and actually run the
tests. **It does not work**, and the reason is a specific, nameable
obstacle rather than "it was hard":

`serde`, `serde_json` and `serde_core` each exist in this tree as **5, 5 and
3 metadata variants respectively, all of the SAME version** (`1.0.229`,
`1.0.151`, `1.0.229`) — they differ only by `-C metadata`, i.e. by the
feature set each was built with. Pick one of each and rustc reports
`there are multiple different versions of crate serde_core in the
dependency graph` while printing the **same file twice** for the "found" and
"expected" trait. It is one crate under two identities, not two crates.

Finding a mutually-consistent triple would let the test tree type-check and
then link. It is not scripted here because each trial is a ~10-minute full
compile on an already-saturated box, and a wrong triple costs a whole run
for nothing. `cargo` resolves this trivially, which is precisely why this is
a harness limitation and not a repository defect.

Until then: **no test in this repository has been executed by this script**,
and it must not be reported as if it had.

## The three traps it already handles

**Unreferenced externs.** rustc rejects an `--extern` whose crate the source
never names, with `error: named argument never used`. Several of
`milo-core`'s dependencies are reachable only through feature-gated modules
(`fastembed` behind `mod-fusion_search`, …), so in a default build they are
genuinely unreferenced. The script derives the set from the source text
rather than a hand-maintained list, because a hand-maintained list is how
this script rots.

**Proc-macro artifacts have no `lib` prefix.** Ordinary deps are
`lib<name>-<hash>.rmeta`; proc-macro crates on Windows are
`<name>-<hash>.dll`. Searching only for the `lib` form misses `async_trait`
and every macro the crate imports that way — and a missed proc macro does not
fail cleanly: it reports `use of unresolved module or unlinked crate
async_trait` at **every attribute that uses it** (54 diagnostics in one
run), which reads like a broken crate and is actually a missing `--extern`.

**Two versions of one crate.** `rand_core` exists at 0.6, 0.9 and 0.10 in
this tree; `milo-core` declares 0.6 and `ed25519-dalek` needs 0.6. Choosing
the newest artifact picks the wrong one and produces a wall of trait-bound
errors about `CryptoRngCore`.

The fix for the last one is available rather than guessed: every artifact has
a dep-info `.d` **sibling** whose body names its source path, and a registry
source path carries the version (`...\rand_core-0.6.4\src\lib.rs`). So each
artifact declares its own version, `Cargo.lock` declares which versions
exist, and `crates/core/Cargo.toml` says which ones `milo-core` asks for
directly. Matching the three removes the class.

## Known noise in the output

Even with version matching, a crate built under two different feature sets
can still be mis-resolved. The symptom is

```
error[E0277]: ... is not satisfied
note: there are multiple different versions of crate `serde_core` in the
      dependency graph
```

These are **harness artifacts, not code defects**: they name a crate version
mismatch inside the *dependency graph*, never a line this repository wrote.
Read a real finding by its `--> crates/core/src/<file>.rs:<line>`.

`CARGO_PKG_VERSION` is injected from the root manifest rather than left
undefined, so the `env!("CARGO_PKG_VERSION")` sites stop masquerading as
code errors.

## It has a negative control, and it should keep one

A type-checker that silently checks nothing looks exactly like a clean bill
of health. During development a deliberate `let deliberate: u32 = "x";` was
planted in `cache.rs`; the script reported it at `cache.rs:780` with
`expected u32, found &str`. That is the only reason "zero errors in my
files" was allowed to count as evidence.

Repeat it whenever this script is changed — a gate that cannot fail is not a
gate.