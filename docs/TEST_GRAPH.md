# Test Graph and Test Impact Analysis

> Roadmap items **D04** (test graph) and **F03** (test impact analysis),
> both `OPEN` in [`EPIC_MAP.md`](EPIC_MAP.md) before this slice. Both are
> `IMPLEMENTED` there today (rows D04 and F03); the sentence above records
> the state *before* the slice.
>
> **Stand: Belegstellen geprueft am 22.10.2026 gegen
> `crates/core/src/lib.rs` und `crates/core/Cargo.toml`.** `test_graph` and
> `test_impact` are declared unconditionally (`lib.rs:433` and `:438`) and
> are reached from the CLI; `test_orchestrator` is staged
> (`lib.rs:439`–`440`, feature `mod-test_orchestrator`, nur in der
> `experimental`-Liste) — siehe §1. Die **Slash-Befehlszahl** des Produkts
> steht woanders: `crates/core/src/command_registry.rs` — 41 Befehle, 8
> Stubs, 33 lauffaehig, ebenfalls am 22.10.2026 geprueft; sie aendert
> sich nicht mit diesem Slice.
>
> Two modules, one question: *given this change, which tests must run?*
> They are separate modules because they have separate jobs and
> separate lifetimes — the graph is a durable artifact that outlives a
> single edit, the analysis is a pure function of that artifact and a
> change set.

---

## 1. What exists

| Module | File | Job |
|---|---|---|
| `test_graph` | `crates/core/src/test_graph.rs` | Index every test in a repository: what it is called, which runner owns it, which compilation target it belongs to, which production symbols its body names, and how the files depend on each other. |
| `test_impact` | `crates/core/src/test_impact.rs` | Take a change set, decide which tests can be affected, with what confidence, and emit the exact argv to run them. |

Production callers (this is what makes them reachable rather than
staged — see `docs/verification/module-surface-check.js`):

- `crates/cli/src/lib.rs` — `cmd_tests` / `cmd_impact`, surfaced as
  `milo tests` and `milo impact`. The CLI depends on `milo-core` without
  features (`crates/cli/Cargo.toml`), and both modules are declared
  unconditionally (`crates/core/src/lib.rs:433` `test_graph`, `:438`
  `test_impact`), so they are in the default build.
- `crates/core/src/test_orchestrator.rs` — `affected_tests`, which used
  to guess from filenames and now resolves through the graph. **This
  caller is staged**: the module sits behind
  `#[cfg(feature = "mod-test_orchestrator")]` (`crates/core/src/lib.rs:439`–`440`)
  and that feature is only in the `experimental` list
  (`crates/core/Cargo.toml`), so in the default build this call site does
  not exist. Reachability of the graph rests on the CLI, not on it.

---

## 2. Why a graph and not a regex

`test_orchestrator::affected_tests` previously did this:

```
src/auth.rs  ->  "auth",  and every tests/*.rs whose contents contain the
                   substring "auth"
```

Three ways that is wrong, all of which produced a plausible-looking
answer rather than an error:

1. It returned a Cargo **target** name, not a test name. `cargo test --
   auth` runs every test whose path contains `auth`, in every target.
2. `content.contains(stem)` matched the word in a comment, in a string
   literal, in an unrelated symbol named `authorise`.
3. It could not express "this test calls the function you changed" at
   all, only "this test file has a related filename".

The replacement answers the question structurally: build an index of
tests, resolve the symbols each test body names against the definitions
in the tree, and walk that graph from the changed files.

---

## 3. `test_graph`

### 3.1 Design contract

The module header carries the full list. The three that matter most:

- **Deterministic.** Building twice from the same tree with the same
  config produces byte-identical content hashes. Node ids are
  content-derived (`sha256(file, qualified name, line)`), not
  sequential, so an incremental refresh does not renumber the graph and
  invalidate every edge that mentions a test.
- **Total.** The extractor is a line scanner over *masked* source, not
  a parser. Every byte inside a comment or a string literal is replaced
  with a space before anything is tokenised, so a `#[test]` in a doc
  comment, a `test(` in a template literal and a `def test_x` in a
  docstring are not tests. Masking preserves byte offsets and line
  count, which is what lets brace matching and doc-fence scanning share
  one representation.
- **Conservative.** Reference resolution over-selects. An identifier
  that shares a name with a definition elsewhere produces an edge. A
  spurious edge costs a test that runs for nothing; a missing edge
  costs a test that stops running.

### 3.2 What is extracted

| Language | Tests | Targets | Notes |
|---|---|---|---|
| Rust | `#[test]`, `#[tokio::test]`, `#[rstest]`, `#[wasm_bindgen_test]`, doc fences | `src/**` → lib/bin, `tests/**` → integration, `benches/**`, `examples/**` | Cargo target names come from `Cargo.toml`, including explicit `[[test]]` entries and `autotests = false` |
| Python | `def test_*`, in `Test*` classes or modules | the module | `@pytest.mark.*`, `@unittest.skip`, `@hypothesis.given` (→ property kind) |
| TypeScript / JavaScript | `test(`, `it(`, `test.skip`, `bench(`, nested `describe(…)` | the file | Harness detected from `vitest.config.*` / `jest.config.*`; absent, Jest is the convention and `harness_detected` is `false` |
| Go | `func TestX(*testing.T)`, `BenchmarkX`, `FuzzX`, `ExampleX` | the package directory | package clause from `package X` |

Property and fuzz kinds come from the enclosing macro block
(`proptest!`, `quickcheck!`, `fuzz_target!`, `criterion_group!`),
located by walking backwards to the line whose brace depth is exactly
one less than the function's.

### 3.3 Honesty notes

These are the known limits. They are in the module header too, and they
all err toward running more tests.

1. **Nested JS template literals.** A `` `${x}` `test(`y`)` `` line can
   mask to the first closing backtick and yield a phantom test.
2. **Rust lifetimes vs char literals.** Distinguished by a two-byte
   lookahead (`'\x'`, `'a'`). A pathological lifetime near a quote can be
   read as a literal.
3. **Python body extent** ends at the next line at or below the `def`
   indent; an inconsistent dedent ends it early.
4. **Unbounded bodies are reported, not absorbed.** A file whose braces
   do not balance increments `stats.files_unbalanced` and says so.
5. **Co-change needs git.** A tree with no repository produces no
   co-change edges, not wrong ones.

### 3.4 Incremental refresh

`TestGraph::refresh(previous, config)` reuses every previous scan whose
file digest, owning crate and target are unchanged.

**Every file is still read.** The reuse decision is keyed on the content
digest, never on mtime or size. That is the rule the rest of the
workspace follows — `cache.rs` keys `for_workspace` on a digest for the
same reason — and it is the difference between a cache that is correct
and one that is fast until the first same-second edit. Reading a file and
hashing it is cheap; re-parsing it is not, and only the parse is
skipped.

`TestGraph::staleness()` answers "which files drifted and in which
direction", including deletion, which an mtime cache cannot express.

### 3.5 Persistence

`<data dir>/test-graph.json`, written tmp-then-rename, schema- and
version-checked on load. A graph whose content hash does not match the
recomputation fails `load` with an error rather than loading.

The persisted unit is the `FileScan`: digest, target, definitions,
dependencies, and the tests with their resolved symbols. The raw
identifier tokens a file and its bodies contain are `#[serde(skip)]` —
they exist only between extraction and resolution, because persisting
every local variable name in the repository to recompute a cross-file
index that is already correct in the snapshot would be storing the wrong
thing.

---

## 4. `test_impact`

### 4.1 The rule that matters

> **A selection that cannot bound its own blast radius is a full run.**

Every narrowing decision is a claim: *"changing `foo.rs` cannot affect
`bar_test.rs`, because no edge joins them."* A wrong claim is a test that
silently stops running — the one failure a verification tool must never
have. So every way the claim can fail has a named `FullRunReason` that
forces the plan back to the whole suite:

| Reason | When |
|---|---|
| `UnknownChangedFile` | a changed path the graph has never seen (deleted, renamed, or a language the walker skips) |
| `UnboundTarget` | a changed file with no resolvable compilation target |
| `GraphStale` | `analyze_checked` found the snapshot no longer matches the tree |
| `DepthLimit` | the transitive walk stopped at `--depth` |
| `TraversalLimit` | the transitive walk hit its file ceiling |
| `SelectionLimit` | the selection exceeded `--max-selected` |
| `EmptyChangeSet` | nothing was named |
| `GraphHasNoTests` | the graph is empty |

`--fail-open` downgrades these to warnings on the plan. It never removes
them from the report, and it is named for what it does.

### 4.2 Confidence ladder

Confidence is a `u16` in hundredths of a percent, and every operation on
it is `saturating_mul` + `div_euclid`. That is not asceticism: the
workspace denies `integer_division`, so a float ladder (`0.95 * decay`)
is one `as u16` away from a silent truncation and platform-dependent
drift.

| bp | Label | Rule |
|---|---|---|
| 10000 | certain | the test's own file changed, or an always-run pattern matched |
| 9500 | high | the test body names a symbol a changed file defines |
| 9000 | high | the test shares a compilation target with a changed file |
| 8500 · (3/4)^d | medium→weak | transitive, `d` hops away in the file dependency graph |
| 6000 + 200/support | low | co-change history, capped at 8000 so it can never outrank a static edge |

The ladder is an argument, in order: *in the file* → *names the symbol*
→ *in the same target* → *reachable* → *history*.

### 4.3 The plan

Selection turns into an argv, per harness. The shapes differ enough that
sharing one code path would be wrong for at least two:

| Harness | Filter |
|---|---|
| Cargo | several positional filters after `--`, ORed by the runner |
| pytest | one `-k` boolean expression |
| Jest / Vitest | one `--testNamePattern` alternation |
| Go | one `-run` alternation |

Two bounds matter here. A filter list longer than `MAX_CARGO_FILTERS`
is **dropped, not truncated** — a truncated filter list runs the wrong
tests, while no filters run slightly more. And a step's `working_dir`
is workspace-relative, never absolute, so a persisted plan stays valid
on another machine.

A step is an argv, not a shell string. A test name is
attacker-influenced in any repository that accepts patches;
`cargo test -- <name>` hands it to a process launcher that does not
re-parse it, `format!("cargo test -- {name}")` handed to a shell does.
The renderer quotes for *display only*.

### 4.4 Reports are hash-verified

`ImpactReport::verify()` and `TestPlan::verify()` recompute a
domain-separated SHA-256 over the decision and compare. An edited
selection is a selection nobody reasoned about, and a plan whose hash
does not match was changed after the fact — which for a plan means
someone changed what will run without changing the report that said so.

---

## 5. Using it

The transcript below is a **captured run**, not a live measurement: the
file, test and edge counts belong to the tree at the moment it was
recorded, and they move with it.

```console
$ milo tests build
test graph: 145 file(s) scanned, 0 reused, 2841 test(s), 91204 edge(s)
...
saved test graph: %APPDATA%\Milo\test-graph.json

$ milo impact crates/core/src/edit.rs
test impact: 318 of 2841 test(s) selected for 1 changed file(s)
  verdict: selection
    tests::rollback::works                 100% file changed
    ...
test plan: selection
  3 step(s), ~318 test(s)
  [1] cd crates/core && cargo test -p milo-core --no-fail-fast --lib -- tests::rollback::works ...

$ milo impact crates/core/src/does_not_exist.rs ; echo "exit=$?"
test impact: 0 of 2841 test(s) selected for 1 changed file(s)
  verdict: FULL RUN
    - changed file is not in the graph: crates/core/src/does_not_exist.rs
exit=1
```

`milo impact` exits 1 when the verdict is `FULL RUN`, so a CI gate can
key on it without parsing the report. `milo tests stale` exits 1 when
the stored graph has drifted.

Useful flags:

| Flag | Effect |
|---|---|
| `--rebuild` | ignore the written graph and index from scratch |
| `--check-stale` | verify the snapshot matches the tree first (re-reads every file) |
| `--history` | read co-change pairs from git (`cochange_from_git`) |
| `--always-run <glob>` | always select matching tests; repeatable |
| `--min-confidence <bp>` | raise the selection floor |
| `--fail-open` | downgrade an unbounded blast radius to a warning |

---

## 6. Exit codes and failures

| Situation | Result |
|---|---|
| Change set names a path that escapes the workspace (`../`, absolute, NUL) | error, nothing runs |
| Changed file unknown to the graph | `FULL RUN`, exit 1 |
| Graph file missing, or schema/version mismatch | error naming the file and the reason |
| Graph file tampered | `load` fails the content hash |
| No `.git` with `--history` | empty co-change set, and the report says so |

Path validation is a security boundary, not hygiene. The analyzer looks
paths up in a map keyed by workspace-relative path, so `../../.ssh/id_rsa`
would silently miss — which under fail-closed means "run everything" and
under fail-open means "run nothing". Both are things a caller should not
be able to cause from a web form.

---

## 7. What this is not

- **Not a coverage tool.** A test is resolved to the *symbols its body
  names*. For static languages that is a sound over-approximation of
  what it reads; for reflection or dynamic dispatch it is a guess.
- **Not a replacement for running the suite before a release.** The plan
  says which tests are worth running *for a change*. The release gate
  still says run everything.
- **Not a proof of absence.** "This test was not selected" means no edge
  joined it to the change. It does not mean the change cannot affect it.
  That is why the honest default is a full run whenever the evidence runs
  out, and why `--fail-open` is spelled the way it is.