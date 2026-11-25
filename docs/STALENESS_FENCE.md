# The staleness fence (roadmap D11 / D12)

> Operator and integrator reference for `milo_core::cache` and
> `milo_core::content_address`.
>
> The question this document answers: **when may a cached tool result be
> served, and what proves it is still true?**

---

## 1. The hazard this closes

Roadmap P7, verbatim:

> Caching must be invalidated by workspace / branch / file digest.

Before this work, `cache.rs` keyed every entry on the **tool call alone**.
`ReadFile { path: "a.rs" }` on branch `main` and the identical call on branch
`feature` produced the same key. The only thing between a caller and the
other branch's bytes was a five-second TTL — and a TTL is not a correctness
mechanism, it is a guess about how fast somebody notices.

The same key was also served across a workspace move, and across any change
made by another process: your editor, a `git checkout` in a second terminal,
a formatter on save.

## 2. The three fences

A hit is served only when **all three** agree. Each catches something the
others cannot, which is why none is optional.

| # | Fence | Cost | Catches |
|---|---|---|---|
| 1 | **Revision** — canonical root path, git HEAD, top-level entry digest, folded into the cache key | one `read_dir` + at most four small file reads, memoised for `revision_ttl` | branch switch, workspace move, new/lost top-level entry |
| 2 | **Path epoch** — a per-path counter bumped by every write Milo performs | in-memory `HashMap` lookup | changes Milo caused, **immune to filesystem timestamp granularity** |
| 3 | **Stat / digest verification** — every declared dependency re-checked on every hit | one `stat` per dependency (`stamp`), or a full read (`content`) | changes from **any other process** |

Fence 3 is the load-bearing one. Fences 1 and 2 exist so the common case is
decided without I/O — not so that any case can skip it.

### Why the revision is memoised

`CacheConfig::revision_ttl` (default 250 ms) only decides how often fence 1
pays for I/O. It is **not** a staleness bound: fence 3 runs on every hit
regardless. And `capture_revision` is deterministic, so a memoised value and
a freshly computed one are identical for the same workspace state — the memo
can never produce a different answer, only a cheaper one.

## 3. Scope: why some entries get a weaker fence, labelled

A dependency set that cannot be enumerated cannot be verified per-file.
Those calls are stored as `Scope::Aggregate` and get a **separate, shorter**
TTL (`CacheConfig::aggregate_ttl`, default 2 s, always clamped to ≤ `ttl`).
They are never served past it, and `CacheStats::aggregate_expiries` counts
every such expiry separately.

| Call | Scope | Why |
|---|---|---|
| `ReadFile { path }` | Exact | the output IS the file's content |
| `ListSymbols { path }` | Exact | derived from that one file |
| `ListDir { path }` | Exact | `tools::list_dir` renders **names only** (tools.rs:919-935) — adding, removing or renaming an entry updates the *directory's* mtime; changing a file's contents does not. So a directory stamp changes exactly when the listing does. |
| `Search { .. }` | Aggregate | reads an unbounded file set |
| `GitStatus` / `GitDiff` | Aggregate | depend on the index and the working tree |
| `GitLog` | Aggregate | depends on the commit graph |

Anything whose dependency cannot be normalised, cannot be `safe_join`ed, or
cannot be stamped is **downgraded to Aggregate**, never stored as if it were
exact. That is the fail-closed rule.

## 4. Invalidation

| Trigger | Action |
|---|---|
| `WriteFile` / `EditSymbol` / `AddAfterSymbol` / `DeleteSymbol` | bump that path's epoch — invalidates exactly the entries that declared it |
| `RenameIdentifier` | `invalidate_all()` — its blast radius is defined by the editor, not by the variant, so the narrow claim is not provable |
| `GitBranchCheckout`, `GitReset`, `RunCommand`, `RunTest`, anything else that mutates | `invalidate_all()` |
| A path that cannot be normalised or escapes the boundary | `invalidate_all()` — **mandatory fallthrough**, never a silent skip |

### The in-batch rule

Inside one agent batch, `ReadFile(a)` and `WriteFile(a)` execute
concurrently. If the read wins the race it carries **pre-write** bytes. If
the fill then re-stamped the dependency it would record a **post-write**
stamp over pre-write content, and every fence would agree the entry is
fresh — a *verified lie*, strictly worse than a miss.

So the agent invalidates in a dedicated phase **before any fill**, and a
batch that mutated anything does not fill the cache from its own read
results. Cost: one batch of cache fills. Benefit: the state above is
unreachable rather than unlikely.

## 5. Content addressing

Payloads live in a `BlobStore` keyed by their own content hash; the request
index points at a digest. Two requests that produced identical bytes store
one copy.

Two consequences:

* **Integrity.** `ResultCache::verify_integrity()` re-hashes on demand.
  Corruption is *detectable*, not merely unlikely.
* **Cheap invalidation.** `invalidate_all()` drops the index and **keeps the
  payloads** — a blob's validity was never a function of the request that
  produced it. Invalidating became cheap instead of destructive.

The two byte budgets are deliberately separate (`max_bytes` for the index,
`blobs.max_bytes` for payloads): evicting an index entry cannot free a
shared blob, so a single combined budget would loop until it ran out of
victims while the thing actually over budget sat untouched.

## 6. What is deliberately absent

| Not shipped | Why |
|---|---|
| `VerifyLevel::None` | a "verify nothing" mode is a footgun. A dependency that cannot be verified produces a miss, which is always safe. |
| Single-flight | two identical reads in one batch both execute. Deduping needs a notify-map scoped to the agent's batch loop; a half-scoped one deadlocks. |
| Persistence | entries are process-local. The revision IS re-derivable across restarts, but the storage format, GC policy and migration story are their own slice. |
| Negative caching | "this file does not exist" is cacheable and the stat check would make it correct. No caller asked for it. |

## 7. Configuration

| Key | Default | Meaning |
|---|---|---|
| `max_entries` | 512 | live index entries before LRU eviction |
| `ttl` | 5 s | lifetime of a **verifiable** entry |
| `aggregate_ttl` | 2 s | lifetime of an entry whose dependencies cannot be enumerated |
| `verify_on_hit` | `stamp` | `stamp` re-stats each dependency; `content` hashes each dependency's bytes |
| `revision_ttl` | 250 ms | how often the revision is re-read (performance, not correctness) |
| `max_bytes` | 32 MiB | index byte budget |
| `workspace_root` | `None` | **`None` means unbound**: every entry is Aggregate and the cache degrades to time-only fencing |

`MILO_CACHE_VERIFY=stamp|content` selects the verification level. An unknown
value is reported on stderr and ignored — never silently substituted.

### When to use `content`

`stamp` cannot close one window: an out-of-process edit that preserves file
length **and** lands inside the filesystem's mtime granularity. Choose
`content` on a filesystem with coarse timestamps (some SMB shares, FAT/exFAT,
certain network mounts) or when correctness matters more than I/O. It costs
a full read per dependency per hit.

## 8. Where it is wired

* `agent.rs` — reads on every tool batch, writes on every successful result;
  phase 3a invalidation.
* `crates/cli` — `result_cache_for()`, used by all three `Agent` builders.
* `apps/desktop` — the same constructor, bound to the run's root.
* `milo doctor` — reports the resolved revision and the effective policy as
  `cache_policy` (branch, commit, verification level, both TTLs). A fence
  nobody can read is a fence nobody can audit.

**The policy lives in `milo_core`, not in a front-end.** Both surfaces call
`ResultCache::for_workspace_from_env`, which applies `MILO_CACHE_VERIFY`.
That placement is the point rather than an accident of layering: when the
override was read in the CLI only, the desktop silently kept the default,
which is two front-ends disagreeing about how hard a hit is verified — and a
fence that differs per surface is not a fence.

Cache reads stay **disabled in ticket mode** (`authorized_executor` present) —
that is the agent's pre-existing rule and it is unchanged: a cache hit must
not be able to skip an authorization decision.

Runtime visibility: each served entry emits `AgentEvent::CacheHit`, printed
by the CLI as `[cache-hit] <tool>: <preview>`. It carries no percentage —
a rate computed from a single event is a number with no sample behind it.
`Agent::cache_stats()` returns the live counters, and `milo run` prints
`CacheStats::render_detail()` at end of run — but **only when the cache
actually did a lookup**, so an agent that was never cached stays silent
instead of printing a confident 0 % hit rate for an empty store.

## 9. Reading the counters

`CacheStats::render_detail()` breaks the hit rate into its parts, which is
the only useful form of it:

```
cache: 41 hit / 12 miss (77.4%), 3 evicted, 8 invalidated, 1 expired (0 aggregate), 6 dep-rejected
  verification : 0 content reads
  dependencies  : 6 rejected by epoch/stamp/digest
  scope         : 1 exact expiries, 0 aggregate expiries
  index         : 48211 bytes across 53 entries
  payloads      : 49 blobs holding 40122 bytes, 4 deduped, 3 evicted, 0 integrity failures
```

`dep-rejected` is the number that matters most: it is how often the fence
caught something that would otherwise have been a stale read. A cache with a
high hit ratio and a high `dep-rejected` count is working correctly.

## 10. Honest limits

* `FileStamp` detects change on the platforms this crate builds for. It
  cannot detect an edit that preserves length and whose mtime the filesystem
  failed to advance. `VerifyLevel::Content` closes that; the window is real.
* `ctime` is only populated on Unix. `std` on Windows exposes creation time,
  not change time, and creation time is not evidence about a file's present
  state, so it is deliberately not used for `ctime`. `file_id` is the inode
  on Unix; on Windows the NTFS file index would be the real identity and
  `MetadataExt::file_index` is still unstable, so `file_id` uses the file's
  creation time — stable for the life of a file, and different after a
  delete-and-recreate, which is the case a stamp must not miss.
* `capture_git_token` reads git plumbing directly rather than going through
  `git2`, because `GitRepo` opens a fresh repository handle on every call
  (`git.rs:481`) and a cache key cannot afford that. It understands a
  smaller slice of git's on-disk layout than `git2` does — but every branch
  it does not understand resolves to `head: "unknown"`, which still
  participates in the revision token. An unrecognised layout costs precision,
  never correctness.
* Every read is bounded (`MAX_DIGEST_BYTES` 64 MiB, git files 8 KiB,
  `packed-refs` 16 MiB, 4096 top-level entries). A cache that reads without
  a bound is a denial-of-service surface pointed at any path in the
  workspace.