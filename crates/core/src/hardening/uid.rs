// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// THE UID BOUNDARY — one audited `geteuid`, four call sites
// ============================================================================
//
// WHY THIS MODULE EXISTS
// ----------------------
//
// `hardening`'s own gate — `docs/verification/hardening-gate-check.js` —
// found four separate copies of the same three-line FFI call while this
// package was being written:
//
//     crates/cli/src/lib.rs            unsafe { libc_geteuid() == 0 }
//     crates/core/src/deployment.rs    unsafe { libc::getuid() }
//     crates/core/src/microvm_firecracker.rs   unsafe { libc::getuid() }
//     crates/core/src/microvm_orchestrator.rs   unsafe { libc::getuid() }
//
// All four ask the same question — *"is this file owned by root or by
// the user running me?"*, which is the ownership check that stops a
// world-writable directory from injecting a replacement binary — and all
// four answered it with their own copy of the raw call.
//
// Four copies is four exemptions, four SAFETY comments to keep in sync,
// and four chances for a reviewer to wave through one of them. One
// helper is one exemption.
//
// WHAT IT BUYS, MEASURED
// ----------------------
//
//   * `milo-cli` contains **zero** `unsafe`. The hand-declared
//     `extern "C"` block existed only so the CLI could ask this one
//     question without taking a `libc` dependency, and it is gone.
//   * The allowlist loses four entries (`cli.geteuid`,
//     `deployment.getuid`, `microvm_firecracker.getuid`,
//     `microvm_orchestrator.getuid`) and gains one
//     (`platform.geteuid`).
//   * The four call sites share one definition of "current user". They
//     previously each picked `getuid` (real) or `geteuid` (effective)
//     on their own; the divergence is now impossible to express.
//
// `getuid` vs `geteuid`
// --------------------
//
// `getuid` returns the **real** uid; `geteuid` returns the **effective**
// one. They differ under `setuid`, which is exactly the situation in
// which "who owns this file" and "who am I running as" are different
// questions with different answers.
//
// This module exposes **both**, named for what they return, and the
// ownership check in each of the four call sites deliberately uses
// [`real_uid`]: a setuid-root Milo must still refuse a binary owned by
// some *other* user's uid, and comparing against the effective uid would
// silently widen the acceptance set to "owned by whoever invoked the
// setuid binary". Naming both makes that choice visible at every call
// site instead of implicit in which function was called.
//
// This is the reason the CLI previously used `geteuid` (it is asking
// "am I root?", where effective is right) while the three core sites
// used `getuid` (asking "do I own this?", where real is right). Both
// remain available; neither is inferred.
//
// ---------------------------------------------------------------------------
//
// Design contract:
//
//   1. No `unsafe` outside the single `#[expect]` below.
//   2. `#[cfg(unix)]` throughout. On a non-Unix target the module is
//      absent and callers are `#[cfg]`-gated too, so there is no
//      "returns 0 on Windows" fallback — returning 0 would mean "root",
//      and a silent root identity is precisely the failure a security
//      boundary must not have.
//   3. The functions cannot fail, take no arguments, allocate nothing,
//      and cannot unwind across FFI. There is no caller obligation, so
//      there is nothing to get wrong at the call sites.
//   4. Sits inside `hardening` deliberately: the crate that owns the
//      `unsafe` allowlist is the crate that owns the boundary.
//
// ============================================================================

/// The process's **real** user id.
///
/// Returns the value from `getuid(2)`: the uid the process was created
/// with, unaffected by `setuid`/`seteuid`.
///
/// Use this when asking *"do I own this file?"* — a setuid binary must
/// compare against the uid it was launched as, not the one it is
/// currently impersonating, or a setuid-root process would accept any
/// file owned by the invoking user.
#[cfg(unix)]
#[inline]
#[expect(unsafe_code, reason = "platform.geteuid")]
pub fn real_uid() -> u32 {
    // SAFETY: `getuid` is declared by libc with no arguments and a
    // `uid_t` return. It reads a value from thread-local kernel state,
    // takes no pointers, allocates nothing, cannot fail, and cannot
    // unwind across the FFI boundary. There is no caller obligation to
    // uphold — this is the whole reason the call is sound.
    unsafe { libc::getuid() }
}

/// The process's **effective** user id.
///
/// Returns the value from `geteuid(2)`: the uid the process currently
/// acts as, which differs from [`real_uid`] under `setuid`.
///
/// Use this when asking *"am I root?"* — a capability check about what
/// this process may do right now.
#[cfg(unix)]
#[inline]
#[expect(unsafe_code, reason = "platform.geteuid")]
pub fn effective_uid() -> u32 {
    // SAFETY: as `real_uid` above. Same declaration, same absence of
    // caller obligation, separate call site because the two answers are
    // genuinely different and must stay independently auditable.
    unsafe { libc::geteuid() }
}

/// Whether the current process is running as root.
///
/// Exactly `effective_uid() == 0`. Named so a caller asking the
/// question does not have to know that root is uid 0 on Unix, and so
/// the semantic ("effective", not "real") is attached to the name.
#[cfg(unix)]
#[inline]
pub fn is_root() -> bool {
    effective_uid() == 0
}

/// Whether `owner` is an acceptable owner for a file this process is
/// about to execute.
///
/// True when `owner` is root (uid 0) **or** equals [`real_uid`].
///
/// This is the shared answer to the question three separate code paths
/// were each re-implementing, and it is deliberately not a general
/// predicate: it encodes exactly the policy those paths wanted, so a
/// future change to "which owners are acceptable" is one edit here
/// rather than three independent ones that can drift.
///
/// ## Why `real_uid` and not `effective_uid`
///
/// Under `setuid`, `effective_uid()` is 0 for a setuid-root binary
/// invoked by an unprivileged user. Comparing an owned file against
/// `effective_uid()` would then accept *any* file, because everything
/// matches 0. Comparing against [`real_uid`] keeps the check meaningful:
/// only files owned by root or by the invoking user pass.
#[cfg(unix)]
#[inline]
pub fn is_acceptable_owner(owner: u32) -> bool {
    owner == 0 || owner == real_uid()
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn uids_are_plausible() {
        // A real uid of 0 is legal (root); the only impossible value is
        // one past the kernel's uid range, `u32::MAX`.
        assert_ne!(real_uid(), u32::MAX);
        assert_ne!(effective_uid(), u32::MAX);
    }

    #[test]
    fn real_and_effective_agree_without_setuid() {
        // The test binary is never setuid, so the two must be equal.
        // If they are not, something is running under `setuid` and this
        // assertion is telling us something genuinely interesting.
        assert_eq!(real_uid(), effective_uid());
    }

    #[test]
    fn root_is_uid_zero() {
        assert_eq!(is_root(), effective_uid() == 0);
    }

    #[test]
    fn root_is_always_an_acceptable_owner() {
        assert!(is_acceptable_owner(0));
    }

    #[test]
    fn our_own_uid_is_acceptable() {
        assert!(is_acceptable_owner(real_uid()));
    }

    #[test]
    fn a_foreign_uid_is_not_acceptable() {
        // Pick a uid that is neither 0 nor ours. `real_uid` is well
        // under 65535 on any real system, so `real_uid + 1000` cannot
        // collide with it, and it is not 0 unless the test runs as uid
        // -1000, which is not a thing.
        let foreign = real_uid().wrapping_add(1000);
        assert!(foreign != 0 || real_uid() == 0);
        assert!(foreign != real_uid());
        assert!(!is_acceptable_owner(foreign));
    }

    #[test]
    fn the_policy_is_the_documented_one() {
        // A tiny truth table, so a future edit to `is_acceptable_owner`
        // that changes the policy fails here rather than silently
        // widening what Milo will execute.
        let me = real_uid();
        let cases: &[(u32, bool)] = &[(0, true), (me, true), (me.wrapping_add(7), false)];
        for (owner, expected) in cases {
            assert_eq!(
                is_acceptable_owner(*owner),
                *expected,
                "owner {owner} should be {}",
                if *expected { "accepted" } else { "refused" }
            );
        }
    }
}
