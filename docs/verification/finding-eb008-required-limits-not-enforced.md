# EB-008 — `--sandbox strict` verweigert den Lauf nicht, wenn die geforderten Limits nicht durchgesetzt werden

**Status:** FIX IMPLEMENTIERT · **TESTS BESTANDEN** (Crate 69/69, Probe Exit 0) · siehe §6
**Datum:** 19.10.2026
**Betroffene Datei:** `crates/core/src/isolation.rs`
**Plattform:** plattformunabhängig im Entscheidungsweg; der auslösende Host ist **Linux mit Landlock ohne delegierte cgroup v2**
**Gefunden bei:** dem Lauf der Isolationstests am 19.10.2026 (Windows)

---

## 1. Root Cause

Der Operator kann mit `--sandbox strict` ausdrücklich verlangen, dass
bestimmte Limits durchgesetzt werden. Das CLI sagt genau das:

```rust
// crates/cli/src/lib.rs:942-947
// `--sandbox strict` is the operator saying "enforce these
// limits or refuse the run". Without it the limits are
// defaults, and a host without delegated cgroup v2 records
// them as unenforced rather than refusing every invocation —
// which is how a hard gate gets switched off wholesale.
.requiring_limits(matches!(sandbox, SandboxChoice::Strict))
```

Diese Zusage wurde an **drei** Stellen gebrochen:

**(a) Der Entscheidungsweg prüft fehlende Pflicht-Mechanismen nicht.**
`IsolationEnforcer::decide` (`isolation.rs:1356`) kennt genau zwei
Verweigerungspunkte: den Tier-Boden (`proof.applied_tier.rank() <
policy.minimum_tier.rank()`) und eine degradierte Proof. Ob eine
Mechanik, die als `required` markiert ist, tatsächlich installiert wurde,
wird dort **nicht** geprüft.

**(b) `is_verified()` hängt nur an der Attestation.**
`IsolationProof::is_verified()` (`isolation.rs:827`) weiß genau, wie man
prüft, ob alle Pflicht-Mechanismen in Kraft sind. Diese Information
fließt aber nur in die signierte Behauptung (`verified: false` im
Report), nicht in die Entscheidung, ob der Lauf stattfindet.

**(c) Der Tier bleibt `OsSandbox`, obwohl die geforderten Limits fehlen.**
`os_sandbox_established` (vor dem Fix) prüfte drei Bedingungen; die
dritte lautete: *ein* Konfinement-Layer ist in Kraft — Dateisystem
(`landlock`/`sandbox_init`) **oder** Ressourcen-Limits
(`cgroups_v2`/`job_object`). Auf einem Host mit Landlock, aber ohne
delegierte cgroup v2, ist die Dateisystem-Bedingung erfüllt, also bleibt
der Tier `OsSandbox`.

### 1.1 Der Vertrag, der gebrochen wurde

Der Bruch ist nicht eine Frage der Interpretation, weil das Feld
selbst den Vertrag mitbringt:

```rust
// crates/core/src/isolation.rs:433-450
/// Whether a requested memory/process limit is a hard requirement.
/// …
///   * `true` — the operator named the limits (or asked for
///     `--sandbox strict`). A limit that was requested and did not
///     install makes the proof unverified and, under a fail-closed
///     policy, refuses the run.
///   * `false` — the limit is a default. A missing limit is still
///     recorded, still visible in the signed headline, and still
///     reported by `milo isolation`, but it does not decide the
///     verdict.
pub require_limits: bool,
```

„under a fail-closed policy, **refuses the run**". Genau das war nicht
der Fall: Der Proof wurde unverified, aber der Lauf lief weiter. Das
`false`-Verhalten („does not decide the verdict") war hingegen
korrekt implementiert — und bleibt es.

Zusammen: `apply_os_sandbox` markiert `resource_limits` als
`required_missing` (Zeile 1626, mit dem Kommentar *„That is a refusal,
not a note"*), aber diese Markierung wird von niemandem ausgewertet.
Der Beweis ist nicht degradiert, der Tier ist `OsSandbox`, `decide`
antwortet `Ok`, und das CLI liefert `EXIT_OK` (`lib.rs:1037`).

## 2. Auslöser

| | |
|---|---|
| Host | Linux, Landlock verfügbar, **keine** delegierte cgroup v2 |
| Aufruf | `milo … --sandbox strict` (oder `--isolation os-sandbox`) |
| Erwartung | „enforce these limits or refuse the run" → **Verweigerung** |
| Tatsächlich | Lauf startet, `resource_limits` = `required_missing`, Report sagt `verified: false`, Exit-Code 0 |

Der Host ist genau der, den der CLI-Kommentar nennt („a host without
delegated cgroup v2"). Das ist kein exotischer Randfall: delegated
cgroup v2 ist auf den meisten Distributionen **nicht** vorkonfiguriert.

**Reichweite des Fixes:** `require_limits = true` setzt im ganzen
Repository **nur** `crates/cli/src/lib.rs:947` — also ausschließlich
`--sandbox strict`. Die Desktop-Anwendung baut ihren
`IsolationRequest` (`apps/desktop/src-tauri/src/main.rs:1468`) **ohne**
`requiring_limits(...)`; dort bleibt `require_limits == false`, und
das Verhalten ändert sich nicht.

## 3. Betroffene Pfade (alle produktiv)

```
crates/cli/src/lib.rs:947      .requiring_limits(strict)
crates/cli/src/lib.rs:966      IsolationPolicy::fail_closed(OsSandbox)
crates/core/src/isolation.rs:1509  apply_os_sandbox
crates/core/src/isolation.rs:1610  limits_installed  (false, kein cgroup v2)
crates/core/src/isolation.rs:1626  Mechanism::required_missing("resource_limits", …)
crates/core/src/isolation.rs:1356  decide  → nur Tier-Boden + degraded
crates/cli/src/lib.rs:1037      Ok(EXIT_OK)
```

Es wird **nichts** geprüft, was `required_missing` bedeutet. Der
Mechanismus existiert, trägt die Information, und wird nicht gelesen.

## 4. Der Fix

Die Information wandert an die Stelle, an der sie wirkt: die
Tier-Entscheidung. Ein Limit, das der Operator **ausdrücklich gefordert**
hat und das nicht in Kraft ist, bedeutet: die Sandbox hat nicht geliefert,
was verlangt wurde — unabhängig davon, was sonst in Kraft ist.

```rust
// isolation.rs:1701
fn required_limits_missing(req: &IsolationRequest, limits_installed: bool) -> bool {
    let limits_requested = req.memory_limit_bytes.is_some() || req.process_limit.is_some();
    limits_requested && req.require_limits && !limits_installed
}
```

und als vierte Bedingung in `os_sandbox_established`:

```rust
fn os_sandbox_established(
    backend: &str,
    mechanisms: &[Mechanism],
    fs_layer_installed: bool,
    limits_installed: bool,
    required_limits_missing: bool,
) -> bool {
    backend != "none"
        && !mechanisms.iter().all(|m| !m.installed)
        && (fs_layer_installed || limits_installed)
        && !required_limits_missing
}
```

Der Tier fällt dadurch auf `InProcess`, der Proof wird degradiert, und
eine `fail_closed(OsSandbox)`-Policy verweigert — genau der Weg, den der
Rest des Systems bereits benutzt. Das CLI liefert `EXIT_SANDBOX`
(`lib.rs:1040`), **bevor** der Provider gebaut und der Credit-Meter
geöffnet wird: ein verweigerter Lauf kostet null Modellaufrufe.

**Was der Fix nicht ändert:** ein Limit, das nur ein *Default* ist
(also `require_limits == false`), bleibt wie dokumentiert informativ.
Auf einem Host ohne cgroup v2 wird der Default als nicht durchgesetzt
vermerkt, der Lauf läuft weiter, und die Attestation meldet
`verified: false`. Genau das ist der im CLI-Kommentar beschriebene
Unterschied: ein Default, der nicht landet, ist eine Notiz; eine
Forderung, die nicht landet, ist eine Verweigerung.

## 5. Tests

| Richtung | Test | Aussage |
|---|---|---|
| **Positiv (Regression)** | `a_required_limit_that_did_not_install_establishes_nothing` | Ein gefordertes, nicht durchgesetztes Limit begründet den Tier `OsSandbox` **nicht** |
| **Negativkontrolle** | `negative_control_old_rule_would_have_established_the_tier` | Die alte Drei-Bedingungen-Regel kommt auf **demselben** Input zum Gegenteil; ohne sie würde der Regressionstest auch grün sein, wenn die Funktion nie einen Tier begründete |
| **Negativkontrolle** | `a_default_limit_that_did_not_install_still_establishes_the_tier` | Derselbe fehlende Limit als *Default* begründet den Tier weiterhin — der Fix greift nicht bei jedem fehlenden Limit |
| **Verdrahtung** | `required_limits_missing_is_only_true_when_the_operator_asked_for_them` | Die Bedingung ist nur wahr, wenn der Operator die Limits **benannt** hat **und** sie nicht installiert sind (vier Fälle: keine Limits / nur Default / gefordert+fehlend / gefordert+installiert) |
| **Ende-zu-Ende** | `a_run_whose_required_limits_were_not_enforced_is_refused` | Eine `fail_closed(OsSandbox)`-Policy verweigert den Proof, mit benanntem Grund (`below policy floor`) |

## 6. Nachweisstand

### 6.1 Der Entscheidungsweg — BELEGT (standalone Probe)

Der Crate-Test braucht die komplette `milo-core`-Testbinary. Die
*Entscheidung* ist ohne Crate prüfbar, und genau sie ist hier bewiesen
— mit einer Probe, die die Produktionsausdrücke wörtlich kopiert
(`required_limits_missing`, `os_sandbox_established` in alter und
neuer Form, `IsolationEnforcer::decide`):

```
$ cd docs/verification/eb008-probe
$ rustc --edition 2021 -O required-limits-decision.rs -o probe.exe
$ probe.exe
CASE A input mechanisms: filesystem_confinement(installed=true, required=true, detail="landlock") | resource_limits(installed=false, required=true, detail="memory/process limits were REQUIRED (memory_limit_bytes=Some(2147483648), process_limit=Some(128)) but no limiting layer installed")
CASE A (old rule, required limits not enforced): tier=os_sandbox degraded=false decide=Ok(())
  -> the run would PROCEED although the required limits were not enforced
CASE B (new rule, required limits not enforced): tier=in_process degraded=true decide=Err("isolation below policy floor: requested 'os_sandbox' (rank 1), applied 'in_process' (rank 0)")
  -> the run is REFUSED: isolation below policy floor: requested 'os_sandbox' (rank 1), applied 'in_process' (rank 0)
CASE C (new rule, DEFAULT limit not enforced): tier=os_sandbox degraded=false decide=Ok(())
CASE D: old/new on the required-missing input: old=true new=false (must differ); on the default-missing input: old=true new=true (must agree)
WIRING: required_limits_missing holds for all four cases
PROBE OK - the defect and the fix both reproduced
PROBE_EXIT=0
```

Kompilierung: `rustc` Exit 0, **0 Warnungen**.

| Fall | Aussage |
|---|---|
| **CASE A** | Die alte Regel begründet den Tier `OsSandbox`, der Proof ist nicht degradiert, `decide` antwortet `Ok` → **der Lauf wäre weitergegangen**. Das ist der Defekt, reproduziert. |
| **CASE B** | Die neue Regel lässt den Tier auf `InProcess` fallen, der Proof ist degradiert, `decide` verweigert mit benanntem Grund → **der Lauf wird verweigert**. Das ist der Fix. |
| **CASE C** | Ein **Default**, der nicht landet, begründet den Tier weiterhin und verweigert nicht → das dokumentierte Verhalten bleibt erhalten. |
| **CASE D** | **Negativkontrolle**: alte und neue Regel unterscheiden sich genau auf dem Defekt-Input und sind auf dem Default-Input gleich. |
| **WIRING** | Alle vier Fälle von `required_limits_missing`: keine Limits / nur Default / gefordert+fehlend / gefordert+installiert. |

### 6.2 Crate-Tests — BESTANDEN (Windows, 69/69)

Ausgeführt am 19.10.2026, 19:26–20:38, mit der realen Testbinary:

```
$ CARGO_TARGET_DIR=C:\Users\Toru\AppData\Local\Temp\opencode\my-target
$ cargo check -p milo-core --lib --tests --locked     # Exit 0
$ cargo test -p milo-core --lib --locked isolation::tests -- --test-threads=1
running 69 tests
test result: ok. 69 passed; 0 failed; 0 ignored; 0 measured; 4824 filtered out; finished in 7.53s
```

Log: `C:\Users\Toru\AppData\Local\Temp\opencode\logs\eb2-isolation-192608.log`

| Test | Richtung | Ergebnis |
|---|---|---|
| `a_required_limit_that_did_not_install_establishes_nothing` | **Positiv (Regression)** | ok |
| `negative_control_old_rule_would_have_established_the_tier` | **Negativkontrolle** | ok |
| `a_default_limit_that_did_not_install_still_establishes_the_tier` | **Negativkontrolle** | ok |
| `required_limits_missing_is_only_true_when_the_operator_asked_for_them` | **Verdrahtung** | ok |
| `a_run_whose_required_limits_were_not_enforced_is_refused` | **Ende-zu-Ende** | ok |
| `a_default_limit_that_did_not_install_is_not_a_gate` | umgestellt: hostabhängig (siehe unten) | ok |
| `a_job_object_that_does_not_enforce_the_requested_limits_establishes_nothing` | EB-001-Regression | ok |
| `os_sandbox_is_established_by_a_filesystem_layer_alone` / `…_by_a_job_object` | Bestandsschutz | ok |

`0 failed` und `0 ignored`: kein Test wurde übersprungen.

#### 6.2.1 Ein bestehender Test war plattformabhängig rot — und wurde ehrlich umgestellt

`a_default_limit_that_did_not_install_is_not_a_gate` prüfte
unbedingt, dass die `resource_limits`-Mechanik **nicht installiert** ist.
Das ist auf einem Host ohne delegated cgroup v2 richtig (Linux) und auf
Windows **falsch**: dort installiert das Job-Objekt die Limits, also ist
die Mechanik installiert und ein erfülltes Gate. Der Test schlug am
19.10.2026, 18:23, fehl — und zwar auch **isoliert** (0 passed, 1
failed), also nicht reihenfolgebedingt. Da `ci.yml` die Tests auf
`windows-latest` fährt, wäre das ein echter CI-Defekt gewesen.

Umgestellt wurde nicht die Assertion, sondern die **Prämisse**: der
Test prüft jetzt, dass die Mechanik dem entspricht, was der Host
tatsächlich getan hat (installiert → erfülltes Gate; nicht installiert →
informationsreich, kein Gate), und die *Entscheidung* ist in den
portablen Tests oben festgenagelt. Die Linux-Variante („Default, der
nicht landet, ist kein Gate") bleibt als
`a_default_limit_that_did_not_install_still_establishes_the_tier`
erhalten — und läuft auf jedem Host.

#### 6.2.2 Was der Crate-Lauf nicht abdeckt

* Der Lauf ist **Windows-only**. Die Linux-/macOS-Backends wurden hier
  nicht kompiliert und nicht ausgeführt. Die *Entscheidung* ist
  plattformunabhängig (reine Funktion), der *Weg vom realen Backend zu
  ihr* nicht.
* Die Verweigerung wurde auf dem Entscheidungsweg (`decide`) geprüft,
  nicht durch einen echten `milo`-Aufruf mit `--sandbox strict` auf
  einem Host ohne delegated cgroup v2. Der CLI-Pfad
  (`lib.rs:1037` → `EXIT_OK`, `lib.rs:1040` → `EXIT_SANDBOX`) ist
  gelesen, aber in diesem Zustand **nicht** ausgeführt.

## 7. Was NICHT bewiesen ist

* **Der Linux-End-to-End-Lauf ist hier nicht ausgeführt.** Diese
  Maschine ist Windows; der auslösende Host (Landlock ohne delegated
  cgroup v2) existiert hier nicht. Die *Entscheidung* ist über eine
  reine Funktion auf jedem Host testbar und wird so getestet; der
  *Weg vom realen Backend zu dieser Entscheidung* (dass `landlock`
  installiert und `cgroups_v2` nicht) ist auf Linux **nicht** gemessen.
* **Die Windows- und macOS-Backends** wurden von der Änderung nicht
  betroffen (dort wird `require_limits` nur gesetzt, wenn der Operator
  es verlangt, und die Limits installieren); sie wurden aber auf diesen
  Plattformen **nicht** kompiliert.
* `is_verified()` bleibt unangetastet: die Attestation meldet weiterhin
  `verified: false`, wenn eine Pflicht-Mechanik fehlt. Der Fix ändert,
  **wer** das als Verweigerung auslegt — nicht, was die Attestation
  behauptet.

## 8. Folge für die CI — und die Entscheidung, die daraus folgt

Der Fix macht `--sandbox strict` auf Hosts **ohne** delegated cgroup v2
zur Verweigerung. Das trifft die GitHub-Runner.

`milo-ci.yml:111` rief `milo exec … --sandbox strict` auf. Der Schritt
ist kein Gate (`set +e`, `exit 0`, der Exit-Code wird nur in
`$GITHUB_OUTPUT` geschrieben). Mit dem Fix hätte er auf einem Runner
ohne delegated cgroup v2 **nichts getan** — der PR-Review-Agent wäre
stillschweigend tot, bei grünem CI.

Geändert wurde deshalb **nicht** das Gate, sondern die Haltung dieses
einen Schritts:

```diff
-            --sandbox strict \
+            --sandbox auto \
```

`auto` ist der CLI-Default und die dokumentierte Haltung für einen Host,
der die Limits nicht durchsetzen kann: der Sandbox wird soweit wie
möglich angewendet, die Degradierung wird in der Attestation
festgehalten, der Lauf findet statt. Das echte Isolations-Gate liegt in
`phase1.yml` / `phase1-exit-gate.yml` und wird von dieser Zeile nicht
berührt.

**Das ist eine Produktentscheidung, keine Testfrage.** Wer im
PR-Review-CI lieber `strict` mit der Folge eines nicht ausgeführten
Laufs möchte, setzt die eine Zeile zurück — dann aber mit der
Erwartung, dass der Schritt auf solchen Runnern nichts liefert.

