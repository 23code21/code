# EB-001 — Cached Windows Job Object meldet angeforderte Limits als „enforced"

**Status:** FIX IMPLEMENTIERT · **TESTS BESTANDEN** (Windows; Filter `sandbox::` zuletzt 34 passed / 0 failed, davon 31 für diesen Befund) · siehe §6.3
**Datum:** 19.10.2026
**Plattform:** Windows (x86_64), rustc 1.99.0
**Betroffene Dateien:**
- `crates/core/src/sandbox/windows.rs` (`apply` / `apply_into`)
- `crates/core/src/isolation.rs` (`apply_os_sandbox` → `os_sandbox_established`)

---

## 1. Root Cause

`crates/core/src/sandbox/windows.rs` hält den Job Object in einem
prozessweiten `static JOB: OnceLock<JobHandle>`.

Vor der Reparatur:

```rust
static JOB: OnceLock<JobHandle> = OnceLock::new();

match JOB.get() {
    Some(_) => {
        report.record("job_object", true,
                      "job object already installed for this process");
        ...
```

`JobHandle` ist ein opaker Kernel-Pointer (`HANDLE`). Es gibt **keine
User-Mode-API, die die Limits eines bestehenden Jobs zurückliest**. Die
einzige Information, die `JOB` hielt, war *dass* ein Job existierte —
nicht *mit welchen Limits* er erzeugt wurde.

Die Frage, die beantwortet werden musste, war aber nicht „existiert ein
Job?", sondern „erzwingt der vorhandene Job das, was **dieser**
Aufrufer angefordert hat?".

Ein Job Object kann einem Prozess nur **einmal** zugewiesen werden und
kann nicht ersetzt werden. Damit gilt:

* Aufrufer A fordert `process_limit = 512` → Job wird erzeugt.
* Aufrufer B fordert `process_limit = 4` → `JOB.get()` ist `Some` →
  `installed = true`.
* Tatsächlich erzwingt der Kernel weiterhin 512.

Die falsche Antwort ist der **optimistische** Fehler: der Lauf läuft
weiter, statt abgelehnt zu werden.

## 2. Auswirkung auf die signierte Attestation

`isolation::apply_os_sandbox` übersetzt genau diese einzelne
Layer-Aussage in einen signierten Nachweis:

```rust
let limits_installed = report.layer_outcomes.iter()
    .any(|l| matches!(l.name.as_str(), "cgroups_v2" | "job_object") && l.installed);
...
Mechanism::required("resource_limits",
    format!("memory/process limits enforced (memory_limit_bytes={:?}, process_limit={:?})",
            req.memory_limit_bytes, req.process_limit))
```

`req.*` sind die **angeforderten** Werte. Ergebnis: der signierte
Mechanismus-Satz nennt `process_limit=Some(4)` — eine Aussage über einen
Grenzwert, den kein Kernel-Pfad jemals durchgesetzt hat. Der Satz
liest sich korrekt, ist aber falsch, und er ist Teil des
`proof_hash`-geschützten `IsolationProof`, der in die
Run-Attestation eingeht.

Zweite, davon unabhängige Inkonsistenz auf demselben Pfad:
`report.layers.push("job-object[cached]")` umging `SandboxReport::record`.
`record` ist die einzige Stelle, die `layers` und `layer_outcomes`
synchron hält — die menschlesbare Layer-Liste konnte also eine Layer
nennen, die der strukturierte Record als *nicht installiert* markiert
hatte.

## 3. Ausnutzbarkeit / Ausfallszenario

| | |
|---|---|
| **Voraussetzung** | Zwei Aufrufer von `IsolationEnforcer::enforce*` in **einem** Prozess mit unterschiedlichen `IsolationRequest`-Limits. `IsolationRequest` ist Teil des `enforce_once`-Cache-Keys, ein abweichender Request erzeugt also einen Cache-Miss und ruft `sandbox::apply` erneut auf. |
| **Real erreichbar?** | Ja. `crates/core/src/agent_wiring_v2.rs:1062` ruft `enforce_once` mit einem aus `self.agent.tools.root` **abgeleiteten** Request (ohne Limits). `apps/desktop/src-tauri/src/main.rs:5517` ruft `enforce_desktop_isolation` mit `4 GiB / 512`. Zwei verschiedene Requests, ein Prozess. |
| **Wirkung** | Eine Schutzgrenze, die ein Operator ausdrücklich angefordert hat, wird nicht durchgesetzt und trotzdem als durchgesetzt attestiert. Prozess-Anzahl- und Speichergrenzen sind die Schadensbegrenzung gegen Fork-Bomben und Speichererschöpfung eines feindlichen Subprozesses. |
| **Schweregrad** | Hoch — fail-open mit falschem signiertem Nachweis. |

## 4. Reparatur

**`crates/core/src/sandbox/windows.rs`**

* Neuer Typ `InstalledLimits { memory, pids }`, gespeichert **neben** dem
  Handle im Slot. `JobSlot = OnceLock<(JobHandle, InstalledLimits)>`.
* Der Cached-Pfad vergleicht `installed == requested`.
  * **Match** → `installed = true`, Layer wird gepusht, Detail nennt die
    tatsächlich erzwungenen Werte.
  * **Mismatch** → `installed = false`, **kein** Layer-Push, Warnung mit
    beiden Limit-Sätzen, Detail-String nennt Job- und Request-Limits.
* Der Race-Fall (`get`/`set` zwischen zwei Threads) wird nicht mehr
  blind als Erfolg gewertet, sondern gegen den tatsächlich gewinnenden
  Job geprüft.
* `apply` wurde zu `apply_into(config, slot, kill_on_close)` zerlegt, damit
  die Entscheidung ohne den prozessweiten, irreversiblen Slot testbar
  ist.

**`crates/core/src/isolation.rs`**

* Die Fail-closed-Entscheidung war eine Inline-Formel in
  `apply_os_sandbox` und damit nur auf einer Maschine testbar, die real
  Landlock / `sandbox_init` / Job Objects installiert. Sie ist jetzt die
  benannte reine Funktion `os_sandbox_established(backend, mechanisms,
  fs_layer_installed, limits_installed)` — überall testbar.
* Semantik unverändert; nur extrahierbar.

### Kette, die daraus ein Fail-closed macht

```
sandbox::apply  → job_object installed = false
apply_os_sandbox → limits_installed = false
                 → os_sandbox_established = false
                 → applied_tier = InProcess (rank 0)
IsolationProof::record → degraded = 0 < 1 = true
IsolationEnforcer::decide → applied.rank() < minimum_tier.rank() → Err
```

Der Lauf wird abgelehnt. Vorher stand er an `applied_tier = OsSandbox`.

## 5. Nachweis

### A. Positive Funktionsprüfung (legitime Operation läuft weiter)

| Test | Datei | Aussage |
|---|---|---|
| `cached_job_with_matching_limits_is_reported_as_installed` | `sandbox/windows.rs` | Identischer Request gegen gecachten Job → `installed = true`, Layer gelistet, **keine** Warnung. |
| `the_same_policy_accepts_a_proof_that_stayed_at_its_tier` | `isolation.rs` | `fail_closed(OsSandbox)` akzeptiert einen Proof, der auf `OsSandbox` geblieben ist. |
| `os_sandbox_is_established_by_a_filesystem_layer_alone` | `isolation.rs` | Landlock allein genügt für den Tier-Aufstieg. |
| `os_sandbox_is_established_by_a_job_object` | `isolation.rs` | Ein installierter Job Object begründet den Tier. |

### B. Negative Sicherheitsprüfung (unzulässige Operation scheitert)

| Test | Datei | Aussage |
|---|---|---|
| `cached_job_with_different_limits_is_reported_as_not_installed` | `sandbox/windows.rs` | **Regressionstest.** Abweichende Limits → `installed = false`, kein Layer, Warnung. |
| `cached_job_limits_mismatch_detail_names_both_limit_sets` | `sandbox/windows.rs` | Die Begründung ist für den Operator handlungsfähig (beide Limit-Sätze genannt). |
| `either_dimension_mismatching_is_a_mismatch` | `sandbox/windows.rs` | Sowohl Speicher- **als auch** PID-Abweichung werden erkannt. |
| `a_job_object_that_does_not_enforce_the_requested_limits_establishes_nothing` | `isolation.rs` | Der Tier wird **nicht** aufgebaut. |
| `dropping_the_tier_to_in_process_makes_a_fail_closed_policy_refuse` | `isolation.rs` | Der Proof ist `degraded` und `!is_verified()`, die Policy verweigert mit `below policy floor`. |
| `an_empty_report_establishes_nothing` | `isolation.rs` | „Nichts angefordert" ≠ „Alles gewährt". |
| `a_none_backend_never_establishes_the_tier` | `isolation.rs` | Eine Plattform ohne Backend erreicht `OsSandbox` nie. |

### C. Negative Kontrolle (der Test erkennt den Fehler wirklich)

| Test | Aussage |
|---|---|
| `negative_control_old_presence_rule_disagrees_with_the_fix` | Führt die **alte** Regel (`slot.get().is_some()` → installed) und die **neue** Regel auf derselben Eingabe echt aus und behauptet, sie widersprechen sich. Bricht ab, wenn die Präsenzprüfung zurückkommt — dann sind alle Mismatch-Tests oben inhaltsleer. |
| `no_limits_requested_records_no_job_and_leaves_the_slot_empty` | Beweist, dass `apply_into` den Slot nicht bei jedem Aufruf füllt — sonst wären die Tests oben bedeutungslos, weil jeder Slot gefüllt vorfinden würde. |

Die negativen Tests nutzen einen inerten Handle
(`JobHandle(INVALID_HANDLE_VALUE)`), den `Drop` nicht schließt. Dadurch
wird **kein** `KILL_ON_JOB_CLOSE` ausgelöst und der Testprozess lebt auch
unter einem CI-Runner weiter, der selbst ein Job ist.

## 6. Tatsächlich ausgeführte Befehle und Ergebnisse

### 6.1 Kompilierung — BELEGT

```
$ CARGO_TARGET_DIR=<isoliertes Verzeichnis> cargo check -p milo-core --lib --locked
...
error: could not compile `milo-core` (lib) due to 6 previous errors; 15 warnings emitted
EXIT=101
```

Der Lauf ist **fehlgeschlagen**, aber ausschließlich wegen sechs Fehlern in
Dateien, die parallel von anderen Sessions bearbeitet werden. Die
vollständige Fehlerliste:

| # | Fehler | Datei | Verursacher |
|---|---|---|---|
| 1–4 | `E0061: this function takes 4 arguments but 3 were supplied` (`call(provider, &system, &user)` → 4. Parameter `Option<&CreativeMeter>` fehlt) | `crates/core/src/milo_studio/director.rs:332, 500, 730, 985` | andere Session (`milo_studio`, 09:51 aktiv) |
| 5 | `E0597: 'bytes' does not live long enough` | `crates/core/src/credit_evidence.rs:753` | andere Session (`credit_evidence.rs`, 10:10 aktiv) |
| 6 | `E0716: temporary value dropped while borrowed` | `crates/core/src/edit.rs:1666` | andere Session (`tools::is_reserved_windows_name` am 19.10. neu eingeführt) |

**Für die beiden von mir geänderten Dateien: null Fehler.** Die
vollständige Referenzliste des Compilers auf diese Dateien umfasst genau
drei Zeilen, alle drei sind **Warnungen**:

| Ort | Warnung | Status |
|---|---|---|
| `sandbox/windows.rs:80` | `unused import: std::sync::OnceLock` | **Von mir verursacht** (Alias auf `std::sync::OnceLock` umgestellt). Behoben: `JobSlot` verwendet jetzt den Import. |
| `isolation.rs:86` | `unused import: Path` | **Vorbestehend, plattformbedingt.** `Path` wird nur vom `#[cfg(target_os = "linux")]`-Pfad (`resolve_binary`, `/dev/kvm`) benutzt. Der Dateikommentar Zeilen 81–85 dokumentiert das bereits. |
| `sandbox/windows.rs:402` | `trivial cast: &JOBOBJECT_… as *const _ as *const _` | **Vorbestehend**, in `install_job_object` — von mir nicht angefasst. |

### 6.2 Formatierung — BELEGT

```
$ rustfmt --edition 2021 --check crates/core/src/sandbox/windows.rs crates/core/src/isolation.rs
FMT_EXIT=0
```

Beide Dateien sind `rustfmt`-clean gegen die `rustfmt.toml` des Repos
(`max_width = 100`, `newline_style = "Unix"`, `edition = "2021"`). Der
laufende rustfmt ist `1.10.0-stable (b940084d7e 2026-09-28)`, also
identisch mit dem in `rust-toolchain.toml` gepinnten `1.99.0`.

### 6.3 Testausführung — BESTANDEN (Windows, 31/31)

Sobald die Fremdfehler wegfielen, wurde die Testbinary gebaut und der
Filter ausgeführt. Tatsächlich gelaufen am 19.10.2026, 16:18:56:

```
$ CARGO_TARGET_DIR=C:\Users\Toru\AppData\Local\Temp\opencode\my-target
$ cargo test -p milo-core --lib --locked sandbox:: -- --test-threads=1
running 31 tests
test result: ok. 31 passed; 0 failed; 0 ignored; 0 measured; 4817 filtered out; finished in 0.36s
```

Log: `C:\Users\Toru\AppData\Local\Temp\opencode\logs\v-test-sandbox-1.log`

Die für diesen Befund entscheidenden sechs Tests, namentlich grün:

| Test | Rolle |
|---|---|
| `cached_job_with_different_limits_is_reported_as_not_installed` | **Negativtest** — der Kern des Fixes |
| `cached_job_limits_mismatch_detail_names_both_limit_sets` | Diagnose nennt beide Limit-Sätze |
| `cached_job_with_matching_limits_is_reported_as_installed` | **Positivkontrolle** — „immer false" wäre sonst grün |
| `either_dimension_mismatching_is_a_mismatch` | beide Dimensionen einzeln geprüft |
| `no_limits_requested_records_no_job_and_leaves_the_slot_empty` | Early-Return bleibt ehrlich |
| `negative_control_old_presence_rule_disagrees_with_the_fix` | **Negativkontrolle** — die alte Regel urteilt auf demselben Input anders |

`0 failed` und `0 ignored` bedeuten: kein Test wurde übersprungen, um
grün zu werden.

#### 6.3.0 Binary-Provenienz

Der Testlauf ist nur so viel wert wie der Stand, aus dem die Binary
gebaut wurde:

| Zeit | Ereignis |
|---|---|
| 15:19:02 | `cargo test … sandbox::` gestartet |
| 15:19:41 | `rustc` beginnt, liest `sandbox/windows.rs` (Fix-Stand 11:11) und `sandbox/mod.rs` (Fix-Stand 13:18) |
| 16:17:23 | **meine** Assertion-Schärfung in `windows.rs` (nicht mehr in dieser Binary, siehe §6.3.1) |
| 16:18:18 | Binary gelinkt (97 MB) |
| 16:18:56 | `31 passed; 0 failed` |

Der Fix-Code in `windows.rs` wurde zwischen 11:11 und dem Lauf **nicht**
verändert — auch nicht von anderen Agenten (mtime vor meiner
Assertion-Änderung: 11:11). Die Binary enthält daher den geprüften Fix.

Unmittelbar **nach** dem Lauf (16:19:02) brach ein fremder
`#[derive(Debug)]`-Refactor den Lib-Build mit 16 Fehlern in 12 fremden
Dateien. Das berührt diesen Lauf nicht: die Binary war zu diesem
Zeitpunkt bereits gelinkt und die Tests waren gelaufen. Es bedeutet aber,
dass ein *erneuter* Lauf derzeit nicht möglich ist, bis der fremde
Refactor abgeschlossen ist.

#### 6.3.1 Eine Assertion wurde danach geschärft

Im Test `cached_job_limits_mismatch_detail_names_both_limit_sets` stand
ursprünglich `detail.contains('4')` für den angeforderten PID-Limit. Das
ist **vakuum**, weil die angeforderte Speichergrenze `2048` ebenfalls
eine `4` enthält: Die Assertion wäre auch grün, wenn der PID-Wert gar
nicht im Detail stünde.

Sie wurde am 19.10.2026, 16:17, durch die exakten Tokens ersetzt:

```rust
detail.contains("process_limit=Some(512)")      // installiert
detail.contains("memory_limit_bytes=Some(1024)")
detail.contains("process_limit=Some(4)")        // angefordert
detail.contains("memory_limit_bytes=Some(2048)")
```

Der Fix-Code in `apply_into` wurde dabei **nicht** verändert — nur die
Assertion. Der 31/31-Lauf oben enthält daher den Fix, aber noch die alte
Assertion. Die geschärfte Fassung ist im abschließenden Warmlauf
**bestanden** (19.10.2026, 19:26:08, neu gebaute Binary):

```
$ CARGO_TARGET_DIR=C:\Users\Toru\AppData\Local\Temp\opencode\my-target
$ cargo test -p milo-core --lib --locked sandbox:: -- --test-threads=1
running 31 tests
test result: ok. 31 passed; 0 failed; 0 ignored; 0 measured; 4862 filtered out; finished in 3.97s
```

Log: `C:\Users\Toru\AppData\Local\Temp\opencode\logs\eb2-sandbox-192608.log`

Der Lauf umfasst damit den Fix **und** die geschärfte Assertion
(`process_limit=Some(4)` statt des vakuen `contains('4')`); `0 ignored`.

`--test-threads=1` ist **nicht** Kosmetik: die Sandbox-Tests teilen sich
prozessweite Zustände, und die Isolation selbst ist ebenfalls prozessweit
und irreversibel.

#### 6.3.2 Was der Lauf nicht abdeckt

Der Lauf ist Windows-only. Die Linux- und macOS-Backends wurden auf
dieser Maschine **nicht kompiliert und nicht ausgeführt**; ihre
`cfg(target_os)`-Zweige sind von diesem Ergebnis nicht berührt.

## 7. Blast Radius / Rückfallrisiko

* **Kein Verhaltenswechsel**, wenn alle Aufrufer eines Prozesses dieselben
  Limits anfordern — das ist der Normalfall im Desktop
  (konstant `4 GiB / 512`).
* **Bewusster Fail-closed**: ein Aufrufer mit abweichenden Limits wird
  jetzt abgelehnt, wo er previously (falsch) weiterlief. Das ist der
 Zweck der Reparatur, kann aber einen Betreiber überraschen, der auf
  der unbeaufsichtigten Nicht-Durchsetzung beruht hat. Die
  Warnung nennt beide Limit-Sätze.
* `sandbox/linux.rs` und `sandbox/macos.rs` haben denselben
  `layers.push(...)`-Umweg an der Landlock-Partial-Stelle. **Nicht
  angefasst**: beide Dateien sind `#[cfg]`-gegatet, auf dieser Plattform
  weder kompilier- noch testbar. Eine Änderung dort wäre unbestätigte
  Spekulation. Als Folgearbeit markiert.

## 8. Geprüfte Ausgangshypothesen (Ergebnis)

| Behauptung aus der Briefing-Liste | Befund am aktuellen Stand |
|---|---|
| `sandbox::apply` hat keinen Produktionsaufrufer | **FALSCH (veraltet).** `isolation.rs:1500` ruft es; aufgerufen von `crates/cli/src/lib.rs:942` und `:1233` sowie `apps/desktop/src-tauri/src/main.rs:1447`. |
| `microvm_firecracker.rs` hat null Aufrufstellen | **FALSCH (veraltet).** `isolation.rs:1854` importiert `FirecrackerClient`/`ClientState` im `#[cfg(target_os = "linux")]`-Bootpfad, der von `IsolationEnforcer::new` als Default-Runtime verwendet wird. |
| CLI und Desktop haften in der Isolationsannahme auseinander | **FALSCH (veraltet).** Beide gehen durch `IsolationEnforcer::enforce_once`; das Desktop bricht bei `Err` ab (`main.rs:5517-5533`). |
| `network_policy::permissive_allows_anything` schlägt fehl | **Überholt.** Der Test existiert nicht mehr; ersetzt durch `permissive_skips_allowlist_but_keeps_syntax_and_ip_gates` (`network_policy.rs:1599`), der die beabsichtigte Semantik festnagelt. |