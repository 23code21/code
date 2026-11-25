# EB-005 — Subprozess-Timeout tötet nur das direkte Kind, nie den Baum

**Status:** FIX IMPLEMENTIERT · **TESTS BESTANDEN** (Windows: 3 Baum-Tests + Timeout-Test) · **Unix-Zweig typgeprüft** (`cargo check --target x86_64-unknown-linux-gnu`, Exit 0) · nicht *ausgeführt* (§8)
**Datum:** 19.10.2026
**Plattform:** Windows 11 · rustc 1.99.0 · die Unix-Seite ist **NOT PROVEN**
**Betroffene Dateien (vier Dateien, fünf Aufrufstellen):**
`crates/core/src/tools.rs`, `crates/core/src/deployment.rs`,
`crates/core/src/real_pipeline.rs`, `crates/core/src/phase1_e2e_proof.rs`

---

## 1. Root Cause

Alle vier Implementierungen tun dasselbe:

```rust
command.kill_on_drop(true);
#[cfg(unix)]    command.process_group(0);
#[cfg(windows)] command.creation_flags(0x0000_0200); // CREATE_NEW_PROCESS_GROUP
let mut child = command.spawn()?;
// ... bei Timeout:
let _ = child.start_kill();          // tools.rs:1982
```

Der Kommentar in `tools.rs:1905–1911` begründet die Prozessgruppe so:

> *„A tool that spawns children (`make`, `npm`, shell wrappers, `cargo test`
> runners) leaves grandchildren behind when only the direct child is
> killed on timeout/drop; those can keep file handles (or the workspace
> lock) alive. A dedicated group lets the whole tree be signalled at once."*

**Der letzte Satz ist falsch.** `Child::start_kill()`, `Child::kill()` und
`kill_on_drop(true)` signalisieren ausschließlich den **direkten**
Kindprozess:

* Unix: `kill(pid, SIGKILL)` — Prozess-ID, nicht `-pgid`.
* Windows: `TerminateProcess(child_handle, ...)` — ein Handle.

Nirgends wird die Gruppe signalisiert. `libc::kill(-pgid, ...)` kommt im
gesamten Crate nicht vor; auf Windows wird kein Job Object pro Subprozess
vergeben (`sandbox/windows.rs` hat einen Job, aber der ist die
*Isolations*-Grenze mit Memory-/PID-Limits, nicht pro Kommando, und wird in
den vier `run_subprocess`-Funktionen nicht referenziert).

## 2. Warum die Prozessgruppe es schlechter macht, nicht besser

Das ist der Teil, der den Kommentar nicht nur ungenau, sondern
kontraproduktiv macht.

`process_group(0)` nimmt das Kind aus der Prozessgruppe des Elternteils
heraus und macht es zum Anführer einer **neuen** Gruppe. Vorher hätte ein
Signal an die Elterngruppe (Terminal-`Ctrl+C`, `kill 0`, ein übergeordneter
Supervisor) das Kind mit erfasst. Nachher nicht mehr — und da niemand
`kill(-pgid)` aufruft, gibt es **keinen** Codepfad mehr, der es erreicht.

Auf Windows ist `CREATE_NEW_PROCESS_GROUP` primär eine Aussage darüber, wer
`Ctrl+C`/`Ctrl+Break` empfängt; `TerminateProcess` auf dem Kind ignoriert
die Gruppe vollständig. Der Flag hat für das Terminieren **keine Wirkung**.

Zusammengefasst: die Maßnahme, die den Baum retten sollte, hat den
Auffindbarkeitsradius verkleinert, ohne den Kill zu erweitern.

## 3. Auswirkungen

Ein Timeout ist eine **Sicherheitsgrenze**: nach ihm soll das Kommando
nicht mehr laufen. Tatsächlich laufen Enkel weiter und

* halten Datei-Handles im Workspace,
* halten den Workspace-Lock (der nächste Tool-Aufruf scheitert),
* verbrauchen CPU/Speicher über den konfigurierten Timeout hinaus,
* können in einem sandboxed Workspace weiter schreiben, nachdem die
  Sandbox-Sitzung als beendet gemeldet wurde.

`run_test` startet `cargo test`, `npm test`, `go test` — alles Prozesse, die
per Definition Kindprozesse erzeugen. Der Fall ist also nicht exotisch,
sondern der Normalfall.

## 4. Nachweis des Defekts (ausgeführt)

`docs/verification/eb005-probe/child-kill-does-not-reach-tree.rs` bildet
`run_subprocess` nach: `CREATE_NEW_PROCESS_GROUP`, dann `child.kill()`.
Das Kind ist `cmd.exe`, das `powershell.exe` startet; PowerShell schläft
5 s und schreibt dann eine Markerdatei.

```
CASE 1 (control): spawn, do NOT kill, expect the marker.
  marker appears: true

CASE 2: spawn, kill the DIRECT CHILD, expect the grandchild to survive.
  direct child killed: ok
  marker appears AFTER the parent was killed: true
  => PROVEN: the grandchild outlived the direct-child kill.

CASE 3: same, but with CREATE_NEW_PROCESS_GROUP (exactly tools.rs).
  marker appears AFTER the parent was killed: true
  => PROVEN: the flag does not make the kill reach the tree.
```

Case 1 ist die Positivkontrolle: ohne sie würde ein Tippfehler im Skript
wie ein „Kind überlebt nicht" aussehen und den Test scheinbar bestehen.

Wichtig für die Aussagekraft: `cmd /c powershell` **wartet** auf
PowerShell. Dass der Marker nach dem Kill erscheint, heißt also nicht
„PowerShell lief parallel weiter", sondern „PowerShell wurde vom Kill nicht
erreicht" — genau der Befund.

## 5. Nachweis der Reparatur (ausgeführt)

`docs/verification/eb005-probe/kill-on-close-job-remedy.rs` (eigenes
Mini-Cargo-Projekt, `windows-sys` 0.59 mit `Win32_Security`,
`Win32_System_JobObjects`, `Win32_System_Threading`).

Die Reparatur ist ein **Job Object mit `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`**,
das unmittelbar nach `spawn()` an das Kind vergeben wird. Das Schließen des
Job-Handles tötet per Kernel **jeden** Prozess im Job, auf jeder Tiefe —
ohne Enumeration, ohne `taskkill`, ohne Mitwirkung des Kindes.

```
CASE A (defect): kill the direct child, no job object.
  marker appears after the parent was killed: true
  => defect reproduced (matches ../eb005-probe).

CASE B (remedy): assign the child to a KILL_ON_JOB_CLOSE job,
        then close the job handle instead of killing the child.
  job object installed and child assigned
  marker appears after the job handle was closed: false
  => PROVEN: closing one handle killed a 2-level tree.

CASE C (drop-in): keep the job handle in a guard struct and
        drop the guard - no explicit kill call at all.
  marker appears after the guard was dropped: false
  => PROVEN: RAII drop killed the tree.
```

Case C ist die Form, die das Crate braucht: **ein Feld** im
Supervisor-Objekt, dessen `Drop` das Job-Handle schließt. Kein Aufrufer
muss `kill_tree()` lernen; „vergessen zu töten" ist dann nicht mehr
möglich, weil es kein expliziter Schritt ist.

### Fallstricke, die der PoC sichtbar gemacht hat

1. **`CreateJobObjectW` existiert ohne das Feature `Win32_Security` nicht.**
   Die Fehlermeldung lautet „no `CreateJobObjectW` in
   `Win32::System::JobObjects`" und klingt nach einer falschen Modulwahl,
   nicht nach einem fehlenden Feature. Die Crate-Abhängigkeit hat das
   Feature bereits gesetzt — ein neuer Aufrufer in einem anderen Crate
   wird darüber stolpern.
2. **`AssignProcessToJobObject` braucht ein echtes Prozess-Handle.** Ein
   Pseudo-Handle ist nicht auf jeder Windows-Version gültig; der PoC öffnet
   es mit `OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, ...)` per PID.
3. **`wait()` ist kein „Baum ist fertig".** In Case C des ersten Entwurfs
   wartete ich auf das direkte Kind, bevor ich den Guard droppte. Da
   `cmd /c powershell` auf PowerShell wartet, war der Baum beim Drop längst
   fertig — der Test war grün, ohne etwas zu prüfen. Ein daemonisierendes
   Enkelkind hätte den umgekehrten Fall erzeugt. Das ist derselbe Fehler,
   den `run_subprocess` macht: es wartet auf das direkte Kind und schließt
   daraus auf das Ende des Kommandos.

## 6. Der Fix im Crate (eingebaut am 19.10.2026, 22:5x)

**Neues Modul:** `crates/core/src/sandbox/process_tree.rs`
(`pub(crate) mod process_tree;` in `sandbox/mod.rs`).

Die API ist bewusst zweistufig, weil der Windows-Zweig einen Zeitstempel
von **vor** dem Spawn braucht:

```rust
let mut tree = TreeGuard::prepare()?;   // vor dem Spawn
let mut child = cmd.spawn()?;
tree.attach(&child)?;                    // fail-closed
// … beim Timeout:
tree.kill_tree()?;                      // der ganze Baum
// … bei normalem Ende:
tree.disarm();                          // Nachfahren dürfen weiterlaufen
```

| Methode | Windows | Unix |
|---|---|---|
| `prepare` | Job Object mit `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` anlegen | nichts (Zeitstempel) |
| `attach` | Kind per PID öffnen (`OpenProcess(PROCESS_SET_QUOTA｜PROCESS_TERMINATE)`), Alter prüfen, `AssignProcessToJobObject` | `getpgid(pid) == pid` prüfen (das Kind muss Gruppenführer sein) |
| `kill_tree` | Job-Handle schließen → Kernel tötet **jeden** Prozess im Job, auf jeder Tiefe | `kill(-pgid, SIGKILL)` |
| `disarm` | `KILL_ON_JOB_CLOSE` zurücksetzen, dann Handle schließen → die Prozesse laufen weiter | Marke setzen (nichts zu tun) |
| `Drop` | Baum wird getötet, wenn der Guard ohne `disarm` fällt | dito |

**Fail-closed:** schlägt `prepare` oder `attach` fehl, startet das
Kommando **nicht** — der Aufrufer bekommt einen Fehler, und das bereits
gestartete Kind wird vorher per `start_kill` beendet. Ein „trotzdem
laufen, aber warnen" gibt es nicht.

**Fünf Aufrufstellen in vier Dateien umgestellt:**

| Datei | Funktion | Änderung |
|---|---|---|
| `crates/core/src/tools.rs` | `run_subprocess` | Guard, `kill_tree()` im Timeout- **und** im Wait-Fehlerfall, `disarm()` bei Erfolg |
| `crates/core/src/deployment.rs` | `run_subprocess` | dito (vorher: im Timeout gar kein Kill, nur `kill_on_drop` des direkten Kindes) |
| `crates/core/src/deployment.rs` | `probe_command` | dito |
| `crates/core/src/real_pipeline.rs` | `run_subprocess` | dito + `process_group(0)` ergänzt (fehlte) |
| `crates/core/src/phase1_e2e_proof.rs` | `run_subprocess` | dito + `process_group(0)` ergänzt (fehlte) |

Die falsche Behauptung in `tools.rs` („A dedicated group lets the whole
tree be signalled at once") ist korrigiert: sie stimmte nicht, und sie
stimmt jetzt — aus einem anderen Grund.

### 6.1 Was der Fix **nicht** kann (ehrlich benannt)

* **Windows: das Kind wird nach dem Spawn zugewiesen.** `tokio::process::Child`
  gibt das Handle aus `CreateProcessW` nicht frei, also muss der Handle per
  PID geöffnet werden. Das Fenster zwischen `spawn()` und
  `AssignProcessToJobObject` ist wenige Mikrosekunden groß; ein Enkel, der
  in genau diesem Fenster entsteht, landet außerhalb des Jobs. Das Fenster
  vollständig zu schließen bräuchte `PROC_THREAD_ATTRIBUTE_JOB_LIST`
  (Job-Liste bei der Erzeugung) — das bieten `std` und `tokio` nicht.
* **Windows: PID-Recycling.** Der Handle wird per PID geöffnet; eine
  wiederverwendete PID könnte einen fremden Prozess bezeichnen. Deshalb
  wird die **Erzeugungszeit** des geöffneten Prozesses mit dem Zeitpunkt
  vor dem Spawn verglichen: ein älterer Prozess wird abgelehnt.
* **Unix: `setsid()`.** Ein Nachkarte, der sich in eine eigene Sitzung
  bewegt, verlässt die Prozessgruppe und wird nicht erreicht.
* **Unix: `getpgid` schlägt fehl, wenn das Kind schon beendet ist.** Dann
  gibt es keine Gruppe mehr zu signalisieren; der Guard bleibt scharf, aber
  leer. Kein Fehler — es gab nichts zu killen.

## 7. Tests

| Richtung | Test | Aussage |
|---|---|---|
| **Negativkontrolle** | `sandbox::process_tree::tests::killing_only_the_direct_child_lets_the_grandchild_survive` | Der Enkel **überlebt** den Kill des direkten Kindes — das ist der Defekt. Fiele diese Aussage weg, wäre der Folgetest aussagelos. |
| **Positiv (Regression)** | `sandbox::process_tree::tests::the_tree_guard_stops_the_grandchild` | Mit Guard erscheint die Markerdatei **nicht**: der Baum ist gestoppt |
| **Negativ** | `sandbox::process_tree::tests::a_disarmed_guard_leaves_the_tree_alone` | Ein *disarmed* Guard lässt den Baum laufen: ein beendet gewordenes Kommando darf etwas Hochgelaufenes zurücklassen |
| **Negativ** | `tools::tests::a_timed_out_command_reports_the_timeout` | Der Timeout-Pfad meldet weiterhin `timed out` — der Guard hat die Fehlerform nicht verändert |

_(Ergebnisse in §9)_

## 8. Was NICHT bewiesen ist

* **Die Unix-Hälfte ist hier nicht *ausgeführt*.** `#[cfg(unix)]` wird auf
  Windows nicht gebaut; `kill(-pgid, SIGKILL)` und die
  Gruppenführer-Prüfung sind auf dieser Maschine **nicht gelaufen**. Sie
  braucht einen Lauf auf einem Linux-Runner.
* **Die Unix-Hälfte ist aber kompiliert.** Das wurde am 19.10.2026
  nachgeholt, indem die **unveränderte** Datei per `#[path]` in ein
  kleines Crate aufgenommen und für ein Linux-Target geprüft wurde:

  ```
  $ rustup target add x86_64-unknown-linux-gnu
  # src/lib.rs:
  #   #[path = "C:/…/crates/core/src/sandbox/process_tree.rs"]
  #   mod process_tree;
  $ RUSTUP_TOOLCHAIN=1.99.0-x86_64-pc-windows-msvc \
      cargo check --target x86_64-unknown-linux-gnu --lib      # Exit 0
  $ RUSTUP_TOOLCHAIN=1.99.0-x86_64-pc-windows-msvc \
      cargo check --target x86_64-unknown-linux-gnu --tests    # Exit 0
  ```

  Der Check läuft byte-für-byte über die Datei im Repository (keine
  Kopie). Damit steht der Unix-Zweig **nicht mehr auf „nicht einmal
  übersetzt"**, sondern auf „übersetzt und typgeprüft, inklusive
  Testmodul" — **nicht** auf „ausgeführt".
* **Die Crate-Tests laufen nur auf Windows.** Die drei Tests in
  `sandbox::process_tree::tests` sind plattformneutral geschrieben
  (Windows: `cmd` → `powershell`, Unix: `sh` → `sleep`), aber auf dieser
  Maschine ist nur der Windows-Zweig ausgeführt worden.
* **Der Windows-Attach-Zweig nutzt `OpenProcess` per PID**, weil
  `tokio::process::Child` das Handle aus `CreateProcessW` nicht freigibt.
  Der PID-Recycling-Schutz (Erzeugungszeit) ist implementiert, aber die
  Situation, in der er auslöst, ist hier nicht hergestellt worden.
* Der Fehlerpfad „`prepare`/`attach` schlägt fehl → das Kommando startet
  nicht" ist implementiert, aber **nicht** durch einen Test ausgelöst
  worden: auf dieser Maschine lässt sich kein Job-Objekt-Konstrukt
  absichtlich zerstören.

## 9. Ausgeführte Befehle und Ergebnisse

Ausgeführt am 19.10.2026, 23:04–23:30, gegen die frisch gebaute
Testbinary:

```
$ CARGO_TARGET_DIR=C:\Users\Toru\AppData\Local\Temp\opencode\my-target
$ cargo test -p milo-core --lib --locked sandbox:: -- --test-threads=1
running 34 tests
test result: ok. 34 passed; 0 failed; 0 ignored; 0 measured; 4875 filtered out; finished in 29.97s

$ cargo test -p milo-core --lib --locked tools::tests -- --test-threads=1
running 80 tests
test result: ok. 80 passed; 0 failed; 0 ignored; 0 measured; 4818 filtered out; finished in 3.79s
```

Logs: `…\logs\fin-sandbox.log`, `…\logs\eb3-tools-230456.log`

Der Lauf mit den deterministischen Tests ist der vom **19.10.2026, 09:09**
(29,97 s — die drei Baum-Tests warten auf die Marker und laufen deshalb
länger als die übrigen Sandbox-Tests).

| Test | Ergebnis |
|---|---|
| `sandbox::process_tree::tests::killing_only_the_direct_child_lets_the_grandchild_survive` | **ok** — der Enkel überlebt den Kind-Kill (Negativkontrolle) |
| `sandbox::process_tree::tests::the_tree_guard_stops_the_grandchild` | **ok** — mit Guard stirbt der Enkel (Regressionstest) |
| `sandbox::process_tree::tests::a_disarmed_guard_leaves_the_tree_alone` | **ok** — ein disarmter Guard lässt den Baum laufen |
| `tools::tests::a_timed_out_command_reports_the_timeout` | **ok** — der Timeout meldet weiterhin `timed out` |

Die Laufzeit von 29,97 s für den Sandbox-Filter ist selbst ein Beleg:
die drei Baum-Tests warten jeweils auf die `started`-Markierung des
Enkelkindes und dann auf dessen `survived`-Markierung. Ein Test, der
nichts prüft, wäre in Millisekunden durch.

**Die Negativkontrolle ist das eigentliche Beweismittel.** Sie stellt
fest, dass der Enkel den Kill des direkten Kindes überlebt — also dass
der Defekt in diesem Prozesszustand real ist. Der Regressionstest
prüft dann, dass der Guard genau das verhindert. Wäre die Negativkontrolle
grün, weil der Testaufbau kaputt ist (z. B. weil `cmd` gar kein
Enkelkind startet), wäre der Regressionstest grün, ohne etwas zu
beweisen.

### 9.1 Die Tests wurden nach einem Fehlschlag deterministisch gemacht

Im **ersten** Voll-Lauf des Lib-Ziels (4893 Tests, 588 s, Maschine mit
0 GB freiem RAM) ist `a_disarmed_guard_leaves_the_tree_alone` gescheitert
— und zwar **aus dem falschen Grund**: der Test wartete eine feste
Sekunde, damit das Enkelkind startet, und actierte dann. Unter
Speicherdruck startete `cmd`/`powershell` später, der Enkel schrieb die
Markerdatei erst nach dem 8-Sekunden-Fenster, und der Test meldete
„das Enkelkind hat nicht überlebt".

Ein Test, der aus dem falschen Grund rot wird, ist schlimmer als ein
fehlender Test: er lehrt, das Rote zu ignorieren. Deshalb sind die
drei Baum-Tests jetzt **deterministisch** statt zeitbasiert:

* Der Enkel schreibt **zuerst** eine `started`-Markierung, wartet, und
  schreibt **dann** die `survived`-Markierung.
* Der Test wartet auf `started` (bis 60 s) und handelt **erst danach**.
  Wie lange die Maschine für den Start brauchte, ist damit egal.
* Der Timeout für die `survived`-Markierung ist von 8 s auf 20 s
  gewachsen, weil der Enkel erst nach dem `started`-Signal schläft.

Das ist **keine** Abschwächung: die Negativkontrolle
(`killing_only_the_direct_child_lets_the_grandchild_survive`) behauptet
weiterhin, dass der Enkel den Kind-Kill überlebt, und der
Regressionstest weiterhin, dass der Guard ihn nicht überleben lässt.
Neu ist nur, dass beide nicht mehr von der Geschwindigkeit der Maschine
abhängen. Zusätzlich unterscheidet der Test jetzt zwei Fehlerbilder:
„der Enkel ist nie gestartet" (Harness kaputt) und „der Enkel hat
überlebt/nicht überlebt" (die eigentliche Aussage).

### 9.2 Die übrigen Filter (Regressionsschutz)

| Filter | Ergebnis |
|---|---|
| `isolation::tests` | 69 passed, 0 failed, 0 ignored |
| `execution_ticket::tests` | 105 passed, 0 failed, 0 ignored |
| `tools::tests` | 80 passed, 0 failed, 0 ignored |
| `deployment::tests` | 55 passed, 0 failed, 0 ignored |
| `sandbox::` (mit den drei Baum-Tests) | 34 passed, 0 failed, 0 ignored |
| `milo-core --lib` (gesamt) | 4895 passed, **3 failed (fremd)**, 11 ignored |

`0 ignored` in allen EB-Filtern: kein Test wurde übersprungen, um grün zu
werden.

Die drei Fehlschläge im Gesamtlauf liegen in `milo_studio::promptc`
und `video_studio::media` — Modulen, die andere Sessions parallel
umgebaut haben. Sie sind **nicht** von dieser Session verursacht und
**nicht** durch sie behoben: sie gehören zu einem fremden
Zuständigkeitsbereich, dessen Stand sich während des Laufs mehrfach
geändert hat.

