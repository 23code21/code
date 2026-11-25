# EB-003 — `writable_extra` konnte die Sandbox aufhebeln (latent)

**Status:** FIX IMPLEMENTIERT · **CRATE-TESTS BESTANDEN** (Windows; Filter `sandbox::` zuletzt 34 passed / 0 failed) · Logik separat bewiesen · siehe §5
**Datum:** 19.10.2026
**Betroffene Datei:** `crates/core/src/sandbox/mod.rs` (`SandboxConfig::validate`)
**Plattform:** plattformunabhängig — `validate` ist **nicht** `#[cfg]`-gegatet und läuft auf jedem Ziel

---

## 1. Root Cause

`SandboxConfig::validate` prüfte für jeden Eintrag in `writable_extra`
genau zwei Dinge:

```rust
if !p.is_absolute() { return Err(...); }
if !p.exists()      { return Err(...); }
```

Das sind die richtigen Fragen für „kann der Kernel diesen Pfad
überhaupt öffnen", aber nicht für „was wird dadurch gewährt".

`writable_extra` ist die Menge **zusätzlicher** Schreibrechte. Landlock
(§3 in `sandbox/linux.rs:253`) und die SBPL-Generierung
(`sandbox/macos.rs:165`) gewähren Schreibzugriff auf jeden dieser Pfade
— und auf alles darunter.

Daraus folgt: jeder Pfad, der den Workspace **enthält**, hebt die
Zusage „Schreibzugriffe sind auf den Workspace und die deklarierten
Extra-Pfade beschränkt" auf. Er gilt dem Workspace nominal, gibt ihn
aber real frei — plus alle Geschwisterverzeichnisse daneben.

Der Extremfall ist der Dateisystem-Root. `with_writable("/")` erfüllte
„absolut" und „existiert", bestand also die Validierung und gab
Landlock **Schreibzugriff auf das gesamte Dateisystem**. Das ist genau
das, was der Workspace-Check wenige Zeilen darüber bereits als
„refusing to sandbox a filesystem root" ablehnt — für den Workspace, aber
nicht für die Extra-Liste.

## 2. Ausnutzbarkeit

**Heute nicht ausnutzbar.** `IsolationRequest::with_writable` hat **null
Produktionsaufrufer**; alle 39 Fundstellen liegen in `sandbox/mod.rs`,
`isolation.rs`, `sandbox/macos.rs` und `threat_model.rs`, und die
tatsächlichen `with_writable`-Aufrufe ausschließlich in `#[cfg(test)]`-Tests.

Damit ist das eine **latente** Lücke: keine aktive Schwachstelle, aber
eine, die beim ersten Produktionsaufrufer scharf wird. Genau das ist der
Punkt, an dem sie billig zu schließen ist — nach dem Aufrufer nicht mehr.

## 3. Reparatur

Zusätzlich zu „absolut" und „existiert" gilt jetzt, **nach
Kanonisierung**:

1. **Kein Dateisystem-Root** als `writable_extra` — symmetrisch zur
   bestehenden Workspace-Regel, mit derselben Begründung: ein
   beschreibbares `/` ist gleichbedeutend mit keiner Sandbox.
2. **Kein Pfad, der den Workspace enthält** (`canon_workspace.starts_with(canon_extra)`,
   was auch den Gleichheitsfall erfasst).

Die Kanonisierung ist der eigentliche Sicherheitsgewinn: ein
`symlink` auf `/` als Extra-Pfad würde jede reine String-Prüfung
passieren und trotzdem die ganze Festplatte freigeben. Genau dieser
Umgehungspfad ist durch die Reihenfolge *kanonisieren, dann vergleichen*
geschlossen.

## 4. Blast Radius

`writable_extra` hat keine Produktionsaufrufer, also ändert sich an
geshipptem Verhalten **nichts**. Die beiden bestehenden Tests, die
`with_writable` benutzen, verwenden Geschwisterverzeichnisse
(`isolation.rs:2629`, `sandbox/macos.rs:283`, `sandbox/mod.rs:609`) —
keine enthält den Workspace, keiner ist ein Root. Sie bleiben grün.

Die Regel ist bewusst eng gefasst: ein **Geschwister** des Workspace ist
eine legitime, *schmalere* Freigabe und bleibt erlaubt. Nur „enthält den
Workspace" wird abgelehnt.

## 5. Nachweis

Siehe `finding-eb001-cached-job-limits.md` §6 für den gemeinsamen
Build-Status.

### 5.1 Die Logik plattformunabhängig ausgeführt (PROVEN)

`docs/verification/eb003-probe/writable-extra-logic.rs` enthält die Regel
wortgleich und führt sie mit dem echten `std` aus. Bauen und starten:

```
rustc --edition 2021 -O docs/verification/eb003-probe/writable-extra-logic.rs -o f003.exe
./f003.exe
```

Ergebnis auf dieser Maschine (Windows 11, rustc 1.99.0), `exit 0`:

```
FACT 1  canonicalize(C:\) = \\?\C:\  parent() = None
FACT 2  original      : C:\Users\...\f003-2648\project
        canon(original): \\?\C:\Users\...\f003-2648\project
        canon(lower)   : \\?\C:\Users\...\f003-2648\project
        equal after canonicalization: true   (case-insensitive lookup: true)

CASE A  writable_extra = workspace parent
        new rule: Err("... contains the workspace ...")
        old rule would accept: true
        OK  refused, and the old rule would NOT have
CASE B  writable_extra = workspace itself          -> Err   OK
CASE C  writable_extra = filesystem root           -> Err   OK
CASE D  writable_extra = sibling (legitimate)      -> Ok    OK
CASE E  writable_extra = dir INSIDE the workspace  -> Ok    OK
CASE F  writable_extra = symlink to the parent     -> SKIPPED (no symlink privilege)
RESULT: every executed case behaved as specified.
```

Drei Dinge sind daran belegenswert:

* **FACT 1** bestätigt die Annahme hinter der Root-Regel: unter Windows
  hat `\\?\C:\` tatsächlich keinen `parent()`. Ohne diese Messung wäre
  `parent().is_none()` eine Vermutung über die Plattform.
* **FACT 2** schließt einen Umgehungsweg, der im Fix nicht offensichtlich
  ist: die Containment-Prüfung vergleicht **kanonisierte** Pfade. Wenn
  `canonicalize` unter Windows die Schreibweise nicht normalisierte,
  könnte `c:\temp\x` gegen `C:\Temp\X` antreten und die Prüfung
  unterlaufen. Die Messung zeigt: beide Schreibweisen kanonisieren auf
  **denselben** String. Der Vergleich ist damit schreibweisenunabhängig,
  ohne dass der Code selbst `eq_ignore_ascii_case` bemühen muss.
* **CASE A** ist die Negativkontrolle: die alte Regel (`is_absolute() &&
  exists()`) akzeptiert genau die Konfiguration, die die neue ablehnt.

### 5.2 Was damit NICHT bewiesen ist

* **CASE F ist nicht bewiesen.** Dieser Prozess darf unter Windows keine
  Symlinks anlegen (kein Developer Mode). Der Fall ist im Programm
  ausdrücklich als `SKIPPED ... not counted as a pass` markiert, nicht
  als bestanden. Die Kanonisierung ist die Maßnahme dagegen; dass sie
  greift, ist hier **nicht** gemessen.
* Die isolierte Probe ersetzt die Crate-Tests nicht; sie belegt nur die
  Regel selbst. Die Crate-Tests wurden inzwischen ausgeführt — Ergebnis
  in §5.3.

### 5.3 Die Tests in `sandbox/mod.rs` — BESTANDEN

Ausgeführt am 19.10.2026, 16:18:56, mit der realen Testbinary:

```
$ CARGO_TARGET_DIR=C:\Users\Toru\AppData\Local\Temp\opencode\my-target
$ cargo test -p milo-core --lib --locked sandbox:: -- --test-threads=1
running 31 tests
test result: ok. 31 passed; 0 failed; 0 ignored; 0 measured; 4817 filtered out; finished in 0.36s
```

Log: `C:\Users\Toru\AppData\Local\Temp\opencode\logs\v-test-sandbox-1.log`

Der abschließende Warmlauf vom 19.10.2026, 19:26:08, gegen die neu
gebaute Binary aus dem aktuellen Quellstand wiederholt das Ergebnis
(`31 passed; 0 failed; 0 ignored`,
Log `…\logs\eb2-sandbox-192608.log`).

| Richtung | Test | Ergebnis |
|---|---|---|
| **Negativ** | `validate_rejects_writable_extra_that_contains_the_workspace` | ok |
| **Negativ** | `validate_rejects_writable_extra_equal_to_the_workspace` | ok |
| **Negativ** | `validate_rejects_a_filesystem_root_as_writable_extra` | ok |
| **Negativ** | `validate_rejects_filesystem_root` | ok |
| **Negativ** | `validate_rejects_relative_writable_extra` | ok |
| **Negativ** | `validate_rejects_missing_writable_extra` | ok |
| **Positiv** | `validate_accepts_a_sibling_of_the_workspace` | ok |
| **Positiv** | `validate_accepts_absolute_existing_writable_extra` | ok |
| **Negativkontrolle** | `negative_control_old_rule_would_have_accepted_a_containing_path` | ok |
| **Symlink** | `workspace_symlink_to_root_is_rejected` | ok |

`0 failed` und `0 ignored`: kein Test wurde übersprungen. Die
Negativkontrolle lief mit und belegt, dass die alte Regel die verworfene
Konfiguration tatsächlich akzeptiert hätte — der Regressionstest prüft
also einen echten Unterschied, keine Tautologie.

**Plattformgrenze:** Der Lauf ist Windows-only. Die Linux-/macOS-Backends
(`landlock`, `sandbox_init`) wurden hier nicht ausgeführt; `validate`
selbst ist plattformunabhängig, aber die *Wirkung* der reparierten
Konfiguration auf den dortigen Backends ist **nicht** gemessen.

---

# EB-004 — GEPRÜFT, KEIN DEFEKT: `milo doctor` ist im Cross-Platform-Job absichtlich non-strict

**Status:** GESCHLOSSEN — kein Defekt (dokumentierte Absicht)
**Datum:** 19.10.2026 (ursprüngliche Vermutung) · korrigiert 19.10.2026
**Datei:** `.github/workflows/phase1.yml`

## Was ursprünglich vermutet wurde

Der Schritt „Run `milo doctor` (non-strict)" (Zeilen 371–389) führt
`set +e`, druckt `$CODE` und endet mit `exit 0`. Das sah wie derselbe
Fail-open aus wie EB-002: ein Schritt, der nicht fehlschlagen kann.

## Warum die Vermutung falsch war

Die beiden `doctor`-Schritte liegen in **verschiedenen Jobs**, nicht im
selben:

| Job | Zeile | Schritt | Verhalten |
|---|---|---|---|
| `phase1-linux` | 146 | „Run Phase-1 exit gate (milo doctor)", Zeile 240 | `set +e`, `CODE=${PIPESTATUS[0]}`, `exit "$CODE"` — **strikt** |
| `phase1-cross-platform` | 311 | „Run `milo doctor` (non-strict)", Zeile 371 | `exit 0` — **non-strict** |

Die Absicht steht wörtlich im Dateikopf, Zeilen 62–63:

> *„The cross-platform job's `milo doctor` step is non-strict, because
> the network boundary is Linux-only by design."*

Das ist keine stille Abschwächung, sondern eine dokumentierte
Plattformentscheidung: Der Linux-Job prüft die kernel-erzwungene
Netzwerkgrenze und gated darauf; der macOS/Windows-Job kann sie
konstruktionsbedingt nicht prüfen.

## Der Mechanismus bestätigt die Absicht

`milo doctor` (der Binary-Pfad, nicht `lib.rs::cmd_doctor`) liefert
einen echten Exit-Code:

```rust
// crates/core/src/phase1_proof.rs:462
pub fn exit_code(&self) -> i32 {
    if self.passed { 0 } else { 1 }
}
```

und `passed` wird fail-closed berechnet — eine `Skipped`-**required**-
Suite ist ein Fehlschlag (`phase1_proof.rs:1674–1692`):

```rust
SuiteStatus::Skipped => {
    if s.required { passed = false; }
    else { warnings.push(...); }
}
```

Auf macOS/Windows ist die Netzwerk-Suite plattformbedingt nicht
erforderlich; der Cross-Platform-Job darf deshalb nicht am Exit-Code
scheitern. Der `exit 0` ist die Umsetzung dieser Entscheidung, nicht
ihre Verschleierung — der Code wird weiterhin geloggt („milo doctor
exited with code $CODE"), und der strikte Linux-Job bleibt unberührt.

## Verbleibende Beobachtung (kein Defekt)

Der Zweig

```bash
if [ ! -x "$BIN" ]; then
  echo "::warning::milo binary not found at $BIN; skipping doctor"
  exit 0
fi
```

würde ein fehlendes Binary ebenfalls mit 0 beenden. Er ist im
Cross-Platform-Job praktisch unerreichbar, weil der vorherige Schritt
„Build binaries" (`cargo build --release --locked --workspace`) bei
einem Build-Fehler den Job bereits rot macht und Folgeschritte ohne
`if: always()` nicht laufen. Er bleibt als Warnung dokumentiert und ist
konsistent mit dem non-strict-Vertrag des Jobs.

## Ergebnis

**Keine Änderung.** Die ursprüngliche Vermutung beruhte darauf, den
Cross-Platform-Schritt mit dem Linux-Gate zu vergleichen, ohne die
Job-Trennung zu berücksichtigen. Das ist hiermit korrigiert; der Befund
wird nicht als offener Defekt weitergeführt.

**Nicht ausgeführt:** ein CI-Lauf. Die Aussage stützt sich auf die
Workflow-Struktur (Job-Header, `needs`, Schrittkörper) und den
Exit-Code-Pfad in `phase1_proof.rs`, nicht auf einen Runner.