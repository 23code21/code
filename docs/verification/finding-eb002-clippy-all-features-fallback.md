# EB-002 — Phase-1-Exit-Gate: `--all-features`-Clippy-Fehler wurden geschluckt

**Status:** FIX IMPLEMENTIERT · **GEGENPROBE BEWIESEN** (Fehlerbild reproduziert, beide Richtungen korrekt) · siehe §6
**Datum:** 19.10.2026
**Betroffene Datei:** `.github/workflows/phase1-exit-gate.yml` (Schritt `cargo clippy`, vorher Zeilen 173–196)
**Plattform:** Windows 11 · Git Bash (`bash`) für die Gate-Logik · CI-Runner selbst: **NOT PROVEN** (siehe §6)

---

## 1. Root Cause

Der Clippy-Schritt probierte zuerst `--all-features` und fiel bei jedem
Fehlschlag stillschweigend auf die Default-Feature-Menge zurück:

```bash
if cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; then
  echo "clippy ran with --all-features"
else
  echo "::warning::clippy --all-features failed; falling back to default features"
  cargo clippy --workspace --all-targets --locked -- -D warnings
  echo "clippy ran with default features"
fi
echo "status=pass" >> "$GITHUB_OUTPUT"
```

Der Default-Feature-Lauf unterscheidet sich vom `--all-features`-Lauf
nicht im Rauschen, sondern im **Umfang**: 46 Module in
`crates/core/src` sind ausschließlich hinter `mod-<name>`-Features
kompiliert (die `staged_modules!`-Tabelle in `module_registry.rs`, von
`docs/verification/module-surface-check.js` als
`{"declared":185,"reachable":137,"staged":46}` bestätigt).

**Jede Clippy-Diagnose, die ausschließlich in einem gestageten Modul
lebt, wurde damit von einem harten `-D warnings`-Fehler auf eine
`::warning::`-Anmerkung herabgestuft.**

## 2. Wirkung auf das Gate

Das Gate benutzt `continue-on-error: true` auf jedem Check und sammelt die
Ergebnisse am Ende in einem Aggregator (Zeilen 279–323), der die
**Konjunktion** bildet und bei jedem Nicht-`success` mit `exit 1` endet.
Der Aggregator ist korrekt.

Der Clippy-Schritt selbst allerdings beendete sich nach dem Fallback mit
Exit 0 und schrieb `status=pass`. Damit war
`steps.clippy.outcome == 'success'`, und der Aggregator meldete:

```
## Result: PASS
Every Phase-1 check succeeded.
```

Die Formulierung „Every Phase-1 check succeeded" wäre dann falsch
gewesen: `cargo clippy --all-features -D warnings` war **fehlgeschlagen**.

## 3. Warum der Fallback nicht nur schwach, sondern redundant war

Die Begründung der Vorgänger-Version lautete: *„A crate whose features are
mutually exclusive cannot be built with `--all-features`."*

Das ist in **demselben Workflow** bereits widerlegt. Sechs Zeilen darüber,
im Schritt `cargo check --workspace --all-targets` (Zeile 155), steht:

```yaml
run: cargo check --workspace --all-targets --all-features --locked
```

**ohne Fallback.** Ein nicht baubarer `--all-features`-Satz bricht den
Workflow also bei `check`, bevor clippy überhaupt erreicht wird.

Daraus folgt: der Fallback konnte einen Workflow **nie** retten, der
sonst gescheitert wäre. Er konnte ausschließlich Befunde verdecken — und
zwar ausschließlich in Code, den der Check-Schritt unmittelbar zuvor als
kompilierbar nachgewiesen hatte.

## 4. Reproduktion (ausgeführt)

Harness: `gate-clippy-fallback.sh`. Es führt den Step-Text **wortgleich**
unter den Flags aus, die GitHub Actions benutzt
(`bash --noprofile --norc -eo pipefail {0}`, also `set -e` aktiv), mit
einem `cargo`-Stub, der **nur** beim `--all-features`-Aufruf fehlschlägt —
also exakt der Situation „Fehler nur in einem gestageten Modul".

```
error: unused import: `Path`
error: clippy found 1 warning (staged module only)
::warning::clippy --all-features failed; falling back to default features
clippy ran with default features
-----
step exit code      : 0
GITHUB_OUTPUT       : status=pass
VERDICT: FAIL-OPEN.
harness exit=1
```

Der Schritt meldet Erfolg, obwohl `--all-features` fehlschlug.

## 5. Reparatur

Der Fallback wurde entfernt. `--all-features` ist jetzt verpflichtend und
konsistent mit dem `check`-Schritt:

```bash
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
echo "clippy ran with --all-features"
echo "status=pass" >> "$GITHUB_OUTPUT"
```

Unter `set -e` bricht ein Fehlschlag den Schritt ab, bevor
`status=pass` geschrieben wird.

## 6. Nachweis des Fixes — beide Richtungen

Harness: `gate-clippy-fixed.sh`, identische Struktur gegen den
reparierten Step-Text.

| Richtung | Erwartung | Ergebnis |
|---|---|---|
| **Negativ** — `--all-features` clippy schlägt fehl | Schritt muss **nicht-null** enden | `step exit code : 1`, `GITHUB_OUTPUT: ''` (kein `status=pass`) → **gate weist korrekt zurück** |
| **Positiv** — `--all-features` clippy ist grün | Schritt muss **0** enden | `step exit code : 0`, `GITHUB_OUTPUT: 'status=pass'` → **gate bleibt korrekt grün** |

```
RESULT: both directions correct.
harness exit=0
```

Die Positivrichtung ist nicht Kosmetik: „immer fehlschlagen" besteht die
Negativrichtung und würde **jeden** grünen Build brechen. Beide werden
geprüft.

### Bekannte Fehler in früheren Harness-Versionen (korrigiert)

Ein erster Entwurf meldete ein **falsches** FAIL-OPEN nach dem Fix. Zwei
Harness-Bugs, nicht Workflow-Bugs:

1. `local RC=$?` — in Bash setzt `local` `$?` auf 0 zurück. Der Status
   wurde immer als 0 gelesen.
2. Aufruf des Step-Bodys innerhalb von `if fn; then` — Bash deaktiviert
   `set -e` in einer Funktion, die in einer Bedingungskontext aufgerufen
   wird. Das ist genau der Mechanismus, auf den sich das alte Workflow
   verließ; im Harness unterdrückte er `set -e` und machte den Test
   wirkungslos.

Der endgültige Harness startet den Step-Body als **eigenen
`bash -eo pipefail`-Prozess** und liest dessen Status. Zusätzlich musste
`cargo` eine exportierte Shell-Funktion sein: unter Windows löst der
Punktlose Name `cargo` über PATHEXT zu `cargo.exe` auf, ein Stubskript
namens `cargo` wird ignoriert (der erste Entwurf hing deshalb im echten
Cargo-Lock fest).

## 7. Grenzen dieser Prüfung

* **NOT PROVEN auf einem echten GitHub-Runner.** Es gibt in dieser
  Umgebung keinen CI-Runner. Bewiesen ist die *Gate-Logik*, ausgeführt
  unter denselben Shell-Flags unter derselben Zeile-für-Zeile
  kopierten Schrittdefinition. Ob GitHub Actions den Schritt in dieser
  Form ausführt, ist aus dem Workflow-Format heraus geschlossen, aber
  nicht empirisch belegt.
* **Nicht ausgeführt:** Der eigentliche `cargo clippy --all-features
  -D warnings`-Lauf. Auf dieser Maschine verhindern Fehler in Dateien,
  die parallel von anderen Sessions bearbeitet werden
  (`credit_evidence.rs`, `lsp.rs`), dass `milo-core` überhaupt
  kompiliert. Der Fix ist insofern **nicht** davon abhängig: er entfernt
  eine Bedingung, kein Verhalten.
* **Kein Blast Radius auf andere Jobs:** `cargo clippy ... --all-features`
  mit Fallback existierte nur in diesem einen Workflow (geprüft über alle
  sieben Dateien unter `.github/workflows/`).

## 8. Status des restlichen Workflows

Der `continue-on-error`-Ansatz dieses Workflows ist **kein** Fail-open.
Der Aggregator (Zeilen 279–323) bildet die Konjunktion aller
`steps.<id>.outcome` und endet mit `exit 1`, sobald einer nicht
`success` ist; er läuft mit `if: always()`, sodass er auch nach einem
Abbruch erreicht wird. Das Muster „ein Fehler verdeckt keinen anderen"
ist also tatsächlich umgesetzt. EB-002 lag eine Ebene darunter, in einem
einzigen Schritt, der seinen eigenen Fehlschlag in Erfolg umwandelte.