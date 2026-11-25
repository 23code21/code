# `verify-all.ps1` — eine Verifikation, die alles in einem Ruck prüft

**Was das ist.** Ein einziger Einstiegspunkt, der alles fährt, was diese
Repository heute beantworten kann, und **einen** ehrlichen Gesamtbericht
ausgibt. Keine Sammlung von Einzelaufrufen, die man sich merken muss,
sondern ein Lauf mit einem Exit-Code, auf den man sich verlassen kann.

**Kein VCS.** Dieses Repository ist kein Git-Repository, und das Skript
tut nicht so, als wäre es eins.

---

## Starten

```powershell
# Standardlauf: alles Wesentliche, OHNE cargo
powershell -ExecutionPolicy Bypass -File docs\verification\verify-all.ps1

# zusätzlich die drei Cargo-Suiten (nur wenn die Maschine frei ist)
powershell -ExecutionPolicy Bypass -File docs\verification\verify-all.ps1 -WithCargo

# cargo auch dann fahren, wenn doch ein Build läuft (wissen, was man tut)
powershell -ExecutionPolicy Bypass -File docs\verification\verify-all.ps1 -WithCargo -ForceCargo
```

| Schalter | Bedeutung |
|---|---|
| *(keiner)* | Standardlauf: Parse-Gate, Parse-Selftest, Encoding-Gate, Roster, alle eigenständigen Harnesser. **Kein cargo.** |
| `-WithCargo` | zusätzlich `cargo test -p milo-core / milo-cli / milo-desktop --locked --offline -j1 -- --test-threads=1` |
| `-ForceCargo` | fährt cargo auch, wenn ein anderer Build auf der Maschine läuft |
| `-FailFast` | bricht nach dem ersten roten Pflichtschritt ab (Vorgabe: weiterlaufen, damit der Bericht vollständig ist) |
| `-LogDir <dir>` | wo das Vollprotokoll landet (Vorgabe: `%TEMP%\opencode\milo-verify-all`) |

Das Skript darf aus **irgendwo** laufen; es rechnet alle Pfade aus seinem
eigenen Ort.

### Dauer

Der Lauf ist kein Schnellverfahren: das Roster fährt 69 Gates **nacheinander**
(sequenziell, weil parallele Node-Prozesse auf einer Maschine, die auch
Cargo fährt, Störungsartefakte erzeugen, die wie Prüfungsfehler aussehen).
Auf einer ausgelasteten Maschine hat das Roster **zehn Minuten** gebraucht;
die Harnesser bauen zusammen etwa eine Minute. Wer nur wissen will, ob der
Baum noch parst, nimmt `check-rust-parses.js` (rund 30 Sekunden).

---

## Was der Standardlauf prüft

| # | Schritt | Was er behauptet |
|---|---|---|
| 1 | `parse-gate` | jede Rust-Datei unter `crates/` und `apps/` parst (ohne `attic/`) |
| 2 | `parse-selftest` | das Parse-Gate **kann** rot werden — ein Gate, das nur je grün war, hat gezeigt, dass es schweigen kann, nicht dass es sprechen kann |
| 3 | `encoding-gate` | kein U+FFFD in den Quelltexten |
| 4 | `roster` | `run-gates.js`: **alle** Gates grün, **ein** Gate erwartungsgemäß nicht-null. Die Zahl der Gates nennt das Roster selbst, nicht dieses Dokument — sie wächst, weil andere Sessions Gates hinzufügen |
| 5 | `harness/*` | die eigenständigen Harnesser: **bauen** (rustc, gegen vorhandene rlibs) und **ausführen** |

Die Reihenfolge ist Absicht: die billigen globalen Gates zuerst (ein Baum,
der nicht parst, lässt sich sinnvoll nicht gaten), das Roster **nach**
seiner eigenen Negativkontrolle (ein „grünes" Roster darf nie ein
„schweigendes" Roster sein), die Harnesser zuletzt (sie sind der
teuerste Teil und hängen an rlibs, die andere Lanes gebaut haben).

### Die eigenständigen Harnesser

Alle werden per `rustc` gebaut — **ohne cargo, ohne Build-Lock, ohne
Workspace**:

| Harness | Was er beweist |
|---|---|
| `command-registry` | das kanonische Command-Registry-Modul, aus dem **ausgelieferten** Quelltext kompiliert (heute 28 Tests) |
| `command-registry-count` | die Aufteilung real/stub, aus `entries()` gedruckt und nicht aus einer Prosazahl (heute 41 Einträge: 33 real, 8 stub) |
| `simulate-core` | die Kernhälfte von `/simulate`: `bounded.rs`, `test_graph.rs`, `test_impact.rs` — **echt** kompiliert |
| `simulate-renderer` | die Desktop-Hälfte von `/simulate`, per Zeilenbereich **verbatim** aus `main.rs` geschnitten |
| `replay-renderer` | die Desktop-Hälfte von `/replay`, verbatim geschnitten |
| `export-renderer` | die Desktop-Hälfte von `/export`, verbatim geschnitten |
| `compare-renderer` | die Desktop-Hälfte von `/compare`, verbatim geschnitten, mit der **echten** `semantic_diff.rs` |
| `renderer` | die Render-Arithmetik von `/search` und `/audit` (Caps, Marker, Redaktion) |
| `ledger-parity` | die SQL-Zustandslisten gegen die Prädikate, die über das Geld entscheiden |
| `memory` | der Core-Memory-Store: was er schreibt, was er zurückliest, was er verweigert |
| `registry-wire` | die Drahtform des Command-Registry, gefahren über die echte Frontend-Datei |

Die vier Renderer-Harnesser haben einen **Generator-Schritt**
(z. B. `build-compare-renderer-harness.js`), der den Quelltext erneut
schneidet. Der Generator bricht laut ab, wenn eine Funktion umbenannt
wurde — ein veralteter Schnitt kann also nicht als gelungener Beweis
durchgehen.

> **Nebeneffekt, der benannt sein muss:** die Generatoren schreiben ihre
> `*-fns.rs` in `docs/verification/` neu. Das sind generierte Artefakte
> („Do not edit by hand"), und der Schnitt soll zum aktuellen Quelltext
> passen — aber wenn eine andere Session gerade in `main.rs` schreibt,
> kann der Generator gegen deren Änderung laufen. Das Skript meldet den
> Generator-Schritt einzeln, ein roter Generator wird **rot**, nicht
> übersprungen. Der Harness `registry-wire` schreibt außerdem
> `target\command-registry-wire.json` — ein Artefakt im Build-Verzeichnis,
> das die JavaScript-Seite des Vertrags mitliest.

### Was das Skript **nicht** fährt

Der Baum wächst, während dieses Skript geschrieben wurde: eine andere
Session hat mitten im Lauf zwei Harnesser hinzugefügt. Ein Harness, den
niemand fährt, ist ein Harness, dem niemand traut. Deshalb listet das
Skript am Ende **jedes** `*-harness-main.rs` in `docs/verification/` auf,
das es **nicht** fährt — mit Begründung. Heute ist das genau eine Datei:

```
  * ledger-parity-harness-main.rs  -  deliberately not driven: a copy of
    target-milo-studio\ledger-parity-harness.rs - the FRESH copy was
    compiled, not this one
```

Die Kopie im Verzeichnis wäre veraltet; kompiliert wird die frisch
erzeugte Datei.

---

## Wie man die Ausgabe liest

Jeder Schritt bekommt **eine** Zeile:

```
[ 17/28 ] harness/compare-renderer/build             exit 0         4,6s
          note  : compiled against C:\SYSTEME\MYLO\target\debug\deps (newest pick)
```

* `exit` ist der **echte Exit-Code des Prozesses**, den der Schritt
  gestartet hat. Nichts anderes.
* Ein **roter** Schritt bringt zusätzlich eine `reason:`-Zeile: die
  **erste** Zeile der Ausgabe. Der Grund, nicht die ganze Ausgabe.
  Die vollständige Ausgabe steht im Logfile.
* `note:` sagt, **woher** der Beweis kam (welches `target\deps`-Verzeichnis,
  welcher Schnitt) — das gehört zur Behauptung dazu.
* `exit 125` heißt **übersprungen**: eine Voraussetzung war rot oder ein
  optionaler Schritt wurde nicht angefordert. Übersprungen ist **nicht
  grün** — durch einen übersprungenen Schritt wurde nichts bewiesen.

### Woher die rlibs kommen

Ein Harness wird gegen die rlibs gebaut, die andere Lanes schon gebaut
haben (`target\debug\deps`, `target-verify\debug\deps`,
`target-i2pr\debug\deps`). Das Skript probiert diese Verzeichnisse **eines
nach dem anderen** durch und nimmt je Crate den **neuesten** passenden
`.rlib` — aber **niemals** den neuesten aus mehreren Verzeichnissen
gemischt: ein Verzeichnis kann mehrere Builds derselben Crate enthalten,
und der neueste aus dem einen mit dem neuesten aus dem anderen ergibt
„multiple different versions of crate" — ein Fehler, der wie ein
Quelltextfehler aussieht. Deshalb wird **ein** Verzeichnis pro Versuch
genommen, mit zwei Auswahlregeln („neuester" und „zeitlich am nächsten
beieinander", für Crates aus demselben Cargo-Lauf). Sagt rustc, dass eine
Crate fehlt, wird sie nachgetragen und erneut gebaut.

### Die Zusammenfassung

So sah ein Lauf aus (die Zahlen ändern sich mit dem Baum):

```
steps run   : 32
green       : 31
red         : 0
skipped     : 1   (a red prerequisite, or an optional suite that was not requested - NOT green)

mandatory   : 31 steps, 31 green, 0 not green
```

Mit `-WithCargo` hat derselbe Lauf **35** Schritte: dieselben 31
Pflichtschritte plus Preflight und drei Cargo-Suiten.

### Das erwartungsgemäß nicht-null Gate

`check-c08-reachability.js` **beweist**, dass C08 unerreichbar ist. Ein
nicht-nuller Exit ist dort heute die *richtige* Antwort, kein Fehler. Das
Roster (`run-gates.js`) behandelt ihn als grün-while-nicht-null, und
`verify-all.ps1` ebenso. Der Bericht **nennt ihn trotzdem ausdrücklich**,
damit niemand die Zeile als Fehler liest:

```
EXPECTED NON-ZERO (a documented finding - NOT a failure):
  * check-c08-reachability.js
  The roster proves this defect is still open: the gate exits non-zero on purpose.
```

Sollte dieses Gate jemals mit Exit **0** enden, ist der Befund womöglich
behoben — das Roster meldet das und wird rot. Genau das soll auffallen.

Das Skript liest die Liste aus der Roster-Ausgabe, es hat sie nicht
fest verdrahtet: **jedes** Gate, das das Roster als erwartungsgemäß
nicht-null führt, wird im Bericht namentlich genannt. Kommt ein zweites
dazu, steht es im nächsten Lauf auch da.

### Exit-Code des Skripts

| Exit | Bedeutung |
|---|---|
| `0` | alle **Pflichtschritte** grün **und** kein angeforderter optionaler Schritt rot |
| `1` | mindestens ein Pflichtschritt (oder ein angeforderter optionaler Schritt) war nicht grün |

Es gibt kein „grün mit Ausnahme". Ein Schritt ist grün, wenn und nur wenn
der Prozess, den er gestartet hat, mit Code 0 endete. Beendet das
Betriebssystem einen Prozess (Speichermangel), ist der Exit-Code negativ
— das Skript meldet das **als solchen** und nie als grün.

---

## Welche Schritte optional sind und warum

### Die Cargo-Suiten (`-WithCargo`)

`cargo test -p milo-core / milo-cli / milo-desktop --locked --offline -j1
-- --test-threads=1` sind die *teuren* Schritte: sie brauchen den
Cargo-Lock, sie brauchen Platz im `target/`, und sie brauchen RAM. Auf
dieser Maschine fahren andere Agenten Builds; ein zweiter Cargo-Satz
darauf liefert keine zweite Antwort, sondern ein stehendes System.

Darum gilt:

* **Ohne `-WithCargo` startet das Skript kein cargo.** Punkt.
* **Mit `-WithCargo` prüft das Skript vorher**, ob ein `cargo`/`rustc`-
  Prozess läuft (`Get-CimInstance Win32_Process`). Läuft einer, wird der
  Preflight **gelb** gemeldet, die drei Suiten werden **nicht** gestartet,
  und der Bericht sagt das. Das ist der ehrliche Ausgang: „wurde nicht
  gefahren, weil ein Build lief" — nicht „grün".
* `-ForceCargo` hebt diese Prüfung auf.

Bau-Flags, wenn cargo läuft: `CARGO_INCREMENTAL=0`,
`CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0`,
`CARGO_PROFILE_{DEV,TEST}_CODEGEN_UNITS=16`. Beendet das Betriebssystem
den Prozess (Exit −1), wird **einmal** wiederholt; bleibt es bei Exit −1,
steht das im Bericht — „vom OS abgeschossen" ist kein „grün".

---

## Was das Skript **nicht** behauptet

* Es behauptet nicht, dass die Cargo-Suiten grün sind, wenn sie nicht
  gelaufen sind. Ohne `-WithCargo` sind sie **übersprungen**, nicht grün.
* Es behauptet nicht, dass ein übersprungener Harness etwas bewiesen hat.
* Es benutzt kein VCS — es gibt in diesem Repository keins, und „git
  status" wäre hier eine erfundene Tatsache.
* Es fasst nichts an außer den generierten `*-fns.rs` (siehe oben),
  `target-milo-studio/ledger-parity-harness.rs` (das Ziel des
  `build-ledger-parity.js`-Generators) und
  `target\command-registry-wire.json` (das Artefakt des
  `registry-wire`-Harnessers). `README.md`, `STATUS.md`,
  `run-gates.js` und die übrigen Gates bleiben unberührt.

---

## Das Logfile

Das Vollprotokoll (jeder Schritt mit **voller** Ausgabe) landet in

```
%TEMP%\opencode\milo-verify-all\verify-all-<zeitstempel>.log
```

Der Pfad steht am Ende der Ausgabe. Für einen roten Schritt ist das Log
die Stelle, an der der volle Begründungstext steht — die Konsole zeigt
nur die erste Zeile, damit eine 30-Schritt-Ausgabe lesbar bleibt.
