# EB-007 — Der Kill-Switch hat keinen Auslöser in den ausgelieferten Binaries

**Status:** PROVEN (Befund) · **Dokumentations-Überbehauptung behoben** (`SECURITY.md` §7) · **Auslöser weiterhin NICHT vorhanden** (Designentscheidung nötig) · siehe §4.1/§4.2
**Datum:** 19.10.2026
**Datei:** `crates/core/src/kill_switch.rs` (Mechanik) ·
`crates/cli/src/lib.rs`, `apps/desktop/src-tauri/src/main.rs` (fehlende Auslöser)
**Schwere:** niedrig–mittel (Defense-in-Depth, kein direkter Exploit)

---

## 1. Befund

`kill_switch.rs` beschreibt sich selbst als „the innermost ring of the
Phase-1 security boundary":

> *„Every enforcement point in the crate — the authorized executor, the
> ticket consumer, the task supervisor, the bootstrap sequence, the
> command surface, and the MCP manager — calls `check()` before it takes
> an effect. If the switch is engaged at any level above `Run`, the call
> is refused before it runs."*

Und `SECURITY.md` §7:

> *„Engaging revokes capabilities immediately; in-flight work is
> cancelled, not drained."*

Die Mechanik ist korrekt implementiert: `check()` liest ein Atomik-Level
und liefert bei Engagement `Err(KillSwitchEngaged)`, `engage()` ist
einwegig, Poisoning wird behandelt. **Aber niemand betätigt den Schalter.**

## 2. Nachweis

Alle `engage`-Aufrufe im gesamten Repository, klassifiziert nach
Testmodul vs. Produktionspfad:

```
TEST    authorized_executor.rs:1116   TEST  task_supervisor.rs:3069
TEST    authorized_executor.rs:1136   TEST  task_supervisor.rs:3078
TEST    bootstrap.rs:1437             TEST  task_supervisor.rs:3089
TEST    bootstrap.rs:1452             TEST  deployment.rs:5625
TEST    browser_isolation.rs:1255     TEST  execution_ticket.rs:3196
TEST    browser_isolation.rs:1327     TEST  execution_ticket.rs:3376
TEST    commands.rs:2060              TEST  execution_ticket.rs:3393
TEST    isolation.rs:2945             TEST  execution_ticket.rs:3414
TEST    kernel.rs:1344                TEST  execution_ticket.rs:3439
TEST    llm.rs:4141                   TEST  mcp.rs:1152/1160/1169
TEST    mcp_isolation.rs:1253/1290    TEST  phase1_proof.rs:2380
TEST    metering.rs:2087              TEST  production_sre.rs:3228
```

**30 von 30 Aufrufen liegen in `#[cfg(test)]`.** Die einzigen Treffer
außerhalb von Testmodulen sind:

* `kill_switch.rs:359/362` — die Definitionen von `engage_soft` und
  `engage_hard` selbst;
* `execution_ticket.rs:88–92` — ein Kommentar, der die API-Änderung
  erklärt.

Es gibt **keinen** Aufruf in `crates/cli/src/**`, **keinen** in
`apps/desktop/src-tauri/src/**`, **kein** CLI-Subkommando, **keinen**
Signal-Handler, **kein** IPC-Kommando, **keine** Datei und **keine**
Umgebungsvariable, die den Schalter betätigt.

Die beiden `tokio::signal::ctrl_c()`-Zweige der CLI
(`crates/cli/src/lib.rs:1292` und `:1558`) brechen die Ausführung ab und
liefern `EXIT_INTERRUPTED`; sie rufen `engage` **nicht** auf.

## 3. Was das bedeutet — und was nicht

**Was es bedeutet.** In beiden ausgelieferten Binaries ist jeder
`check()`-Aufruf garantiert `Ok(())`. Der Schalter ist eine
Bibliotheks-API, die ein einbettender Host betätigen *könnte* — Milo
selbst tut es nie. Wer den Schalter als „Not-Aus" versteht, hält eine
Kontrolle in der Hand, die im ausgelieferten Produkt nicht existiert.

**Was es nicht bedeutet.** Es ist kein direkter Exploit. Die
Schutzwirkung, die der Schalter im engaged-Zustand hätte, ist im
Normalbetrieb nicht nötig; die übrigen Ringe (Ticket, Capability,
Policy, Budget, Isolation) greifen unabhängig. Der Befund ist ein
fehlender Auslöser, keine fehlende Prüfung.

**Warum die CLI-Ctrl+C-Lösung nicht ausreicht.** Ctrl+C beendet den
Prozess. Ein Kill-Switch, der unmittelbar vor dem `exit` betätigt wird,
hat keine beobachtbare Wirkung. Der Schalter wäre nur dann wertvoll,
wenn (a) ein *anderer* Prozess ihn betätigen kann, oder (b) ein
laufender Desktop-Prozess ihn ohne Beenden des Prozesses betätigen kann.

## 4. Warum nicht behoben

### 4.1 Was behoben wurde: die Überbehauptung im Sicherheitsdokument

`SECURITY.md` §7 behauptete früher: *„Engaging revokes capabilities
immediately; in-flight work is cancelled, not drained."* — als wäre
betätigen etwas, das ein Nutzer tun kann. Der Abschnitt wurde auf den
wahren Stand gebracht:

* **Was die Prüfung betätigen würde**, steht jetzt als Bedingung:
  „What engaging it would do: …".
* **Was sie heute betätigen kann**, steht jetzt ausdrücklich darunter:
  „What can engage it today: **nothing in the shipped product**", mit
  dem Verweis auf diesen Befund.

Ein Sicherheitsdokument, das eine Kontrolle beschreibt, die es nicht
gibt, ist schlimmer als ein fehlendes Feature: Es lässt Menschen
aufhören, nach dem Auslöser zu suchen. Diese Korrektur ist keine
Designentscheidung, sondern reine Wahrheit — und sie ist erledigt.

### 4.2 Wo der Schalter überhaupt Nutzen hätte (Analyse vom 21.10.2026)

Eine weitere Analyse hat die Entscheidung zugespitzt: **der Kill-Switch
ist im CLI praktisch wertlos, im Desktop wertvoll.**

* **CLI (`milo exec`) ist ein Einmal-Prozess.** `Ctrl+C` bricht den Lauf
  ab: die Event-Kanal wird geschlossen (`drop(event_tx)`), der Agent
  beendet die aktuelle Tool-Call-Runde und startet keine neue. Der
  Schalter würde dort nichts hinzufügen, denn der Prozess endet ohnehin.
  Ein datei- oder socket-basierter Auslöser im CLI wäre eine **neue
  Angriffsfläche ohne Gegenwert** (jeder lokale Prozess, der den
  Auslöser erreicht, könnte den Agenten lahmlegen — eine Fähigkeit, die
  er über das Beenden des Prozesses ohnehin schon hat).
* **Der Schalter wird erst dann interessant, wenn ein Prozess weiterläuft
  und nur keine *neue* Arbeit mehr annehmen soll** — also im Desktop,
  der mehrere Chats nacheinander bedient. Ein laufender Chat, der
  gerade einen Tool-Call ausführt, wird vom Schalter ohnehin *nicht*
  unterbrochen: `check()` wird am Anfang einer Ausführung geprüft, nicht
  währenddessen. Der Schalter verhindert also **Folgearbeit**, nicht
  laufende Arbeit.
* **Im Desktop gibt es keine Aktion, die das ausdrückt.** Es gibt
  `tts_stop`, `model_pull_cancel` und `video_cancel` — keinen
  „Agent anhalten"-Befehl, und die UI bricht keinen Chat ab (kein
  `AbortController`). Ein „Stopp" im Chat wäre semantisch *ein Chat
  stoppen*, nicht *alles stoppen* — und der Schalter ist per Definition
  prozessweit.

**Die Entscheidung, die bleibt, ist damit klein geworden:** nicht *wie*
der Auslöser technisch aussieht, sondern *welche Aktion* ihn auslöst.
Die technische Seite ist gelöst, sobald die semantische feststeht:
Ein lokaler Endpunkt (Unix-Socket in einem 0700-Verzeichnis, Windows
Named Pipe mit Owner-ACL) plus ein `milo kill`-Subkommando; nur der
Benutzer, der den Prozess ohnehin beenden könnte, erreicht ihn.



### 4.3 Was offen bleibt: der Auslöser selbst

Die drei möglichen Auslöser liegen alle in Dateien, die zum
Analysezeitpunkt von anderen Agenten bearbeitet wurden:

| Auslöser | Datei | Zustand |
|---|---|---|
| Desktop-„Stop" betätigt `HardStop` | `apps/desktop/src-tauri/src/main.rs` | heiß |
| CLI-Subkommando `milo kill` | `crates/cli/src/lib.rs` | heiß (15:19:42) |
| Datei-/Socket-Wächter in `check()` | `kill_switch.rs` | kalt, aber **verworfen** |

Die dritte Variante wurde bewusst **verworfen**, nicht vergessen: ein
dateibasierter Wächter würde `check()` von einem Atomik-Load zu einem
Syscall machen und damit den im Modulkopf zugesicherten
Lock-Free-Fast-Path brechen. Ein Sentinel im Temp-Verzeichnis wäre
zudem ein lokaler DoS-Vektor: jeder lokale Prozess könnte den Agenten
blockieren. Ein workspace-lokaler Sentinel wäre vom Agenten selbst
beschreibbar — ein Prompt, der ihn anlegt, würde den Agenten lahmlegen.
Das ist eine Designentscheidung (Wer darf den Not-Aus auslösen?),
keine Bugfix-Entscheidung.

## 5. Der Fix — umsetzungsreif, zwei Varianten zur Wahl

Die Entscheidung ist auf **eine** Frage reduziert: *welche Aktion
bedeutet „alles stoppen"?* Die Technik darum herum ist geklärt.

### Variante A — ein lokaler Control-Endpunkt (plattformübergreifend, empfohlen)

Der Schalter ist prozessweit, also braucht er einen Weg von außen
hinein. Ein Endpunkt, den **nur derselbe Benutzer** erreicht, ist
keine neue Fähigkeit: derselbe Benutzer kann den Prozess ohnehin
beenden.

| Baustein | Umsetzung |
|---|---|
| Endpunkt | Unix: `tokio::net::UnixListener` in einem Verzeichnis mit Modus `0700` unter `std::env::temp_dir()` (Namen mit Zufallsanteil). Windows: Named Pipe mit Owner-ACL (`Win32_System_Pipes`, in `windows-sys` nachzuschalten). |
| Protokoll | eine Zeile Text: `kill` (→ `HardStop`), `stop` (→ `SoftStop`), `status` (→ `KillSwitchEngaged` oder „nicht betätigt"). Antwort: eine Zeile. |
| Wo | neues Modul `crates/core/src/kill_switch_endpoint.rs` neben `kill_switch.rs`; der Server startet in `IsolationEnforcer::enforce` (bzw. im CLI-Pfad) und läuft als `tokio::spawn`. |
| Wie findet der Operator ihn? | Der Pfad wird beim Start auf stderr ausgegeben und über `milo isolation --json` gemeldet (dort steht bereits der Kill-Switch-Zustand). |
| CLI | neues Subkommando `milo kill --endpoint <pfad>`, das die Zeile `kill` sendet. |
| Tests | **positiv**: Endpunkt wird angesprochen → `authorized_executor::execute` verweigert mit `ExecutorError::KillSwitch`; **negativ**: vor dem Betätigen läuft derselbe Aufruf durch; **Negativkontrolle**: der Endpunkt antwortet `status` → „nicht betätigt" (sonst prüft der Test nur, dass irgendein Server läuft); **Zugriffs-Test**: ein zweiter Benutzer erreicht den Endpunkt nicht (Unix: Modus `0700`; Windows: ACL). |
| Aufwand | ~250 Zeilen (Modul + CLI-Kommando + Tests), verteilt auf drei kalte Dateien. |

**Warum diese Variante:** Sie ist die einzige, die den Schalter
*prozessübergreifend* wirksam macht, ohne dass ein Prozess, der dem
Benutzer ohnehin gehört, eine neue Fähigkeit gewinnt. Der
Dateisentinel ist ausgeschlossen, weil jeder lokale Prozess ihn
anlegen könnte (DoS) und weil er `check()` vom Atomik-Load zum
Syscall machen würde.

### Variante B — nur Unix, per Signal

`milo exec --kill-on sigusr2` (oder ein fester Signal). Der
Signalhandler betätigt den Schalter. Kein Endpunkt, keine
Zwischenebene, ~30 Zeilen.

**Der Preis:** auf Windows gibt es kein Äquivalent — dort bleibt der
Schalter weiterhin unerreichbar, und die Doku müsste einen
plattformabhängigen Unterschied ausweisen. Ausserdem ist die
Signalnummer ein *globaler* Vektor: jeder Prozess, der die PID des
Agenten kennt, kann ihn betätigen — das ist dieselbe Fähigkeit, die
`kill` ohnehin hat, also kein Zugewinn an Risiko, aber auch kein
Mehrwert gegenüber „Prozess beenden".

### Was **nicht** empfohlen ist

* **Der Desktop-„Stop" als Auslöser.** Der Desktop hat keine Aktion,
  die „alles stoppen" bedeutet (es gibt `tts_stop`,
  `model_pull_cancel`, `video_cancel` — keinen Chat-Abbruch, und die UI
  bricht keinen Chat ab). Ein Chat-Stopp ist *ein Chat*, nicht
  *alles*; den globalen Schalter daran zu hängen würde bedeuten, dass
  ein gestoppter Chat den nächsten Chat blockiert. Das ist eine
  semantische Entscheidung, keine technische.
* **Ein Sentinel in `check()`.** Siehe oben.

### Tests (unabhängig von der gewählten Variante)

| Richtung | Test | Aussage |
|---|---|---|
| **positiv** | nach `engage` verweigert `authorized_executor::execute` mit `ExecutorError::KillSwitch` | der Schalter wirkt |
| **negativ** | vor `engage` läuft derselbe Aufruf durch | der Schalter blockiert nicht grundlos |
| **Negativkontrolle** | der Stop-Pfad *ohne* `engage` lässt den Aufruf laufen | sonst prüft der Test nur, dass der Task-Abbruch wirkt |
| **negativ (Eskalation)** | `engage_soft` verweigert neue Arbeit, lässt laufende Arbeit fertig werden; `engage_hard` bricht auch laufende Arbeit ab | die Stufen sind nicht dasselbe |


## 6. Abgrenzung

Dieser Befund ist **nicht** identisch mit den offenen Punkten in
`docs/verification/audit/FINDINGS.md` (fremde F-001…F-009). Dort geht es
um Umgebungsleckagen und Spawn-Isolation; hier um einen unbetätigten
Schalter. Die unterschiedlichen Namensräume sind in
`docs/verification/FINDING-NAMESPACES.md` erklärt.
