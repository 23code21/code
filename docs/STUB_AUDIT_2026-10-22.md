# STUB-AUDIT — die neun ehrlichen Stubs des Befehlsregisters

**Stand:** 22.10.2026
**Gegenstand:** die als `CommandStatus::Unavailable { reason }` geführten Befehle in
`crates/core/src/command_registry.rs`
**Art:** Audit, reine Lese-Arbeit. Kein Code wurde geändert, kein Cargo wurde gefahren,
kein VCS wurde benutzt. Dieses Dokument ist die einzige angelegte Datei.

---

## 0. Kurzfassung

**Was der Audit beantwortet:** für jeden Stub — (a) behauptet die Registry etwas
Falsches? (b) existiert das behauptete Subsystem im Core, und mit welcher öffentlichen
API? (c) was fehlt *konkret*, damit daraus ein echter Button werden kann? (d) welche
Produktentscheidung ist offen? (e) welches Risiko trägt die Förderung?

**Methode:** gelesen wurden `crates/core/src/command_registry.rs` (vollständig, 1627
Zeilen), `apps/desktop/src-tauri/src/main.rs` (die Slash-Arme in `send_message`,
`main.rs:4812`–`6967`, die Zustands- und Run-Pfade), `crates/core/src/lib.rs`
(Feature-Gatter), `crates/core/src/module_registry.rs` (Staged-Ledger),
`crates/core/src/tools.rs`, `task_state.rs`, `task_supervisor.rs`, `agent.rs`,
`agent_loop.rs`, `kill_switch.rs`, `voice.rs`, `issue_to_pr.rs`, `git.rs`, `mission.rs`,
`kernel.rs`, `memory.rs`, `verification.rs`, `phase1_proof.rs`, `ide_bridge.rs`,
`crates/cli/src/{main.rs,lib.rs}` sowie die UI-Dateien `apps/desktop/ui/ide.js`.
Jede Aussage unten trägt einen `Datei:Zeile`-Verweis.

**Eine Korrektur an der Aufgabenstellung:** die Aufgabenbeschreibung nennt neun Stubs
und führt `/memory` als neunten, „in Arbeit". **Im aktuellen Baum ist `/memory` bereits
promotet.** `command_registry.rs:439` führt `Self::Memory` in der `Available`-Liste,
`command_registry.rs:383` in `Section::Inventory`, und der Desktop-Arm
(`main.rs:5910`–`5936`) ist eine echte Implementierung. Die Datei trägt den Zeitstempel
22.10.2026 14:13, `memory.rs` 14:08, `main.rs` 14:09 — die Arbeit des anderen Agenten
ist im Baum sichtbar. `/memory` wird deshalb hier nur als **„in Arbeit"** geführt und
**nicht** in die Rangliste aufgenommen. Die verbleibenden **acht** Stubs sind:
`/approve`, `/voice`, `/pause`, `/resume`, `/cancel`, `/test`, `/pr`, `/handoff`.

**Rangliste nach Aufwand/Freude (Details in §2, Einzelbelege in §3):**

| # | Befehl | Einstufung | Hauptgrund |
|---|--------|-----------|------------|
| 1 | `/test` | **(a)** | Der Test-Runner liegt im Default-Build und ist über eine öffentliche API erreichbar (`ToolContext::execute(ToolCall::RunTest)`) — es fehlt nur der Arm plus eine Timeout- und Konsensentscheidung. |
| 2 | `/cancel` | **(b)** | Der Core hat `CancellationToken` + `MissionEvent::Cancelled`, aber nur auf dem `agent_loop`-Pfad, den der Desktop nicht fährt; es fehlt *ein* klarer Core-Baustein (Token in `Agent::run`). |
| 3 | `/approve` | **(a)** + zu revidierende Design-Entscheidung | Slot, TTL, Identitätswächter und Executor existieren im Desktop; der Arm fehlt — aber die Karte ist bewusst die Affordanz, das ist eine (re-)zu treffende Entscheidung. |
| 4 | `/voice` | **(c)** | Das Subsystem ist vollständig vorhanden und nicht gestaged; offen ist nur die *Bedeutung* von „/voice" (zwei unabhängige Controls, zwei Backends). |
| 5 | `/pause` | **(b)+(c)** | Zustandsmodell existiert (`TaskState::Paused`, `UserPaused`), aber die Maschine ist eine lokale Variable ohne Pollpunkt; offen ist, *was* ein Pausieren bewahrt. |
| 6 | `/pr` | **(c)** | Die Schnittstelle (`GitHost`) liegt in einem gestaged Modul, das nicht mitkompiliert wird, und ihre einzige Implementierung ist `NoopGitHost`; es fehlt ein Provider bzw. eine Provider-Entscheidung. |
| 7 | `/resume` | **(c)** | Kann nicht vor `/pause` existieren; zusätzlich offen, welcher Zustand beim Wiederaufnehmen erhalten bleibt. |
| 8 | `/handoff` | **(c)** | Kein Subsystem, kein Kandidat, kein Control-Plane — der größte Designumfang von allen neun. |
| — | `/memory` | in Arbeit | Bereits promotet im Baum; nicht bewertet. |

**Die wichtigste Einzel-Erkenntnis:** `/test` und `/approve` sind *mechanisch* die
billigsten Förderungen — beide haben ein vorhandenes, benutzbares Subsystem im Default-Build.
`/handoff` ist die wertvollste, aber die teuerste. `/cancel` ist die beste
Verhältnis-Position, weil eine *kleine, klar umrissene* Core-Ergänzung ein reales
Nutzerproblem (ein nicht abbrechbarer Lauf) löst.

---

## 1. Der Fördervertrag: was „ein echter Button" heißt

Bevor über die einzelnen Stubs gesprochen wird, der maschinell geprüfte Vertrag, den
jede Förderung berührt. Das ist wichtig, weil die Aufgabenstellung nach „was fehlt,
damit der Befehl ein echter Button werden kann" fragt.

**Der Button entsteht automatisch.** Die Palette (`apps/desktop/ui/ide.js:4773`–`4796`)
baut für jede *live* Registry-Zeile einen Eintrag; ein Stub wird dort übersprungen
(`ide.js:4775`: `if (isStubCommand(c)) continue;`). Die Palette sendet den Namen
verbatim an `send_message` (`ide.js:4793`). Es ist also **kein neuer IPC-Befehl
nötig** — ein Arm in `send_message` plus `CommandStatus::Available` genügt, und der
Befehl erscheint als Knopf in der Palette. Das Slash-Menü listet dagegen *alle* Befehle,
Stubs abgedunkelt mit dem Grund als Tooltip (`ide.js:1191`–`1205`).

**Die Pflichtbestandteile einer Förderung** (alle durch Code belegt):

1. **Registry-Status:** `CommandId::status()` (command_registry.rs:406`–`491`) muss den
   `Unavailable`-Arm löschen und in die `Available`-Liste wandern. Sonst schlägt der
   Rust-Test `availability_and_section_agree` fehl (command_registry.rs:1130`–`1146`).
2. **Registry-Sektion:** `CommandId::section()` (command_registry.rs:354`–`397`) muss den
   Befehl aus `Section::Unavailable` in eine *geroutete* Sektion verschieben. Der
   Desktop-Test `every_live_command_belongs_to_a_routed_section` (main.rs:12733`–`12761`)
   erlaubt nur `Session, Plan, Changes, Quality, Security, Inventory, System`.
3. **Desktop-Arm:** `send_message` matcht exhaustiv über `CommandId`
   (main.rs:4992`–`6956`); ein Befehl ohne Arm ist ein **Compile-Fehler**, ein Arm
   ohne Befehl ebenso. Der Stub-Arm muss durch einen echten Arm ersetzt werden
   (Muster: `main.rs:5536`–`5589` für `/rollback`).
4. **Kein Platzhalter:** Ein Arm, der `ok = true` liefert, muss etwas Echtes tun
   (main.rs:5509`–`5513` formuliert diese Regel ausdrücklich).
5. **Beschriftung:** `SPECS` (command_registry.rs:602`–`879`) trägt `args`/`help`/`label`;
   der Text muss zum Arm passen (Test `captions_are_single_words_without_a_slash`,
   command_registry.rs:1256`–`1287`). Optional: `mutating()` (command_registry.rs:557`–`574`)
   muss erweitert werden, wenn der Befehl den Workspace anfasst.
6. **Verifikations-Gates:** `docs/verification/command-surface-contract-check.js` liest die
   Registry *aus dem Quelltext* und rekonstruiert die Drahtzeilen; `command-bar-check.js`
   prüft das Verhalten des Menüs und der Palette gegen dieselben Zeilen. Beide müssen
   nach einer Förderung weiter grün sein.

**Was eine Förderung *nicht* braucht:** keine neue `#[tauri::command]`, kein neuer
Eintrag in `generate_handler!`, keine Änderung an `Section::ORDER` (das
`SPECS`-Array ist nach `CommandId as usize` indiziert — command_registry.rs:494`–`499`
—, die Variante darf ihren Platz also behalten; genau dafür gibt es den Block
„Formerly unavailable", command_registry.rs:760`–`765`).

---

## 2. Rangliste nach Aufwand/Freude

Sortiert nach dem Verhältnis von Aufwand zu Nutzen, nicht nach Nutzen allein. Ein Befehl
mit hohem Nutzen und hohem Aufwand steht deshalb nicht vorn.

**1. `/test` — (a), mit zwei kleinen Entscheidungen.**
Der Runner existiert im Default-Build und ist über `ToolContext::execute` öffentlich
erreichbar; `run_test` erkennt cargo/npm/go/pytest/make/just und läuft mit Timeout
(`tools.rs:1206`–`1223`, `tools.rs:2083`–`2108`). Es fehlen der Arm, ein Chat-Zeitlimit
und die Antwort auf die Konsensfrage. Freude: hoch (ein Knopf „Tests laufen lassen" ist
das natürlichste Feature, das die Desktop-Oberfläche noch nicht hat).

**2. `/cancel` — (b).**
`CancellationToken` und `MissionEvent::Cancelled` existieren, aber nur auf dem
`agent_loop`-Pfad, den der Desktop nicht fährt. Was fehlt, ist *ein* klarer Baustein:
ein Token in `Agent::run` plus ein Pollpunkt, und der Desktop hält das Token pro Chat.
Freude: hoch (ein nicht abbrechbarer Lauf ist die unangenehmste Eigenschaft, die der
Desktop heute hat).

**3. `/approve` — (a), aber mit einer Entscheidung, die wieder aufzumachen ist.**
Parkplatz, TTL, Identitätswächter und Executor liegen alle im Desktop vor
(`main.rs:516`–`523`, `main.rs:8405`–`8457`). Der Arm ist klein. Die Entscheidung:
darf die Freigabe auch von der Tastatur aus erfolgen, oder ist die Transkript-Karte
(absichtlich) die einzige Affordanz? Freude: mittel, Sicherheitsgewicht: hoch.

**4. `/voice` — (c).**
Technisch der kleinste Arm der neun (die vier Tauri-Befehle existieren bereits), aber
der Nutzen ist nahe null: die Top-Bar hat Mikrofon und Lautsprecher schon, und
`/voice` ist semantisch mehrdeutig (zwei Controls, zwei Backends, zwei
Verfügbarkeitsproben). Die Registry hat diese Entscheidung faktisch schon getroffen.
**Empfehlung: Stub bleiben lassen.** Die offene Frage ist klein, aber sie ist offen.

**5. `/pause` — (b)+(c).**
Der Zustandsautomat kennt `Paused`/`UserPaused`/`UserResumed` und ein
Crash-Recovery-Protokoll. Mechanisch fehlt: die Maschine muss erreichbar sein und der
Lauf muss sie abfragen. Produktlich fehlt: *was bewahrt ein Pausieren* (Verlauf, Plan,
Budget, Werkzeugzustand)? Freude: mittel; Aufwand: hoch, weil die Semantik offen ist.

**6. `/pr` — (c).**
Zwei Wege: „lokal vorbereiten" (Branch + Commit, existiert teilweise schon) oder einen
echten Provider (Forge, Credentials, Egress-Policy, Ledger-Änderung, weil
`issue_to_pr` gestaged ist). Beide Varianten sind ehrlich, aber keine ist gratis.
Freude: mittel; Risiko: Egress und Credentials.

**7. `/resume` — (c).**
Kann nicht vor `/pause` existieren; zusätzlich die Frage, welcher Zustand beim
Wiederaufnehmen erhalten bleibt (Budget, Plan, Maschinenhistorie). Freude: mittel,
aber die Arbeit steckt in `/pause`.

**8. `/handoff` — (c).**
Hier fehlt nicht eine Armlücke, sondern das gesamte Konzept: Zustandsdefinition,
Ziel, Serialisierung, Bindung an den Mission-Hash, Vertrauensmodell für
modell-authored Inhalte. Freude: hoch (strukturiertes Missionsübergeben ist die
interessanteste der neun) — Aufwand: am höchsten.

---

## 3. Einzel-Audits

### 3.1 `/approve`

**Registry-Grund (wörtlich, command_registry.rs:450`–`451):**
> „the parked review confirmation is answered from the transcript card
> (`confirm_review_exec`), not by a slash command; /execute parks it"

**Was behauptet wird:** der Mechanismus zum Freigeben einer geparkten Review-Ausführung
existiert, wird aber nicht über einen Slash-Befehl beantwortet.

**Existiert das Subsystem im Core? — Ja, vollständig, und im Default-Build.**

- `PendingExec` (Struktur mit `chat_id`, `review_id`, `parked_at`): `main.rs:516`–`520`.
- `AppState::pending_exec: Arc<Mutex<HashMap<ChatId, PendingExec>>>` — **ein Slot pro
  Chat**: `main.rs:591` (Begründung in `main.rs:584`–`590`).
- TTL: `const PENDING_EXEC_TTL_SECS: u64 = 600;` — `main.rs:523`.
- Das Parken: der `/execute`-Arm schreibt den Slot und emittiert
  `exec-confirm-required` — `main.rs:6909`–`6930`.
- Das Konsumieren: `confirm_review_exec` — `main.rs:8405`–`8457`. Es entfernt den Slot
  **nur des bestätigenden Chats** (`main.rs:8422`), prüft die Review-ID gegen den
  Slot (`main.rs:8436`–`8438`), prüft die TTL (`main.rs:8439`–`8441`), prüft die
  Chat-Identität (`main.rs:8442`–`8444`) und ruft dann
  `milo_core::review_exec::execute_decision(&root, &pending.review_id)` (`main.rs:8448`).
- `milo_core::review_exec` ist **nicht** gestaged: `lib.rs:396` (`pub mod review_exec;`).
- Die UI-Karte: `renderExecConfirm` (`ide.js:5198`–`5219`) → `answerExec`
  (`ide.js:5221`–`5233`) → `invoke('confirm_review_exec', {allow, reviewId, chatId})`.

**Prüfung der Behauptung: zutreffend.** Der Slot wird tatsächlich nur von der Karte
beantwortet; der Slash-Arm ist eine reine Ablehnung (`main.rs:5520`–`5523`).

**Was fehlt konkret:** ein Arm, der denselben Slot konsumiert. Die Bausteine dafür
existieren alle (Identitätsprüfung, TTL, `execute_decision`). Es fehlt *nur* die
Entscheidung, ob der Weg über die Tastatur überhaupt erlaubt sein soll — und damit die
zweite Freigabe-Affordanz.

**Einstufung: (a)** — Subsystem existiert, nur der Arm fehlt — **mit einer ausdrücklich
zu revidierenden Design-Entscheidung.** Die Entscheidung „die Karte ist die Affordanz"
ist bereits getroffen (sie steckt in `confirm_review_exec` *und* im Reason-String); sie
ist nicht offen, sie ist bewusst. Eine Förderung ohne Neudecision erzeugt zwei
Freigabewege.

**Risiko:**
1. **Der Verlust der Sichtbarkeit.** Die Karte zeigt Titel, Branch, Entscheidung und
   Zusammenfassung (`main.rs:6917`–`6930`); der Mensch liest also *was* er freigibt.
   Ein `/approve` gäbe den geparkten Slot ohne diese Anzeige frei.
2. **Identitätsverlust.** Die Karte ist an eine `review_id` gebunden (`ide.js:5225`).
   Ein Slash-Befehl hat keine ID — er würde *den aktuell geparkten* Slot freigeben, und
   das kann ein anderer Request sein als der, den der Mensch gesehen hat. Die
   Absicherung `main.rs:8436`–`8444` müsste also zwangsläufig mitkopiert werden.
3. **Was freigegeben wird, mutiert.** `execute_decision` merged einen Branch oder
   entfernt eine Datei (Kommentar `main.rs:8414`–`8416`). Beachten: der Kartenpfad
   ruft `guard_workspace_write` **nicht** auf (`main.rs:8405`–`8457`) — die Freigabe ist
   also bewusst an die Karte und ihre TTL gebunden, nicht an das Workspace-Gate.
4. **Kein Model-Risiko:** Slash-Zeilen können nur über die UI in `send_message`
   gelangen; der Agent schreibt keinen Slash-Befehl in die Eingabe.

**Belege:** command_registry.rs:442`–`452`, `main.rs:516`–`523`, `main.rs:591`,
`main.rs:6909`–`6930`, `main.rs:8405`–`8457`, `ide.js:5198`–`5233`, `lib.rs:396`.

---

### 3.2 `/voice`

**Registry-Grund (wörtlich, command_registry.rs:487`–`488):**
> „voice is the microphone and speaker controls in the top bar, not a slash command"

**Was behauptet wird:** es gibt keinen Slash-Befehl für Sprache, weil Sprache zwei
Bedienelemente in der Top-Bar ist.

**Existiert das Subsystem im Core? — Ja, vollständig, und nicht gestaged.**

- `milo_core::voice` ist unbedingt deklariert: `lib.rs:453`.
- Öffentliche API: `pub async fn available() -> bool` (`voice.rs:159`),
  `pub async fn speak(text: &str) -> Result<()>` (`voice.rs:172`),
  `pub async fn input_available() -> bool` (`voice.rs:195`),
  `pub async fn listen() -> Result<String>` (`voice.rs:206`).
- Der Desktop hat bereits vier Tauri-Befehle darauf: `tts_speak` (`main.rs:8511`–`8543`),
  `tts_stop` (`main.rs:8548`–`8552`), `tts_available` (`main.rs:8561`–`8564`),
  `voice_status` (`main.rs:8911`–`8916`), `voice_listen` (`main.rs:8922`–`8924`) —
  alle in `generate_handler!` registriert (`main.rs:11162`, `11174`, `11175`).
- `help_text()` sagt dasselbe dem Nutzer: „Voice is two controls in the top bar
  (microphone in, speaker out), not a slash." (`main.rs:1061`–`1063`).

**Prüfung der Behauptung: zutreffend.** Es gibt zwei unabhängige Bedienelemente mit
zwei getrennten Backends (TTS und STT) und je einer eigenen Verfügbarkeitsprobe
(`voice.rs:159` / `voice.rs:195`).

**Was fehlt konkret:** nichts im Core. Es fehlt eine *Bedeutung*. Die
Beschriftung im Registry-Eintrag lautet „Toggle voice interaction."
(command_registry.rs:876) — ein „Toggle" existiert aber nicht: es gibt kein
gemeinsames Voice-Flag, das ein- und ausgeschaltet werden könnte, sondern zwei
getrennte Aktionen in zwei Zuständen.

**Optionen (die Produktentscheidung):**
- **(a) Stub bleiben.** Die Top-Bar behält die Bedienung; `/voice` antwortet mit dem
  ehrlichen Grund. *Empfehlung.*
- **(b) `/voice` = Mikrofon.** Der Arm ruft `voice::listen()` und setzt den Text in den
  Composer. Das ist die nützlichste der Lesarten und entspricht genau dem, was
  `voice_listen` bereits kann — der Arm wäre zehn Zeilen.
- **(c) `/voice` = Toggle.** Braucht einen neuen Voice-Zustand im Desktop (an/aus für
  TTS, an/aus für STT), den es heute nicht gibt.

**Einstufung: (c)** — die Begründung des Stubs ist eine Design-Aussage, keine
fehlende Fähigkeit. Die Entscheidung ist offen, aber sie ist billig zu treffen.

**Risiko:** gering, wenn (b) gewählt wird; ein „Toggle"-Button ohne Toggle wäre genau
das „Button für nichts", das der Zero-Fiction-Vertrag
(command_registry.rs:52`–`59`) verbietet.

**Belege:** command_registry.rs:486`–`489`, `command_registry.rs:873`–`878`,
`lib.rs:453`, `voice.rs:159`/`172`/`195`/`206`, `main.rs:8511`–`8564`,
`main.rs:8911`–`8924`, `main.rs:1061`–`1063`.

---

### 3.3 `/pause`

**Registry-Grund (wörtlich, command_registry.rs:459`–`462):**
> „no run can be suspended: the desktop's per-run task machine is a local variable
> that no command reaches and nothing polls, so a pause would be a label without a stop"

**Was behauptet wird:** es gibt eine pausbare Zustandsmaschine, aber der Desktop
besitzt sie nur als lokale Variable — kein Befehl erreicht sie, und nichts fragt sie ab.

**Existiert das Subsystem im Core? — Ja, aber in zwei Varianten, von denen der Desktop
keine benutzt.**

*Variante A — die Zustandsmaschine (`task_state.rs`, nicht gestaged, `lib.rs:423`):*
- `TaskState::Paused` (`task_state.rs:147`), `TransitionCause::UserPaused`
  (`task_state.rs:223`), `TransitionCause::UserResumed` (`task_state.rs:224`),
  `TaskMachine::resume_target()` (`task_state.rs:1203`).
- Ein voll ausgearbeitetes Crash-Recovery-Protokoll: beim Laden einer aktiven Maschine
  wird ein synthetischer `Interrupted → Paused`-Übergang aufgezeichnet, `resume_target`
  gesetzt und `recovery_pending = true` gesetzt; der Aufrufer muss mit
  `transition(..., UserResumed)` fortsetzen und `clear_recovery()` rufen
  (`task_state.rs:35`–`43`, `task_state.rs:893`–`896`).
- Der einzige Weg in den Zustand ist `TaskMachine::transition` (`task_state.rs:1451`).

*Variante B — der Supervisor (`task_supervisor.rs`, nicht gestaged, `lib.rs:424`):*
- `TaskSupervisor::pause(reason)` (`task_supervisor.rs:2030`–`2043`),
  `resume()` (`2046`–`2057`), `is_paused()` (`2059`–`2061`),
  `stop_active()` (`1659`), `request_preemption()` (`2023`).
- **Aber:** die Pause prämpt den laufenden Task *nicht*: „The active task continues
  running to completion; the supervisor does not preempt it."
  (`task_supervisor.rs:2027`–`2029`).
- **Und:** der Supervisor hat keinen Produktionsaufrufer — `TaskSupervisor::new` wird
  nur in Tests konstruiert (`phase1_integration_tests.rs:574`, `605`, `638`, `692`,
  `711`).

*Der Desktop-Pfad — die Behauptung stimmt:*
- Die Maschine entsteht als lokale Variable: `let mut machine = TaskMachine::new(run_id, …)`
  — `main.rs:7522`–`7523`.
- Sie wird zweimal bewegt (`main.rs:7536`–`7549`) und am Ende des Laufs aktualisiert
  (`main.rs:7906`–`7975`).
- In die Bridge gelangt **nur ein Snapshot**, nicht die Maschine:
  `IdeBridge::set_machine(&self, machine: &TaskMachine)` baut ein `MachineSnapshot`
  (`ide_bridge.rs:473`–`492`) — die Maschine selbst ist unerreichbar.
- Der `agent_loop`-Pfad, der ein echtes `Paused` kennt (`agent_loop.rs:1584`,
  `2704`–`2716` — Budgeterschöpfung, `2647`–`2663` — Replan), wird vom Desktop nicht
  gefahren: `TaskRunner` wird nirgends im `main.rs` konstruiert (nur
  `real_pipeline.rs:708` und Tests).

**Was fehlt konkret:** (i) die Maschine muss erreichbar werden (ein
`Arc<Mutex<TaskMachine>>` pro Chat in `AppState`); (ii) ein **Pollpunkt** im Lauf —
`Agent::run` kennt heute keinen; die einzige Iteration-Abbruchstelle ist der globale
Kill-Switch (`agent.rs:2314`); (iii) die *inhaltliche* Antwort: was passiert mit
Verlauf, Plan, Budget und Werkzeugzustand?

**Einstufung: (b) für die Mechanik, (c) für die Semantik** — der Umbau ist überschaubar,
aber die Frage „was bewahrt ein Pausieren" ist ungeantwortet. Ein Pausieren, das den
Lauf anhält, ohne den Fortsetzungszustand zu definieren, ist genau das, was der Reason
„a label without a stop" verhindern will.

**Risiko:**
1. **Der Kindprozess.** Bricht der Loop ab, läuft ein gerade gestarteter Werkzeug-
   Unterprozess weiter und schreibt weiter in den Workspace. Die Prozessbaum-Wache
   (`tools.rs:1934`–`1939`, `TreeGuard`) beendet den Baum beim *Ende* des Werkzeugaufrufs
   — ob ein pausierter Lauf sie mitnimmt, ist zu entscheiden.
2. **Das Kredit-Lease.** Die Abrechnung des Laufs erfolgt am Ende
   (`main.rs:7941`–`7958`); ein pausierter Lauf hält das Lease, und der Kommentar nennt
   einen „TTL reaper" (`main.rs:7934`–`7935`) — ein lange pausierter Lauf verliert
   womöglich sein Lease und dürfte danach nicht weiterlaufen.
3. **Der Task-Status.** `TaskState::Paused` gilt als `needs_human()`
   (`task_state.rs:174`–`178`) — die Tasks-Ansicht würde einen pausierten Lauf als
   „wartet auf Menschen" führen, was eine Produktentscheidung ist.

**Belege:** command_registry.rs:453`–`463`, `task_state.rs:135`–`149`, `:223`–`224`,
`:1203`, `:35`–`43`, `:1451`, `task_supervisor.rs:2023`–`2061`, `lib.rs:423`–`424`,
`main.rs:7522`–`7549`, `main.rs:7638`, `main.rs:7906`–`7975`, `ide_bridge.rs:473`–`492`,
`agent_loop.rs:1584`, `:2647`–`2663`, `:2704`–`2716`, `agent.rs:2314`.

---

### 3.4 `/resume`

**Registry-Grund (wörtlich, command_registry.rs:465):**
> „nothing to resume: no run is ever suspended, a run ends when it ends"

**Was behauptet wird:** es gibt nichts fortzusetzen, weil es nie etwas zu pausieren gibt.

**Existiert das Subsystem im Core? — Dasselbe wie bei `/pause`** (Zustandsautomat ja,
Erreichbarkeit nein). Der Zusatz, der für `/resume` zählt, ist der **Persistenz**-Punkt:

- `TaskMachine` ist auf Persistenz ausgelegt: atomares Speichern (tmp + fsync + rename),
  versioniertes Schema (`SCHEMA_VERSION = 3`, `task_state.rs:91`), Validierung der
  Hash-Felder beim Laden (`task_state.rs:58`–`62`).
- **Der Desktop speichert die Maschine nie.** In `main.rs` gibt es genau drei
  `.save(`-Aufrufe (`:802` Schlüsselspeicher, `:4709` Export, `:10018` Store) — keiner
  davon ist die Task-Maschine.
- Der **Chatverlauf** dagegen wird persistiert und bei jedem Lauf neu geladen:
  `db.messages_for_chat(run_chat_id, &vault)` (`main.rs:7592`). Die Konversation
  überlebt also einen Abbruch.
- Der **Plan** überlebt nicht: `bridge_clone.set_task_graph(&graph)` (`main.rs:7854`)
  ist wieder nur ein Snapshot, ebenso `agent.pending_graph` (`main.rs:7853`–`7866`).

**Was fehlt konkret:** ein resumierbarer Lauf. Das heißt: die Maschine persistieren
(API existiert), den Plan persistieren (existiert nicht), und entscheiden, ob das
Budget weiterläuft (die Maschine führt `usage` mit, `task_state.rs:919`).

**Einstufung: (c).** `/resume` kann nicht vor `/pause` existieren und erbt dessen
offene Frage. Hinzu kommt eine eigene: was passiert mit der bereits verbrauchten
Rechenzeit und dem Budget, wenn ein Lauf wieder aufgenommen wird?

**Risiko:**
1. **Budget-Hashing.** Wird die Maschine frisch geladen statt fortgesetzt, ist die
   verbrauchte Rechenzeit (`usage`) vergessen — ein wiederaufgenommener Lauf könnte das
   veröffentlichte Limit überschreiten. Das ist lösbar (die Maschine speichert `usage`
   mit), aber nur, wenn die Maschine überhaupt persistiert wird.
2. **Doppelte Eingabe.** Der Verlauf ist persistent; ein Resume, das den letzten
   Nutzer-Satz erneut in den Verlauf schreibt, stellt dieselbe Frage zweimal.
3. **Ticket-Bindung.** Die Ausführung ist an Mission-Hash und Planning-Ticket gebunden
   (`task_state.rs:1217`–`1234`, `mission_binding_ok`) — ein wiederaufgenommener Lauf
   braucht dieselbe Bindung, sonst verweigert die Maschine den Übergang.

**Belege:** command_registry.rs:464`–`466`, `task_state.rs:91`, `:35`–`43`, `:893`–`896`,
`:919`, `:1203`, `:1217`–`1234`, `main.rs:7592`, `main.rs:7853`–`7866`,
`main.rs:7906`–`7975`, `ide_bridge.rs:473`–`492`.

---

### 3.5 `/cancel`

**Registry-Grund (wörtlich, command_registry.rs:474`–`475):**
> „the desktop runs `Agent`, which has no cancel channel; the cancellable `agent_loop`
> is not the path this surface drives"

**Was behauptet wird:** der Core *kann* abbrechen, aber der Desktop fährt den Pfad,
der es nicht kann.

**Existiert das Subsystem im Core? — Ja, vollständig, auf einem anderen Pfad.**

- `use tokio_util::sync::CancellationToken;` — `agent_loop.rs:117`.
- `TaskRunner::with_cancellation_token(token)` — `agent_loop.rs:1037`–`1040`;
  `cancellation_token()` — `agent_loop.rs:1042`–`1044`.
- Das Token wird pro Phase geprüft: `agent_loop.rs:1248`, `agent_loop.rs:1845`.
- `MissionEvent::Cancelled` — `agent_loop.rs:1253`, `agent_loop.rs:1635`; das
  Label „cancelled" — `agent_loop.rs:681`.
- `TaskRunner` wird nur in `real_pipeline.rs:708` und in Tests konstruiert
  (`agent_loop.rs:3400`ff.); **im `main.rs` kommt `TaskRunner` nicht vor**.

*Der Desktop-Pfad — die Behauptung stimmt:*
- `Agent::run` — Signatur `agent.rs:2172`–`2177`:
  `(&mut self, messages: Vec<Message>, event_tx: mpsc::Sender<AgentEvent>, consent_rx: &mut mpsc::Receiver<ConsentResponse>)`
  → **kein Token, kein Stop-Kanal.**
- Der Desktop ruft genau das auf: `let run_res = agent.run(history, event_tx.clone(), &mut consent_rx).await;`
  — `main.rs:7850`, **inline im Tauri-Kommando**, nicht in einem gespawnten Task mit
  `JoinHandle`. Ein Handle, den man abbrechen könnte, existiert also nicht.
- Es gibt genau eine Abbruchstelle pro Iteration: der **globale** Kill-Switch
  (`agent.rs:2312`–`2335`).

*Der Kill-Switch ist als Abbruchweg unbrauchbar — und das ist der wichtigste Befund
dieses Abschnitts:*
- `static LEVEL: AtomicU8 = AtomicU8::new(LEVEL_RUN);` — `kill_switch.rs:127`:
  **prozessweit**, nicht pro Chat.
- Es existiert **keine** `release`/`reset`/`disengage`-Funktion. Die öffentliche API ist
  `engage` (`kill_switch.rs:365`), `engage_soft` (`:359`), `engage_hard` (`:362`),
  `current_level` (`:317`), `is_engaged` (`:324`), `check` (`:340`), `snapshot` (`:401`).
  **Engagiert heißt: für die Prozesslaufzeit unumkehrbar.**
- Produktiv wird der Switch nirgends engagiert — alle Aufrufer sind Tests
  (`kill_switch.rs`-Nutzung in `task_supervisor.rs:3058`, `metering.rs:2183`,
  `mcp.rs:1148`, `kernel.rs:1350`, `deployment.rs:5698` usw.).
- `TaskState` kennt **kein** `Cancelled` (`task_state.rs:135`–`149`) — ein abgebrochener
  Lauf hat heute keinen wahrheitsgemäßen Endzustand; `Failed` mit `TransitionCause::GiveUp`
  (`main.rs:7965`–`7974`) ist die einzige verfügbare Abbildung.

**Was fehlt konkret:** (i) ein `CancellationToken`-Parameter (oder ein
`RunControl`) in `Agent::run`, geprüft an derselben Stelle wie der Kill-Switch
(`agent.rs:2314`); (ii) der Desktop hält das Token pro Chat (z. B.
`HashMap<ChatId, CancellationToken>` in `AppState`) und der `/cancel`-Arm triggert es;
(iii) ein wahrheitsgemäßer Endzustand für einen abgebrochenen Lauf.

**Einstufung: (b)** — eine klare, kleine Core-Ergänzung, danach ein Arm.

**Risiko:**
1. **Die Kill-Switch-Falle.** Wer `/cancel` auf den globalen Switch legt, stoppt damit
   *jeden* Lauf in *jedem* Tab — unwiderruflich bis zum Prozessende
   (`kill_switch.rs:127`, keine Release-Funktion). Das ist der teuerste Fehler, den man
   in diesem Audit machen kann, und er ist nicht sichtbar, weil der Schalter „funktioniert".
2. **Halbfertiger Workspace.** Ein abgebrochener Lauf kann mitten in einer
   Werkzeugoperation enden. Die Transaktionsschicht
   (`tools.rs:678`–`695`, `EditCoordinator`) schützt die *Schreibvorgänge* (Lease,
   Journal, Rückrollung), aber ein Abbruch ist kein Absturz — ob der Kindprozess
   weiterläuft, ist zu entscheiden (siehe `/pause`).
3. **Attestierung und Abrechnung.** Der Lauf muss auch im Abbruchfall abrechnen
   (`main.rs:7941`–`7958`) und darf nicht als „Completed" attestiert werden
   (der `run_error`-Pfad, `main.rs:7960`–`7974`, muss auch für den Abbruch greifen).
4. **Rückgabeweg.** Der Nutzer braucht eine Rückmeldung, *was* passiert ist: der
   Schlusszustand (`Failed`? neuer `Cancelled`?) muss im Chat stehen, sonst sieht der
   Nutzer einen abgebrochenen Lauf wie einen normalen Abschluss.

**Belege:** command_registry.rs:467`–`476`, `agent_loop.rs:117`, `:681`, `:1037`–`1044`,
`:1248`, `:1253`, `:1635`, `:1845`, `agent.rs:2172`–`2177`, `:2312`–`2335`,
`kill_switch.rs:127`, `:317`–`365`, `task_state.rs:135`–`149`,
`main.rs:7850`, `main.rs:7960`–`7975`, `tools.rs:678`–`695`.

---

### 3.6 `/test`

**Registry-Grund (wörtlich, command_registry.rs:478):**
> „the desktop drives no test runner; /verify runs the Phase-1 proof"

**Was behauptet wird:** der Desktop führt keinen Test-Runner aus; `/verify` führt den
Phase-1-Beweis aus.

**Existiert das Subsystem im Core? — Ja, und zwar im Default-Build über eine
öffentliche API. Das ist der Unterschied zu `/pr` und `/handoff`.**

- `milo_core::tools` ist unbedingt deklariert: `lib.rs:442`.
- `pub struct ToolContext` — `tools.rs:666`–`696`, mit `pub root`,
  `pub enabled`, `pub command_timeout_secs` (`:667`–`673`).
- `pub fn new(root: impl Into<PathBuf>) -> Self` — `tools.rs:701`–`711`: kanonisiert das
  Root, `enabled = true`, `command_timeout_secs = DEFAULT_COMMAND_TIMEOUT_SECS` (300 s,
  `tools.rs:108`).
- `pub async fn execute(&self, call: ToolCall) -> Result<ToolResult>` — `tools.rs:799`:
  „This is the *only* public entry point that touches the filesystem or spawns a
  subprocess."
- Die Dispatch-Stelle: `ToolCall::RunTest { scope } => self.run_test(scope.as_deref()).await`
  — `tools.rs:868`.
- `async fn run_test(&self, scope: Option<&str>)` — `tools.rs:1206`–`1223`: erkennt den
  Testbefehl über `detect_test_command` (`tools.rs:2083`–`2108`: `Cargo.toml` → `cargo test`,
  `package.json` → `npm test`, `go.mod` → `go test ./...`, `pyproject.toml`/`requirements.txt` →
  `pytest`, `Makefile` → `make test`, `justfile` → `just test`), hängt den Scope als
  Argument an, startet den Prozess mit Timeout und liefert ein `ToolResult`.
- `ToolCall::RunTest { scope: Option<String> }` — `tools.rs:228`; validiert wird nur die
  Länge des Scopes (`tools.rs:496`–`502`).
- `ToolCall::RunTest` ist **nicht** destruktiv (`tools.rs:1743` → `false`), läuft also
  über `execute` ohne Freigabe-Ticket.
- Der Sicherheitsrahmen von `run_subprocess` (`tools.rs:1890`–`1939`): **keine Shell**
  (Programm + Argumente), `env_clear` + Allowlist (`KEPT_ENV`), `kill_on_drop(true)`,
  eigene Prozessgruppe, `TreeGuard` für den Baum-Kill. Das ist ein belastbares Profil.
- Der Desktop baut bereits eine `ToolContext` je Lauf:
  `transactional_tools(p, "desktop")` → `s.agent.tools = tools` — `main.rs:7071`–`7085`.

**Was `/verify` tatsächlich tut — und was nicht:** der Arm ruft
`Phase1ProofConfig::minimal(root)` und `run_phase1_proof` (`main.rs:5671`–`5681`) mit
120-s-Außengrenze (`main.rs:5678`–`5687`). Der Phase-1-Beweis besteht aus
Kill-Switch-Selbsttest, Threat Model, Escape- und Injection-Suiten; er startet **keine**
Workspace-Testsuite (`phase1_proof.rs` enthält keinen `run_test`-Aufruf; die
`cargo test`-Erwähnungen dort, `:992` und `:1084`, sind Kommentare über den Test, in
dem der Beweis läuft).

**Weitere Belegstellen, dass keine Oberfläche die Testsuite des Users startet:**
- `crates/cli/src/main.rs:351` — es gibt ein CLI-Kommando `Tests(milo_cli::TestsArgs)`,
  aber es arbeitet auf dem **Test-Graphen** (indexieren, verifizieren, anzeigen, stale
  prüfen), nicht auf Testausführung: `crates/cli/src/lib.rs:556`–`566`
  (`TestsAction::{Build, Verify, Show, Stale}`), `cmd_tests` (`lib.rs:2037`ff.).
- `real_pipeline.rs:842`–`854` führt echtes `cargo test` aus — aber nur im
  Phase-1-e2e-Proof, dessen Tests `#[ignore]`-markiert sind
  (`real_pipeline.rs:61`–`63`).

**Was fehlt konkret:** (i) der Arm; (ii) ein Chat-Zeitlimit — der Core-Default von
300 s ist länger als die 120 s, die der `/verify`-Arm setzt (`main.rs:5678`), und
`ToolContext::with_command_timeout` ist öffentlich (`tools.rs:736`–`739`), lässt sich
also begrenzen; (iii) die **Konsensentscheidung**: ist ein Testlauf eine
Workspace-Mutation? `mutating()` (command_registry.rs:557`–`574`) kennt `/test` nicht,
ein Testlauf schreibt aber `target/`, Fixtures und Snapshots; (iv) die
Argument-Semantik: `args: "[target]"` (command_registry.rs:798) — der Core-Scope ist ein
*Filterargument* der Testsuite (`cargo test <scope>`), kein Pfad; das gehört in den
Help-Text.

**Einstufung: (a)** — das Subsystem existiert, ist öffentlich erreichbar und
unkompiliert erreichbar; es fehlt der Arm plus zwei kleine Entscheidungen (Timeout,
Konsensklasse).

**Risiko:**
1. **Ausführung fremden Codes.** Ein Testlauf führt Code aus dem Repository des
   Nutzers mit den Rechten des Nutzers aus. Das ist das größte Risiko aller neun
   Befehle — deutlich größer als bei `/pr` (wo der Schaden im Zweifel begrenzt ist),
   weil der Testcode beliebig sein kann. Der Rahmen (`run_subprocess`) begrenzt
   Umgebung, Timeout und Baum, aber er ist **keine Sandbox**: es gibt keinen
   Container, kein chroot.
2. **Workspace-Mutation.** Wird `/test` als mutierend eingestuft, greift
   `guard_workspace_write` (`main.rs:4102`–`4112`) — und das verweigert den Aufruf,
   **solange in diesem Chat ein Lauf arbeitet**, und bei versiegelten Chats. Das ist
   eine echte Design-Folge: „/test während eines Laufs" wäre dann unmöglich.
3. **Geheimnisse im Chat.** Ein fehlschlagender Test kann Secrets ausgeben. Die
   Redaktionsregel, die `/diff`, `/search` und `/log` bereits trifft
   (`main.rs:5696`–`5703`), muss für `/test` gelten, plus
   `truncate_utf8(..., MAX_SEARCH_OUTPUT_BYTES)`.
4. **Ausgabegröße.** Eine Testsuite kann sehr viel schreiben; die Ausgabe muss
   begrenzt und abgeschnitten markiert werden.

**Belege:** command_registry.rs:477`–`479`, `command_registry.rs:796`–`801`,
`command_registry.rs:557`–`574`, `lib.rs:442`, `tools.rs:108`, `:228`, `:496`–`502`,
`:666`–`696`, `:701`–`711`, `:736`–`739`, `:799`, `:868`, `:1206`–`1223`,
`:1743`, `:1890`–`1939`, `:2083`–`2108`, `main.rs:5671`–`5704`, `main.rs:7071`–`7085`,
`main.rs:4102`–`4112`, `crates/cli/src/main.rs:351`,
`crates/cli/src/lib.rs:556`–`566`, `real_pipeline.rs:61`–`63`, `:842`–`854`.

---

### 3.7 `/pr`

**Registry-Grund (wörtlich, command_registry.rs:481):**
> „no pull-request provider is configured in this build"

**Was behauptet wird:** es ist kein Pull-Request-Provider konfiguriert.

**Existiert das Subsystem im Core? — Die Schnittstelle existiert, ist aber nicht
kompiliert; die einzige Implementierung ist ein Noop.**

- `pub trait GitHost: Send + Sync` — `issue_to_pr.rs:569`–`578`:
  `async fn open_pr(&self, req: PullRequestRequest) -> Result<PullRequestResponse>;`
  plus `fn name(&self) -> &'static str;`.
- `pub struct NoopGitHost;` — `issue_to_pr.rs:596`–`607`: `open_pr` gibt
  `Err(anyhow!("no git host configured"))` zurück, `name()` ist `"noop"`. **Der Noop
  kann nie ein PR öffnen** — er ist die Negativform der Behauptung.
- `IssueToPrRunner::with_git_host(Arc<dyn GitHost>)` — `issue_to_pr.rs:1143`–`1146`;
  `IssueToPrRunner::new` lässt `git_host: None` (`issue_to_pr.rs:1125`–`1136`), der
  Runner kann also auch ohne Host laufen (er bereitet dann nur vor und öffnet nie).
- **Das Modul ist gestaged**: `lib.rs:306`–`307`
  (`#[cfg(feature = "mod-issue_to_pr")] pub mod issue_to_pr;`), das Feature steht nur in
  der `experimental`-Liste (`crates/core/Cargo.toml:79`), und der Desktop fordert
  **keine** Features an (`apps/desktop/src-tauri/Cargo.toml`:
  `milo-core = { path = "../../../crates/core" }`).
- Die Ledger-Zeile sagt dasselbe: „issue_to_pr … Turns a decided review item into a
  pull request. Reachable only from the staged review executor, so the PR path ships
  with it or not at all." — `module_registry.rs:109`. Und die Regel des Ledgers:
  „Removing a row means WIRING the module, not deleting the feature."
  — `module_registry.rs:60`.
- Der Default-Build hat **kein** Remote und **kein** Push: die öffentliche Fläche von
  `git.rs` umfasst `open/init/status/branch/commit/stage/diff/log/rev_parse/reset_soft/
  merge_no_ff` (`git.rs:396`–`1317`); eine Suche nach `remote|push` findet nur
  `revwalk.push_head` (`git.rs:828`) und den Kommentar „`force_push` is not offered"
  (`git.rs:17`). **Die Remote-URL lässt sich nicht einmal auslesen.**
- Die lokale Hälfte existiert bereits: `/commit` staged genau die Dateien, die der
  Agent geändert hat, und committet sie (`main.rs:5252`–`5309`); `GitRepo::create_branch`
  existiert (`git.rs:710`).

**Was fehlt konkret:** ein Provider. Die Schnittstelle, an die sich ein Provider
hängen müsste, ist vorhanden — aber sie ist in einem Modul, das der Desktop nicht
kompiliert, und sie hat keine Implementierung außer dem Noop.

**Optionen (die Produktentscheidung):**
- **(a) „lokal vorbereiten".** Branch anlegen, die Agent-Änderungen committen, Branch
  und `git push`-Befehl ausgeben. Ehrlich, aber dünn: ohne Remote-URL gibt es keine
  Compare-URL, die man erzeugen könnte, ohne zu raten. Erzeugt außerdem einen Branch
  im Repo des Nutzers — das ist eine Workspace-Mutation und braucht
  `guard_workspace_write` + einen Eintrag in `mutating()`.
- **(b) echter Provider.** `issue_to_pr` aus dem Staging nehmen (Ledger-Zeile entfernen
  = Verdrahtung, `module_registry.rs:60`), ein Feature in den Default holen und einen
  echten `GitHost` (GitHub/GitLab) schreiben: Credentials, eine Config-Oberfläche, eine
  Egress-Regel (`network_policy.rs` existiert), ein Redaktions- und Geheimnis-Handling
  für den PR-Body.
- **(c) Stub bleiben.**

**Einstufung: (c)** — es fehlt kein Arm, sondern ein Provider bzw. die Entscheidung,
welche der drei Varianten gilt. Variante (b) ist zusätzlich an das Modul-Ledger
gebunden.

**Risiko:**
1. **Egress und Credentials** (Variante b): der erste Fall, in dem ein Stub dieser
   Liste das Netz verlassen ließe. Ein PR-Body aus Workspace-Inhalten ist
   modell- oder menschengenerierter Text, der nach außen geht — dieselbe Frage, die
   `network_policy` und `secret_scan` (`main.rs:6979`) für den Agenten-Pfad regeln.
2. **Halbe Arbeit im Repo** (Variante a): ein Branch ohne PR ist Rückstand im
   Workspace des Nutzers; der Knopf verspricht mehr, als er liefert.
3. **Der Noop ist keine Implementierung.** Wer `/pr` fördert, ohne einen Provider zu
   konfigurieren, liefert genau den Button für nichts, den der Zero-Fiction-Vertrag
   (command_registry.rs:52`–`59`) verbietet.

**Belege:** command_registry.rs:480`–`482`, `command_registry.rs:837`–`842`,
`lib.rs:306`–`307`, `crates/core/Cargo.toml:79`, `apps/desktop/src-tauri/Cargo.toml`
(milo-core ohne Features), `module_registry.rs:60`, `:109`,
`issue_to_pr.rs:569`–`578`, `:596`–`607`, `:1109`–`1136`, `:1143`–`1146`,
`git.rs:17`, `:396`–`1317`, `:710`, `:828`, `main.rs:5252`–`5309`, `main.rs:6979`.

---

### 3.8 `/handoff`

**Registry-Grund (wörtlich, command_registry.rs:484):**
> „mission state transfer has no control plane in this build"

**Was behauptet wird:** es gibt keine Control-Plane, die Missionszustand überträgt.

**Existiert das Subsystem im Core? — Nein. Das ist der einzige der neun ohne jeden
Kandidaten.**

- Eine repo-weite Suche nach `handoff|transfer` in `crates/` und `apps/` findet
  **ausschließlich** die vier Registry-Zeilen selbst
  (command_registry.rs:236`, `284`, `336`, `394`, `483`) und einen einzigen Kommentar:
  „paths; the queue record is the handoff, never a silent run." — `scheduler.rs:10`.
  Weder ein Typ noch eine Funktion existiert.
- `Mission` (`mission.rs:993`–`1101`) ist ein Laufzeitwert, den der LLM-getriebene
  Compiler erzeugt. `canonical_mission_path()` (`mission.rs:73`–`75`) benennt den
  kanonischen Weg: `kernel::MiloKernel → mission::Mission → mission_gate →
  plan/plan_search → task_dag → execution_ticket → authorized_executor::AuthorizedExecutor`.
  **Kein Schritt dieses Weges übergibt eine Mission an eine andere Mission.**
- Das einzige modul, das sich „Control-Plane" nennen ließe, ist `cloud_agents` — und es
  ist gestaged (`lib.rs:198`–`199`, Feature `mod-cloud_agents`) und beschreibt
  „Control plane that queues jobs onto the MicroVM pool" (`module_registry.rs:98`),
  also eine *andere* Sache: Job-Queue auf MicroVMs, nicht Missionsübergabe.
- `MiloKernel` (`kernel.rs:588`) ist eine prozessweite Control-Plane mit
  `shutdown_token()` (`kernel.rs:799`) und `shutdown()` — prozess-, nicht missionsweit.

**Was fehlt konkret — vier Entscheidungen, keine Armzeile:**
1. **Was ist „Missionszustand"?** Anforderungen, Abnahmekriterien, Risiken, Unknowns,
   Annahmen, Constraints, Abhängigkeiten? Der Plan? Der Task-Graph? Die Evidenz? Der
   Maschinenzustand (Budget, Historie)?
2. **Was ist das Ziel?** Der Spec-Text sagt „Transfer structured mission state to
   another mission" (command_registry.rs:846) — das andere Argument
   `args: "<mission>"` (command_registry.rs:845) deutet auf ein *Artefakt* (eine Datei
   oder eine ID). „Eine andere Mission" ist kein Oberflächenbegriff: die Produkt-
   Oberflächen kennen Chats, Tabs und Workspaces.
3. **Wer darf eine übernommene Mission annehmen, und was passiert, wenn der Empfänger
   ein Modell ist?** Eine Mission ist ein Arbeitsauftrag; sie kann modell-authored
   Inhalte tragen. Das ist dieselbe Injektionsfrage wie beim Memory-Speicher — aber
   strenger, weil ein Memory-Eintrag eine Notiz ist und eine Mission Anweisungen.
4. **Serialisierung und Bindung.** `Mission` ist `Serialize`/`Deserialize` und hat
   `SCHEMA_VERSION` (`mission.rs:62`), ein Snapshot ist also technisch möglich. Die
   Ausführung ist aber an den Mission-Hash und das Planning-Ticket gebunden
   (`task_state.rs:1217`–`1234`, `mission_binding_ok`): eine übernommene Mission muss
   ihren Hash mitnehmen, sonst verweigert die Maschine jeden Übergang, oder alle
   Tickets müssen neu ausgestellt werden. Das ist eine Entscheidung, kein Detail.

**Optionen (die Produktentscheidung):**
- **(a) Datei-Hand-over.** `/handoff <mission>` schreibt einen Mission-Snapshot in den
  Workspace (oder liest einen ein) — der Nutzer trägt ihn selbst. Passt zum
  Argument-Template `<mission>`. Preis: eine Datei im Repository des Nutzers
  (Workspace-Mutation, Gate nötig) und ein modell-authored Inhalt auf Platte.
- **(b) lokal, anderer Chat.** Der Snapshot liegt in Milos Datenverzeichnis und wird
  über eine ID adressiert; ein zweiter Chat lädt ihn. Kein Artefakt im Repo. Aber:
  damit die Übergabe *sinnvoll* ist, muss der empfangende Chat die Arbeit fortsetzen
  können — und das ist genau das Problem von `/resume` (§3.4).
- **(c) echtes Agent-zu-Agent-Protokoll.** Braucht einen Transport (Queue, Socket,
  der gestaged MicroVM-Pool) — der größte Bau von allen, und die „Control-Plane", die
   die Begründung des Stubs als fehlend nennt, existiert nicht.

**Einstufung: (c)** — der tiefste Designumfang der neun; ohne die vier Entscheidungen
oben ist kein Arm schreibbar, der ehrlich wäre.

**Risiko:**
1. **Missionsinhalt ist Anweisungstext.** Variante (a) legt potenziell
   prompt-injection-fähigen Text in das Repository des Nutzers; Variante (b) führt ihn
   direkt in einen Agenten. Beides ist eine echte Trust-Grenze und braucht eine
   Redaktions- und Herkunftsregel (Vergleich: der Memory-Speicher hat
   `RedactionRecord`, `memory.rs:376`).
2. **Hash-Bindung.** Variante (a)/(b) ohne Hash-Bindung umgeht die Ausführungsbindung
   und damit den Grund, warum die Mission-Zustandsmaschine überhaupt existiert.
3. **Teilübernahme.** Eine übernommene Mission kann teilweise erledigt sein; ohne
   Fortsetzungszustand (Plan, Budget, Task-Graph) entstehen Doppelarbeit oder
   Widersprüche.
4. **Zurückgabeweg.** Der Empfänger muss dem Absender eine Rückmeldung geben können
   (offen, erledigt, abgelehnt) — sonst ist die Übergabe eine Einbahnstraße ohne
   Nachweis.

**Belege:** command_registry.rs:483`–`485`, `command_registry.rs:843`–`848`,
`mission.rs:62`, `:73`–`75`, `:993`–`1101`, `lib.rs:198`–`199`,
`module_registry.rs:98`, `kernel.rs:588`, `:799`, `task_state.rs:1217`–`1234`,
`memory.rs:376`, `scheduler.rs:10`.

---

### 3.9 `/memory` — in Arbeit (nicht bewertet)

**Zustand im Baum (22.10.2026, nach der Arbeit des anderen Agenten):**

- `Self::Memory => CommandStatus::Available` — `command_registry.rs:439`;
  `Section::Inventory` — `command_registry.rs:383`.
- Der Desktop-Arm ist echt: `main.rs:5910`–`5936` → `memory_command(&dir, cid, &root, &argument)`.
- Registry-Test: `memory_is_a_real_inventory_command` — `command_registry.rs:1526`–`1569`.
- Desktop-Test: `main.rs:12709`–`12723`.
- `milo_core::memory` ist nicht gestaged (`lib.rs:316`); die Typen liegen vor
  (`MemoryScope` `memory.rs:149`, `MemoryEntry` `memory.rs:245`, `MemoryConfig` `memory.rs:451`).

**Zwei Nebenbefunde, die dem Besitzer von `main.rs` gehören (ich habe nichts angefasst):**
1. **Ein veralteter Kommentar.** `main.rs:11623`–`11626` sagt: „`/memory` and `/replay`
   keep a full read API in core and stay stubs, because nothing writes those stores."
   Für `/memory` ist das seit der Förderung falsch. Es ist ein *Kommentar*, keine
   Assertion — kein Test schlägt deshalb fehl —, aber er widerspricht dem Code direkt
   darunter.
2. **Die Anzahl der Stubs hat sich geändert.** Vor der Förderung waren es neun, jetzt
   sind es acht (`command_registry.rs:388`–`395` listet acht Varianten in
   `Section::Unavailable`). Jede Stelle, die eine Stubzahl festzählt, ist jetzt
   falsch. Die UI hält zum Glück keine fest (`ide.js:4725`–`4733` sagt das ausdrücklich),
   und `command_registry::unavailable()` (command_registry.rs:964`–`969`) ist die
   einzige Wahrheit.

**Keine Bewertung, keine Empfehlung** — der Befehl wird gerade von jemand anderem
gepflegt.

---

## 4. Querbefunde

**4.1 Das Staging-Ledger ist der eigentliche Blocker für `/pr`.**
`module_registry.rs:11`–`29` definiert die einzige Regel: „No `pub mod` that production
code cannot reach." Ein gestaged Modul ist „real, complete, tested code that no
execution path consults yet" (`module_registry.rs:21`–`25`) und liegt hinter
`#[cfg(feature = "mod-<name>")]`. Für `/pr` heißt das: `issue_to_pr` ist nicht „da, aber
ungenutzt", sondern **nicht im Binary**. `module_registry.rs:60` sagt ausdrücklich:
„Removing a row means WIRING the module, not deleting the feature." — wer `/pr` fördert,
arbeitet damit am Ledger.

**4.2 Der Kill-Switch ist eine Einbahnstraße.**
Für `/cancel` ist das der wichtigste Einzelbefund: `kill_switch.rs:127` ist ein
prozessweiter `static`, und die API (`kill_switch.rs:317`–`401`) kennt nur `engage*` —
**kein `release`**. Ein `/cancel`, das den Schalter benutzt, wäre unwiderruflich. Der
`CancellationToken` des `agent_loop` ist der richtige Weg, ist aber an einen Pfad
gebunden, den der Desktop nicht fährt.

**4.3 „Fährt der Desktop `agent_loop`?" — Nein, belegt.**
`TaskRunner` wird in `crates/core/src` nur in `real_pipeline.rs:708` und in
`agent_loop.rs`-Tests konstruiert; im `apps/desktop/src-tauri/src/main.rs` kommt der
Bezeichner nicht vor. Der Desktop fährt `Agent::run` direkt (`main.rs:7850`).
Dieselbe Aussage gilt für `TaskSupervisor` (nur Tests) und für `test_orchestrator`
(gestaged) — die drei „Rahmen", in denen der Core bereits mehr kann als die
Desktop-Oberfläche.

**4.4 Was der Desktop bereits kann, was die Gründe nicht nennen.**
Diese Fähigkeiten existieren und sind für die Bewertung relevant, werden aber von
keinem der acht Reasons erwähnt:
- `ToolContext::execute(ToolCall::RunTest)` — ein echter Test-Runner im Default-Build
  (`tools.rs:799`, `:868`, `:1206`) — relevant für `/test`.
- `TaskSupervisor::pause/resume/is_paused` (`task_supervisor.rs:2030`–`2061`) — relevant
  für `/pause`/`/resume`, mit der Einschränkung, dass die Pause den laufenden Task
  nicht prämpt.
- `TaskMachine`-Persistenz inklusive Crash-Recovery-Protokoll
  (`task_state.rs:35`–`43`) — relevant für `/resume`.
- `GitRepo::create_branch` (`git.rs:710`) + `/commit` (`main.rs:5252`) — die lokale
  Hälfte von `/pr`.
- `voice::{available, speak, input_available, listen}` (`voice.rs:159`–`206`) — der
  vollständige Kern von `/voice`.

**4.5 Ein Befund, der `/test` und `/pr` gemeinsam betrifft: `mutating()`.**
`command_registry.rs:557`–`574` definiert die konsenspflichtigen Befehle. Der Test
`mutating_set_is_deliberate` (command_registry.rs:1354`–`1369) verbietet einen
mutierenden, aber nicht lauffähigen Befehl. Eine Förderung von `/test` (schreibt
`target/`) oder `/pr` (legt einen Branch an) erzwingt also eine Entscheidung in dieser
Menge — und damit eine Gate-Pflicht (`guard_workspace_write`, `main.rs:4102`).

---

## 5. Empfehlung

**Als Erstes: `/test`.** Es ist der einzige der neun, bei dem das Subsystem *heute schon
im Default-Build liegt und über eine öffentliche API erreichbar ist* — der Arm fehlt,
der Rest ist eine Timeout-Entscheidung (Core-Default 300 s, Chat-Oberfläche sollte
kleiner sein wie beim `/verify`-Arm) und die Frage, ob ein Testlauf als mutierend gilt.
Diese drei Dinge sind an einem Nachmittag erledigt, und der Nutzen (ein Knopf, der
Tests laufen lässt) ist der unmittelbarste der ganzen Liste.

**Dann `/cancel`.** Es ist die beste Verhältnis-Position, weil die Lücke *eine* ist und
*klar* ist: `Agent::run` braucht einen Kanal, neben dem Kill-Switch-Pollpunkt
(`agent.rs:2314`) geprüft, und der Desktop braucht ein Token pro Chat. Vorher aber
muss schriftlich feststehen, dass der Kill-Switch **nicht** der Abbruchweg ist — die
Einbahnstraße aus `kill_switch.rs:127` ohne Release-Funktion ist der teuerste Fehler,
den man in diesem Audit machen kann.

**`/approve` erst, wenn die Frage beantwortet ist, ob die Tastatur freigeben darf.**
Der Code ist der kleinste der neun; die Entscheidung ist die interessantere. Meine
Empfehlung: **nein**, solange die Karte die Affordanz ist — die Karte zeigt *was*
freigegeben wird, ein Slash-Befehl nicht.

**`/voice` als Stub lassen.** Die Fähigkeit existiert, ist bedienbar und ist nicht ein
Slash-Befehl. Ein `/voice` wäre entweder mehrdeutig oder eine Dublette der Top-Bar.
Falls etwas gebaut werden soll, dann `/voice` = Mikrofon (Variante b) — aber es ist
die niedrigste Priorität, weil der Nutzen am kleinsten ist.

**`/pause` und `/resume` zusammen und erst nach `/cancel` behandeln.** Sie sind ein
Feature, kein Befehls-Paar: Pause ohne definierte Fortsetzung ist ein Etikett ohne
Stopp — genau die Formulierung, die die Registry selbst benutzt. Der erste Schritt ist
eine Produktentscheidung, kein Code: *was bewahrt ein Pausieren* (Verlauf, Plan,
Budget, Werkzeugzustand)? Danach ist die Mechanik überschaubar, weil die Maschine
serialisierbar ist und der Chatverlauf ohnehin persistiert wird.

**`/pr` nur mit der Entscheidung, ob Variante (a), (b) oder (c) gilt.** Variante (a)
(lokal vorbereiten) ist ehrlich, dünn und erzeugt Branch-Rückstände im Repo des
Nutzers; Variante (b) ist ein Netzwerkausbau mit Credentials, Ledger-Änderung und
Egress-Regeln. Wenn Variante (b), dann gehört der Egress-Bewusstsein in die
Beschreibung des Befehls, nicht in eine nachgelagerte Doku.

**`/handoff` als eigenes Vorhaben.** Von allen neun ist es das mit dem größten
Konzeptumfang und dem höchsten potenziellen Nutzen. Es braucht vor dem Arm eine
schriftliche Antwort auf die vier Fragen in §3.8 (Zustandsdefinition, Ziel,
Vertrauensmodell, Hash-Bindung). Ein Arm ohne diese Antworten wäre eine Fiktion.

---

## 6. Unsicherheiten — explizit benannt

1. **Der Zustand von `/memory`.** Die Aufgabenbeschreibung sagt „in Arbeit"; im Baum
   ist die Förderung bereits vollzogen (Zeitstempel 22.10. 14:13). Ich habe die Datei
   nicht angefasst und `/memory` nicht bewertet. Sollte der andere Agent noch
   nacharbeiten, können `command_registry.rs` und `main.rs` sich bis zum Abschluss
   noch ändern.
2. **Kein Compile-Nachweis.** Ich habe kein Cargo gefahren (Maschine speicherlimitiert,
   ein anderer Agent fährt Cargo). Alle Aussagen sind aus dem Quelltext gelesen, nicht
   aus einem Build verifiziert. Besonders: die Behauptung „der Desktop fährt
   `agent_loop` nicht" und „`TaskSupervisor` hat keinen Produktionsaufrufer" stützen
   sich auf Grep über `crates/` und `apps/` — nicht auf einen Linker-Trace. Ein
   Makro, das den Aufrufer erzeugt, würde ich nicht sehen.
3. **Die `experimental`-Featureliste.** Ich habe `crates/core/Cargo.toml` gelesen und
   festgestellt, dass der Desktop keine Features anfordert. Ob ein CI- oder
   Release-Build `--all-features` fährt, ist unkritisch für die Desktop-Oberfläche,
   aber es heißt: in einem `--all-features`-Build *existiert* `issue_to_pr` — der
   Desktop-Build tut es nicht.
4. **Zur Reichweite von `/test`:** ob ein Testlauf in diesem Produkt als
   Workspace-Mutation gilt, ist eine Designfrage, die im Code nirgends beantwortet
   wird; ich habe sie als offen markiert, nicht als entschieden.
5. **Zur Semantik von „Mission" in `/handoff`:** ich habe die Core-Typen gelesen, aber
   keine Produktentscheidung gefunden, die festlegt, welche Dokumente eine „Mission" im
   Desktop überhaupt ist. Meine Optionsliste (a)/(b)/(c) ist eine Ableitung aus dem
   Argument-Template `<mission>` und aus `canonical_mission_path()`, keine belegte
   Roadmap.
6. **Der Wert der Rangfolge.** „Aufwand/Freude" ist ein Werturteil; die Belege in §3
   tragen die Einstufung, die Reihenfolge selbst ist meine Abwägung. Insbesondere ist
   `/approve` vs. `/voice` eine Frage des Gewichts, das man der Konsens-Sicherheit
   beimischen will.
7. **Zwei nicht geprüfte Nebenstellen:** der genaue Wortlaut der Top-Level-Doku
   (`docs/ARCHITECTURE.md`, `docs/UI_SURFACE.md`) wurde nicht gelesen — es könnte dort
   eine Absichtserklärung zu `/voice` oder `/pr` geben, die im Code fehlt. Und
   `docs/V5_ONE_PASS_HANDOFF.md` (1,6 MB) wurde nicht gelesen; es kann Hinweise auf
   laufende Vorhaben zu diesen Befehlen enthalten.
8. **`/approve` und der Workspace-Gate:** ich habe notiert, dass der Kartenpfad
   `guard_workspace_write` **nicht** aufruft (`main.rs:8405`–`8457`). Das ist eine
   Beobachtung, keine Bewertung — ob das Absicht ist, habe ich nicht belegen können.


---

## Stand 23.10.2026 (Koordination, nachträglich)

Dieser Anhang protokolliert, was **nach** dem Audit passiert ist. Der Audit-Text
oben bleibt stehen: er beschreibt, was am 22.10. gegolten hat.

**Befördert seit dem Audit**

* `/memory` — kein Stub mehr. Registry: `CommandId::Memory` auf `Available`
  (`crates/core/src/command_registry.rs:439`); der Desktop-Arm liest die echte
  Session-Datenbank (`apps/desktop/src-tauri/src/main.rs:5913`) und weigert sich
  mit dem Grund des Backends, wenn keine Session läuft. Belegt durch zwei Läufe:
  `check-memory-arm.js` **36 passed, 0 failed** und
  `check-memory-arm-selftest.js` **21 passed, 0 failed** (beide exit 0).
* `/test` — in Arbeit. Die Prämisse der Rangfolge (Platz 1) ist am Code
  bestätigt: `ToolCall::RunTest` wird im **Default-Build** ausgeführt
  (`crates/core/src/tools.rs:868`), kein Feature, kein gestagtes Modul.

**Unverändert:** die übrigen sieben Stubs (`/approve`, `/pause`, `/resume`,
`/cancel`, `/pr`, `/handoff`, `/voice`). Ihre Gründe stehen im Code und sind
am 23.10. nicht entkräftet.

**Neue offene Befunde (aus der Verifikation, nicht aus dem Audit)**

1. `MemoryEntry::fingerprint()` (`crates/core/src/memory.rs:325`) hashed
   `written_at_unix` **nicht** mit, obwohl `is_expired()` (`memory.rs:309`)
   genau auf diesem Feld hängt. Wer den Zeitstempel zurückschraubt, verlängert
   das Leben eines Eintrags, **ohne** den Fingerprint zu ändern. Im heutigen Baum
   wird der Fingerprint nur in einem Test aufgerufen (`memory.rs:1777`); es gibt
   keinen Produktionspfad, der ihn prüft. Die Lücke ist also **latent, nicht
   aktiv** — und wird geschlossen, weil ein Fingerprint, der die Lebensdauer
   nicht deckt, im Moment seiner Verwendung genau die falsche Eigenschaft
   verspricht.
2. `confirm_review_exec` ruft `guard_workspace_write` nicht auf
   (`main.rs:8405`–`8457`). Beobachtung aus dem Audit, **unverändert offen**:
   ob das Absicht ist (die Review-Bestätigung ist eine bewusste Ausnahme), ist
   im Code nicht belegt.
3. Bindestrich-Schaden einer anderen Lane: `main.rs` und `billing.rs` trugen
   U+2011 statt „—“ bzw. „-“ und 317 cp1252-verschlüsselte UTF-8-Sequenzen. Das
   brachte den `check-rollback-arm-selftest.js` zum Rotwerden (die byte-genaue
   Mutation traf ihr Ziel nicht mehr) und ließ in einer Nutzermeldung
   „usage: /rollback [n] ‑ n must be at least 1“ stehen. Repariert am 22.10.;
   gehalten wird es von `check-mojibake.js` (+ Negativkontrolle), weil ein Gate,
   das nur nach U+FFFD sucht, diesen Schaden nicht sieht — er ist gültiges UTF-8.
