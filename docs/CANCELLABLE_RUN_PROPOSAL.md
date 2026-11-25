# ABBRECHBARER LAUF — Entwurfsskizze für `/cancel`, `/pause`, `/resume`

**Stand:** 23.10.2026 (Neulesung; der Vorgänger-Entwurf wurde nicht übernommen,
sondern jeder Punkt neu am Code geprüft).
**Art:** Entwurf mit Code-Skizzen. **Kein Code wurde geändert, kein Cargo wurde
gefahren, kein VCS wurde benutzt.** Die einzige geschriebene Datei ist dieses
Dokument.
**Gegenstand:** der Weg von `/pause`, `/resume`, `/cancel` (heute alle drei
`CommandStatus::Unavailable`) zu echten Befehlen im Desktop.

> **Lesestand-Vorbehalt (wichtig):** `apps/desktop/src-tauri/src/main.rs` wurde
> während meiner Lesung **von einer anderen Session geschrieben** — die
> Lauf-Region wanderte in Minuten um ~79 Zeilen nach unten. Alle `main.rs`-Angaben
> unten sind **Stand dieser Lesung (23.10.2026)** und zusätzlich mit einem
> **Anker-Text** (dem exakten Code-Zitat) versehen; der Anker ist die eigentliche
> Fundstelle, die Zeilennummer nur der Suchhilfe. Andere Dateien waren in dieser
> Lesung stabil.

---

## 0. Kurzfassung

1. Der kleinste Schritt, der `/cancel` ehrlich macht, ist **eine neue
   Core-Art** (`milo_core::run_control::RunControl`, ~60 Zeilen Code in einem
   neuen Modul) plus **vier Pollpunkte in `Agent::run`/`run_graph`** und **eine
   `HashMap<ChatId, RunControl>` in der `DesktopSession`** — der Abbruchkanal
   pro Lauf, gebaut auf dem `CancellationToken`, den `milo-core` als unbedingte
   Abhängigkeit längst hat (`crates/core/Cargo.toml:591`).
2. Der Kill-Switch ist dafür **benutzbar nur als Notausgang, nie als `/cancel`**:
   er ist ein prozessweiter `static` (`kill_switch.rs:127`) mit einbahnstraßiger
   `engage`-API und **keinem `release`** (`kill_switch.rs:365`–`:396`) — ein
   `/cancel` darauf würde alle Läufe in allen Tabs bis zum Prozessende stoppen.
3. Der ehrliche Endzustand in Stage A ist **`TaskState::Failed` +
   `TransitionCause::Manual`** — und das ist keine Notlösung, sondern die
   Unterscheidung, die `task_state.rs` bereits kennt: `Manual` zählt laut
   `TransitionCause::is_error()` (`task_state.rs:280`–`:292`) **nicht** als
   Fehler, `GiveUp` dagegen schon; der Lauf endet also sichtbar abgebrochen,
   ohne die Fehlerstatistik zu verfälschen.
4. **Aufwand Stage A: ca. 400–500 Zeilen Produktionscode + ca. 150 Zeilen
   Tests**, verteilt auf `run_control.rs` (neu), `agent.rs`, **zehn**
   erschöpfende `AgentEvent`-Matches in neun Dateien (der Vorgängerzählte acht),
   `command_registry.rs`, den Desktop-Arm und die UI — **plus zwei
   Verifikations-Gates, die man absichtlich mitziehen muss**, weil sie heute
   *das Fehlen* eines Stopp-Kontrollpfades beweisen (§4.7).
5. **Was Stage A nicht kann, sagt es dem Nutzer selbst:** ein Lauf, der in einem
   Werkzeugaufruf steckt (`cargo test`), bricht **erst danach** ab — die
   Pollpunkte liegen an der Iterations-Grenze, im Stream-Leser und *vor* der
   Werkzeugausführung; die Werkzeug-Ebene ist Stufe A+ (§5).

---

## 1. Was am Code nachgemessen wurde

Das Audit (`docs/STUB_AUDIT_2026-10-22.md`) wurde **nicht geglaubt, sondern
gelesen**. Alle sechs Kernbefunde treffen zu; drei brauchen eine Korrektur oder
Ergänzung.

| # | Behauptung (Audit/Vorgänger) | Befund am Code (23.10.) | Note |
|---|---|---|---|
| 1 | `Agent::run` hat keinen Kanal | **zutreffend.** `agent.rs:2172`–`:2177`: `pub async fn run(&mut self, mut messages, event_tx: mpsc::Sender<AgentEvent>, consent_rx: &mut mpsc::Receiver<ConsentResponse>) -> Result<()>`. In `agent.rs` gibt es **keine** einzige Fundstelle für `run_control`, `CancellationToken` oder `cancel` (Streichsuche: 0 Treffer). | Der Lauf ist **nicht** „inline": der Slash-Dispatch ist inline in `send_message`, der Lauf aber wird in `tokio::spawn(async move {` gestartet (Anker: `tokio::spawn(async move {` unmittelbar nach dem Kommentarblock `// RUN`, Zeile 7664 Stand der Lesung) — der `JoinHandle` wird jedoch **nicht gespeichert**, er verwirft sich. |
| 2 | Kill-Switch prozessweit, kein `release` | **zutreffend.** `kill_switch.rs:127` (`static LEVEL: AtomicU8`); gesamte öffentliche API `:317`–`:417`: `current_level`, `is_engaged`, `check`, `engage_soft`/`engage_hard`/`engage`, `snapshot`, `render`. `engage` lehnt jeden Abstieg ab (`:366`–`:382`). **Kein `release`, kein `reset`.** | Zusatz: `engage` wird außerhalb von Tests **nie** gerufen (Streichsuche `kill_switch::engage` → nur `authorized_executor`-Tests, `agent.rs`-Tests, `test_guard`). Der Notausgang ist vorhanden, aber unbenutzt. |
| 3 | `agent_loop` hat `with_cancellation_token` | **zutreffend.** `agent_loop.rs:117` (`use tokio_util::sync::CancellationToken;`), `:1037`–`:1044` (Builder + Getter), Token-Prüfung `:1247`–`:1268` (emittiert `MissionEvent::Cancelled` `:1253` und **`AgentEvent::Error`** `:1261`, dann `gate_to_failed`), zweite Prüfung `:1844`–`:1850` (`PhaseResult::Cancelled`). `MissionEvent::Cancelled` `:645`–`:648`, Label `:681`. | **Abhängigkeits-Kosten: null.** `crates/core/Cargo.toml:591` `tokio-util.workspace = true`; `Cargo.toml:195` `tokio-util = { version = "0.7", features = ["rt"] }`. Kein neuer Crate-Baum, kein Lockfile-Wachstum. |
| 4 | Maschine ist lokale Variable, Brücke bekommt nur einen Snapshot | **zutreffend.** `let mut machine = TaskMachine::new(...)` (Anker: `let mut machine =`, Zeile 7604); `bridge_run.set_machine(&machine).await` (Zeile 7640); `let mut local_machine = machine_clone;` (Zeile 7720); `bridge_clone.set_machine(&local_machine).await` (Zeile 8057). `ide_bridge.rs:473`–`:492` baut daraus einen `MachineSnapshot` (`:232`–`:244`) — **nur den**. | Die Maschine wandert mit dem gespawnten Task (`machine_clone`), sie ist nur für niemanden sonst erreichbar. Genau das ist die Ursache der Stub-Begründung in `command_registry.rs:453`–`:463`. |
| 5 | `task_supervisor::pause` prämpt nicht, kein Produktionsaufrufer | **zutreffend.** Kommentar `task_supervisor.rs:2027`–`:2029` („The active task continues running to completion; the supervisor does not preempt it."), `pause` `:2030`, `resume` `:2046`, `is_paused` `:2059`. `TaskSupervisor::new` wird **nur** in `task_supervisor.rs`-Tests und `phase1_integration_tests.rs` konstruiert. | Nicht die Lösung für diesen Entwurf: der Supervisor steuert eine Warteschlange, keinen `Agent::run`. |
| 6 | `task_state` kennt `Paused`/`UserPaused`/`resume_target`, Schema v3 | **zutreffend.** `task_state.rs:91` (`SCHEMA_VERSION = 3`, `:92` min 1), `:135`–`:149` (`TaskState`, **kein `Cancelled`**), `:223`–`:224` (`UserPaused`/`UserResumed`), `:244`–`:246` (`Manual { note }`), `:1203` (`resume_target`), `:1435`–`:1445` (`clear_recovery`), `:1451` (`transition`). Crash-Recovery-Protokoll `:35`–`:43`. | Der einzige terminale Ausgang aus `Executing` ist `Failed` bzw. `Paused`: `is_valid_transition` `:701` — `Executing => matches!(to, Testing | Debugging | Failed | Paused)`. |

### 1.1 Sechs Neubefunde, die weder Audit noch Vorgänger nennen

**(a) Es sind zehn erschöpfende `AgentEvent`-Matches, nicht acht.** Der
Vorgänger übersah `apps/desktop/src-tauri/src/main.rs`, `fn observe(&mut self,
ev: &AgentEvent)` in `LocalCounters` (Anker: `fn observe(&mut self, ev:
&AgentEvent) {`, Zeile 8341) — ein zweiter, unabhängiger Compiler-Zwang im
Desktop. Vollständige Liste (alle ohne `_`-Arm, jede mit dem Compiler
erzwungen; geprüft durch Lesen jedes Match-Bereichs):

| Datei | Match | Anker |
|---|---|---|
| `crates/core/src/trajectory.rs` | Zähler-Match | `| AgentEvent::Done { .. } => {}` (Zeile ~579) |
| `crates/core/src/trajectory.rs` | Label-Funktion | `AgentEvent::Error { .. } => "error",` (Zeile 716) |
| `crates/core/src/agent_timeline.rs` | Timeline-Arten | `AgentEvent::Done { summary } => Some(TimelineEventKind::TaskCompleted` (Zeile 1307, Gruppe endet `=> None` bei 1358) |
| `crates/core/src/observability.rs` | Sammelpfad | `| AgentEvent::Done { .. } => {}` (Zeile 462) |
| `crates/core/src/parallel_agents.rs` | Sammelpfad | `| AgentEvent::Error { .. }` (Zeile 925) |
| `crates/core/src/benchmarks.rs` | Sammelpfad | `| AgentEvent::Error { .. } => {}` (Zeile 740) |
| `crates/core/src/bench_real_world.rs` | Sammelpfad | `| AgentEvent::Usage { .. }` (Zeile 1711) |
| `crates/cli/src/lib.rs` | `emit_event` | Kommentar „The match is exhaustive with no catch-all" (Zeile 1743–1745), `AgentEvent::Error { message } => format!("[error] {message}")` (1768) |
| `apps/desktop/.../main.rs` | Ereignis-Pumpe | `match &ev {` (Zeile 7793), Gruppe endet `| AgentEvent::Usage { .. } => {}` |
| `apps/desktop/.../main.rs` | `LocalCounters::observe` | `| AgentEvent::Error { .. } => {}` (Zeile 8348) |

**(b) `build_sub_agent` erzwingt die Kanal-Vererbung nicht per Compiler.**
`snapshot_for_run` (`agent.rs:1676`) und `Agent::new` (`agent.rs:1459`) sind
**Struktur-Literale** — ein neues Feld ist dort sofort ein Compilerfehler, also
kann man es nicht vergessen. `build_sub_agent` (`agent.rs:1757`–`:1815`) baut den
Subagenten dagegen mit `Self::new(...)` **plus Einzelzuweisungen**. Vergisst man
`ac.run_control = self.run_control.clone();`, compiliert alles — und die
Graph-Subagenten (`agent.rs:3866`: `ac.run(messages, evt, &mut consent_rx).await`
in einem `JoinSet`) laufen nach einem `/cancel` **weiter**. Das ist die eine
Stelle in Stage A, die ein Test absichern muss statt der Compiler-Systematik.

**(c) Zwei Verifikations-Gates beweisen heute das *Fehlen* eines Stopps** und
brechen bewusst, wenn `/cancel` echt wird:
- `docs/verification/ui-runstate-harness.js:53`–`:56`, Test `t6-no-fake-stop`:
  verlangt `!has("invoke('stop_run'") && !has("invoke('cancel_run'")`.
- `docs/verification/test-run-command-gate.js:98`–`:101`: der
  Lauf-Platzhalter **muss** `(kein Stop|no stop)` enthalten, und
  `!/invoke\('(cancel_run|abort_run|stop_run|kill_switch)'/.test(js)`.
  Der zugehörige Platzhalter steht in `apps/desktop/ui/ide.js:4537`:
  `'MYLO is working … / keeps going · no stop'`. Mit echtem `/cancel` ist
  dieser Satz **gelogen** und muss zusammen mit dem Gate geändert werden.

**(d) `Manual` ist kein Fehler, `GiveUp` ist einer.** `TransitionCause::is_error`
(`task_state.rs:280`–`:292`) enthält `GiveUp`, nicht aber `Manual` und nicht
`UserPaused`. Damit kann Stage A einen Abbruch **ohne Schemaänderung** von einem
Fehlschlag unterscheiden (maschinell lesbar in `failures()`, `task_state.rs:1246`).

**(e) Ein `run_graph`-Fehler landet heute nicht in `run_error` — das ist ein
vorhandener Falscherfolg, den `/cancel` treffen würde.** Im Desktop:
`let run_res = agent.run(...)` (Zeile 7932), danach
`if let Err(e) = agent.run_graph(graph.clone(), event_tx.clone()).await { …
emit AgentEvent::Error … }` (Anker: `if let Err(e) = agent.run_graph`, Zeile
7939) — dieser `Err` wird **nur** als UI-Ereignis gemeldet. Danach folgt
`let run_error = if let Err(e) = &run_res { … }` (Zeile 7951) **allein aus
`run_res`**. Folge: ein fehlgeschlagener Graph-Lauf produziert
`RunStatus::Completed` (`let status = if run_error.is_none() {`, Zeile 8069)
und lässt die Maschine in `Executing`. Für Stage A heißt das: der
Cancel-Pollpunkt in `run_graph` (§4.1) **muss** in `run_error` einfließen,
sonst wäre ein abgebrochener Graph-Lauf im Attest als „Completed" ausgewiesen —
genau die Art von Falscherfolg, den `Pass 9` beseitigt hat. Die ehrliche
Reparatur: das Graph-Ergebnis mit in `run_error` nehmen (eine `Option`-Zuweisung
mehr), nicht nur bei Cancel.

**(f) Die Sitzung kennt genau eine Aufräumstelle.** `end_run`
(`apps/desktop/.../main.rs:476`–`:478`) entfernt `running` — gerufen an
**acht** Stellen (Anker: `s.end_run(run_chat_id);` — Zeilen 7373, 7400, 7515,
7690, 8297 sowie drei Früh-Abbrüche `s.end_run(chat_id);` direkt nach den
Pre-Flight-Verweigerungen) plus einmal `s.end_run(chat_id)` im
`DesktopSession`-Fehlerpfad. Wer den Kontrollkanal dort ebenfalls entfernt,
bekommt „Laufende⇒Kanal weg" als **eine** Zeile statt acht (§4.3).

### 1.2 Zeichen und Zitate

Alle Zitate sind aus der Lesung vom 23.10.2026 abgeschrieben: Geviertstrich „—"
in Prose und Kommentaren, ASCII-Bindestrich in sichtbaren Strings (z. B.
`"cancel: run cancelled - it stops at the next step"`). `main.rs` und
`billing.rs` enthielten zum Lesestand **0 × U+2011 und 0 × U+FFFD**; die
Aufgabe gemeldete U+2011-Schäden sind repariert und in keinem Zitat berührt.

---

## 2. Die Randbedingung: der Kill-Switch ist kein `/cancel`

`kill_switch.rs:127` ist ein prozessweiter `static LEVEL: AtomicU8`. Die
öffentliche API (`:317`–`:417`) kennt nur `engage*` — **kein `release`**, und
`engage` lehnt jeden Abstieg ab (`:366`–`:382`). Daraus folgt nicht als
Meinung, sondern als Schluss aus dem Code:

1. **Ein `/cancel` über den Kill-Switch ist ein Totalschaden:** er stoppt jeden
   Lauf in jedem Tab, unwiderruflich bis zum Prozessende. Und er
   „funktioniert" — der Fehler fällt erst beim nächsten Lauf auf.
2. **Ein `/cancel`, der ihn umgeht, ändert die Erwartung an die Notbremse** —
   ein Nutzer, der sie zieht, erwartet, dass *alles* stoppt.
3. **Der Weg ist ein zweiter Kanal mit eigener Lebensdauer:** ein
   `CancellationToken` **pro Lauf**. Er ist im Core da (`agent_loop.rs:117`),
   er ist pro Lauf eine Einbahnstraße (das ist seine Semantik), und ein neuer
   Lauf bekommt ein neues Token — das `release`-Problem existiert hier nicht.

> **Review-Gate für die Umsetzung:** In `agent.rs`, `kill_switch.rs`, `main.rs`
> und `run_control.rs` darf **kein** `/cancel`-Pfad `kill_switch::engage*`
> rufen. Ein Test, der nach einem `/cancel` `kill_switch::current_level()
> == KillLevel::Run` prüft, gehört zwingend zur Testliste (§4.10, Test 8).

Der Kill-Switch **bleibt**, was er ist: der prozessweite Notausgang, geprüft an
`agent.rs:2179` (Eintritt), `agent.rs:2314` (pro Iteration),
`agent.rs:3805` (`run_graph`) und `tools.rs:774`–`:777`
(`enforce_before_execution`, erste Statement in `ToolContext::execute`,
`tools.rs:800`). Stage A ersetzt nichts davon — die beiden Kanäle werden **an
derselben Stelle geprüft**, keiner schwächt den anderen.

---

## 3. Der neue Core-Baustein: `RunControl`

**Ort:** `crates/core/src/run_control.rs` (neu), deklariert in
`crates/core/src/lib.rs` als `pub mod run_control;` (Zeile ~175, neben den
anderen `pub mod`-Deklarationen ab `:168`).

**Ledger:** kein Eintrag nötig. `module_registry.rs:11` lautet „No `pub mod`
that production code cannot reach"; ein Modul, das der Desktop ruft, ist
*reachable* und damit die Default-Klasse (`:13`–`:19`) — nur *staged* Module
brauchen eine Zeile, Feature und cfg-Gate (`:21`–`:25`).

### 3.1 Form (Code-Entwurf, Stage A+B in einem)

```rust
//! RUN CONTROL — the per-run cancel (and later pause) channel.
//
// ONE CHANNEL PER RUN, NOT ONE PER PROCESS.
//
// The kill switch (`kill_switch.rs`) is a process-wide `static` with a
// one-way `engage` and no `release`: engaging it stops every run in every
// tab for the rest of the process lifetime. Right shape for an operator's
// emergency brake, wrong shape for "stop this one run".
//
// `RunControl` is the per-run channel: cheap to clone (one `Arc`), created
// by whoever starts the run, dropped when the run ends.
//
// The dependency is already in the build: `tokio-util` is an unconditional
// dependency of `milo-core` (`crates/core/Cargo.toml:591`) and
// `agent_loop.rs:117` has imported `tokio_util::sync::CancellationToken`
// all along. This module gives the desktop path the primitive the
// `agent_loop` path already has.

use std::sync::Arc;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunPhase {
    Running,
    Cancelling,   // cancel asked for; the run stops at its next poll point
    Cancelled,    // the run has seen it and is winding down
    // Stage B:
    Pausing,
    Paused,
}

impl RunPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Cancelling => "cancelling",
            Self::Cancelled => "cancelled",
            Self::Pausing => "pausing",
            Self::Paused => "paused",
        }
    }
}

#[derive(Debug)]
struct Inner {
    /// Hot path: `is_cancelled()` is one relaxed atomic load — the same
    /// cost class as the kill-switch check beside it.
    cancel: CancellationToken,
    /// The phase, so the UI can read "cancelling" before the run has
    /// reached its poll point and `/resume` can wake a parked run.
    phase: watch::Sender<RunPhase>,
}

#[derive(Clone, Debug)]
pub struct RunControl {
    inner: Arc<Inner>,
}

impl RunControl {
    pub fn new() -> Self {
        let (phase, _rx) = watch::channel(RunPhase::Running);
        Self { inner: Arc::new(Inner { cancel: CancellationToken::new(), phase }) }
    }

    /// One-way. Returns `false` when it was already cancelled, so the
    /// caller can answer honestly ("cancelled" vs "was already cancelled").
    pub fn cancel(&self) -> bool {
        if self.inner.cancel.is_cancelled() { return false; }
        self.inner.cancel.cancel();
        let _ = self.inner.phase.send_replace(RunPhase::Cancelling);
        true
    }

    pub fn is_cancelled(&self) -> bool { self.inner.cancel.is_cancelled() }

    pub fn phase(&self) -> RunPhase { *self.inner.phase.borrow() }

    /// For callers that want `tokio::select!` instead of polling
    /// (Stage A+ wires this into the subprocess wait).
    pub fn token(&self) -> &CancellationToken { &self.inner.cancel }

    // ---- Stage B (Achse 2, denselbe Kanal) ----
    pub fn pause(&self) { let _ = self.inner.phase.send_replace(RunPhase::Pausing); }
    pub fn mark_paused(&self) { let _ = self.inner.phase.send_replace(RunPhase::Paused); }
    pub fn resume(&self) { let _ = self.inner.phase.send_replace(RunPhase::Running); }

    /// Park until the phase leaves `Paused`. `false` = cancelled while
    /// parked (the cancel wins, always).
    pub async fn wait_while_paused(&self) -> bool {
        let mut rx = self.inner.phase.subscribe();
        loop {
            let p = *rx.borrow_and_update();
            match p {
                RunPhase::Paused => {}
                RunPhase::Cancelling | RunPhase::Cancelled => return false,
                _ => return true,
            }
            if rx.changed().await.is_err() {
                // Sender weg: die eigene `Arc` hält den Kanal am Leben,
                // damit das hier unerreichbar ist — und „weiterlaufen"
                // ist die einzige Antwort, die keinen Lauf still
                // einschlafen lassen kann.
                return true;
            }
        }
    }
}
```

**Größenordnung:** ~150 Zeilen mit Kommentar, davon ~70 echter Code
(Stage A nutzt nur `cancel`/`is_cancelled`/`phase`/`token`; `pause`/`resume`/
`wait_while_paused` sind Stage-B-Zubehör auf demselben Objekt — kein zweiter
Kanal).

**Warum `watch` statt `AtomicU8`:** `borrow()` für den Poll, `changed().await`
zum Aufwecken, `send_replace` für den Schreiber — ein `AtomicU8` bräuchte
zusätzlich `Notify`, um einen geparkten Lauf zu wecken. Der Aufpreis ist eine
`watch`-Allokation pro Lauf.

---

## 4. Stufe A — nur `/cancel` (kleinster Schritt, größter Nutzen)

**Ziel:** ein laufender Desktop-Lauf lässt sich ehrlich und endgültig stoppen;
kein Pausieren, kein Fortsetzen.

### 4.1 Core: `Agent` bekommt den Kanal

**Feld** in `pub struct Agent` (`agent.rs:1341`–`:1425`):

```rust
    /// The per-run control channel (cancel / pause).
    ///
    /// `None` = kein Kanal; der Lauf ist von außen nicht stoppbar — das
    /// ist das Verhalten jedes Aufrufers, der keinen einhängt. Der
    /// Kill-Switch bleibt die prozessweite Notbremse und wird
    /// unabhängig geprüft; dieser Kanal ersetzt ihn nicht.
    ///
    /// `snapshot_for_run` erbt ihn bewusst NICHT (ein frischer Lauf
    /// darf nicht abgebrochen geboren werden — dieselbe Regel wie bei
    /// `untrusted_taint` und `usage`).
    pub run_control: Option<crate::run_control::RunControl>,
```

Erzwungen durch den Compiler, weil beide Konstruktoren Struktur-Literale sind:

- `Agent::new` (`agent.rs:1459`): `run_control: None,`
- `snapshot_for_run` (`agent.rs:1676`): `run_control: None,` mit Kommentar
  „Fresh per run: a run inherits no cancel state. The caller installs the
  run's own control."

Nicht erzwungen — muss von Hand:

- `build_sub_agent` (`agent.rs:1757`, nach `ac.usage = self.usage.clone();`):

```rust
    // Der Sub-agent gehört zum SELBSEN Lauf: ein Cancel, der den Eltern
    // stoppt, muss die Kinder stoppen, sonst verbrennt das Graph-Array
    // Tokens, nachdem der Nutzer Stopp gesagt hat.
    ac.run_control = self.run_control.clone();
```

**Pollpunkt 1 — pro Iteration, direkt nach dem Kill-Switch-Check**
(`agent.rs:2314`–`:2335`; identische Struktur, deshalb hier nur der Kern):

```rust
            // ---- Run control (per Lauf) ----
            //
            // Der Kill-Switch oben ist die prozessweite Bremse, das ist
            // die von diesem Lauf. Beide werden an derselben Stelle
            // geprüft; keiner kann den anderen freigeben — `kill_switch`
            // hat kein `release`, und ein abgebrochener Lauf kommt
            // nicht zurück.
            if let Some(rc) = &self.run_control {
                if rc.is_cancelled() {
                    let msg = "run cancelled by user".to_string();
                    let snapshot = { *self.usage.lock().await };
                    let _ = event_tx.send(AgentEvent::Usage {
                        tool_calls: snapshot.tool_calls,
                        cost_micros: snapshot.cost_micros,
                        tokens: snapshot.tokens,
                        iterations: snapshot.iterations,
                        input_tokens: snapshot.input_tokens,
                        output_tokens: snapshot.output_tokens,
                        complete: true,            // terminale Zählung — echt
                    }).await;
                    let _ = event_tx.send(AgentEvent::Cancelled { reason: msg.clone() }).await;
                    run_error = Some(anyhow!(msg));
                    break;
                }
            }
```

Reihenfolge im Loop: `iteration += 1` → `max_iterations`-Check (`:2289`) →
Kill-Switch (`:2314`) → **dieser Check** → Vorbereitung (`:2337`) → Modell-Stream
(`:2448`). Der **erste** Check läuft also **vor dem ersten Modellaufruf**: ein
`/cancel`, das während Isolation/Policy/Metering eintrifft, kostet keine
Modelltokens.

**Pollpunkt 2 — im Chunk-Leser** (`agent.rs:2456`, `while let Some(chunk) =
chunk_rx.recv().await`):

```rust
            let mut cancelled_mid_stream = false;
            while let Some(chunk) = chunk_rx.recv().await {
                // Ein Cancel, während das Modell redet, beendet den
                // Stream beim nächsten Chunk — nicht am Ende der Antwort.
                if let Some(rc) = &self.run_control {
                    if rc.is_cancelled() { cancelled_mid_stream = true; break; }
                }
                … unverändert …
            }
            if cancelled_mid_stream { stream_task.abort(); }   // kein wartender Provider-Task
```

**Pollpunkt 3 — vor der Werkzeugausführung** (`agent.rs:3229`, direkt vor
`if !batch_indices.is_empty() {`): dieselbe Prüfung. Diese Stelle ist
**bevor** `execute_batch_with_auth` (`agent.rs:3257`–`:3263`) läuft — die
Vorbereitung ist getroffen, aber **im Workspace ist noch nichts passiert**.
Hier abzubrechen heißt: die angekündigten Tool-Calls laufen **nicht**.

**Pollpunkt 4 — `run_graph`** (`agent.rs:3803`–`:3807`, neben dem
Kill-Switch-Check):

```rust
        loop {
            if let Err(e) = crate::kill_switch::check() { return Err(anyhow!("kill switch: {e}")); }
            if let Some(rc) = &self.run_control {
                if rc.is_cancelled() { return Err(anyhow!("run cancelled by user")); }
            }
```

… und — **Pflicht wegen Befund (e)** — der Aufrufer im Desktop muss diesen
`Err` in `run_error` übernehmen (§4.2), sonst steht im Attest `Completed`.

### 4.2 Der ehrliche Endzustand (Core)

**Neue Variante** in `enum AgentEvent` (`agent.rs:526`–`:710`, direkt neben
`Error` `:707`):

```rust
    /// Der Lauf wurde bewusst gestoppt. Absichtlich getrennt von
    /// `Error`: ein Fehler ist etwas, das schiefging, ein Abbruch ist
    /// etwas, das ein Mensch gewollt hat. Zusammen zu legen hieße, einen
    /// gewollten Stopp wie eine Störung aussehen zu lassen — und ein
    /// kaputter Lauf könnte sich als „hat der Nutzer abgebrochen"
    /// ausgeben.
    Cancelled { reason: String },
```

Der Serde-Vertrag steht: `#[serde(tag = "type", rename_all = "snake_case")]`
(`agent.rs:525`) ⇒ `{"type":"cancelled","reason":"…"}`.

Die **zehn** erschöpfenden Matches (§1.1) werden bis auf Weiteres um je einen
Arm erweitert; jede ist bis dahin ein Compilerfehler — das ist beabsichtigt,
denn eine stillschweigend ignorierte neue Variante wäre genau die Lücke, die
dieses Dokument verhindern soll. Kurzentscheidungen:

- `trajectory.rs` Zähler: **eigene Spalte oder keine** — ein Abbruch ist kein
  Fehler (`AgentEvent::Error { .. } => s.errors += 1` darf `Cancelled` nicht
  einsaugen).
- `agent_timeline.rs`: eigener `TimelineEventKind::Custom { label:
  "cancelled", … }` (die `Usage`-Lösung ab Zeile 1319 zeigt das Muster).
- `cli/lib.rs:1768`-Bereich: `AgentEvent::Cancelled { reason } =>
  format!("[cancelled] {reason}")`.
- Desktop-Pumpe (`main.rs`, `match &ev {` Zeile 7793): eigener Arm, der in die
  Timeline schreibt (Muster: `AgentEvent::Error { message }` Zeile 7866:
  `push_timeline("error", "executing", "error", …)` ⇒
  `push_timeline("warn", "executing", "cancelled", …)`).
- `LocalCounters::observe` (Zeile 8341): in die Gruppe der Ereignisse **ohne**
  Zähler (`| AgentEvent::Cancelled { .. } => {}`) — ein Abbruch zählt keine
  Tokens.

**Die Aufgabenmaschine.** `TaskState` kennt kein `Cancelled`. Stage A nutzt den
einzigen terminalen Ausgang, der legal ist (`task_state.rs:701`), und die
Ursache, die ihn unterscheidet (Neubefund (d)):

```rust
        // Ein abgebrochener Lauf ist kein Fehlschlag und kein Erfolg.
        // `Failed` ist der einzige terminale Ausgang aus `Executing`
        // (task_state.rs:701), und `Manual` ist die ehrliche URSACHE:
        // ein Mensch hat das getan, der Agent nicht aufgegeben.
        // `Manual` zählt laut `TransitionCause::is_error`
        // (task_state.rs:280-292) NICHT als Fehler — ein Abbruch
        // erscheint also in `failures()` nicht als Störung, während
        // `GiveUp` (echte Fehlschläge) es tut. Die Ursache steht im
        // Grund der Transition, die Attestation trägt sie zusätzlich als
        // Artefakt (§4.4).
        if let Err(e) = local_machine.transition(
            TaskState::Failed,
            TransitionCause::Manual { note: "cancelled by user".into() },
        ) {
            tracing::warn!("task machine did not enter Failed after cancel: {e:#}");
        }
```

`Manual { note }` existiert (`task_state.rs:244`–`:246`) und `Executing →
Failed` ist legal — kein neuer Zustand, keine Schemaänderung.

### 4.3 Desktop: der Lebenszyklus des Kanals

**Wo er wohnt:** in der `DesktopSession` (`main.rs:430`–`:441`), nicht in einem
zweiten Global. Die Sitzung führt bereits `running: HashSet<ChatId>` (`:440`)
und hat mit `end_run` (`:476`–`:478`) **genau eine** Aufräumstelle für alles
Laufbezogene (§1.1 (f)):

```rust
struct DesktopSession {
    …
    running: HashSet<ChatId>,
    /// Ein Kanal pro laufendem Chat. Genau dieselbe Lebensdauer-Regel
    /// wie `running`: kein Lauf ⇒ kein Kanal. Ein verwaister Eintrag
    /// ließe `/cancel` „abgebrochen" sagen für einen Lauf, der seit
    /// Minuten vorbei ist — eine Lüge, die ein Rest erzählt.
    run_controls: HashMap<ChatId, milo_core::run_control::RunControl>,
}
```

```rust
    fn end_run(&mut self, chat_id: ChatId) {
        self.running.remove(&chat_id);
        self.run_controls.remove(&chat_id);   // eine Zeile, acht Aufrufstellen
    }
```

**Anlegen** — in derselben kritischen Sektion, die mit
`let (agent_snapshot, …) = { let mut guard = state.session.lock().await; …`
beginnt (Anker: `let (agent_snapshot, db, vault, run_chat_id, run_id, traj,
metrics, workspace_path) = {`, Zeile 7115) und **`try_start_run`** enthält
(Anker: `if !s.try_start_run(chat_id) {`, Zeile 7125). Der Kanal wird
**direkt nach dem Claim** eingetragen — schon vor Isolation, Policy und
Metering, sonst gäbe es ein Fenster, in dem `/cancel` ins Leere läuft:

```rust
        if !s.try_start_run(chat_id) { return Ok(… „Milo is already working in this tab" …); }
        // Der Kontrollkanal entsteht VOR dem Pre-Flight: ein /cancel
        // während Isolation, Policy oder Metering erreicht diesen Lauf
        // noch. Er hängt am Run-Slot und endet in `end_run` — eine Regel.
        let run_control = milo_core::run_control::RunControl::new();
        s.run_controls.insert(chat_id, run_control.clone());
```

**An den Agent** — derselbe Block wie `agent_snapshot`
(`b.agent.snapshot_for_run()` bzw. `s.agent.snapshot_for_run()`), also vor dem
Rausgeben des Tupels:

```rust
        // `snapshot_for_run` erbt keinen Kanal (frischer Lauf darf nicht
        // abgebrochen geboren sein) — hier wird der eigene eingesetzt.
        agent_snapshot.run_control = Some(run_control.clone());
```

`agent_snapshot` wandert als `let mut agent = agent_snapshot;` in den
gespawnten Task (Anker: `tokio::spawn(async move {`, Zeile 7664); der
Feldwert ist Teil des `Agent`, es braucht keine zusätzliche Übergabe. Für
`run_graph` (Anker: `agent.run_graph(graph.clone(), event_tx.clone())`, Zeile
7939) gilt dasselbe — der Graph läuft auf demselben Agent.

**Der `/cancel`-Arm** (ersetzt den Stub, Anker: `CommandId::Cancel => (`,
Zeile 5614; die drei Stubs sitzen unmittelbar davor):

```rust
            CommandId::Cancel => {
                // Wirklich, offline, und es stoppt WIRKLICH diesen Lauf.
                //
                // Es berührt NICHT den Kill-Switch: der ist ein
                // prozessweiter `static` mit einbahnstraßigem `engage`
                // und ohne `release` (`kill_switch.rs:127`, `:365`) —
                // ihn hier zu benutzen hieße, alle Läufe in allen Tabs
                // für die Restlaufzeit des Prozesses zu töten. Dieser
                // Arm benutzt den Kanal pro Lauf
                // (`milo_core::run_control::RunControl`), der zu diesem
                // Chat gehört und mit diesem Lauf endet.
                //
        // Gebunden an den anfragenden Chat, nicht an welcher Tab
                // gerade fokusiert ist: zwei Tabs laufen parallel.
                let chat_id = args.chat_id;
                let found = {
                    let guard = state.session.lock().await;
                    guard.as_ref().and_then(|s| s.run_controls.get(&chat_id).cloned())
                };
                match found {
                    None => (false, "cancel: no run in this chat is cancellable".into()),
                    Some(rc) => {
                        if rc.is_cancelled() {
                            (false, "cancel: this run was already cancelled".into())
                        } else {
                            rc.cancel();
                            (true, format!(
                                "cancel: run cancelled - it stops at the next step \
                                 (a running tool command finishes first)"
                            ))
                        }
                    }
                }
            }
```

Warum diese beiden Sätze ehrlich sind: `ok=false` **ohne** Lauf ist keine
erfundene „Erfolgsmeldung auf Nichts" (Registry-Kommentar
`main.rs:5498`–`:5516` nennt approve/pause/cancel ausdrücklich als die Fälle,
für die `ok = true` nur mit realer Wirkung erlaubt ist), und der zweite Satz
sagt die einzige Einschränkung von Stage A in dem Moment, in dem sie zählt
(§4.9). **Kein `guard_workspace_write`** (`main.rs:4105`): `/cancel` schreibt
nicht in den Workspace. **Kein `try_start_run`** — der Arm läuft vor dem
Claim-Block (Slash-Match `let (ok, output) = match id {` Zeile ~4995, `return
Ok(SendMessageResult { ok, error: None });` Zeile ~6969, Claim erst Zeile
7125); genau das ist der Vertrag „Slash arms never touch the run guard"
(Anker-Zeile 4991), den
`docs/verification/test-run-command-gate.js:110`–`:113` als String festnagelt —
**dieses Zitat darf beim Bauen nicht umformuliert werden.**

**Ursachenunterscheidung im Desktop** — der Desktop hält selbst einen Kanal,
also braucht er keinen Fehler-String zum Parsen (Anker: `let run_error = if let
Err(e) = &run_res {`, Zeile 7951):

```rust
        let cancelled = run_controls_cloned
            .get(&run_chat_id)
            .map(|rc| rc.is_cancelled())
            .unwrap_or(false);
        let run_error = if let Err(e) = &run_res {
            if !cancelled {
                // Nur ein echter Fehler bekommt eine Fehlerzeile. Ein
                // Abbruch hat bereits `AgentEvent::Cancelled` gesendet;
                // dem Nutzer beides zu zeigen („cancelled" UND
                // „error: run cancelled by user") wäre dieselbe Doppel-
                // Nachricht, die der Cancel selbst vermeidet.
                let _ = emit_agent_event(&app_clone, run_chat_id, &AgentEvent::Error { … });
            }
            Some(e.to_string())
        } else { None };
        // Befund (e): das Graph-Ergebnis gehört mit hinein, sonst wäre
        // ein abgebrochenes/fehlgeschlagenes Graph-Array im Attest
        // `Completed`.
        run_error = run_error.or(graph_error.map(|e| e.to_string()));
```

### 4.4 Was der Nutzer sieht (Desktop + UI)

- **Chat:** `AgentEvent::Cancelled` ⇒ die UI braucht einen eigenen Arm. Der
  `switch` in `apps/desktop/ui/ide.js` (`function handleAgentEvent`, Zeile
  4956) endet in `default: break;` (Zeile 5125–5126) — **ein neuer Typ ohne
  `case` wird kommentarlos verworfen.** Genau dort würde der Abbruch
  unsichtbar:

```js
    case 'cancelled':
      // Der Lauf wurde bewusst gestoppt. Kein Fehler und keine
      // Fertigmeldung: das Transkript sagt es in den Worten des Nutzers.
      addSystem('abgebrochen' + (ev.reason ? ' - ' + ev.reason : ''));
      break;
```

- **Spinner:** `ide.js:2034`–`:2038` beendet den Lauf bei
  `snap.run.finished_at_unix` **oder** Maschinenzustand
  `/^(completed|failed|rolled_back)$/`. `Failed` ist terminal
  (`task_state.rs:170`–`:172`) ⇒ Spinner verschwindet; zusätzlich setzt der
  Task am Ende `mark_run_finished()` (Anker, Zeile 8288) und feuert
  `agent-run-complete` (Listener `ide.js:5873`, `setRunning(false)` `:5880`).
  Die Reihenfolge ist die ehrliche: der Spinner läuft, bis der Agent
  tatsächlich an seinem Pollpunkt gestoppt ist — nicht bis der Button gedrückt
  wurde. **„Cancelling" ist bis dahin eine Bitte, keine Tatsache** — deshalb
  sagt der Arm das auch.
- **Tasks-Blick:** die Maschine steht auf `failed` mit Ursache
  `Manual{note:"cancelled by user"}`; die Timeline trägt `cancelled` (Arm in der
  Pumpe, §4.2). Ein eigener Zustand „cancelled" in der Ansicht ist Stufe C.
- **Platzhalter:** `ide.js:4537` `'MYLO is working … / keeps going · no stop'`
  wird mit Stage A **unecht** → z. B. `'MYLO is working … /cancel stops the
  run'` — zusammen mit dem Gate in §4.7.

### 4.5 Registry (`crates/core/src/command_registry.rs`)

- `status()` (`:406`–`:491`): der Arm `Self::Cancel => CommandStatus::Unavailable
  { … }` (`:467`–`:476`) **entfällt**; `Self::Cancel` wandert in die
  `Available`-Liste (Gruppe `… | Self::Help => CommandStatus::Available`, `:440`).
- `section()` (`:354`–`:397`): `Self::Cancel` aus dem Unavailable-Bucket
  (`:388`–`:395`) in **`Section::Session`** (Zeile 356, neben `Self::Status |
  Self::Context`). `Session` ist in `Section::ORDER` (`:111`) **und** in der
  gerouteten Liste des Desktop-Tests (`main.rs`, `ROUTED: &[&str] = &[…
  "Session" …]`, Anker `async fn every_live_command_belongs_to_a_routed_section`,
  Zeile 12816) — damit bleibt `every_live_command_belongs_to_a_routed_section`
  grün. Keine neue Sektion, keine `ORDER`-Änderung.
- `SPECS` (`:773`–`:788`): `args:""`, `help:"Cancel the active mission."`,
  `label:"Cancel"` bleiben wie sie sind; **`captions_are_single_words_without_a_slash`
  (`:1257`) verlangt ein einwortiges Label** — „Cancel" ist es.
- `mutating()` (`:557`–`:574`): **`/cancel` bleibt draußen.** Es schreibt nicht
  in den Workspace, es beendet einen Prozesslauf; und `guard_workspace_write`
  (`main.rs:4105`) verweigert Schreibzugriffe, **solange in diesem Chat ein
  Lauf läuft** — ein mutierendes `/cancel` würde sich selbst aussperren.
  `mutating_set_is_deliberate` (`:1354`) verlangt für jeden Eintrag, dass der
  Befehl lauffähig ist; die Umkehrung (nicht mutierend) trifft nicht zu.
- `/pause` und `/resume` **bleiben in Stage A Stub** (Arme `:5527`–`:5538`
  unverändert, `refusal(CommandId::Pause)`).

### 4.6 Braucht der Desktop eine neue Abhängigkeit?

**Nein.** `RunControl` liegt im Core, der Desktop ruft
`milo_core::run_control::RunControl`. `tokio-util` steht bereits im Lockfile
über `milo-core` (`crates/core/Cargo.toml:591`, Workspace `Cargo.toml:195`).
Falls man sich gegen diese Lage entscheidet (Kanal im Desktop statt im Core),
kostet es **eine** Zeile `tokio-util.workspace = true` in
`apps/desktop/src-tauri/Cargo.toml` — kein neuer Crate-Baum. Der Grund, es im
Core zu bauen, ist ein anderer: **`Agent::run` muss den Kanal kennen**, und der
Core darf dafür keine Desktop-Abhängigkeit aufnehmen.

### 4.7 Zwei Gates, die man **absichtlich** mitzieht

Das sind keine Risiken, sondern Pflichtarbeit (Neubefund (c)):

1. `docs/verification/ui-runstate-harness.js:53`–`:56` (`t6-no-fake-stop`):
   verboten sind `invoke('stop_run'` und `invoke('cancel_run'`. **Stage A fügt
   keinen neuen IPC-Pfad hinzu** — `/cancel` läuft über `send_message`, den die
   Palette ohnehin ruft (`ide.js:4793`: `invoke('send_message', { args: { text:
   name, … } })`) — der Gate bleibt also grün, **solange** niemand einen
   Stopp-Knopf mit eigenem `invoke` baut. Sobald das gewünscht wird, ist der
   Gate bewusst zu ändern (seine Prämisse „kein Fake-Stopp" ist dann erfüllt
   durch einen echten).
2. `docs/verification/test-run-command-gate.js:98`–`:101`: Platzhalter muss
   `(kein Stop|no stop)` enthalten **und** darf keinen cancel/abort/stop-Invoke
   haben. Mit Stage A wird der Satz in `ide.js:4537` ehrlich anders — **der
   Gate und der String werden zusammen geändert**, sonst sagt die UI entweder
   „kein Stop" (Lüge) oder der Gate schlägt fehl (rot).

Grün ohne Änderung (geprüft): `command-surface-contract-check.js` liest
`status()`/`section()`/`SPECS` und kennt beide Zweige (`:110`–`:120`);
`command-registry-check.js` verlangt `stub-arms-use-the-registry-refusal` nur
für Stub-Arme (`:547`–`:550`) — nach der Promotion ist `/cancel` kein Stub mehr;
`availability_and_section_agree` (`command_registry.rs:1130`) und
`every_refusal_carries_a_reason` (`:1149`) bleiben grün, weil `section()` und
`status()` gemeinsam umziehen; `test-sections.js` arbeitet mit einer **eigenen
Fixture** (`registry`-Konstante, Zeilen 56–68) und liest die echte Registry
nicht — kein Einfluss.

### 4.8 Budget, Plan und Arbeitsbaum bei einem Abbruch

**Budget — echt, vollständig, abgerechnet.** Der Abbruch sendet den terminalen
`AgentEvent::Usage { complete: true }` mit den realen Zählern (Pollpunkt 1,
§4.1; dieselbe Struktur wie der `max_iterations`-Pfad `agent.rs:2293`). Der
Desktop speist sie in die Maschine (Anker: `local_machine.record_tokens`, im
Block nach `counters`-Erhalt) und setzt die Reservierung **in jedem Ausgang**
ab (Anker: `MeterOutcome::Tracked(mut lease) => match lease.settle(counters.
cost_micros).await`, Zeile 8024) — Kommentar dort: „Settled on EVERY outcome,
failure included". **Ein Abbruch ist also abgerechnet wie ein Fehlschlag**;
ein „der Abbruch war kostenlos"-Pfad wäre der billigste Weg, ein Guthaben zu
leeren. `workspace_before`/`workspace_after` (Anker: `let workspace_before =
workspace_pathbuf`, Zeile 7642, und `let workspace_after`) fließen unverändert
in die Attestation ein.

**Plan.** `agent.pending_plan` (`agent.rs:1352`) ist ein Feld des
Lauf-Snapshot; `snapshot_for_run` kopiert es (`:1688`) und setzt
`pending_graph: None` (`:1693`). Was **bestehen bleibt**, ist zweierlei: (1) der
Chatverlauf — der Assistententext wird über den `MessageSink` persistiert,
sobald er da ist (`agent.rs:2571`, `sink.persist("assistant", &full_text)`), ein
abgebrochener Lauf hinterlässt also den Text, den er schon gesagt hat; (2) der
Plan **kann** in die Sitzung zurückgeschrieben werden, denn am Laufende läuft
`s.agent.apply_run_result(agent)` (Anker, Zeile 8296 unmittelbar vor
`s.end_run(run_chat_id)`; `apply_run_result` `agent.rs:1737`–`:1742`
überträgt `pending_plan`/`pending_graph`). **Aber:** wenn für den Chat ein
Bundle existiert (`state.bundles`, Anker: `let bundle_opt =
state.bundles.lock().await.get(&chat_id)`, im Setup-Block vor `agent_snapshot`),
wird der nächste Lauf vom **Bundle**-Agenten gebaut (`b.agent.snapshot_for_run()`,
Zeile ~7200) — und der bekommt `apply_run_result` **nicht**. Der Plan überlebt
einen Abbruch also **pfadabhängig**; als garantierte Eigenschaft ist er nicht
benutzbar, bis Stage B ihn persistiert (§6.3).

**Arbeitsbaum.** Zwei Begriffe, sauber getrennt:
- **Der Desktop benutzt keinen Arbeitsbaum.** Streichsuche `worktree` in
  `apps/desktop/src-tauri/src/` ergibt **0 Treffer** (Groß/Kleinsensitiv auf
  den Modulnamen) — der Desktop arbeitet im Workspace des Nutzers.
- **Was wirklich zählt:** (1) der Undo-Stapel `agent.undo:
  Arc<Mutex<UndoStack>>` (`agent.rs:1345`), der am Bundle-Agenten hängt und
  einen Lauf überlebt ⇒ `/rollback` kann die Änderungen des abgebrochenen
  Laufs zurücknehmen; (2) die Transaktionsschicht `ToolContext::transactions:
  Option<Arc<EditCoordinator>>` (`tools.rs:695`) — ein abgebrochener Lauf ist
  kein Absturz: die Werkzeugausführung, in der er steckt, **läuft zu Ende**
  (§4.9), die laufende Edit-Transaktion wird also ordentlich geschrieben; es
  gibt keinen halben Schreibvorgang, weil der Mechanismus, der das garantiert,
  genau diese Transaktion ist; (3) der Workspace-Fingerabdruck vor/nach kommt
  unverändert in die Attestation — bei Abbruch der **echte** Endstand.

### 4.9 Was Stage A ausdrücklich **nicht** kann

1. **Ein Lauf, der in einem Werkzeugaufruf steckt, bricht erst danach ab.**
   `execute_batch_with_auth` (`agent.rs:3257`) und `ToolContext::execute`
   (`tools.rs:799`) laufen zu Ende; **innerhalb** des Aufrufs gibt es keinen
   Pollpunkt. Ein `cargo test` von fünf Minuten läuft fünf Minuten weiter.
   Das ist Struktur, keine Vermutung — und der Grund, warum der Arm im
   selben Atemzug „a running tool command finishes first" sagt. Der
   Kindprozess überlebt den Aufruf **nicht** hinaus:
   `kill_on_drop(true)` (`tools.rs:1903`) und der `TreeGuard` (`tools.rs:1939`–`:1955`)
   beenden den Baum am Ende des Aufrufs — es gibt in Stage A keinen Fall
   „der Lauf ist tot, aber `cargo test` schreibt weiter".
2. **„Cancelling" ist eine Bitte, keine Sofortwirkung** — siehe UI-Satz (§4.4).
3. **`run_graph`-Teilnehmer laufen bis zum Gruppenende weiter**, wenn die
   Vererbung in `build_sub_agent` (§1.1 (b)) vergessen wird — der Eltern-Loop
   prüft zwar pro Iteration (`agent.rs:3805`), die bereits gespawnten
   Subagenten im `JoinSet` (`agent.rs:3844`) aber nicht, bevor ihre Gruppe
   durchläuft. Deshalb: **Vererbung + Test 6b** (§4.10).
4. **`/cancel` beendet den Lauf, nicht den Chat.** Nach `end_run` ist der Chat
   wieder frei; ein neuer Lauf ist möglich.
5. **Ein Lauf, der schon sein `Done` gesendet hat** (`agent.rs:2718`–`:2724`),
   ist vorbei — `/cancel` danach antwortet ehrlich mit „no run in this chat is
   cancellable" (der Kanal ist mit `end_run` weg).

### 4.10 Tests

Drei Sorten; **die vierte ist die, die die Aufgabe verlangt.**

**(a) Unit — `run_control.rs` (`#[cfg(test)]`):** `cancel_is_one_way`
(`cancel()` liefert `true`, zweites `false`), `a_fresh_control_is_not_cancelled`,
`phase_is_readable_through_a_clone`, `wait_while_paused_returns_false_on_cancel`.

**(b) Unit — `Agent` (`agent.rs`-Tests, Muster `usage_survives_iteration_cap_…`
`:5370` mit `Provider::mock(vec![MockTurn::…])`):**
1. `a_cancel_before_the_run_stops_without_a_model_call` — vorab abgebrochener
   Kanal, `Err`, **kein** Provider-Turn verbraucht.
2. `a_cancel_between_iterations_stops_the_run` — Test-Provider, der nach dem
   ersten Turn den Kanal auslöst: genau eine Iteration,
   `AgentEvent::Cancelled` gesendet, `run_error` gesetzt.
3. `a_cancel_stops_the_tool_batch` — der Turn fordert Tools an, der Kanal wird
   **während PHASE 1** ausgelöst: die Piste bleibt unberührt (Pollpunkt 3).
4. `a_cancelled_run_still_reports_its_usage` — terminaler `Usage`-Snapshot mit
   `complete: true` und echten Zählern (sonst wäre die Abrechnung eine Null).
5. **`the_kill_switch_is_untouched_by_a_cancel`** — `kill_switch::current_level()
   == KillLevel::Run` nach dem Abbruch. Das ist die Versicherung gegen den
   teuersten Fehler aus §2.
6. `sub_agents_inherit_the_cancel_channel` — `build_sub_agent(...).1.run_control`
   ist `Some` und dieselbe Instanz; diese Schließt die Compiler-Lücke (b).

**(c) Integration — Desktop (`main.rs` `#[cfg(test)]`, Muster
`every_live_command_belongs_to_a_routed_section`):**
7. `cancel_without_a_run_refuses` — `ok=false` + Begründung (kein Erfolg auf
   Nichts).
8. **Der Echtheits-Test:** `cancel_reaches_the_running_agent` — Lauf mit
   Stub-Provider starten, `/cancel` über den Arm schicken, auf
   `agent-run-complete` warten und **die Zustandsmaschine** prüfen: Zustand
   `failed`, letzte Ursache `Manual { note: "cancelled by user" }`, und die
   **Ereignisfolge** enthält `cancelled`, **nicht** `done`. Geprüft wird der
   Serverzustand (Maschine + Ereignisse), **nicht** die Anzeige — ein Test, der
   nur das UI ändert, ist kein Test.
9. `cancel_does_not_stop_another_chat` — zwei Chats parallel; Chat B läuft
   weiter. (Dieser Test fängt den Kill-Switch-Fehler in anderer Gestalt.)
10. `cancel_settles_the_credit_lease` — nach dem Abbruch ist die Reservierung
    settled, nicht hängend (sonst hält der TTL-Reaper das Guthaben fest).
11. `a_cancel_during_the_graph_phase_is_not_reported_completed` — deckt Befund
    (e) ab: das Attest sagt `Failed`, nie `Completed`.

**(d) Gates (Node, ohne Cargo):** `docs/verification/command-surface-contract-check.js`
und `command-registry-check.js` nach der Promotion weiter grün;
`test-run-command-gate.js` und `ui-runstate-harness.js` in der in §4.7
vereinbarten, **bewusst geänderten** Form.

### 4.11 Bilanz Stage A (Schätzung auf Basis der gelesenen Stellen, **nicht** gemessen)

| Datei | Art | Zeilen (ca.) |
|---|---|---|
| `crates/core/src/run_control.rs` | **neu** | +150 (inkl. Kommentar + Unit-Tests) |
| `crates/core/src/lib.rs` | `pub mod run_control;` | +1 |
| `crates/core/src/agent.rs` | Feld, 4 Pollpunkte, `AgentEvent::Cancelled`, `snapshot_for_run`, `build_sub_agent` | +110 |
| `crates/core/src/trajectory.rs` (×2), `agent_timeline.rs`, `observability.rs`, `parallel_agents.rs`, `benchmarks.rs`, `bench_real_world.rs` | 7 Erschöpfungs-Arme | +12 |
| `crates/cli/src/lib.rs` | 1 Erschöpfungs-Arm | +2 |
| `crates/core/src/command_registry.rs` | `status()`, `section()` | −4 / +2 |
| `apps/desktop/src-tauri/src/main.rs` | Session-Feld + `end_run`, Anlegen, `/cancel`-Arm, Ursachen-Abfrage, `run_error`-Verzweigung + Graph-Reparatur, `Manual`-Transition, Timeline-Arm | +110 |
| `apps/desktop/ui/ide.js` | `case 'cancelled'`, Platzhalter | +7 |
| `docs/verification/test-run-command-gate.js`, `ui-runstate-harness.js` | bewusst angepasste Prämisse | ±8 |
| **Summe Produktion** | | **≈ 400** |
| **Summe Tests** | | **≈ 150** |

---

## 5. Stufe A+ — die Werkzeug-Ebene abbruchfähig (eigene Stufe)

**Problem:** §4.9 (1). **Lösung:** `ToolContext` bekommt eine optionale
Abbruchachse und `run_subprocess` (`tools.rs:1890`) selektiert gegen den
Token. Der natürliche Hebel ist die bestehende Timeout-`wait`-Stelle:

```rust
// tools.rs, in `run_subprocess` — Anker: let status = match tokio::time::timeout(timeout, child.wait()).await {
    tokio::select! {
        status = &mut wait => { … unverändert … }
        _ = token.cancelled() => {
            // Der Baum geht mit dem Kind: `TreeGuard::kill_tree`
            // (tools.rs:1939) killt Enkelkinder, `kill_on_drop`
            // (tools.rs:1903) den Rest.
            let _ = tree.kill_tree();
            let _ = child.start_kill();
            return Err(anyhow!("{cmd} cancelled"));
        }
    }
```

**Kosten:** `tools.rs` +70, `ToolContext` +1 Feld (`tools.rs:667`–`:696`),
`ToolContext::new`/`disabled` +2, `Agent` hängt den Token bei der
Tool-Weitergabe ein +3, Desktop +3. **Nutzen:** `/cancel` wirkt sofort, auch
mitten in `cargo test`. **Risiko, warum es eine eigene Stufe ist:** ein
Kindprozess, der **gerade eine Datei schreibt**, wird abgeschossen — die
Transaktionsschicht (`tools.rs:695`) rollt die Edit-Transaktion zurück, aber
ein Compiler-/Make-Prozess mitten im Schreibvorgang ist eine **neue Klasse**
von Halbzuständen, die Stage A gar nicht hat. Deshalb: erst A, dann getrennt A+.

---

## 6. Stufe B — `/pause` und `/resume` (braucht Zustand)

**Voraussetzung:** Stage A. `/pause`/`/resume` sind **kein zweiter Kanal**,
sondern die zweite Achse desselben `RunControl` (§3.1).

### 6.1 Mechanik

**Pollpunkt** in `Agent::run`, direkt nach der Cancel-Prüfung (Pollpunkt 1):

```rust
                // Die Pause-Achse. Der Lauf hält hier an, zwischen zwei
                // Iterationen, und läuft mit `/resume` weiter. Ein
                // Cancel gewinnt immer — `wait_while_paused` liefert
                // dafür `false`.
                if rc.phase() == RunPhase::Pausing {
                    let _ = event_tx.send(AgentEvent::Paused { reason: "paused by user".into() }).await;
                    rc.mark_paused();
                }
                if rc.phase() == RunPhase::Paused {
                    if !rc.wait_while_paused().await {
                        … (Terminal-Block wie Cancel) …
                        break;
                    }
                    let _ = event_tx.send(AgentEvent::Resumed {}.into()).await;
                }
```

Zwei neue `AgentEvent`-Varianten (`Paused`, `Resumed`) ⇒ **wieder dieselben
zehn** erschöpfenden Matches (§4.2). **Kosten Core:** `run_control.rs` +40
(`mark_paused` ist schon in §3.1 angelegt), `agent.rs` +45.

**Die Maschinenschaltung gehört in die Pumpe**, nicht in den Arm — nur die
Pumpe hält `local_machine` (Anker: `let mut local_machine = machine_clone;`,
Zeile 7720) und sieht jedes Ereignis (Anker: `match &ev {`, Zeile 7793):

```rust
                    AgentEvent::Paused { reason } => {
                        // Executing -> Paused ist legal (task_state.rs:701),
                        // Ursache UserPaused (task_state.rs:223).
                        if let Err(e) = local_machine.transition(
                            TaskState::Paused, TransitionCause::UserPaused,
                        ) { tracing::warn!("pause transition refused: {e:#}"); }
                        bridge_evt.set_machine(&local_machine).await;
                    }
                    AgentEvent::Resumed { .. } => {
                        // Paused -> Executing ist legal (task_state.rs:721-733).
                        if let Err(e) = local_machine.transition(
                            TaskState::Executing, TransitionCause::UserResumed,
                        ) { tracing::warn!("resume transition refused: {e:#}"); }
                        bridge_evt.set_machine(&local_machine).await;
                    }
```

### 6.2 Sichtbarkeit der Brücke

Die Brücke bekommt weiterhin einen **Snapshot** (`ide_bridge.rs:473`–`:492`) —
aber **öfter** und mit mehr Inhalt:

- **„pausiert" braucht kein neues Feld:** `MachineSnapshot.state` ist dann
  `machine.state().label()` = `"paused"` (`task_state.rs:165`), und die Pumpe
  ruft `set_machine` beim Pause-Ereignis. Das ist der ganze Unterschied zu
  heute: die Maschine wird **laufend** gefüttert, nicht nur bei Start (Zeile
  7640) und Ende (Zeile 8057).
- **„abgebrochen" kann `state` nicht sagen** — es ist `failed`. Entweder man
  akzeptiert Stufe A (Timeline + Attest tragen die Wahrheit) oder Stage C
  ergänzt `MachineSnapshot.run_phase: String` (zusätzliches Feld, **Schema
  bleibt 1**: `ide_bridge.rs:122` `SNAPSHOT_SCHEMA = 1`; `ide.js:1995`
  `const known = !snap || snap.schema === 1;` — ein **additives** Feld lässt
  alte Oberflächen unbetroffen, ein Schema-Sprung auf 2 würde dagegen
  Approvals/Attestation „best-effort" machen). Es gibt **keinen** Gate, der
  `SNAPSHOT_SCHEMA` festnagelt (Streichsuche in `docs/verification`: 0 Treffer).

### 6.3 Zustandspersistenz — der eigentliche Aufwand

**Was heute persistiert wird: nichts.** `TaskMachine::save` wird im Desktop
**nie** gerufen (die drei `save(`-Treffer in `main.rs` sind Schlüsselspeicher
und `team_policy`-Export). **Die API selbst ist gut:** `save`
(`task_state.rs:1740`–`:1807`) schreibt atomar (tmp + fsync + rename +
Verzeichnis-fsync), `load` (`:1822`–`:1864`) prüft Schema (`:1829`–`:1842`,
v1–v3 laden alle, `:68`–`:78`), lehnt leere `task_id`/`goal` ab und klammert
History-Blößen (`:1855`–`:1864`).

| Was | Wo es heute liegt | Was ein Resume braucht |
|---|---|---|
| Maschine | `main.rs:7604`, nur RAM | `save(<data_dir>/runs/<run_id>.json)`; `load` beim Resume (Konvention: `data_dir.join("memory")` als Vorbild) |
| Plan | `agent.pending_plan` (`agent.rs:1352`) | als JSON neben der Maschine — **offen, ob `crate::plan::Plan` serialisierbar ist (§9.1)** |
| Graph | `agent.pending_graph` (`agent.rs:1366`) | dasselbe; heute nur Snapshot in die Brücke |
| Verlauf | `db.messages_for_chat` (Anker im Spawn-Block: `let history = match db.messages_for_chat(run_chat_id, &vault).await`), **persistent** | nichts zu tun — aber §6.5 |
| Budget | `AutonomyBudget` + `usage` in der Maschine (beides in `save` `:1751`–`:1752`) | liegt drin; `prior_wall_secs` wird beim Laden zum Grundstock (`:1851`, `:1878`) |
| Undo-Stapel | `agent.undo` (`agent.rs:1345`) | **nicht** serialisiert — Resume nach Neustart verliert ihn |
| Kredit-Reservierung | `MeterLease` im Lauf | **TTL: `metering.rs:178` `DEFAULT_RESERVATION_TTL_SECS: i64 = 3_600`** (1 h); Reaper `metering.rs:1079` |

**Die harte Grenze der Pausendauer** ist damit im Code belegt: wer länger als
eine Stunde pausiert, verliert die Reservierung — das gehört in die Hilfe von
`/pause`, nicht in eine Fußnote.

### 6.4 Timer-Semantik — der Code entscheidet mit

- **Die Wanduhr läuft weiter.** `TaskMachine::elapsed` (`task_state.rs:1083`–`:1089`)
  = `prior_wall_secs + started_at.elapsed()` — es gibt **keinen** Pause-Zähler
  und `started_at` friert nicht ein.
- **Und das hat einen Zahn:** `transition_inner` (`task_state.rs:1519`–`:1546`)
  **verweigert** jeden Übergang außer zu `Paused`/`Failed`/`RolledBack`, sobald
  eine Budget-Dimension erschöpft ist. Ein Lauf also, dessen `max_wall_secs`
  während der Pause ausläuft, **kann nicht mehr nach `Executing` zurückkehren**
  (`MachineError::BudgetExceeded`) — der Resume endet kontrolliert in `Failed`.
  Empfehlung: **die Uhr läuft weiter** (ehrlich, deckt sich mit der Kredit-TTL),
  und `/pause` sagt die Obergrenze laut: `max_wall_secs` (Default 3 600 s,
  `task_state.rs:97`) **und** Kredit-TTL (3 600 s) laufen **während** der Pause.
- **Ein pausierter Lauf verbraucht keinen Kredit** — er ruht; die
  Reservierung steht still, `settle` passiert am Laufende (Zeile 8024).

### 6.5 Doppelte Eingabe und offene Produktfragen

Der Chatverlauf ist persistent; ein Resume, der die letzte Nutzernachricht
**erneut** schreibt, stellt dieselbe Frage zweimal und hat den Satz doppelt im
Kontext. **Regel:** Resume **liest**, schreibt nicht; wer fortfahren will,
schreibt eine neue Nachricht. Des Weiteren (Produktentscheidungen, nicht aus
dem Code ableitbar): (1) bleibt das Eingabefeld frei? Empfehlung ja — heute
sperrt nur `state.isRunning` (`ide.js:2249`), ein UI-Zustand; (2) wie viele
Chats gleichzeitig pausiert — `HashMap`-Zeile; (3) ob `/cancel` während der
Pause erlaubt ist (Empfehlung: ja — der Cancel gewinnt ohnehin, `wait_while_paused`
liefert dann `false`); (4) ob `TaskSupervisor` (`task_supervisor.rs:2030`)
irgendwann dazu kommt — **nein**, solange der Desktop keinen Warteschlangen-Loop
fährt (Befund Nr. 5).

### 6.6 Bilanz Stage B (Schätzung)

| Datei | Art | Zeilen (ca.) |
|---|---|---|
| `crates/core/src/run_control.rs` | Pause-Achse (ist in §3.1 angelegt) | +40 |
| `crates/core/src/agent.rs` | Pause-Pollpunkt + 2 Varianten | +70 |
| `crates/core/src/ide_bridge.rs` | optional: `run_phase` + `set_run_phase` (nur wenn „abgebrochen" sichtbar werden soll) | +25 |
| `crates/core/src/task_state.rs` | `resume`-Helfer (Übergang über `resume_target` + `clear_recovery` `:1435`–`:1445`) | +30 |
| `crates/core/src/command_registry.rs` | Status/Section für `/pause`+`/resume` | ±10 |
| `apps/desktop/.../main.rs` | Persistenzpfad, Rehydrate-Pfad, `/pause`- und `/resume`-Arme, Pump-Arme | +180 |
| `apps/desktop/ui/ide.js` | `case 'paused'`/`case 'resumed'`, Pause-Anzeige | +35 |
| **Summe Produktion** | | **≈ 390** |
| **Summe Tests** | | **≈ 180** |

Dazu die **inhaltliche** Voraussetzung, die kein Zeilenbudget ausdrückt: die
Entscheidung, **was ein Resume fortsetzt** (§6.3, §9).

---

## 7. Stufe C — wahrheitsgemäße Zustände + Persistenz über Neustart

Stage C ist Stage A+B **plus** die zwei aufgeschobenen Schemaänderungen:

1. **`TaskState::Cancelled` (Schema v3 → v4).** Neue Variante in
   `task_state.rs:135`–`:149`; Prädikate `:152`–`:187` (terminal,
   `needs_human` = nein, `is_success` = nein); Übergangstabelle
   `:695`–`:736` (aus jedem aktiven Zustand erlaubt, `Cancelled → RolledBack`
   analog zu `Failed → RolledBack` `:720`); `SCHEMA_VERSION = 4` bei `:91`,
   `MIN_SUPPORTED` bleibt 1; **Lademigration** in `load` (`:1822` ff.): eine
   v3-Datei mit letztem Übergang `→ Failed` + `Manual{note:"cancelled by user"}`
   wird beim Laden zu `Cancelled` nachgezogen. Blast Radius: alle
   erschöpfenden `match`es über `TaskState` — nachweisbar sind die in
   `task_state.rs` (`label` `:152`, `is_valid_transition` `:695`, Prädikate),
   `agent_wiring_v2.rs` (TaskState → `RunStatus`-Zuordnung), `agent_loop.rs`
   (`match state` in `phase_dispatch`, `:1852`–`:1872` — dort endet die Liste
   mit `Completed | Failed | RolledBack` und `Paused` als eigener Arm). Der
   Rest der Fundstellen sind `matches!`, die neue Variante still als „nicht
   gemeint" behandeln. **Größenordnung: +150 `task_state.rs`, +30
   `agent_wiring_v2.rs`, +15 `agent_loop.rs`, +60 Tests.**
2. **`RunStatus::Cancelled` (Attestations-Byte).** `reproducibility_v2.rs:732`–`:748`
   kennt `Completed | Failed | Paused | RolledBack`; das kanonische Format
   kodiert 0–3 (`:1261`–`:1264`). Tag 4 für `Cancelled` ist **additiv**
   (alte Dateien tragen nur 0–3, neue 0–4; ein alter Verifier muss Tag 4
   ablehnen können — der Byte-Vergleich ist kanonisch). **+25 Zeilen.** Bis
   dahin trägt Stage A `RunStatus::Failed` (Anker: `RunStatus::Completed`,
   Zeile 8069) **zusätzlich** mit einem `run_outcome`-Artefakt in der
   signierten Kette — derselbe Weg wie `policy_chain` (Zeile ~8112) und
   `credit_settlement` (Zeile ~8133):

```rust
        // Das Ergebnis steht im signierten Bündel, nicht in einem
        // String, den niemand liest. `RunStatus::Failed` allein kann
        // nicht sagen, WARUM; dieses Artefakt sagt, dass der Nutzer
        // gestoppt hat — und die Signatur deckt diesen Satz.
        builder = builder.with_artifact(milo_core::reproducibility_v2::Artifact::from_bytes(
            "run_outcome",
            br#"{"outcome":"cancelled","reason":"cancelled by user"}"#,
        ));
```

3. **Persistenz über Neustart:** Maschine auf `state.data_dir.join("runs")`
   ablegen, bei App-Start nachladen — und dann greift das **Crash-Recovery-
   Protokoll** (`task_state.rs:35`–`:43`): ein geladener aktiver Lauf bekommt
   synthetisch `Interrupted → Paused` mit `resume_target` und
   `recovery_pending = true`; weiterläuft er erst nach
   `transition(..., UserResumed)` **plus** `clear_recovery()` (`:1435`–`:1445`,
   verweigert alles außer `state == Paused`).

**Größenordnung Stage C gesamt:** ≈ 300 Zeilen Produktion + ≈ 150 Tests, und
dazu die einzige echte Schema-Entscheidung des gesamten Vorhabens.

---

## 8. Risiken

| Risiko | Beleg im Code | Gegenmittel |
|---|---|---|
| **Kill-Switch als „einfacher" Weg** | `kill_switch.rs:127`, kein `release` (`:365`–`:396`) | Review-Gate §2 + Test 5 („kill switch untouched") |
| **Zombie-Task / verwaister Slot** | `running` wird nur in `end_run` entfernt (`main.rs:477`, Streichsuche: genau dort); ein **Panik** im gespawnten Task vor Zeile 8296 lässt den Chat für immer „busy" — **vorhandener Zustand**, den `run_controls` erbt (derselbe Eintrag bliebe), `/cancel` würde dann „already cancelled"/„cancellable" sagen | Kanal an dieselbe Stelle hängen wie `running` (eine Regel), und der Echtheits-Test prüft nach Laufende, dass die Map leer ist |
| **Geteilte Zustände** | `RunControl` ist ein `Arc`-Handle; mehrere Handles pro Chat sind Absicht (Palette, Arm, Lauf-Task) | „eine Instanz pro Lauf", erzeugt in der kritischen Sektion, entfernt in `end_run` |
| **Race Fenster Claim→Spawn** | Kanal entsteht **im** Locked-Block vor `try_start_run` (§4.3); `/cancel` muss auf denselben Mutex warten | erledigt: der Token steht, bevor der Task existiert; Pollpunkt 1 holt ihn |
| **Doppelte Fehlermeldung** | Desktop sendet bei `run_res` Err immer `AgentEvent::Error` (Anker `let run_error = if let Err(e) = &run_res`, Zeile 7951) | Ursache über den eigenen Kanal, nicht über String-Parsing (§4.3) |
| **Falscherfolg bei Graph** | Befund (e): `run_graph`-Err erreicht `run_error` nicht ⇒ `RunStatus::Completed` | Reparatur in §4.3 + Test 11 |
| **Pause frisst Budget** | `elapsed()` läuft weiter (`task_state.rs:1083`), `transition_inner` verweigert Resume bei erschöpftem Budget (`:1519`–`:1546`) | `/pause`-Hilfe nennt die Grenze; Resume-Fehler wird als `Failed` beendet, nicht als Stillstand |
| **Kredit-TTL (1 h)** | `metering.rs:178`, Reaper `:1079` | dieselbe Obergrenze in der `/pause`-Hilfe |
| **Verpasste Sub-Agenten-Vererbung** | `build_sub_agent` ist kein Struktur-Literal (§1.1 (b)) | Test 6 |
| **UI wirft neue Ereignisse still weg** | `ide.js:5125` `default: break;` | `case 'cancelled'` + Sichtbarkeits-Test auf Ereignisebene |
| **Gates, die das Fehlen beweisen** | §1.1 (c) | bewusste, kommentierte Gate-Änderung statt stiller Umgehung |

---

## 9. Offene Punkte — hier nicht belegbar

1. **Sind `crate::plan::Plan` und `task_graph::TaskGraph` serialisierbar?**
   *Nicht geprüft* (Der Plan ist Feld `Option<crate::plan::Plan>`,
   `agent.rs:1352`; der Graph wird nur als Brücke-Snapshot übergeben).
   **Zu prüfen, bevor Stage B geschätzt wird.**
2. **Wie lange darf ein Lauf pausiert werden?** Kredit-TTL (1 h) ist die
   faktische, `max_wall_secs` die Budget-Grenze — ob das die *gewollte*
   Grenze ist, ist Produktentscheidung.
3. **Läuft der Budget-Timer während der Pause weiter?** Code-Fakt: ja
   (`elapsed()`); Empfehlung: ja — Produktbestätigung ausstehend.
4. **Reicht Stufe A als Endzustand** (`failed` + `Manual`) für die
   Tasks-Ansicht, oder ist Stage C zwingend? Produktentscheidung.
5. **Braucht `/cancel` eine Bestätigung?** Empfehlung: nein — es beendet, es
   gefährdet nichts; `/rollback` (`main.rs`, Arm `CommandId::Rollback`)
   macht den Workspace heil. Zwei Befehle, eine Sache.
6. **Soll `/cancel` zurückrollen?** Nein — das wäre eine Workspace-Mutation,
   bräuchte `guard_workspace_write` (`main.rs:4105`) und `mutating()`-Eintrag.
7. **Zeilenschätzungen** in §4.11, §6.6, §7 sind **Schätzungen aus gelesenen
   Codestellen, keine Messung** (kein Cargo gefahren).
8. **Nicht kompiliert, nicht getestet:** alle Code-Skizzen in diesem Dokument
   sind Entwürfe; ihre Compiler- und Testtreue ist unbewiesen.

---

## 10. Belegstellen (alle gelesen am 23.10.2026)

**Core**
- `agent.rs:2172`–`:2177` — `run` ohne Kanal · `:2276` `run_error` ·
  `:2314` Kill-Switch pro Iteration · `:2456` Chunk-Leser · `:2706`–`:2724`
  terminale `Usage` + `Done` · `:2730` PHASE 1 · `:3229` vor dem Batch ·
  `:3257`–`:3263` `execute_batch_with_auth` · `:3663`–`:3667` Rückgabe ·
  `:3785` `run_graph`, `:3805` Kill-Switch, `:3844` `JoinSet`, `:3866`
  `ac.run(...)` · `:1341`–`:1425` Struktur (`undo` `:1345`, `pending_plan`
  `:1352`, `pending_graph` `:1366`, `usage` `:1401`) · `:1459`–`:1505`
  `new` (Literal) · `:1676`–`:1735` `snapshot_for_run` (Literal, `pending_graph:
  None` `:1693`) · `:1737`–`:1742` `apply_run_result` · `:1757`–`:1815`
  `build_sub_agent` · `:525`–`:710` `AgentEvent` (`Usage` `:690`, `Done`
  `:704`, `Error` `:707`) · `:2571` Sink-Persistenz · `:5370` Testmuster
- `agent_loop.rs:117` `tokio_util` · `:645`–`:648`, `:681` `MissionEvent::Cancelled`
  · `:1037`–`:1044` `with_cancellation_token` · `:1247`–`:1268` Prüfung +
  `AgentEvent::Error` + `gate_to_failed` · `:1844`–`:1850` Phase-Prüfung ·
  `:1852`–`:1872` Phasen-`match` · `:2704`–`:2751` `gate_to_paused`/`gate_to_failed`
- `kill_switch.rs:127` `static LEVEL` · `:317`–`:417` gesamte API (kein `release`)
- `task_state.rs:35`–`:43` Recovery · `:68`–`:78` Schema-Historie · `:91`–`:92`
  Versionen · `:97` Budget-Default · `:135`–`:149` Varianten · `:152`–`:187`
  Prädikate · `:196`–`:254` Ursachen (`UserPaused` `:223`, `Manual` `:244`) ·
  `:280`–`:292` `is_error` · `:695`–`:736` Übergänge (`Executing` `:701`) ·
  `:1083`–`:1090` `elapsed` · `:1203` `resume_target` · `:1246` `failures()` ·
  `:1435`–`:1445` `clear_recovery` · `:1451` `transition` · `:1519`–`:1546`
  Budget-Sperre · `:1740`–`:1807` `save` · `:1822`–`:1864` `load`
- `task_supervisor.rs:2023`–`:2061` (Kommentar `:2027`–`:2029`)
- `ide_bridge.rs:122` `SNAPSHOT_SCHEMA = 1` · `:232`–`:244` `MachineSnapshot`
  · `:473`–`:492` `set_machine`
- `tools.rs:667`–`:696` `ToolContext` · `:774`–`:777`, `:799`–`:808`
  `enforce_before_execution`/`execute` · `:1890`–`:1959` `run_subprocess`
  (`kill_on_drop` `:1903`, `TreeGuard` `:1939`–`:1955`) · `:2003` Timeout-Wait
- `command_registry.rs:354`–`:397` `section()` · `:406`–`:491` `status()`
  (Pause `:453`, Resume `:464`, Cancel `:467`) · `:557`–`:574` `mutating()` ·
  `:773`–`:788` `SPECS` · `:982` `refusal` · `:1130`, `:1149`, `:1257`, `:1354` Tests
- `reproducibility_v2.rs:732`–`:748` `RunStatus` · `:1261`–`:1264` Status-Bytes
- `metering.rs:178` TTL 3 600 · `:1079` Reaper
- `module_registry.rs:11`–`:37` Ledger-Regel
- `Cargo.toml:195`, `crates/core/Cargo.toml:591` — `tokio-util` (unbedingt, Feature `rt`)
- `crates/core/src/lib.rs:168` ff. — `pub mod`-Deklarationen
- erschöpfende `AgentEvent`-Matches: `trajectory.rs:579`/`:716`,
  `agent_timeline.rs:1307`/`:1358`, `observability.rs:393`/`:462`,
  `parallel_agents.rs:925`, `benchmarks.rs:740`, `bench_real_world.rs:1711`,
  `cli/src/lib.rs:1716`–`:1768`

**Desktop** (`main.rs`, Stand der Lesung — Anker vor Zeile)
- `:238` `CONSENT_SLOT` · `:430`–`:478` `DesktopSession` (`running` `:440`,
  `try_start_run` ~`:467`, `end_run` `:476`) · `:4105` `guard_workspace_write` ·
  `:4991` Slash-Vertrag (String, vom Gate festgenagelt) · `~:4995`
  `let (ok, output) = match id {` · `:5614` `CommandId::Cancel => (`
  (Stub; Pause/Resume davor) · `~:6969` Slash-Rückkehr vor dem Claim ·
  `:7115` Setup-Block · `:7125` `try_start_run` · `:7604` Maschine · `:7640`
  `bridge_run.set_machine` · `:7642` Fingerprint vor · `:7664` `tokio::spawn` ·
  `:7720` `local_machine` · `:7735` Pump · `:7793` `match &ev` (Error-Arm
  `:7866`) · `:7932` `agent.run(...)` · `:7939` `run_graph` (Fehler fließt
  nicht in `run_error`) · `:7951` `run_error` · `:8024` `settle` · `:8049`
  `TaskState::Failed` · `:8057` `bridge_clone.set_machine` · `:8069`
  `RunStatus::Completed` · `:8288` `mark_run_finished` · `:8296`/`:8297`
  `apply_run_result` + `end_run` · `:8341` `LocalCounters::observe` ·
  `:12816` `every_live_command_belongs_to_a_routed_section`

**UI und Gates**
- `apps/desktop/ui/ide.js:2034`–`:2038` Ende des Laufs · `:2248`–`:2249`
  Slash während Lauf · `:4537` Platzhalter „no stop" · `:4740`–`:4742`
  `isStubCommand` · `:4793` Palette ruft `send_message` · `:4956`
  `handleAgentEvent` · `:5122` `case 'error'` · `:5125` `default: break;` ·
  `:5873`/`:5880` `agent-run-complete`
- `docs/verification/ui-runstate-harness.js:53`–`:56` `t6-no-fake-stop`
- `docs/verification/test-run-command-gate.js:98`–`:101`, `:110`–`:113`
- `docs/verification/command-surface-contract-check.js:110`–`:157`
- `docs/verification/command-registry-check.js:359`–`:550`
- `docs/verification/test-sections.js:56`–`:68` (eigene Fixture, kein Einfluss)

---

## 11. Was dieses Dokument **nicht** ist

- **Kein Umbau.** Keine Zeile Code geändert, kein Cargo, kein VCS. Geschrieben
  wurde nur `docs/CANCELLABLE_RUN_PROPOSAL.md`.
- **Kein Beweis, dass Stage A funktioniert.** Alle Tests in §4.10 sind
  Entwürfe: benannt, mit Fundstelle und Erwartung — **nicht geschrieben, nicht
  gelaufen**.
- **Keine gemessene Kostenschätzung.** Die Zeilenzahlen sind Schätzungen aus
  gelesenen Codestellen.
- **Keine Antwort auf die offenen Punkte in §9** — sie sind dort stehen
  gelassen, statt mit Vermutungen gefüllt zu werden.
