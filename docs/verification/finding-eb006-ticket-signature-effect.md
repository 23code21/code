# EB-006 — Ticket-Signatur beschrieb nicht die Wirkung (GitReset / BranchCreate / GitStage)

**Status:** FIX IMPLEMENTIERT · **TESTS BESTANDEN** (105/105) · siehe §6.1
**Datum:** 19.10.2026
**Datei:** `crates/core/src/execution_ticket.rs` (`requested_from_tool_call`)
**Plattform:** plattformunabhängig, reine Logik

---

## 1. Die Mechanik, die den Fehler ausnutzbar macht

Ein `ExecutionTicket` enthält eine Menge von `Capability`. Ob eine Fähigkeit
eine Aktion deckt, entscheidet `Capability::matches`:

```rust
(Capability::RunCommand { command_glob },
 RequestedAction::RunCommand { cmd, args }) => {
    let full = build_command_string(cmd, args);
    glob_match(command_glob, &full)
}
```

`build_command_string` ist `format!("{} {}", cmd, args.join(" "))`. Der
Glob wird also gegen **den für die Aktion konstruierten Befehlsstring**
gematcht.

Damit gilt: **was `requested_from_tool_call` in `args` schreibt, ist die
Autorisierungsfläche.** Schreibt es weniger, als tatsächlich ausgeführt
wird, autorisiert ein Ticket mehr, als der Aussteller gesehen hat.

Genau das war an drei Stellen der Fall.

## 2. Die drei Abweichungen

### 2.1 `GitReset { n }` — ein Ticket für einen Commit autorisierte beliebig viele

```rust
ToolCall::GitReset { .. } => Some(RequestedAction::RunCommand {
    cmd: "git".into(),
    args: vec!["reset".into(), "--soft".into(), "HEAD~1".into()],  // fest!
}),
```

`n` wurde **verworfen**. Die Signatur war für jedes `n` identisch:
`git reset --soft HEAD~1`.

Die Ausführung dagegen nutzt `n`:

```rust
// crates/core/src/tools.rs:1363
async fn git_reset(&self, n: usize) -> Result<ToolResult> {
    ... repo.reset_soft(n) ...

// crates/core/src/git.rs:1214
pub fn reset_soft(&self, n: usize) -> Result<()> {
    if n == 0 { return Err(anyhow!("reset count must be >= 1")); }
    ...
    let target = if n == 1 { commit.parent(0)? } else {
        let mut cur = commit;
        for _ in 0..n { cur = cur.parent(0)?; }   // exakt n
        cur
    };
    repo.reset(target.as_object(), git2::ResetType::Soft, None)
}
```

Ein Ticket mit der Fähigkeit `git reset --soft HEAD~1` — der Aussteller
sieht „einen Commit zurücksetzen" — deckte damit `GitReset { n: 1000 }`:
die gesamte Branch-Historie wird zu einem Haufen ungestagter Änderungen,
HEAD zeigt auf den Wurzel-Commit.

Das ist kein Datenverlust im Dateibaum (`--soft`), aber es ist eine
**Rewriting-Wirkung auf die Historie**, die niemand autorisiert hat.

### 2.2 `GitBranchCreate { name, checkout }` — Branch anlegen autorisierte Branch-Wechsel

```rust
ToolCall::GitBranchCreate { name, .. } => ... args: ["branch", name]
```

`checkout` wurde verworfen. Die Ausführung:

```rust
// crates/core/src/git.rs:690
pub fn create_branch(&self, name: &str, checkout: bool) -> Result<()> {
    ...
    repo.branch(name, &head_commit, false)?;
    if checkout { self.checkout_branch(name, false)?; }   // HEAD + working tree
    Ok(())
}
```

`checkout_branch` ruft `repo.checkout_tree(&object, safe())` und
`repo.set_head(...)`. Ein Ticket für „Branch `feat` anlegen" deckte also
auch „HEAD umhängen und den Arbeitsbaum auf `feat` umschreiben".

### 2.3 `GitStage { path }` — Signatur breiter als die Wirkung

```rust
ToolCall::GitStage { .. } => ... args: ["add", "-A"]   // immer alles
```

Die Ausführung stagt bei gesetztem `path` nur diese eine Datei
(`repo.stage(p)`), sonst alles (`repo.stage_all()`).

Hier ist die Signatur **breiter** als die Wirkung. Das ist für die
Autorisierung konservativ (es wird ein Ticket für „alles" verlangt), aber
es hat zwei Folgen:

* ein Ticket für `git add src/a.rs` deckt die Aktion **nie** — die
  Einzeldatei-Variante ist praktisch nicht autorisierbar;
* das Audit-Log schreibt `git add -A`, obwohl eine Datei gestagt wurde.
  Der Nachweis ist damit falsch, und ein Nachweis, der nicht stimmt, ist
  schlechter als keiner.

## 3. Fix

Die Signatur ist jetzt die Wirkung:

```rust
ToolCall::GitStage { path } => ... args: match path {
    Some(p) => vec!["add".into(), p.clone()],
    None    => vec!["add".into(), "-A".into()],
},
ToolCall::GitBranchCreate { name, checkout } => ... args: if *checkout {
    vec!["checkout".into(), "-b".into(), name.clone()]
} else {
    vec!["branch".into(), name.clone()]
},
ToolCall::GitReset { n } => ... args: vec![
    "reset".into(), "--soft".into(), format!("HEAD~{n}"),
],
```

Nebeneffekt: `path` und `n` laufen jetzt durch `RequestedAction::validate`,
das jedes Argument auf Länge und Steuerzeichen prüft. Vorher waren sie in
der Signatur gar nicht vorhanden.

## 4. Warum das kein „nur Audit"-Problem ist

`TicketIssuer` stellt Tickets für eine `Capability`-Menge aus, und der
Aussteller (Mensch oder Plan) entscheidet anhand der gerenderten Fähigkeit,
ob er sie freigibt. Wenn die gerenderte Fähigkeit `git reset --soft HEAD~1`
lautet, ist die Entscheidungsgrundlage falsch. Die Autorisierung ist dann
nicht „zu weit für das, was der Nutzer wollte", sondern **zu weit für das,
was der Nutzer gesehen hat** — der Unterschied zwischen einem Designfehler
und einem Sicherheitsfehler.

### 4.1 Der Widerspruch stand schon im Code

Zwei andere Stellen beschreiben denselben `ToolCall` — und beide hatten
**schon vor diesem Fix** die richtige Semantik:

```rust
// crates/core/src/agent.rs:975  und  crates/core/src/tools.rs:369
ToolCall::GitStage { path } => path
    .as_ref()
    .map(|p| format!("git add {p}"))
    .unwrap_or_else(|| "git add -A".into()),
ToolCall::GitReset { n } => format!("git reset --soft HEAD~{n}"),
ToolCall::GitBranchCreate { name, checkout } => format!(
    "git branch {name}{}",
    if *checkout { " (checkout)" } else { "" }
),
```

Das ist der Beweis, dass die Semantik nicht strittig war: die
**Beschreibung** eines Aufrufs sagte `git add src/a.rs` und
`git reset --soft HEAD~5`, während die **Autorisierung** desselben Aufrufs
`git add -A` und `git reset --soft HEAD~1` sagte. Zwei Funktionen, ein
Aufruf, zwei verschiedene Aussagen — und die Autorisierung war die
falsche.

Der Fix bringt `requested_from_tool_call` auf dieselbe Semantik wie die
Anzeige. Das ist auch der Grund, warum er keine neue Politik erfindet: er
repariert eine Inkonsistenz zugunsten der Seite, die bereits richtig war.

### 4.2 Keine Regression in `issue_to_pr`

`issue_to_pr.rs` autorisiert `git add -A` **direkt** über
`RequestedAction::RunCommand` (Zeile 1968) und ruft `GitStage` nie mit
einem Pfad auf. Es stellt zusätzlich die Fähigkeit `git add **` aus
(Zeile 1304), die `git add <pfad>` ohnehin deckt. Der Flow bleibt
unverändert.


## 5. Tests (A/B/C)

In `execution_ticket.rs`, `mod tests`:

| Typ | Test | Aussage |
|---|---|---|
| Positiv | `git_reset_signature_reports_the_actual_depth` | `n: 5` signiert `git reset --soft HEAD~5` |
| **Negativ** | `negative_control_a_one_commit_reset_ticket_does_not_cover_a_deeper_reset` | eine `HEAD~1`-Fähigkeit deckt `n: 5` **nicht** |
| **Negativkontrolle** | `negative_control_old_mapping_would_have_been_covered` | die alte Signatur **wurde** von `HEAD~1` gedeckt — sonst prüft der Test oben nicht den Defekt |
| Positiv | `the_matching_reset_depth_is_covered` | `HEAD~5` deckt `n: 5` (sonst wäre „alles verweigern" auch grün) |
| **Negativ** | `git_branch_create_with_checkout_is_not_covered_by_a_branch_only_ticket` | `git branch feat` deckt `checkout: true` nicht |
| Positiv | `git_branch_create_without_checkout_is_the_plain_branch` | ohne `checkout` bleibt es `git branch feat` |
| **Negativ** | `git_stage_of_one_file_is_not_covered_by_an_add_all_ticket` | `git add -A` deckt eine Einzeldatei nicht |
| Positiv | `git_stage_all_still_signs_as_add_all` | `path: None` bleibt `git add -A` |

Die drei Positivtests sind nicht Kosmetik: ohne sie würde „jede Signatur
verweigern" die Negativtests bestehen und die Git-Werkzeuge unbenutzbar
machen.

## 6. Nachweisstand

**IMPLEMENTIERT, NICHT AUSGEFÜHRT.** Zum Zeitpunkt des Schreibens hat
`cargo check -p milo-core --lib --locked` erstmals wieder mit `exit 0`
abgeschlossen (`Finished dev profile in 2m 33s`, 114 Warnungen, 0 Fehler).
Die Testkompilierung und der Testlauf standen noch aus; die Ergebnisse
werden in §6.1 nachgetragen, sobald der Lauf abgeschlossen ist. Bis dahin
gilt diese Änderung **nicht** als bewiesen.

### 6.1 Ergebnisse

**Stand 19.10.2026, 18:52 — BESTANDEN (105/105).**

Der Testcode (8 Tests, `rustfmt --check` sauber, siehe §5) lief am
19.10.2026 um 18:35–18:52 gegen die reale Testbinary:

```
$ CARGO_TARGET_DIR=C:\Users\Toru\AppData\Local\Temp\opencode\my-target
$ cargo test -p milo-core --lib --locked execution_ticket::tests -- --test-threads=1
running 105 tests
test result: ok. 105 passed; 0 failed; 0 ignored; 0 measured; 4778 filtered out; finished in 0.12s
```

Log: `C:\Users\Toru\AppData\Local\Temp\opencode\logs\eb-tests-ticket-183531.log`

Die acht Tests dieses Befundes, namentlich grün:

| Test | Richtung |
|---|---|
| `git_reset_signature_reports_the_actual_depth` | **Positiv** — die Signatur nennt `git reset --soft HEAD~{n}` |
| `the_matching_reset_depth_is_covered` | **Positiv** — genau die erteilte Tiefe ist gedeckt |
| `negative_control_a_one_commit_reset_ticket_does_not_cover_a_deeper_reset` | **Negativ** — ein Ticket für 1 Commit deckt 3 Commits nicht |
| `negative_control_old_mapping_would_have_been_covered` | **Negativkontrolle** — die alte Zuordnung hätte denselben Fall gedeckt |
| `git_branch_create_with_checkout_is_not_covered_by_a_branch_only_ticket` | **Negativ** — `git checkout -b` ist mehr als `git branch` |
| `git_branch_create_without_checkout_is_the_plain_branch` | **Positiv** — ohne `checkout` bleibt es `git branch` |
| `git_stage_of_one_file_is_not_covered_by_an_add_all_ticket` | **Negativ** — `git add <pfad>` ist nicht `git add -A` |
| `git_stage_all_still_signs_as_add_all` | **Positiv** — `git add -A` bleibt `git add -A` |

`0 failed` und `0 ignored`: kein Test wurde übersprungen, um grün zu
werden.

#### 6.1.1 Der Weg dahin — drei Fremd-Blocker

Der erste Versuch (16:19:02) scheiterte an einem **gleichzeitig
laufenden Fremd-Refactor**: ein anderer Agent fügte breit
`#[derive(Debug)]` hinzu. Der Rebuild scheiterte mit **16 Fehlern in 12
fremden Dateien**:

| Fehler | Stelle | Datei gehört |
|---|---|---|
| E0119 conflicting `Debug` for `agent::Agent` | `agent.rs:1275` | fremd |
| E0560 `VmInner` has no field `started_at_unix` | `microvm_orchestrator.rs:2012` | fremd |
| E0277 `MessageSink` / `Fn(..)` not `Debug` | `agent.rs:1283`, `:1338` | fremd |
| E0277 `audit::Inner` / `human_approval::Inner` | `audit.rs:259`, `human_approval.rs:770` | fremd |
| E0277 `ide_bridge::Inner` / `LspSession` | `ide_bridge.rs:355`, `lsp.rs:721` | fremd |
| E0277 `SessionEntry` / `RecorderInner` | `mcp.rs:762`, `observability.rs:266` | fremd |
| E0277 `provenance::Inner` / `speculative::Entry` | `provenance.rs:409`, `speculative.rs:133` | fremd |
| E0277 `task_supervisor::Inner` / `ManagerInner` | `task_supervisor.rs:1355`, `video_studio/pricing.rs:1237` | fremd |
| E0599 no method `name` on `Arc<dyn Backend>` | `microvm_orchestrator.rs:1727` | fremd |
| E0277 `ConsumerState` not `Debug` | `execution_ticket.rs:1615` | **fremder Derive in meiner Datei** |

Der letzte Eintrag ist der einzige, der `execution_ticket.rs` berührt — und
er stammt **nicht** aus meiner Änderung: `#[derive(Debug)]` steht an
`TicketConsumer` (Zeile 1611), nicht an meinem `requested_from_tool_call`
(Zeilen 619–650) und nicht an meinen Tests. Der andere Agent hat die
Datei um **16:27:31** selbst repariert (`ConsumerState` bekam den Derive);
der fehlgeschlagene Build hatte den Stand von 16:19 gelesen.

Weitere fremde Reparaturen nach dem Fehlschlag: `provenance.rs`,
`speculative.rs`, `task_supervisor.rs` 16:26:19 · `microvm_orchestrator.rs`,
`audit.rs`, `lsp.rs`, `observability.rs` 16:27:31–32 · `ide_bridge.rs`
16:28:10 · `mcp.rs` 16:32:58 · `agent.rs` 16:34:21.

#### 6.1.2 Die weiteren Blocker (alle Fremd-Umgebung, keiner im Fix)

| Zeit | Blocker | Ende |
|---|---|---|
| 16:19:02 | 16 Fremdfehler (`#[derive(Debug)]`-Refactor) | 16:27–16:34, vom fremden Agenten repariert |
| 17:50:09 | **rustc-interner Fehler** beim Schreiben der Incremental-/LTO-Dateien (`Error writing pre-lto-bitcode file`); auf Laufwerk C: nur **8,2 GB** frei | Incremental-Verzeichnis gelöscht, Neubau mit `CARGO_INCREMENTAL=0` |
| 18:23:30 | `error[E0433]: cannot find type MockProvider` in `agent.rs` — das fremde Testmodul rief `MockProvider::new(..)` ohne Import auf | 18:35, Import ergänzt (`crates/core/src/agent.rs:4099`) |

Keiner dieser Blocker lag im geänderten Code. Der Nachweis oben ist ein
echter Lauf mit Exit-Code 0, kein Teil-Ergebnis und kein Retry ohne
Gegenprüfung: die drei Fehlerbilder sind jeweils mit Meldungstext und
Stelle dokumentiert.
