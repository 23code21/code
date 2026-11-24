# MYLO — Entwicklungsdokumentation

## Vollständiger Entwicklungsprozess von Anfang an

**Projekt:** MYLO (Sovereign Autonomous Engineering OS)  
**Workspace:** `C:\SYSTEME\MYLO`  
**Letzte Aktualisierung:** 24.11.2026  
**Sprache:** Deutsch

---

## Inhaltsverzeichnis

1. [Projektanfänge und frühe Struktur](#1-projektanfänge)
2. [Chronologie aller dokumentierten Meilensteine (mit Datum)](#2-chronologie)
3. [Alle Upgrades und Reparaturen im Detail](#3-upgrades-und-reparaturen)
4. [Modul- und Komponenten-Entwicklung](#4-module-und-komponenten)
5. [Frontend-Evolution (UI/UX)](#5-frontend-evolution)
6. [Backend-Evolution (Rust Core, Tauri, CLI)](#6-backend-evolution)
7. [Dokumentations-Revisions und Korrekturen](#7-dokumentations-revisions)
8. [Aktueller Stand (24.11.2026)](#8-aktueller-stand)
9. [Bekannte Einschränkungen](#9-bekannte-einschränkungen)
10. [Roadmap (nächste Schritte)](#10-roadmap)

---

## 1. Projektanfänge und frühe Struktur

MYLO existiert als **Rust Workspace** mit drei Mitgliedern. Das Git-Repository hat **noch keine Commits** (alle Dateien sind untracked). Die gesamte Projektgeschichte ist deshalb aus den Dokumentationsdateien unter `docs/` rekonstruiert.

### Workspace-Mitglieder

| Crate | Zweck | Pfad |
|-------|-------|------|
| `milo-core` | Engine (alle Logik, alle Gates) | `crates/core/` |
| `milo-cli` | Terminal-Binary (dünne Dispatch-Schicht) | `crates/cli/` |
| `milo-desktop` | Tauri v2 Shell (IPC, PTY, Vault) | `apps/desktop/src-tauri/` |

Frontend ist statisches HTML/CSS/JS ohne Build-Schritt: `apps/desktop/ui/`

### Cargo.toml (Workspace-Konfiguration)

- Version: `0.1.0`
- Edition: `2021`
- Rust-Version: `1.75`
- Lizenz: Proprietär (`LICENSE`-Datei, `publish = false`)
- Autoren: `Milo Engineering <engineering@milo.local>`
- Repository: `https://github.com/milo/milo`

### Release-Profile (sicherheitsgehärtet)

| Einstellung | Wert | Begründung |
|-------------|------|------------|
| `opt-level` | `3` | Maximale Optimierung |
| `lto` | `"fat"` | Cross-crate Inlining |
| `codegen-units` | `1` | Maximal Inlining innerhalb einer Crate |
| `panic` | `"abort"` | Panic ist fatal, kein `catch_unwind` |
| `strip` | `"symbols"` | Keine Symbol-Leakage |
| `overflow-checks` | `true` | Kein stilles Wrapping |
| `debug` | `false` | Kein DWARF |
| `incremental` | `false` | Reproduzierbarer Binary |

### Lint-Policy (workspace-weit)

- `unsafe_code = "deny"` mit 13 `#[expect]`-Ausnahmen (siehe `hardening.rs`)
- `unused_must_use = "deny"`
- `clippy::correctness = "deny"`
- `todo = "deny"`, `unimplemented = "deny"`, `dbg_macro = "deny"`

---

## 2. Chronologie aller dokumentierten Meilensteine (mit Datum)

| Datum | Meilenstein | Quelle | Status |
|-------|-------------|--------|--------|
| **~14.10.2026** | Erste dokumentierte Session: Projekt strukturiert, Modelle (`deepseek-v4-flash`), Kredit-Metering konzipiert | `docs/COMPETITIVE_EVAL.md` §2 | DOKUMENTIERT |
| **16.10.2026** | V5 One-Pass Handoff (Block VQ): P0–P9 Änderungen statisch geprüft (keine Builds, keine Tests) | `docs/V5_ONE_PASS_HANDOFF.md` | UNVERIFIZIERT (statisch) |
| **21.10.2026** | Splice-Reparatur Serie 1: 21+ Rust-Dateien repariert (zerlegte Zeilen, doppelte Arrays, flachgedrückte Blöcke) | `docs/SPLICE_REPAIRS_2026-10-21.md` | FERTIG |
| **22.10.2026** | Splice-Reparatur Serie 2: 18 weitere Dateien repariert, **alle 215 Rust-Dateien wieder parsebar**, `cargo check` exit 0 | `docs/SPLICE_REPAIRS_2026-10-21.md` | FERTIG |
| **22.10.2026** | Stub-Audit: 8 ehrliche Stubs identifiziert (`/approve`, `/voice`, `/pause`, `/resume`, `/cancel`, `/test`, `/pr`, `/handoff`), `/memory` bereits promotet | `docs/STUB_AUDIT_2026-10-22.md` | FERTIG |
| **22.10.2026** | STATUS.md verifiziert gegen `command_registry.rs`: 41 Slash-Befehle, 8 Stubs, 33 lauffähig | `docs/ARCHITECTURE.md`, `docs/DEMO_PLAN.md` | FERTIG |
| **~23.10.2026** | UI Surface Contract verifiziert: 7 Stubs verbleiben (`/test` wurde promotet), `/memory` verfügbar | `docs/UI_SURFACE.md` | FERTIG |
| **17.10.2026** | ARCHITECTURE.md Addenda 2–5 re-verifiziert | `docs/ARCHITECTURE.md` | FERTIG |
| **17.10.2026** | SECURITY.md 3 Korrekturen vorgenommen (verification-Feld, Sandbox-Caller, MicroVM-Row) | `docs/SECURITY.md` | FERTIG |
| **17.10.2026** | COMPETITIVE_EVAL.md 2 Korrekturen (Updater-Finding superseded, BenchRealArgs falsifiziert) | `docs/COMPETITIVE_EVAL.md` | FERTIG |
| **24.11.2026** | **Aktuelle Session:** Crash-Fix (1-Sekunden-Absturz), echte Auth-Endpunkte, Credit-Anzeige, UI-Rebuild, STATUS.md neu geschrieben, EXE gebaut | Diese Sitzung | FERTIG |

---

## 3. Alle Upgrades und Reparaturen im Detail

### 3.1 Splice-Reparaturen (21.–22.10.2026)

Eine fremde Session hatte Zeilen in gemeinsamen Rust-Dateien **zerlegt** (gespleißt). Typische Formen waren:

- **Duplizierter Block-Rest**: Array-Literal oder Enum-Varianten standen zweimal im File
- **Verschobener Struct-Kopf**: Definition halb im Code, halb als Fragment
- **Flachgedrückte Zeile**: Einrückung weg, zusätzliches `}`
- **`\n`-Escape zu echtem Zeilenumbruch**: String-Literal beendet, Rest wurde zu Code
- **Doppelte Const-Deklaration**: Dieselbe Konstante zweimal im File

#### Serie 1 (21.10.2026) — 21 Dateien

| Datei | Schaden | Reparatur |
|-------|---------|-----------|
| `crates/core/src/adversarial.rs` | `olet Ok(raw)`, überzähliges `}` | `let Ok(raw)`, `};` |
| `crates/core/src/agent_wiring_v2.rs` | Timeout-Block in Struct-Literal gespleißt | Eigenständiger Schritt, `let Some(report) = … else { … }` |
| `crates/core/src/bounded.rs` | `entry(k)` verschiebt Schlüssel | `contains_key(&k)` + `insert` |
| `crates/core/src/business_compiler.rs` | `fn default_let mut out` gespleißt | `fn default_components(domain, monetization) -> Vec<ComponentKind>` |
| `crates/core/src/checkpoint.rs` | `if f.symlet Some(_target)` | `if f.symlink {` + `let Some(_target) = &f.target else {` |
| `crates/core/src/cloud_agents.rs` | `rlet Some(first)` + `=> return false` | `let Some(first) = id.chars().next() else { return false }` |
| `crates/core/src/commands.rs` | `Result<let Some(kernel) = …`, `let started` fehlte | `Result<StatusOutput, CommandError>`, `let started = std::time::Instant::now()` |
| `crates/core/src/critic.rs` | `olet Ok(raw)`, überzähliges `}`, fehlendes `out` | wie `adversarial.rs`; Collect-Block endet mit `out` |
| `crates/core/src/db.rs` | `out.push_str()` auf `Vec<&str>` | `out.push()` |
| `crates/core/src/dependency_audit.rs` | `path[i + "node_modules/".lepath.get(…)th.as_str()]` | `path[i + "node_modules/".len()..]`, `None => path.as_str()` |
| `crates/core/src/deployment.rs` | `vec![..]` zweimal (Initialisierer gefressen) | Rekonstruktion (Docker + Cloud VM argv) |
| `crates/core/src/edit.rs` | `&& &bysource.get(i..).unwrap_or_default()from_len]` | `&& &bytes[i..i + from_len] == from_bytes` |
| `crates/core/src/edit_transaction.rs` | Journal-Datei gespleißt, `let path` fehlte | `EditJournal::new(default_journal_dir(root))` |
| `crates/core/src/env_file.rs` | `std::read::to_string` statt `std::fs::read_to_string` | `std::fs::read_to_string` |
| `crates/core/src/git_history.rs` | `if !visited.insert(id_str.clonlet Ok(commit)` | `insert(id_str.clone())` + `let Ok(commit) = repo.find_commit(oid) else { continue }` |
| `crates/core/src/hardening/gate.rs` | `masked[abs + needle.masked.get(…)…` | `masked[abs + needle.len()..].chars().next()` |
| `crates/core/src/hardening/mod.rs` | Zwei gespleißte Zeilen (`rest`/`eq`, `inner`/`end`) | `let rest = &attr[pos + key.len()..]`, `let eq = rest.find('=')?` |
| `crates/core/src/index.rs` | `let _permit = plet Ok(content)` | `let _permit = permit`, `let Ok(content) = … else { … }` |
| `crates/core/src/issue_to_pr.rs` | `caps`-Aufbau und Deadline-Block in Struct-Literal | Rekonstruktion (Capability-Liste, Deadline-Block Abschnitt 3) |
| `crates/core/src/model_council.rs` | Doc-Kommentar und Code in einer Zeile | Kommentarzeile + `let Some(json) = extract_json_object(raw) else { … }` |
| `crates/core/src/plan.rs` | Vier gespleißte Zeilen (2064, 2072, 2128, 2130) | `contains(open)`-Prüfung, `rest`/`close_rel`, `body_start`, `body`/`end_rel` |
| `crates/core/src/plan_search.rs` | Timeout-Block in Collect-Block gespleißt | Collect endet mit `raw`, Timeout-Block danach |
| `crates/core/src/secret_scan.rs` | `s.push_strline.get(search_from..).unwrap_or_default()abs]` | `s.push_str(&line[search_from..abs])` |
| `crates/core/src/symbol_graph.rs` | `};` nach `if !is_supported_language`, `meta` außerhalb von Scope | Sprachprüfung mit `files_skipped_binary`, `let size = meta.len()` danach |
| `crates/core/src/test_graph.rs` | Dreimal `for <item> in out.iter_mut()` | `for k in i..i.saturating_add(len)` bzw. `for k in i..j` |

#### Serie 2 (22.10.2026) — 18 weitere Dateien

| Datei | Schaden | Reparatur |
|-------|---------|-----------|
| `crates/core/src/agent_loop.rs` | `MARKERS`-Array doppelt | Duplikat entfernt |
| `crates/core/src/billing.rs` | `struct SessionOut` / `struct Meta` halb im Code | Beide Definitionen an einer Stelle |
| `crates/core/src/bench_corpus.rs` | Drei String-Literale durch echte Umbrüche zerrissen | Literale wieder zusammengefügt |
| `crates/core/src/cache.rs` | `Verdict`-Varianten doppelt, `}` zu viel | Duplikat entfernt |
| `crates/core/src/content_trust.rs` | Vier Check-Funktionen flachgedrückt, Arrays doppelt | Wieder eingerückt, Duplikate entfernt |
| `crates/core/src/dependency_audit.rs` | `SKIP_DIRS` doppelt, `visited` nie deklariert | Deklaration ergänzt (`BTreeSet<PathBuf>`) |
| `crates/core/src/hooks.rs` | `META`-Array doppelt | Duplikat entfernt |
| `crates/core/src/llm.rs` | `push_capped` doppelt und ohne Einrückung | Eine Definition, eingerückt |
| `crates/core/src/memory.rs` | `SENSITIVE`-Array doppelt | Duplikat entfernt |
| `crates/core/src/model_adapter.rs` | `FORBIDDEN_PREFIXES`-Array doppelt | Duplikat entfernt |
| `crates/core/src/phase1_proof.rs` | Drei Arrays doppelt, zwei Consts doppelt, ein `const` ohne Kopf | Duplikate entfernt, Kommentare zurück |
| `crates/core/src/policy.rs` | `struct Multi` aus Funktion an Dateianfang verschoben | Wieder lokal, mit `#[derive(Deserialize)]` |
| `crates/core/src/preferences.rs` | `BUILTIN`-Array doppelt | Duplikat entfernt |
| `crates/core/src/software_simulation.rs` | `struct Reached` ohne Kopf | Kopf ergänzt |
| `crates/core/src/test_generator.rs` | `RESERVED`-Array doppelt | Duplikat entfernt |
| `crates/core/src/tools.rs` | `INLINE_EVAL`-Array doppelt | Duplikat entfernt |
| `crates/core/src/video_studio/chat.rs` | `struct Raw` halb im Code | Wieder an einer Stelle, mit `#[derive(Deserialize)]` |

**Ergebnis nach Serie 2:** Alle 215 Rust-Dateien wieder parsebar, `cargo check --workspace` exit 0.

---

### 3.2 Stub-Audit (22.10.2026)

Der Audit identifizierte 8 ehrliche Stubs im Befehlsregister (`command_registry.rs`):

| Befehl | Einstufung | Grund |
|--------|-----------|-------|
| `/test` | (a) | Test-Runner existiert im Default-Build, nur Arm fehlt |
| `/cancel` | (b) | `CancellationToken` existiert, aber `Agent::run` hat keinen Kanal |
| `/approve` | (a) | Slot, TTL, Executor existieren, Arm fehlt, Design-Entscheidung offen |
| `/voice` | (c) | Design-Aussage, keine fehlende Fähigkeit (Top-Bar bereits vorhanden) |
| `/pause` | (b)+(c) | Zustandmaschine existiert, aber nicht erreichbar (lokale Variable im Desktop) |
| `/resume` | (c) | Kann nicht vor `/pause` existieren |
| `/pr` | (c) | Kein GitHost-Provider, nur Noop, Modul gestaged |
| `/handoff` | (c) | Kein Subsystem, kein Kandidat, kein Control-Plane |

`/memory` war bereits promotet (Available, Section Inventory, echter Desktop-Arm).

---

### 3.3 UI-Rebuild (24.11.2026)

#### Datei: `ui/ide.html`

| Änderung | Detail |
|----------|--------|
| `chip-model` entfernt | Modell-Anzeige aus Top-Leiste entfernt |
| `chip-credits` bleibt | Zeigt `"0 Credits"` bei leerem Stand |
| Mikro-Button verschoben | `mic-btn` jetzt links neben Sende-Button (`send`) |
| `agent-kind` entfernt | Code/Research/Writing komplett entfernt |
| Placeholder zentriert | `"Describe the task"` mit `text-align: center` |
| `foot-panel` hinzugefügt | Unten rechts fest verankert: Roboter, Sonne, Zahnrad, Login-Button |
| `account-pop` hinzugefügt | Zahnrad-Popover mit Name, E-Mail, Guthaben, Plan |
| `auth-modal` hinzugefügt | Login/Register-Modal mit Social-Buttons |
| Alter Footer entfernt | `foot-workspace`, `foot-rights` ausgeblendet |

#### Datei: `ui/ide.css`

| Änderung | Detail |
|----------|--------|
| Apple Font | `--sans`: `-apple-system, BlinkMacSystemFont, "SF Pro Text", …` als Standard für alle Texte |
| `.foot-panel` | Fixed bottom-corner, backdrop-filter, z-index 140 |
| `.foot-tool`, `.foot-login-btn` | 36px, subtile Borders |
| `.auth-*` Klassen | Login/Register-Modal, Tabs, Social-Button-Raster, Error-Zustände |
| Credits-Chip sichtbarer | `font-weight: 700`, Border |
| Composer-Border | Subtiler (`var(--edge)` statt `var(--edge-2)`) |
| `#rail .rail-foot` | Ausgeblendet (ersetzt durch festes Fuß-Panel) |

#### Datei: `ui/ide.js`

| Änderung | Detail |
|----------|--------|
| Neue `els`-Einträge | `footTheme`, `footSettings`, `footAgent`, `footLogin`, `accountPop`, `accountClose`, `authModal`, `authClose` |
| `openAccountPop()` | Baut Konto-Popover aus `state.account` / `state.billing` |
| `openAuthModal()` / `closeAuthModal()` | Login/Register-Modal |
| `authSwitch()` / `setAuthTab()` | Wechsel Anmelden/Registrieren |
| `attemptAuth()` | Login/Register (ruft echte Backend-Endpunkte `auth_login`/`auth_register`) |
| `socialAuth(provider)` | Social-Login (Google, X, Telegram, Discord, GitHub, Apple) |
| `promptEditName()` | Namen ändern |
| `promptLinkAccount()` | Konto verknüpfen |
| `doLogout()` | Abmelden |
| `refreshAuthUI()` | Zeigt gespeicherten Account aus `localStorage` (`milo_account`) beim Boot |
| `updateAgentButton()` | Aktualisiert auch `footAgent`-Titel |
| Null-Guards | Alle entfernten Elemente (`chipModel`, `agentKind*`, `footWs`, `footRights`) gegen `null` abgesichert |
| `POPS.agent.anchor` | Zeigt jetzt auf `footAgent` statt `agentBtn` |
| `init_error` in `boot()` | Zeigt Boot-Zeit-Initialisierungsfehler an |
| Credit-Anzeige | `0 Credits` konsistent (alle `'—'` durch `'0 Credits'` ersetzt) |

---

### 3.4 Backend-Fix: 1-Sekunden-Absturz (24.11.2026)

**Problem:** Die Anwendung schloss sich nach ~1 Sekunde, weil `AppState::new()` bei einem Fehler (Datenbank, Attestation-Key, Policy-Load) `process::exit(1)` auslöste.

**Lösung in `apps/desktop/src-tauri/src/main.rs`:**

- `AppState` erhielt neues Feld `init_error: Option<String>`
- `Db::open()` Fehler werden abgefangen; im Fehlerfall wird `Db::ephemeral()` (in-memory Datenbank) verwendet
- `setup()`-Closure beendet den Prozess nicht mehr bei Init-Fehler, sondern zeigt den Fehler über `init_error`-Command an
- Neue Commands: `init_error`, `auth_login`, `auth_register`

**Datei: `crates/core/src/db.rs`:**
- `Db::ephemeral()` hinzugefügt (in-memory SQLite)

**Datei: `crates/core/src/identity.rs`:**
- `persist()` öffentlich gemacht für `auth_register`

---

### 3.5 Credit-System (laufend, 24.11.2026)

**Status:** UI-Anzeige fertig, Backend-Endpunkte existieren (`billing_checkout`, `billing_confirm`, `billing_topup_quote`, `billing_topup_checkout`, `billing_history`, `credits_history`), Stripe-Integration benötigt `MILO_STRIPE_SECRET_KEY` für Produktion.

**Abrechnungsregel (aus `docs/CREDIT_METERing.md`):**

| Run | Traffic | Billed? | Warum |
|-----|---------|---------|-------|
| Ollama (lokaler Daemon) | verlässt nie die Maschine | nein | kein Third-Party-Rechnung |
| Scripted Mock Provider | kein Socket | nein | gleich |
| OpenAI-kompatibles Gateway auf Loopback | bleibt lokal | nein | gleich |
| DeepSeek / beliebiger Remote-Host | verlässt die Maschine | ja | der Provider stellt eine Rechnung |

Die Entscheidung liegt bei `llm::Provider::locality()` auf der Transport-Ebene.

---

## 4. Modul- und Komponenten-Entwicklung

### 4.1 Backend-Module (`crates/core/src/`)

| Modul | Zweck | Status |
|-------|-------|--------|
| `agent.rs` | Agent-Loop, Ausführung | Implementiert |
| `agent_loop.rs` | TaskRunner mit CancellationToken | Implementiert (Desktop fährt diesen Pfad nicht) |
| `billing.rs` | Kredit-Abrechnung, Ledger | Implementiert |
| `command_registry.rs` | 41 Slash-Befehle, 8 Stubs, 33 verfügbar | Implementiert |
| `db.rs` | SQLite-Datenbank, `Db::ephemeral()` | Implementiert |
| `identity.rs` | Konto-Status, `persist()` | Implementiert |
| `isolation.rs` | Sandbox-Isolation | Implementiert |
| `llm.rs` | LLM-Provider, `DEFAULT_DEEPSEEK_MODEL = "deepseek-chat"` | Implementiert |
| `model_fabric/` | Modell-Katalog, `deepseek-v4-flash` Default | Implementiert |
| `mission.rs` | Mission-Compiler | Implementiert |
| `mission_gate.rs` | Planning-Ticket, RequiresHumanDecision | Implementiert |
| `milo_studio/` | Milo Studios (Video-Produktion) | Implementiert |
| `review_exec.rs` | Review-Execution, `confirm_review_exec` | Implementiert |
| `sandbox/` | OS-Sandbox (Linux/macOS/Windows) | Implementiert |
| `task_state.rs` | Task-Maschine, Persistenz, Crash-Recovery | Implementiert |
| `task_supervisor.rs` | Pause/Resume (nur in Tests) | Implementiert |
| `threat_model.rs` | Bedrohungsmodell | Implementiert |
| `tools.rs` | Tool-Forge, `run_subprocess`, `run_test` | Implementiert |
| `voice.rs` | TTS/STT | Implementiert |
| `video_studio/` | Video-Studio, Seedance-Integration | Implementiert |
| `hardening.rs` | `unsafe_code = "deny"`, 13 `#[expect]`-Ausnahmen | Implementiert |

### 4.2 Backend-Module (dokumentiert, aber nicht im Build)

| Modul | Grund |
|-------|-------|
| `issue_to_pr.rs` | GitHost-Interface, Noop, gestaged hinter `mod-issue_to_pr` Feature |
| `cloud_agents.rs` | Control-Plane für MicroVM-Pool, gestaged |
| `microvm_firecracker.rs` | Nicht im Build, lebendiger Pfad ist `microvm_orchestrator.rs` |
| `crates/core/attic/` | Geparkter Code, nicht als Modul deklariert |

### 4.3 Frontend-Module (`apps/desktop/ui/`)

| Datei | Zweck | Status |
|-------|-------|--------|
| `ide.html` | Rail-Shell Markup, 9 Views | Rebuilt 24.11.2026 |
| `ide.js` | ~6.300 Zeilen Frontend-Logik | Rebuilt 24.11.2026 |
| `ide.css` | Monochromes Stylesheet, Apple Font | Rebuilt 24.11.2026 |
| `milo-studios.{html,css,js}` | MYLO Studios (Video) | Vorhanden |
| `video-studio.{css,js}` | Standalone Video Studio | Vorhanden |
| `inter-var.woff2` | Apple Font (Inter Variable) | Vorhanden |
| `milo.png` | App-Logo | Vorhanden |

---

## 5. Frontend-Evolution (UI/UX)

### 5.1 Ursprüngliche Oberfläche (vor 24.11.2026)

- 8 Rail-Views: Chat, Dateien, Modelle, Benchmarks, Tools, Plugins, Abo, Setup
- Top-Leiste mit Modell-Chip (`chip-model`) und Credits-Chip
- Composer mit Mikro rechts neben Sende-Button
- `agent-kind` (Code/Research/Writing) unter dem Chat
- Footer mit `foot-workspace`, `foot-rights`, `foot-credits`
- `changes`, `review`, `evidence`, `security`, `terminal`, `tasks` als Engineering-Views

### 5.2 Aktuelle Oberfläche (24.11.2026)

| Element | Änderung |
|---------|----------|
| Top-Leiste | Modell-Chip entfernt, Credits-Chip sichtbar ("0 Credits") |
| Composer | Mikro links von Send, Placeholder zentriert |
| Agenten-Typen | Entfernt |
| Footer | Entfernt (durch `foot-panel` ersetzt) |
| Fuß-Panel (fest verankert unten rechts) | Roboter, Sonne, Zahnrad, Login-Button, Credits |
| Konto-Popover | Zahnrad öffnet: Name, E-Mail, Guthaben, Plan |
| Login/Register-Modal | Social-Buttons: Google, X, Telegram, Discord, GitHub, Apple |
| Agenten-Popover | Zeigt nur arbeitende Systeme |
| Projekte/Chats | Starten eingeklappt |
| Font | Apple San Francisco für alle Texte |
| Rahmen | Reduziert, subtil |

### 5.3 Auth-Flow (neu, 24.11.2026)

1. Nutzer klickt auf Login-Button im Fuß-Panel
2. Modal öffnet sich (Anmelden / Registrieren Tabs)
3. Bei Registrierung: Name, E-Mail, Passwort (mind. 12 Zeichen)
4. Bei Anmeldung: E-Mail, Passwort
5. Backend ruft `auth_login` oder `auth_register` auf
6. Bei Erfolg: Account in `localStorage` gespeichert (`milo_account`)
7. Username wird im Fuß-Panel angezeigt
8. Social-Login (Google, X, etc.) als lokaler Mock verfügbar

---

## 6. Backend-Evolution

### 6.1 Commands (Tauri IPC)

Der `generate_handler!`-Block in `main.rs` registriert **93 `#[tauri::command]`-Funktionen** plus **16 in `studio.rs`** = **109 registrierte Kommandos**, 0 Duplikate, 0 ohne Definition.

**Wichtige Commands:**

| Command | Zweck | Status |
|---------|-------|--------|
| `init_error` | Boot-Zeit-Initialisierungsfehler an UI | Neu 24.11.2026 |
| `auth_login` | Konto anmelden | Neu 24.11.2026 |
| `auth_register` | Konto registrieren | Neu 24.11.2026 |
| `account_status` | Konto-Status abfragen | Existiert |
| `account_signin_url` | OAuth-URL (Google) | Existiert |
| `account_complete_signin` | OAuth abschließen | Existiert |
| `account_signout` | Abmelden | Existiert |
| `billing_status` | Guthaben abfragen | Existiert |
| `billing_checkout` | Stripe Checkout starten | Existiert |
| `billing_confirm` | Checkout bestätigen | Existiert |
| `billing_topup_quote` | Individueller Betrag | Existiert |
| `billing_topup_checkout` | Individuelles Checkout | Existiert |
| `billing_history` | Abrechnungsverlauf | Existiert |
| `credits_history` | Credit-Historie | Existiert |
| `model_catalog` | Modell-Katalog abfragen | Existiert |
| `model_pull` | Modell herunterladen | Existiert |
| `send_message` | Nachricht senden | Existiert |
| `list_chats` | Chats auflisten | Existiert |
| `create_chat` | Chat erstellen | Existiert |
| `list_projects` | Projekte auflisten | Existiert |
| `create_project` | Projekt erstellen | Existiert |
| `open_studio_window` | MYLO Studios öffnen | Existiert |

### 6.2 Sicherheit (verifiziert 17.10.2026)

| Sicherheitsmerkmal | Umsetzung |
|-------------------|-----------|
| `unsafe_code = "deny"` | Workspace-Lint, 13 `#[expect]`-Ausnahmen |
| `panic = "abort"` | Release-Profile, kein `catch_unwind` |
| `overflow-checks = true` | Release + Dev |
| `lto = "fat"`, `codegen-units = 1` | Maximale Optimierung |
| `strip = "symbols"` | Keine Symbol-Leakage |
| Threat Model | `threat_model.rs`, `exit_gate()` blockiert bei `Partial`/`Unmitigated` |
| Sandbox | `sandbox/mod.rs`, aber `sandbox::apply` hat keinen Production-Caller |
| Kill-Switch | `kill_switch.rs`, prozessweit, keine Release-Funktion (bekanntes Risiko) |

---

## 7. Dokumentations-Revisions und Korrekturen

| Datei | Letzte Korrektur | Datum | Was korrigiert |
|-------|-----------------|-------|----------------|
| `STATUS.md` | Vollständig neu geschrieben | 24.11.2026 | Encoding-Fehler behoben, korrekte deutsche Dokumentation |
| `SECURITY.md` | 3 Korrekturen | 17.10.2026 | verification-Feld, Sandbox-Caller, MicroVM-Row |
| `COMPETITIVE_EVAL.md` | 2 Korrekturen | 17.10.2026 | Updater-Finding superseded, BenchRealArgs falsifiziert |
| `ARCHITECTURE.md` | Addenda 2–5 re-verifiziert | 17.10.2026 | 5 Claims verifiziert, 2 Referenzen als stale markiert |
| `DEMO_PLAN.md` | Stand verifiziert | 22.10.2026 | Befehlszahl/Stubzahl gegen command_registry.rs geprüft |
| `UI_SURFACE.md` | Stand verifiziert | 23.10.2026 | 7 Stubs, `/test` promotet, `/memory` verfügbar |

---

## 8. Aktueller Stand (24.11.2026)

### 8.1 Build-Artefakte

| Artefakt | Pfad | Größe | Erstellt |
|----------|------|-------|----------|
| `Milo.exe` | `C:\SYSTEME\MYLO\Milo.exe` | 21,4 MB | 24.11.2026 |
| Installer | `target/release/bundle/nsis/Milo_0.1.0_x64-setup.exe` | 7,17 MB | 24.11.2026 |

### 8.2 Frontend-Dateien (aktuell)

| Datei | Pfad | Status |
|-------|------|--------|
| `ui/ide.html` | `C:\SYSTEME\MYLO\ui\ide.html` | Rebuilt 24.11.2026 |
| `ui/ide.js` | `C:\SYSTEME\MYLO\ui\ide.js` | Rebuilt 24.11.2026 |
| `ui/ide.css` | `C:\SYSTEME\MYLO\ui\ide.css` | Rebuilt 24.11.2026 |
| `ui/milo.png` | `C:\SYSTEME\MYLO\ui\milo.png` | App-Logo |

### 8.3 Backend-Dateien (aktuell geändert)

| Datei | Pfad | Änderung 24.11.2026 |
|-------|------|---------------------|
| `main.rs` | `apps/desktop/src-tauri/src/main.rs` | `init_error`-Feld, `init_error`/`auth_login`/`auth_register` Commands, setup nicht mehr fatal |
| `db.rs` | `crates/core/src/db.rs` | `Db::ephemeral()` hinzugefügt |
| `identity.rs` | `crates/core/src/identity.rs` | `persist()` öffentlich |

---

## 9. Bekannte Einschränkungen

| # | Einschränkung | Status | Geplantes Fix-Datum |
|---|---------------|--------|---------------------|
| 1 | App-Start stabil (Crash-Fix implementiert, Test ausstehend) | ⚠️ BUILD DONE, TEST AUSSTEHEND | KW 48/2026 |
| 2 | OAuth-Endpunkte (Google etc.) sind lokaler Mock | ⚠️ TEILWEISE | KW 52/2026 |
| 3 | Stripe-Integration benötigt `MILO_STRIPE_SECRET_KEY` | ⚠️ TEILWEISE | KW 48/2026 |
| 4 | `/pr`, `/handoff`, `/pause`, `/resume` sind Stubs | ❌ OFFEN (Design-Entscheidungen offen) | Nach Phase A |
| 5 | `/voice` ist Stub (keine echte Slash-Command-Semantik) | ⚠️ TEILWEISE | Niedrige Priorität |

---

## 10. Roadmap (nächste Schritte)

### Phase A: System abschließen (vor Funding)

| Aufgabe | Ziel-Datum |
|---------|------------|
| App-Test (kein 1-Sekunden-Crash mehr) | KW 48/2026 |
| EXE als `Milo.exe` im Root (erledigt 24.11.2026) | 24.11.2026 |
| Modell-Katalog: DeepSeek Flash v4.1 + Top-5 Open-Source Coding-Modelle | KW 48/2026 |
| Credit-Kauf-Flow mit Stripe | KW 48/2026 |
| Projekt-Erstellung: Chat vs. MYLO Studios Auswahl | KW 49/2026 |
| Rail aufräumen (Engineering-Views entfernen) | KW 49/2026 |

### Phase B: Erweiterung (nach Phase A, vor Funding)

| Aufgabe | Ziel-Datum |
|---------|------------|
| Echte OAuth-Provider (Google, X, Telegram, Discord, GitHub, Apple) | KW 52/2026 |
| Multi-Agent-System, Enterprise-Funktionen | KW 51/2026 |
| Mehr Video-Modelle in MYLO Studios | KW 50/2026 |

### Phase C: Funding

| Aufgabe | Ziel-Datum |
|---------|------------|
| Pitch-Deck vorbereiten (`MYLO-PITCH-PORTUGAL.html`, `MYLO-INVESTOR-PITCH.html` existieren bereits) | Nach Phase B |
| Investor-Demo | Nach Phase B |
| Term Sheet | Nach Phase C |

---

## 11. Bau-Kommandos (für Wiederholung)

```powershell
# Tauri CLI installieren (einmalig)
cargo install tauri-cli --version "^2"

# Build ausführen (dauert mehrere Minuten)
cargo tauri build
# Arbeitsverzeichnis: C:\SYSTEME\MYLO\apps\desktop\src-tauri

# Workspace-Check
cargo check --workspace --all-targets --locked
cargo test --workspace --all-targets --locked --no-fail-fast
```

---

**Ende der Dokumentation** — Alle Angaben basieren auf den Dateien im Workspace `C:\SYSTEME\MYLO`. Da das Git-Repository keine Commits enthält, sind alle Daten aus den Dokumentationsdateien unter `docs/` rekonstruiert.
