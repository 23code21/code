# Spliced lines — was am 21.10.2026 im Baum passiert ist

## Der Befund

Eine fremde Session hat im gemeinsamen Baum Zeilen **zerlegt**. Die
typische Form ist: zwei Versionen derselben Zeile sind
ineinandergeschoben. Beispiele aus dem Baum:

```rust
// adversarial.rs
let Ok(raw) = ...        // <- echt
olet Ok(raw) = ...       // <- gespleißt: "ole" ist der Rest einer anderen Zeile

// bounded.rs
if let ...::Entry::Occupied(mut e) = self.inner.entry(k) {
    return Some(e.insert(v));
}ections::btree_map::Entry::Occupied(mut e) = self.inner.entry(k) {

// test_graph.rs
for <item> in out.iter_mut().take(i.saturating_add(len)).skip(i) {
```

`<item>` ist ein **HTML-Platzhalter** — die Zeile kam also nicht aus
einem Rust-Formatter, sondern aus einer Werkzeugkette, die ein
Token durch ein Markup-Platzhalter-Muster ersetzt hat.

Zwei weitere Formen kommen vor:

* ein **verlorener Initialisierer**: `let mut argv: Vec<String> = vec![..];`
  (der Punkt steht für den verlorenen Inhalt);
* eine **verlorene Bindung**: `let started = ...` fehlt, obwohl der
  Wert zwei Zeilen weiter benutzt wird.

Warum es auffiel: der Compiler bricht beim **ersten** unparsbaren
File ab. Bei einem Dutzend kaputter Dateien ist das ein
Compile-Zyklus pro Datei. Der schnellere Orakel ist `rustfmt`: es
parst, sagt bei einem gespleißten File die Datei *und* die Zeile und
braucht weder Build-Verzeichnis noch Typinformationen.

## Das Gate, das daraus entstanden ist

`docs/verification/check-rust-parses.js` parst jede Rust-Datei in
`crates/` und `apps/` mit `rustfmt` und nennt jede unparsebare Datei
mit Zeile. Laufzeit rund eine halbe Minute, ohne Cargo, ohne Lock.

Auslauf: `crates/core/attic/` — geparkter Code, der in
`crates/core/src/lib.rs` ausdrücklich **nicht** als Modul deklariert
ist. Er wird nicht übersetzt, und `rustfmt` lehnt dort eine
Konstruktion ab, die `rustc` annimmt; ein Parse-Gate darüber würde
einen Fehler melden, der keinen Build betrifft.

## Die Reparaturen

Regel, die dabei gegilt hat: **nur reparieren, wo die Absicht aus
dem Umfeld eindeutig folgt** — aus dem Kommentar, aus der
Nachbarzeile, aus dem Hausstil derselben Datei. Wo das nicht ging,
ist es unten als *Rekonstruktion* markiert und begründet.

| Datei | kaputt | jetzt |
|---|---|---|
| `crates/core/src/adversarial.rs` | `olet Ok(raw) = …`, überzähliges `}` | `let Ok(raw) = …`; `};` |
| `crates/core/src/agent_wiring_v2.rs` | Timeout-Block in die Struct-Literal-Zeile gespleißt, `};d;` | Timeout-Block als eigener Schritt, `let Some(report) = … else { … }` |
| `crates/core/src/bounded.rs` | `entry(k)` verschiebt den Schlüssel (`E0382`), dreimal überschrieben | `contains_key(&k)` + `insert`; der Kommentar sagt jetzt, warum `entry` hier nicht geht |
| `crates/core/src/business_compiler.rs` | `fn default_let mut out: Vec<ComponentKind> = vec![..];entKind::Backend);` | `fn default_components(domain: BusinessDomain, monetization: &Monetization) -> Vec<ComponentKind>` (Aufruferstelle belegt die Signatur) |
| `crates/core/src/checkpoint.rs` | `if f.symlet Some(_target) = &f.target else {` | `if f.symlink {` + `let Some(_target) = &f.target else {` |
| `crates/core/src/cloud_agents.rs` | `rlet Some(first) = id.chars().next() else { … };=> return false,` | `let Some(first) = id.chars().next() else { return false };` |
| `crates/core/src/commands.rs` | `Result<let Some(kernel) = ctx.kernel() else {`; `let started` fehlte; `status`/`shutdown` mit falschem Fehlertyp | `Result<StatusOutput, CommandError>`; `let started = std::time::Instant::now();` wieder drin |
| `crates/core/src/critic.rs` | `olet Ok(raw)`, überzähliges `}`, später fehlendes `out` am Ende des Collect-Blocks | wie `adversarial.rs`; der Collect-Block endet wieder mit `out` |
| `crates/core/src/db.rs` | `out.push_str(...)` auf einem `Vec<&str>` | `out.push(...)` |
| `crates/core/src/dependency_audit.rs` | `Some(i) => &path[i + "node_modules/".lepath.get(…)th.as_str(),`; der `None`-Arm fehlte | `Some(i) => &path[i + "node_modules/".len()..],` + `None => path.as_str(),` |
| `crates/core/src/deployment.rs` | `let mut argv: Vec<String> = vec![..];` (zweimal) | **Rekonstruktion**, siehe unten |
| `crates/core/src/edit.rs` | `&& &bysource.get(i..).unwrap_or_default()from_len] == from_bytes` | `&& &bytes[i..i + from_len] == from_bytes` |
| `crates/core/src/edit_transaction.rs` | Journal-Datei-Ausdruck gespleißt; `let path` fehlte; `Result` nicht aufgelöst | `EditJournal::new(default_journal_dir(root))` (kanonische Stelle: Z. 1871); `let path = self.entries[*i].path.clone();`; `resolve_workspace_path(root, &entry.path)?` |
| `crates/core/src/env_file.rs` | `std::read::to_string` statt `std::fs::read_to_string` (`E0599`) | `std::fs::read_to_string` |
| `crates/core/src/git_history.rs` | `if !visited.insert(id_str.clonlet Ok(commit) = …` | `insert(id_str.clone())` + `let Ok(commit) = repo.find_commit(oid) else { continue };` (Stil wie Z. 1070 derselben Datei) |
| `crates/core/src/hardening/gate.rs` | `let after = masked[abs + needle.masked.get(…)…` | `let after = masked[abs + needle.len()..].chars().next();` |
| `crates/core/src/hardening/mod.rs` | zwei gespleißte Zeilen (`rest`/`eq`, `inner`/`end`) | `let rest = &attr[pos + key.len()..]; let eq = rest.find('=')?;` und `let inner = &after[quote_rel + 1..]; let end = inner.find('"')?;` |
| `crates/core/src/index.rs` | `let _permit = plet Ok(content) = …` | `let _permit = permit;` + `let Ok(content) = … else { … };` |
| `crates/core/src/issue_to_pr.rs` | `caps`-Aufbau und der Deadline-Block (Abschnitt 3!) waren in die Struct-Literal-Zeile gespleißt | **Rekonstruktion**, siehe unten |
| `crates/core/src/model_council.rs` | Doc-Kommentar und Code in einer Zeile (`/// or, for an abslet Some(json) = …`) | Kommentarzeile + `let Some(json) = extract_json_object(raw) else { … };` |
| `crates/core/src/plan.rs` | vier gespleißte Zeilen (2064, 2072, 2128, 2130) | `contains(open)`-Prüfung, `rest`/`close_rel`, `body_start`, `body`/`end_rel` |
| `crates/core/src/plan_search.rs` | Timeout-Block in den Collect-Block gespleißt | Collect-Block endet mit `raw`, Timeout-Block steht danach |
| `crates/core/src/secret_scan.rs` | `s.push_strline.get(search_from..).unwrap_or_default()abs]);` | `s.push_str(&line[search_from..abs]);` |
| `crates/core/src/symbol_graph.rs` | `};` nach dem `if !is_supported_language`-Block, `meta` damit außerhalb des Gültigkeitsbereichs | Sprachprüfung mit `files_skipped_binary`, Metadaten-Lesen *danach*, `let size = meta.len();` |
| `crates/core/src/test_graph.rs` | dreimal `for <item> in out.iter_mut()…` | `for k in i..i.saturating_add(len)` bzw. `for k in i..j` mit `out[k] = b' '` (dieselbe Wirkung, Hausstil der Datei) |

## Die zweite Serie (22.10.2026)

Die Splice-Serie lief weiter: **18 weitere Dateien** waren am
22.10.2026 unparsebar. Das Parse-Gate hat sie in einer halben Minute
alle gefunden — ohne Compile-Zyklus, ohne Cargo-Lock. Die Formen
diesmal:

* **ein duplizierter Block-Rest** — das Array-Literal (oder die
  Enum-Varianten) stand *zweimal* im File, einmal mit Kopf und einmal
  als Fragment mitten im Code:
  ```rust
  let Ok(raw) = tokio::time::timeout(timeout, collect).await else { ... };
  // und 40 Zeilen spaeter, ohne Function:
  olet Ok(raw) = tokio::time::timeout(timeout, collect).await else { ... };
  ```
* **ein verschobener Struct-Kopf** — die Definition stand halb im
  Code, halb als Fragment:
  ```rust
  struct Meta {
  #[serde(default)]
  plan: String,
  ...
  ```
* **eine ganze Zeile flachgedrueckt** — die Einrueckung eines
  Blocks war weg, und ein `}` kam zusaetzlich dazu:
  ```rust
  for (needle, label) in PATTERNS {
  if let Some(pos) = lower.find(needle) {
  ...
  ```
* **ein `\n`-Escape, das zu einem echten Zeilenumbruch wurde** —
  mitten in einem String-Literal. Das beendet das Literal, und der
  Rest der Datei wird zu Code:
  ```rust
  "use tokio::fs;\n\n\
   pub async fn load_and_parse(path: &str) -> anyhow::Result<i64> {\n    \
  let text = fs::read_to_string(path);\n    \
                     <- hier war das "\n\n" zu einem echten Umbruch geworden
  let value: i64 = text?.trim().parse()?;\n
  ```
* **eine doppelte Const-Deklaration** — dieselbe Konstante zweimal
  im File (einmal mit, einmal ohne Einrueckung).

Die zweite Serie in der Uebersicht:

| Datei | kaputt | jetzt |
|---|---|---|
| `crates/core/src/agent_loop.rs` | das `MARKERS`-Array doppelt | das Duplikat raus |
| `crates/core/src/billing.rs` | `struct SessionOut` / `struct Meta` halb im Code | beide Definitionen wieder an einer Stelle, mit `#[derive]` |
| `crates/core/src/bench_corpus.rs` | drei String-Literale durch echte Umbrueche zerrissen | die Literale wieder zusammengefuegt; der Inhalt (der Benchmark-Text) bleibt unveraendert |
| `crates/core/src/cache.rs` | die `Verdict`-Varianten doppelt, dadurch ein `}` zu viel | das Duplikat raus |
| `crates/core/src/content_trust.rs` | vier Check-Funktionen flachgedrueckt, zwei Arrays doppelt, ein `}` zu viel | wieder eingerueckt, Duplikate raus |
| `crates/core/src/dependency_audit.rs` | `SKIP_DIRS` doppelt, `visited` erklaerrt, aber nie deklariert | Deklaration ergaenzt (`BTreeSet<PathBuf>`) |
| `crates/core/src/hooks.rs` | das `META`-Array doppelt | das Duplikat raus |
| `crates/core/src/llm.rs` | `push_capped` doppelt und ohne Einrueckung | eine Definition, eingerueckt |
| `crates/core/src/memory.rs` | das `SENSITIVE`-Array doppelt | das Duplikat raus |
| `crates/core/src/model_adapter.rs` | das `FORBIDDEN_PREFIXES`-Array doppelt | das Duplikat raus |
| `crates/core/src/phase1_proof.rs` | drei Arrays doppelt, zwei Consts doppelt deklariert, ein `const` ohne Kopf | Duplikate raus, die Kommentare an ihre Consts zurueck |
| `crates/core/src/policy.rs` | `struct Multi` aus der Funktion an den Dateianfang verschoben | wieder lokal, mit `#[derive(Deserialize)]` |
| `crates/core/src/preferences.rs` | das `BUILTIN`-Array doppelt | das Duplikat raus |
| `crates/core/src/software_simulation.rs` | `struct Reached` ohne Kopf | der Kopf ergaenzt |
| `crates/core/src/test_generator.rs` | das `RESERVED`-Array doppelt | das Duplikat raus |
| `crates/core/src/tools.rs` | das `INLINE_EVAL`-Array doppelt | das Duplikat raus |
| `crates/core/src/video_studio/chat.rs` | `struct Raw` halb im Code | wieder an einer Stelle, mit `#[derive(Deserialize)]` |

Nach der zweiten Serie sind **alle 215 Rust-Dateien wieder parsebar**
und `cargo check --workspace` ist wieder **exit 0**.

## Die beiden Rekonstruktionen

An zwei Stellen war die *Absicht* nicht vollständig aus dem Umfeld
belegbar. Beide sind markiert, weil sie eine **Entscheidung** sind
und keine reine Formsache.

### `issue_to_pr.rs` — der Umfang des Runner-Tickets

Der gespleißte Abschnitt baute die Capability-Liste des
Runner-Tickets. Übrig war nur die `git_push`-Hälfte
(`push_remote_glob`, `push_branch_glob`). Die Funktion autorisiert
fünf Operationen (`git checkout -b`, `git checkout`, `git add -A`,
Git-Commit, Git-Push); der Umfang muss sie alle abdecken, sonst
schlägt der Flow fehl.

Der Umfang ist so rekonstruiert, dass die Globs die tatsächlichen
Kommandozeilen treffen — und die Glob-Semantik ist *nicht* das, was
man erwartet: `glob_match` zerlegt an `/`, und `*` überschreitet
`/` **nicht**. Der Branch ist `milo/<kind>/<slug>-<hash>` (zwei
Trenner), also trifft ein Muster `git *` das Kommando
`git checkout -b milo/fix/x-1` **nicht** — es zerfällt in
`["git checkout -b milo", "fix", "x-1"]`. Deshalb trägt jedes
Kommando-Muster den Branch-Glob:

```rust
Capability::run_command(format!("git checkout -b {}", self.config.commit_branch_glob)),
Capability::run_command(format!("git checkout {}", self.config.commit_branch_glob)),
Capability::run_command("git add -A"),
Capability::git_commit(self.config.commit_branch_glob.clone()),
Capability::git_push(
    self.config.push_remote_glob.clone(),
    self.config.push_branch_glob.clone(),
),
```

Der Umfang ist damit **nicht breiter** als die fünf autorisierten
Operationen. Die vorhandenen Tests
(`flow_with_gate_and_tickets_issues_runner_ticket`,
`flow_with_tickets_increments_git_ops_count`) fahren den Flow mit
aktiven Tickets und prüfen, dass die Autorisierung trägt.

Der zweite gespleißte Abschnitt in derselben Datei war der
**Deadline-Block** — er gehörte als Abschnitt 3 zwischen
„Pre-flight" (2) und „Git discovery" (4); die Abschnittsmarker im
Rest der Datei belegen die Lücke.

### `deployment.rs` — die argv der beiden Provider

`vec![..]` hatte den ganzen Initialisierer gefressen. Belege:

* Docker: der Provider-Kommentar sagt „The rollout is `docker run
  --detach`; the traffic switch is a two-step `docker stop <old>` +
  `docker rename`". Ein `--rm` wäre damit **falsch** — der alte
  Container muss beim Traffic-Switch noch existieren, sonst kann er
  nicht umbenannt werden. Also:
  `["run", "--detach", "--name", <container_name>]`, danach die
  Labels, die Umgebungsvariablen, `extra_args` und das Image.
* Cloud VM: der Kommentar sagt „Rollout is `ssh <host> systemctl
  restart <service>`". Das argv ist daher
  `[host, "systemctl", "restart", service]`. Der `extra_args`-Append
  bleibt, weil das Feld als „Additional provider-specific
  arguments" dokumentiert ist — der Kommentar im Code spricht
  dagegen von einem „Override", was der Feld-Dokumentation
  widerspricht. Das ist die eine Stelle, an der der Originaltext
  zwei Lesarten hat; die Feld-Dokumentation hat gewonnen.

## Was das für die Zusammenarbeit heißt

Ein gemeinsamer Baum braucht eine **eindeutige Schreibquelle**. Hier
schreiben zwei Sessions in dieselben Dateien, und eine davon legt
Zeilen so ab, dass der Baum zwischenzeitlich nicht übersetzt. Der
Parse-Gate ist dieBillige Alarmierung: er findet den Fehler in
Sekunden statt in einem Compile-Zyklus.

Diese Reparaturen sind **keine** eigene Arbeit an diesen Modulen:
der Code dieser Dateien gehört der anderen Session. Sie sind
hier festgehalten, damit (a) der Baum wieder übersetzt, (b) die
Absicht jeder Reparatur nachlesbar ist und (c) beim nächsten
Auftreten derselben Muster nicht wieder von vorn gesucht werden
muss.
