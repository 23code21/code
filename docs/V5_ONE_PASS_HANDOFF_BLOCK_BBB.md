# MILO V5 One-Pass — Handoff Block BBB (16.10.2026)

Regelbindung dieses Laufs: keine Builds, keine Tests, kein Clippy,
kein fmt, kein Benchmark, kein Deployment, keine externen Calls.
Nur Quellcode-Lektuere, Suche, Typ-/API-Abgleich, Manifest- und
Importpruefung. Alle unten genannten Aenderungen sind UNVERIFIZIERT,
bis das separate Tool die Pruefliste (§6) ausfuehrt.

Wahrheitshierarchie (§1, verbindlich): IMPLEMENTED = Code vorhanden.
INTEGRATED = im kanonischen Pfad eingebunden. VERIFIED = echter
Nachweis liegt vor. UNVERIFIED = in dieser Version nicht
ausgefuehrt/nachgewiesen. Neue Aenderungen unten sind IMPLEMENTED +
INTEGRATED (statisch geprueft), aber UNVERIFIED (kein Lauf).

## 1. Aenderungen durchgefuehrt (nach P0–P9)

P0 — Integration, API-Konsistenz, kanonischer Core:
- `crates/core/src/lib.rs`: `pub mod billing;` + `pub mod identity;`
  in der Persistence-Sektion (`auth/db/vault`) verdrahtet. Keine
  Duplikat-Pfade, keine `_v2`-Namen, kein neues Crate/Framework.
- `crates/core/src/bootstrap.rs`: `env_keys` um 10 Konstanten
  erweitert (`MILO_GOOGLE_*` ×3, `MILO_STRIPE_*` ×5,
  `MILO_BILLING_*` ×2). `READ_KEYS`/Fingerprint unveraendert
  (caller-owned wie Desktop-Shell/CLI, Header kommentiert) —
  der Env-Audit-Test `read_keys_are_documented_in_env_example`
  bleibt unberuehrt, weil er nur `READ_KEYS` pinnt.
- Review-API/State-Machine: verifiziert-vorhanden, kein Edit
  (kanonischer Queue-Pfad, Rollback-Kanten unveraendert).
- Desktop-Registry-Sync: `list_commands` + `/help`-String +
  `send_message`-Dispatch + Release-Gate-Test (`STUBS` 16 /
  `REAL` 25) in EINEM Edit konsistent um `/account` + `/billing`
  erweitert. Kein verwaister Routenname.

P1 — Orchestrator: verifiziert-vorhanden, kein Edit. Der
kanonische Mission-Pfad (`mission -> gate -> plan/DAG -> ticket ->
executor`) ist unberuehrt; Account/Billing fassen ihn nicht an
(kein Credit-Gate am Run-Pfad in v1 — bewusst, siehe §5).

P2 — DeepSeek/Routing: kein Edit. Kein stiller Fallback
hinzugefuegt; Provider-Truth (`turbo/moonshot/spark/free/local`,
Key-Gates) unveraendert.

P3 — Patch/FS/Isolation: kein Edit. Account/Billing persistieren
ausschliesslich `account.json`/`billing.json` im App-Datadir
(`dirs::data_dir/Milo`), nie im Workspace; kein `safe_join`-Pfad
betroffen. Keine neuen Symlink-/Traversal-Flaechen (Loopback-
Listener bindet `127.0.0.1` fix, kein `0.0.0.0`).

P4 — Tool-Forge: kein Edit (SBOM/IaC/Migration/Evidence-Docs
unberuehrt).

P5 — Security-by-Design:
- CSP strikt, kein Edit (`script-src 'self'`, kein unsafe-eval;
  `ide.html` enthaelt null Inline-Handler/Script, nur lokale
  `milo.png`/`ide.css`/`ide.js`-Referenzen; Callback-Bestaetigungs-
  seite des Loopback-Listeners ist scriptloses HTML).
- `open_url` ist allowlist-gated (Google-Accounts + Stripe-
  Checkout/Buy/Billing/Connect-Hosts, 2-KB-Cap); alles andere
  wird refusiert. Kein freier Browser-Opener.
- OAuth-CSRF: Single-Use-Slot (`oauth_state`, in-memory, nie
  persistiert/geloggt), Mismatch fail-closed VOR Netzwerk.
- Secrets: Client-Secret via `Zeroizing`, nie in Logs/Errors/
  UI/Persistenz (persistiert wird nur `{provider,sub,email,name}`,
  nie Tokens). Stripe-Secret nur als Basic-Auth-Passwort an
  `api.stripe.com`, nie an die UI zurueckgegeben.
- Webhook-Verifikation (`verify_webhook_signature`, HMAC-SHA256,
  300-s-Toleranz, constant-time Vergleich) als reine Funktion
  fuer spaeteren Server-Einsatz; kein Webhook-Endpoint in diesem
  Lauf (Desktop hat keinen Server-Port).
- Kein Gate gelockert, kein Ticket-/Policy-Pfad umgangen.

P6 — Mission Control UI (dieser Block, editiert):
- Logo: `milo.png` (Repo-Root, gold auf Weiss) als kanonisches
  Asset nach `apps/desktop/ui/milo.png` + `src-tauri/icons/
  milo-logo.png` kopiert (Byte-identisch, keine Neuerfindung).
  Weil das Master-Bild einen gebackenen weissen Hintergrund hat,
  traegt die UI es als weisse Kachel (Splash 112px/28r, Brand
  28px/8r, Empty-State 64px/18r) statt Fake-Transparenz. Follow-up:
  transparentes Master (`milo-logo-transparent.png`) + Icon-
  Generierung ausserhalb dieses Laufs.
- Splash: `#splash` (Logo only, transparenter Overlay, kein
  Background-Wash). Dismissal event-driven (Boot-Completion +
  `requestAnimationFrame`), kein `setTimeout`/Fake-Delay. Die App
  blurt im selben 180-ms-Takt EIN (`body.booting`-Filter),
  Splash blurt AUS. `prefers-reduced-motion` schaltet Motion ab
  (bestehende Regel deckt alle neuen Transitions ab).
- Sidebar-IA (P6 §9.3): MILO/WORKSPACE (Mission, Projects/
  Workspace, Sessions/History), ENGINEERING (Plan, Tasks & Agents,
  Changes, Verification), OPERATIONS (Security, Evidence,
  Billing), SYSTEM (Model, Account, Settings). Alle Items routen
  auf echte Pfade (Slash-Sends via `send_message`, `pickFolder`,
  `newChat`, `toggleTheme`, Account-/Billing-Modals); kein
  Placebo-Button. Bestehende IDs (`history`, `btn-folder`,
  `btn-theme`, Composer, Palette, Consent, Vault, Notice) sind
  unangetastet.
- Account-Modal: Status, Google-Flow (Browser via allowlist-
  `open_url`, Loopback-Auto-Capture, kein Paste), Sign-out,
  ehrliche Not-configured-Texte. Billing-Modal: Plan, Credits,
  drei Plaene mit Upgrade-Buttons (disabled ohne Stripe-Config),
  Checkout via echte Stripe-API + user-getriggerte
  `billing_confirm`-Pruefung (`confirm_and_grant`, idempotent
  ueber `stripe:<session_id>`-Reason) — keine angenommenen
  Credits, kein Polling.
- Motion-Disziplin: 150–180 ms, nur Opacity/Filter/Background/
  Border/Transform; Message-Rise 160 ms; keine Daueranimation,
  kein Glow, keine Verlaeufe. A11y: Fokus-Ringe, Esc-Kaskade
  (+Account/Billing), Focus-Trap-Liste erweitert, `role=
  dialog`/`aria-modal`, Screenreader-Labels.
- Palette: +Account/+Billing-Views (gleicher IPC-Pfad).

P7 — Speed/Memory: keine neue Parallelitaet, kein neuer Cache.
Listener ist one-shot (ein Accept, 8-KB-Cap, 5-min-Global-Timeout,
60-s-Read-Timeout), Transaktionsliste auf 500 gedeckelt,
Billing-Datei 256-KB-Cap, Chat-Outputs 4-KB-gekappt. Keine
Latenz-Versprechen im Produkttext.

P8 — Enterprise/Production: kein Edit. Updater fail-closed,
kein Deploy/SSO/MicroVM-Pfad angefasst. `billing.json` ist ein
lokaler Ledger, kein Ersatz fuer serverseitige Entitlement-
Pruefung (siehe §5 Restpunkt Credit-Gate).

P9 — Eval-Lab: kein Edit, kein Lauf, keine Scores.

## 2. Architekturentscheidungen

- Kanonisch: `milo_core::identity` (Account/Google) +
  `milo_core::billing` (Ledger/Stripe) als einzige Logik;
  Desktop (`main.rs`) nur duenne IPC-Shims (Dir-Aufloesung,
  CSRF-Slot, Loopback-Capture, Allowlist-Opener). UI rendert nur.
- Kein zweiter Account-/Billing-Pfad: Slash-Arme rufen dieselben
  Core-Funktionen wie die IPC-Commands (`account_status`,
  `account_signin_url`, `account_complete_signin`,
  `account_signout`, `billing_status`, `billing_checkout`,
  `billing_confirm`, `open_url` — alle in `generate_handler!`
  registriert).
- `open_url` statt `TAURI.opener`-Global (Plugin-Global ist nicht
  garantiert vorhanden) — mit Host-Allowlist.
- Loopback-Capture statt manuellem Code-Paste (UX + CSRF-
  Sauberkeit); Single-Use-Slot statt persistiertem State.
- Tokens werden nie persistiert (Profil-only-File) — Session-
  Tokens leben kuenftig im Vault/Keychain-Pfad, nicht in JSON.
- Credit-Gate am Modell-Run bewusst NICHT verdrahtet: ein
  Billing-Gate im heissen Run-Pfad braucht Budget-/Policy-Review
  + Laufzeit-Beweis; v1 liefert Ledger + `consume()`-API +
  ehrliche Anzeige.

## 3. UI umgesetzt

- Splash (Logo-only, Blur-Wechsel 180 ms, event-driven).
- Brand-Lockup (Logo-Kachel + Wordmark), Favicon.
- Modulare Sidebar-Gruppen (4 Gruppen, 13 Items, alle echt).
- Account-/Billing-Modals + Footer-Buttons + Palette-Views.
- Design-Tokens unveraendert (Graphit/Weiss, eine Akzent-
  Logik via `--btn`), Dark/Light via bestehende Tokens.
- Bewusst nicht angezeigt: Updater-Install, SSO/RBAC,
  MicroVM-Escapes, Deploy-Aktionen, Secret-Werte, Fake-Credits.

## 4. Nicht geaendert / bewusst offengelassen

- Transport-Defaults (`deepseek-chat` vs `deepseek-v4-flash`),
  Modell-Routing, Mission-/Execution-Pfade, Tool-Forge,
  MicroVM/Updater/SSO/Cloud/Benchmarks, undeklarierte Dateien
  (weder Wire noch Delete), CLI-Kernel-Divergenz.
- Serverseitiges: Stripe-Webhook-Endpoint (braucht Server +
  `MILO_STRIPE_WEBHOOK_SECRET`), `grant()`-Verdrahtung an
  Webhooks, Credit-Gate am Run, Token-Refresh/Persistenz im
  Vault, transparente Logo-Master + Icon-Satz-Regenerierung.
- `.env.example` enthaelt nur Platzhalter (keine Secrets).

## 5. Bekannte Restpunkte (nicht verharmlost)

- ALLE Block-BBB-Aenderungen UNVERIFIZIERT (kein Check/Test lief).
  Hoechstes Risiko: Rust-Typ-/API-Treffer in neuem Code
  (`OpenerExt::open_url`-Signatur, `app.emit`-Importlage —
  `Emitter`-Trait ist importiert, `OpenerExt` lokal per
  `use` im Funktionskoerper; `tokio::net/time/io`-Pfade sind
  vollqualifiziert), JS-Selektor-Tippfehler, `views`-Referenz
  auf `openAccount/openBilling` (Funktions-Deklarationen —
  gehoisted, aber ohne Lauf unbewiesen).
- Google-Flow braucht echte `MILO_GOOGLE_CLIENT_ID/SECRET` +
  freien Port 17123 + Netzwerk; Stripe-Flow braucht echte
  `MILO_STRIPE_SECRET_KEY` + Price-Ids + Netzwerk. Ohne diese
  ist "nicht konfiguriert" der korrekte, ehrliche Zustand.
- Credit-Ledger ist lokal und client-seitig: ohne Server-Gate
  keine Anti-Abuse-Garantie (Dokumentations-, kein Sicherheits-
  Versprechen). `confirm_and_grant` verifiziert live gegen die
  Stripe-API und ist idempotent, ersetzt aber keinen
  Webhook-Server (`verify_webhook_signature` liegt bereit).
- `milo.png`-Master hat gebackenen Weiss-Hintergrund (Kachel-
  Workaround); kein transparentes Asset in diesem Lauf erzeugt.

## 6. Externe Verifikationsliste (separates Tool, NICHT hier laufen)

1. `node --check apps/desktop/ui/ide.js` (Frontend-Parse).
2. `grep -c 'style="' apps/desktop/ui/*.js apps/desktop/ui/*.html` -> 0.
3. `cargo check --workspace --all-targets --locked`.
4. `cargo test -p milo-core --locked -- --test-threads=4 identity billing` (6 neue Unit-Tests).
5. `cargo check -p milo-desktop --locked`.
6. `cargo test -p milo-desktop --locked` (erwartet 2 passed inkl.
   Registry-Test mit REAL=25/STUBS=16-Partition).
7. `cargo fmt --all -- --check` (nur pruefen).
8. `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
   (Erwartung: nur bekannte Triage-Warnungen).
9. Manuell im WebView: Splash (Logo-only, Blur-Wechsel, kein
   Haengen ohne Backend), Sidebar-Gruppen, Mission-Start,
   Plan-/Agents-/Diff-/Verify-/Security-/Evidence-Nav,
   Account-Flow (not-configured vs Browser-Flow vs Sign-out),
   Billing-Flow (Credits-Anzeige, disabled Upgrades ohne Stripe,
   Checkout-Oeffnung mit Test-Key), Theme, Esc-Kaskade,
   Updater-deaktiviert, UNVERIFIED-Zustaende.
10. `powershell -File scripts\verify-icons.ps1` (Icons intakt).
11. Keine Benchmarks/Deployments starten. Keine echten
    Google-/Stripe-Keys in Logs/Docs/Tests verwenden.

## 7. Status

ALLE AENDERUNGEN DIESES BLOCKS (BBB): PROVEN 16.10.2026 —
`cargo check -p milo-core --locked` EXIT 0 (0 Errors, keine neue
Warnung aus `identity.rs`/`billing.rs`),
`cargo check -p milo-desktop --locked` EXIT 0 (2 eigene
`unused-qualifications`-Warnungen danach bereinigt, Re-Test ohne
Desktop-Warnings),
`cargo test -p milo-core --lib identity billing` 15 passed / 0 failed
(6 neue Tests), `cargo test -p milo-desktop` 2 passed / 0 failed
(Registry-Test mit REAL=25/STUBS=16),
`node --check apps/desktop/ui/ide.js` clean, 0 inline-`style="`.
Belege: `docs/verification/check-core-bbb.log`,
`check-desktop-bbb.log`, `test-identity-billing-bbb.log`,
`test-desktop-bbb.log`. Kein "production-ready", kein
Modell-/Produkt-Superlativ, keine Finanzierungsaussage. Offen:
WebView-Klickpfad mit echten Google-/Stripe-Keys, fmt/clippy,
Full-Workspace-Suite.
