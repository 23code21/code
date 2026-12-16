# CODE — Roadmap: Die Live-Workbench im Chat-Seitenbereich

> Ziel: Der Seitenbereich des Chats wird zur **sichtbaren Arbeitsfläche** der KI.
> Man sieht nicht nur Antworten, sondern **wie gearbeitet wird** — in einfacher
> Sprache, mit Live-Cursor, in einer strikten Sandbox.
> Niveau: Claude (Funktionstiefe) — plus alles, was Claude & Co. **nicht** haben.
> Leitplanken: ultra-minimaler UI, Geschwindigkeit, Sicherheit, kein Dekorations-Kramaus.

Stand: 16.12.2026. Welle 0 ist ausgeliefert (siehe unten). Alles Weitere baut exakt auf dieser Basis.

---

## 0. Was heute schon läuft (Welle 0 — ausgeliefert)

| Baustein | Status |
|---|---|
| Seitenpanel im Chat (Toggle in der Dock-Leiste, gleitet rechts ein) | ✅ |
| Gedanken-Feed in einfacher Form („Reading x.rs“, „Changed y.html“, Fortschritt, Fehler, „Warte auf deine Freigabe“) — gespiegelt aus denselben Agent-Events wie der Chat, ohne neue Backend-Kosten | ✅ |
| Sandbox-Preview für generierte Websites: `iframe` mit `sandbox="allow-scripts"` — **kein** `allow-same-origin`, **keine** Top-Navigation. Die Vorschau kann weder auf die App noch auf Dateien zugreifen; sie ist ein Gast, kein Bewohner | ✅ |
| Live-Cursor **in** der Vorschau: injiziertes Tour-Skript fährt sichtbare Elemente der eigenen Seite an (Überschriften, Buttons, Bilder), tippt mit Puls-Ring an und klickt echte Buttons (`type=button`, Checkboxen) — gesteuert von den Action-/Result-Events des Laufs | ✅ |
| Host-Cursor über dem Panel: bewegt sich zu jedem Schritt (Feed-Eintrag / Vorschau), mit Absichts-Label wie „Reading …“ | ✅ |
| PDF & Dokumente: Dateikarte im Panel + Öffnen im System-Viewer (sichere Workspace-Datei, Extension-Allowlist, keine Symlink-Angriffe) | ✅ |
| Status im Panel-Kopf (Ready / Working / Finished / Waiting) + Sandbox-Hinweis permanent sichtbar | ✅ |
| Login-Fix: eigene Domain `code-regalyon.pages.dev` in der `open_url`-Allowlist (Desktop-Login-Buttons funktionieren gegen den echten Browser-Login) | ✅ |

Was Welle 0 **nicht** ist (ehrlich): echte Steuerung fremder Websites im Panel.
Externe Seiten lassen sich per `iframe` nicht zuverlässig einbetten (X-Frame-Options/CSP der fremden Seite) und nicht per Skript steuern. Dafür kommt Welle 1 (echte Browser-Sandbox).

---

## 1. Welle 1 — Echter Browser im Panel (Claude-Level Web-Arbeit)

Der Agent arbeitet auf echten Websites — sichtbar, klickbar, gestopptbar.

- **Eigene Sandbox-Browser-Instanz**: eingebettetes WebView2 mit **separatem Profil-Verzeichnis** (keine Cookies der Haupt-App, kein Login-State, kein Verlauf). Netzwerk nur über die Sandbox; Domains brauchen Freigabe (einmal pro Domain, speicherbar, jederzeit widerrufbar).
- **Agent-Browser-Tools** (Backend, `code-core`): `browser_open`, `browser_snapshot` (DOM als kompakte Struktur für das Modell), `browser_click` (Selector oder Sicht-Koordinate), `browser_type`, `browser_scroll`, `browser_wait`, `browser_screenshot`. Jeder Schritt erzeugt automatisch: Feed-Eintrag in einfacher Sprache, Screenshot-Beweis, Cursor-Bewegung im Panel.
- **Echter Cursor**: Cursor wird aus den echten Eingaben gefahren (CDP `Input.dispatchMouseEvent`) — Mauspfad sichtbar, Klicks mit Ring, Tippen mit blinkendem Indikator am Zielfeld, Scrollen mit sanfter Bewegung. Der Nutzer sieht **derselbe** Cursor, der tatsächlich klickt.
- **Sandbox-Grenze sichtbar machen**: Panel-Kopf zeigt live „Erlaubt: diese Domain · Dateien: nur Workspace · Netzwerk: an/aus“. Jede Grenze, die der Agent berührt, wird zu einer ruhigen Freigabe-Frage (nie automatisch).
- **Kill-Switch im Panel**: Ein Tap stoppt sofort Browser + Lauf (nicht erst „irgendwann“). Zusätzlich: automatischer Stopp bei Download-Versuch, Popup-Flut, oder Passwort-Feld-Erkennung (Formulare, die nach Credentials riechen, werden nie ausgefüllt).
- **Formular-Schutz**: Der Agent füllt nie Passwörter, OTPs oder Zahlungsfelder aus. Solche Felder werden im Panel markiert („geschütztes Feld — bitte selbst ausfüllen“), der Nutzer übernimmt manuell, der Agent wartet.
- **Download-Wache**: Downloads landen nur in einem Sandbox-Ordner im Workspace, nie im Download-Ordner des Nutzers; ausführbare Dateien werden blockiert und gemeldet.
- **Popups & neue Tabs**: Neue Fenster öffnen sich **innerhalb** der Sandbox als Mini-Karte im Panel („code hat ein neues Fenster geöffnet — ansehen / schließen“), nie als separates Systemfenster.
- **Geschwindigkeits-Budget**: Snapshot statt Voll-DOM ans Modell (Token-Kosten!), Caching pro Seite, Screenshot nur auf Anforderung/jeden N-ten Schritt. Ziel: Browser-Schritt < Modell-Rundezeit, kein Ruckeln.

## 2. Welle 2 — Dokumente & Medien direkt im Panel

- **PDF-Vorschau im Panel** (Renderer lokal, kein Upload): Seiten blättern, Text markieren, „an dieser Stelle ändern“ → der Agent bekommt die Stelle als Kontext. PDFs, die code erzeugt, erscheinen sofort mit Seitenzahl und Größe.
- **Dokument-Werkstatt**: Markdown/HTML/Text mit Live-Vorschau nebeneinander (rechts Vorschau, links Quelle, ein Regler dazwischen). Export: PDF, HTML, DOCX — alles lokal erzeugt, Vorschau = Ergebnis.
- **Tabellen-Vorschau**: CSV/XLSX als ruhige Tabelle, Sortieren/ Filtern nur Ansicht; „was auffällt“ vom Agenten markiert (Ausreißer, Summenfehler) statt Datenflut.
- **Bilder**: generierte/erzeugte Bilder groß im Panel, Vergleich „vorher/nachher“ per Wisch-Regler, 1-Klick-Übernahme in den Workspace.
- **Video** (Studio-Exporte): Vorschau direkt im Panel, Kapitelmarken aus dem Feed („bei 0:12 wird die Szene erstellt“) — Anklicken springt zur Stelle.
- **Audio**: Wellenform + Transkript-Zeilen synchron (klicken springt, abspielen hebt die Zeile hervor).

## 3. Welle 3 — Zeitreise, Beweis, Team

- **Schritt-Zeitstrahl (Session-Karte)**: links im Panel eine senkrechte ruhige Timeline aller Schritte des Laufs (Symbol + Kurztext + Kosten). Anklicken = Vorschau springt auf exakt diesen Stand (Dateibasiert: Snapshot des Workspace zu dem Zeitpunkt).
- **Fork von hier**: „Von diesem Schritt neu“ — neuer Chat-Kontext ab dort. Kein Prompt-Neuschreiben, kein Kontextverlust.
- **Beweis-Pack**: Jeder Schritt trägt Screenshot/Output-Hash. Ein Klick exportiert ein Audit-Paket (ZIP: Schritte, Screenshots, Diffs, Freigaben, Kosten) — für Kunden, Teams, Support. **Kein anderer Coding-Agent liefert das.**
- **Teilen (optional, später)**: Panel-Link auf denselben Stand (nur lesend, Ablaufzeit, Passwort möglich). Standard: privat, lokal.

---

## 4. Alleinstellungen — was **keine** AI da draußen hat

Diese Liste ist das Produkt. Sie wird in der UI sichtbar, nicht versteckt.

1. **Gedanken in einfacher Sprache, nicht Roh-Denke.**
   Andere zeigen Chain-of-Thought-Wüsten oder gar nichts. Wir übersetzen jeden Schritt in einen Satz Alltagssprache („Ich lese deine Preise, um das Angebot zu ändern“), mit Fortschritt („Schritt 4 von 9“), Zeitgefühl und Endzustand. Technische Details bleiben einen Klick entfernt — nicht im Weg.

2. **Sichtbare Sandbox-Grenze mit Live-Rechten.**
   Der Nutzer sieht permanent, was der Gast (Agent/Browser) darf: Domänen, Ordner, Netzwerk. Rechte sind pro Lauf sichtbar, widerrufbar, protokolliert. Claude arbeitet in einer Blackbox; wir zeigen den Glaskasten — von innen.

3. **Cursor mit Absicht.**
   Unser Cursor ist nicht nur ein Pfeil: er trägt ein kleines Label („suche den Preis“, „klicke auf Weiter“, „warte auf Ladebalken“). Man versteht *warum* er sich bewegt — das schafft Vertrauen auf Anhieb, besonders bei Web-Arbeit und Formularen.

4. **Live-Kostenampel pro Schritt.**
   Jeder Schritt zeigt Token + Euro (echter Preis der Route, kein Abo-Raten). Vor dem Start: Schätzung. Währenddessen: Verbrauchsbalken gegen das Tageslimit. Danach: exakte Abrechnung im Zeitstrahl. Nie wieder Kosten-Überraschung per Rechnung.

5. **Datenschutz-Ampel (lokal ↔ Cloud) pro Schritt.**
   Ein ruhiges Symbol zeigt, ob der Schritt lokal lief (Modell auf der Maschine / lokaler Tool) oder die Maschine verlassen hat (Cloud-Modell, Browser-Netz). Wer sensibel arbeitet, sieht es sofort — und kann Cloud-Schritte per Schalter ganz abschalten.

6. **Beweis statt Behauptung.**
   „Fertig“ heißt bei uns: Screenshot + Hash + Diff + Freigabe-Log am Schritt. Exportierbares Beweis-Pack (siehe Welle 3). Für Agenturen/Freelancer ein Verkaufsargument: dem Kunden zeigen, *was* die KI getan hat.

7. **Fehler-Erklärung + 1-Klick-Reparatur.**
   Schlägt ein Schritt fehl, steht im Feed nicht `ERR` sondern: „Die Datei fehlt — ich kann sie jetzt erstellen.“ mit Button. Kein Rätseln, kein Prompt-Basteln.

8. **Zeitreise-Fork.**
   Zurück zu Schritt 3, Variante ausprobieren, Rest des Laufs unverändert lassen. Die Arbeit bleibt; nur der Weg ändert sich. (Claude kennt das nicht; Chat-Verläufe sind linear.)

9. **Stopps, die wirklich stoppen.**
   Panel-Kill-Switch stoppt Browser, Tools und Lauf sofort und sauber (keine Geister-Aktionen danach). Zusätzlich: „Pausieren“ — Zustand einfrieren, später exakt da weitermachen.

10. **Ruhiges Panel statt Tool-Wüste.**
    Ein Screen, drei Zonen maximal: Vorschau oben, Feed unten, Status im Kopf. Keine 14 Tool-Icons, keine JSON-Tapeten. Wer Details braucht, klappt einen Schritt auf — sonst bleibt es lesbar wie ein Tagebuch.

## 5. Pain Points der Konkurrenz → unsere Antwort

| Problem heute | Bei anderen | Bei CODE |
|---|---|---|
| Agent arbeitet unsichtbar im Browser | Blackbox, Nutzer wartet blind | Sichtbarer Cursor + Feed, jederzeit Stopp |
| Falsche Seite / falscher Klick | Schaden schon passiert | Sandbox + Domänen-Freigabe vorher, Beweis-Screenshot pro Schritt |
| Tool-Calls als Textwüste | 200 Zeilen JSON im Chat | Ein Satz pro Schritt, Details aufklappbar |
| Kosten-Schock am Monatsende | Abo + versteckte Credits | Live-Kostenampel, Schätzung vor Start |
| Lange Tasks, Kontext verloren | Neu prompten, von vorn | Session-Karte + Fork ab beliebigem Schritt |
| PDFs/Docs umständlich erzeugen | Download, externes Tool, zurück | Werkstatt im Panel mit Live-Vorschau |
| Fehler ohne Erklärung | Stacktrace, Rätselraten | Satz + Reparatur-Button |
| „Hat die KI es wirklich getan?“ | Vertrauen ins Wort | Beweis-Pack mit Hashes & Screenshots |
| Datenschutz unklar | Marketing-Versprechen | Ampel pro Schritt, lokal/cloud sichtbar |
| Multi-Agent-Chaos | Viele Chats, kein Überblick | Panel zeigt alle Agenten als Spuren auf einer Timeline (Welle 3) |

## 6. Sicherheit des Seitenbereichs (nicht verhandelbar)

- Vorschau-Fenster: `sandbox` ohne `allow-same-origin`; Skripte aus der Vorschau erhalten **nie** Zugriff auf App-State, Dateien oder Konten. Kommunikation nur über unser Cursor-Protokoll (PostMessage mit festem Schema, unbekannte Nachrichten werden ignoriert).
- Browser-Sandbox (Welle 1): separates Profil, keine App-Cookies, Domänen-Allowlist mit Freigabe, Download-Wache, Credential-Feld-Erkennung, Kill-Switch.
- Datei-Öffnen aus dem Panel: nur Workspace-Pfade, keine Symlinks, Extension-Allowlist (pdf/html/md/txt/bilder/csv/json), Größe begrenzt.
- Externe URLs öffnen (System-Browser): nur auf Nutzer-Klick, nur `https`, niemals automatisch durch Agenten-Output.
- Alle Panel-Aktionen (Freigaben, Stopp, Fork) werden im Audit-Log des Laufs festgehalten — ohne Inhalte/Secrets.
- Feed-Texte rendern ausschließlich als Text (kein HTML aus Modell-Output), Länge begrenzt, keine Links aus dem Feed heraus klickbar.

## 7. Tempo & Gefühl (Qualitätsmaßstab)

- Panel öffnet in <100 ms (kein Lazy-Load-Gefühl), Feed-Einträge erscheinen ohne Layout-Sprung, Cursor-Bewegung 500–700 ms mit `--ease`, nie hüpfend.
- Kein Spinner-Theater: Status heißt „Working — Schritt 3“, nicht ein rotierender Ball.
- Alles Tastatur-erreichbar (Toggle, Schließen, Stopp), `prefers-reduced-motion` wird respektiert (Cursor springt statt zu gleiten).
- Helle/dunkle Themes, alle Panel-Farben aus den bestehenden CSS-Variablen — kein neuer Farbtopf.

## 8. Reihenfolge der Umsetzung (verbindlich)

1. **Welle 0** — Panel, Feed, Sandbox-Preview, Cursor-Tour, PDF-Karte, Login-Allowlist. *(ausgeliefert)*
2. **Welle 1** — Browser-Sandbox mit echten Agenten-Tools, echtem Cursor, Domänen-Freigabe, Kill-Switch, Formular-/Download-Wache.
3. **Welle 2** — PDF-Vorschau im Panel, Dokument-Werkstatt, Tabellen-/Bild-/Video-Vorschau.
4. **Welle 3** — Session-Karte, Zeitreise-Fork, Beweis-Pack-Export, Multi-Agent-Timeline.

Jede Welle wird erst ausgeliefert, wenn sie per CDP/DOM nachweislich funktioniert — keine Platzhalter, keine Attrappen.
