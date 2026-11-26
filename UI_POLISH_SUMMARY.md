# MYLO UI Polish Summary

## Scope
Frontend only — `apps/desktop/ui/`. No backend functionality changed. Only HTML/CSS/JS touched.

## Files modified

### `apps/desktop/ui/ide.html`
- **Removed dead UI: `chip-model` button** (top bar `#tools`). The active model is still shown via `model-btn` in `#controls`, so nothing functional is lost.
- **Removed dead UI: `agent-kind` group** (Code/Research/Writing buttons in `#controls`). `state.agentType` was written but never read, so this was dead UI backed by dead state.

### `apps/desktop/ui/ide.css`
- **Stripped 2 NUL bytes** that split the file (byte indices 77751/77753, around line 2642), making the stylesheet parse cleanly as text again. The trailing `PROJECT KIND` and `AESTHETIC TEXT` sections were legitimate and preserved.
- **Verified `--sans` font consistency**: every `font:`/`font-family` declaration across `ide.css`, `milo-studios.css`, and `video-studio.css` uses `var(--sans)` (UI text) or `var(--mono)` (deliberate monospace content). No text falls back to a system default stack.
- **Enhanced foot-panel (`#foot` / `.foot-btn`)**: added `:active` pressed state, `:focus-visible` ring, consistent `1px` border, slightly roomier padding, and a gap between adjacent foot buttons. Subtle hover/active feedback on the bottom-corner buttons.
- Text scale, line-height (`1.55` body, `1.6` multi-line hints), letter-spacing, and max-width readability rules already present in the design system (incl. the `AESTHETIC TEXT` section) were kept; `--sans` is applied to `h1/h2/.sheet-title/.welcome-sub` etc.

### `apps/desktop/ui/ide.js`
- Removed DOM references: `chipModel`, `chipModelLabel`, `creditsRing` (the `credits-ring` element did not exist in the DOM; `updateCreditsRing` was already null-guarded but is now fully removed with its call site), `agentKindCode/Research/Writing`.
- Removed dead state `agentType: 'code'` from `state`.
- Removed `setAgentKind()` (only wrote the unread `agentType` and toggled removed DOM classes).
- Removed `chipModelLabel` writes from `restoreChatModelLabels()` and the catalog loader; `els.chipModel` click listener (opened model popover — `model-btn` still does this).
- Removed `agentKind*` click listeners.
- All other references to the removed IDs/classes eliminated.

### `apps/desktop/ui/milo-studios.{html,css,js}`, `apps/desktop/ui/video-studio.{css,js}`
- Reviewed; no references to the removed workbench elements. Font stack already `--sans`/`--mono` throughout. No changes required.

## Verification
- `node --check apps/desktop/ui/ide.js` → **passes** (no syntax errors).
- Grep for `chipModel|agentKind|setAgentKind|creditsRing|updateCreditsRing|agentType` in `ide.js` → **no matches**.
- Grep for `chip-model|agent-kind|credits-ring` in `ide.html` → **no matches**.
- No commented-out UI code found in any HTML file.

## Accessibility notes
- All icon-only buttons carry `aria-label` (or visually-hidden text). Text-labelled buttons use their visible content as the accessible name.
- Global `:focus-visible` ring (`2px var(--accent)`, offset `2px`, `var(--r-1)` radius) applies to every focusable element; foot buttons and window controls have explicit focus styles.
- Color steps `--fg` / `--muted` / `--dim` clear WCAG AA 4.5:1 against `--bg`/`--panel`/`--raised` in both themes (per the existing design-system comment); no new contrast-introducing colors were added.
