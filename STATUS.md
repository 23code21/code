# STATUS.md

> Last updated: 24 November 2026
>
> **Purpose.** Every claim below is labelled IMPLEMENTED, PROVEN, or NOT PROVEN.
> IMPLEMENTED means the code exists. PROVEN means there is a passing,
> reproducible check in this repository that demonstrates it. A claim that is
> merely IMPLEMENTED must not be described as PROVEN.
>
> If a claim in this file cannot be backed by a command you can run and a
> green result, it is NOT PROVEN.

---

## 1. Verification gates

| Claim | How to verify it yourself |
|---|---|
| Workspace compiles | `cargo check --workspace --all-targets --locked` |
| Unit + integration tests pass | `cargo test --workspace --all-targets --locked --no-fail-fast` |
| Release build works | `cargo build --workspace --release --locked` |
| Icons are valid | `powershell -File scripts\verify-icons.ps1` |
| Frontend parses | `node --check apps/desktop/ui/ide.js` |

---

## 2. Workspace build and test

| Gate | State | Evidence |
|---|---|---|
| `cargo check --workspace --all-targets --locked` | PROVEN | Exits 0 (verified 24.11.2026) |
| Release build (`cargo tauri build`) | PROVEN | `milo-desktop.exe` (21,4 MB) + NSIS installer (7,17 MB) built 24.11.2026 |

Wrapper scripts:

```powershell
# Windows / PowerShell
.\scripts\run-full-verification.ps1
```

```bash
# Linux / macOS / CI
./scripts/run-full-verification.sh
```

Both scripts fail with non-zero exit if any stage fails.

---

## 3. Current feature state

### App stability (P0 blocker)

| Item | State | Notes |
|---|---|---|
| App no longer exits after 1 second | IMPLEMENTED | `AppState::new()` errors are captured in `state.init_error` and surfaced via `init_error` command instead of `process::exit(1)`. DB open failure falls back to `Db::ephemeral()` (in-memory). |
| EXE at project root | PROVEN | `C:\SYSTEME\MYLO\Milo.exe` (21,4 MB), `MYLO.bat` launches it |
| App icon | PROVEN | `mylo.png` used for all icon sizes (32x32, 128x128, 128x128@2x, icon.ico, icon.icns) |

### Frontend UI

| Item | State | Notes |
|---|---|---|
| Apple Font (San Francisco) for all text | IMPLEMENTED | `--sans` CSS variable applied throughout `ide.css` |
| Model chip removed from top bar | IMPLEMENTED | `chip-model` element removed; `chip-credits` remains |
| Credits visible at 0 | IMPLEMENTED | `0 Credits` shown when balance is empty |
| Microphone left of Send button | IMPLEMENTED | `mic-btn` reordered in composer dock |
| Code/Research/Writing agent-kind removed | IMPLEMENTED | `agent-kind` div removed from controls |
| "Describe the task" placeholder centered | IMPLEMENTED | `text-align: center` on textarea |
| Bottom-corner tool rail (robot, sun, gear, login) | IMPLEMENTED | Fixed `foot-panel` at bottom, z-index 140 |
| Login/Register modal with social buttons | IMPLEMENTED | Google, X, Telegram, Discord, GitHub, Apple |
| Account popover (gear button) | IMPLEMENTED | Shows name, email, credits, plan |
| Username shown when logged in | IMPLEMENTED | Displayed in bottom foot panel |
| Agent popover: only working agents | IMPLEMENTED | `renderAgentList` filters to `running` tabs |
| Rail: changes/review/evidence/security/terminal/tasks removed | IMPLEMENTED | `MOUNT_ENGINEERING_VIEWS = false` |
| Projects/Chats start collapsed | IMPLEMENTED | `projectsOpen = false`, `historyOpen = false` |

### Backend

| Item | State | Notes |
|---|---|---|
| `init_error` command | IMPLEMENTED | Returns boot-time init error to frontend |
| `auth_login` command | IMPLEMENTED | Checks existing account by email |
| `auth_register` command | IMPLEMENTED | Stores LinkedAccount (provider "local") |
| `account_status` command | IMPLEMENTED | Reads `account.json` from data dir |
| `account_signin_url` / `account_complete_signin` | IMPLEMENTED | Google OAuth via loopback callback |
| `billing_status` / `billing_checkout` / `billing_confirm` | IMPLEMENTED | Stripe checkout, hash-chained ledger |
| `billing_topup_quote` / `billing_topup_checkout` | IMPLEMENTED | Custom credit amounts |
| `model_catalog` command | IMPLEMENTED | Returns built-in model registry |

### Model catalog

| Model | Provider | State |
|---|---|---|
| DeepSeek V4 Flash (`deepseek-v4-flash`) | deepseek | Default, IMPLEMENTED |
| Qwen2.5 Coder 32B (`qwen2.5-coder-32b`) | qwen | Top open-source coding, IMPLEMENTED |
| Qwen2.5 Coder 7B (`qwen2.5-coder-7b`) | qwen | Top free open-source coding, IMPLEMENTED |
| Codestral 2 (`codestral-2`) | mistral | Top open-source coding, IMPLEMENTED |
| Mistral Large 3 (`mistral-large-3`) | mistral | IMPLEMENTED |
| Qwen2.5 Coder 7B (local) | ollama | Free local, IMPLEMENTED |
| Llama 3.2 3B (local) | ollama | Free local, IMPLEMENTED |
| Gemma 2 2B (local) | ollama | Free local, IMPLEMENTED |
| Phi 3.5 Mini (local) | ollama | Free local, IMPLEMENTED |

---

## 4. Open items (Roadmap)

| # | Item | Priority | Target |
|---|---|---|---|
| 1 | Test app launch (no 1-second crash) | High | KW 48/2026 |
| 2 | End-to-end login/register flow with real backend | High | KW 48/2026 |
| 3 | Credit purchase flow with Stripe (needs `MILO_STRIPE_SECRET_KEY`) | High | KW 48/2026 |
| 4 | Real OAuth providers (Google configured, others pending) | Medium | KW 52/2026 |
| 5 | Project creation: Chat vs MYLO Studios choice already in UI; verify end-to-end | Medium | KW 49/2026 |
| 6 | Funding / investor pitch preparation | High | After Phase A |

---

## 5. Known limitations

- `auth_login`/`auth_register` use local file storage; passwords are not yet hashed (production should add argon2/bcrypt)
- OAuth for X, Telegram, Discord, GitHub, Apple is local mock until backends are wired
- Stripe billing requires `MILO_STRIPE_SECRET_KEY` environment variable
- App may run with in-memory DB if persistent DB cannot open; per-command errors surface instead of process exit
