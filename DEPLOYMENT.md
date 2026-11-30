# code Production Deployment Configuration

## Required Environment Variables

### Core Application
| Variable | Description | Required | Default |
|----------|-------------|----------|---------|
| `CODE_RUNTIME_DIR` | Base directory for runtime data | Yes | - |
| `CODE_STATE_DIR` | Directory for persistent state (DB, account, etc.) | Yes | - |
| `CODE_CHECKPOINT_DIR` | Directory for agent checkpoints | Yes | - |
| `CODE_LOG` | Log level (trace, debug, info, warn, error) | No | info |
| `CODE_SANDBOX_STRICT` | Enable strict sandbox mode (true/false) | No | false |
| `CODE_SANDBOX_MEMORY_MIB` | Sandbox memory limit in MiB | No | 1024 |
| `CODE_SANDBOX_PROCESS_LIMIT` | Max processes in sandbox | No | 64 |
| `CODE_DEFAULT_BACKEND` | Default execution backend (local, firecracker, qemu) | No | local |
| `CODE_FIRECRACKER_BIN` | Path to firecracker binary | No | - |
| `CODE_QEMU_BIN` | Path to qemu binary | No | - |
| `CODE_CONTAINER_RUNTIME` | Container runtime (docker, podman) | No | docker |
| `CODE_CONTAINER_IMAGE` | Base container image | No | - |

### DeepSeek / Model Providers
| Variable | Description | Required | Default |
|----------|-------------|----------|---------|
| `CODE_DEEPSEEK_KEY` | DeepSeek API key (primary model) | Yes | - |
| `CODE_DEEPSEEK_BASE_URL` | DeepSeek API base URL | No | https://api.deepseek.com |
| `CODE_DEEPSEEK_TIMEOUT_SECS` | Request timeout in seconds | No | 60 |
| `CODE_DEEPSEEK_MODEL` | Model name | No | deepseek-v4-flash-1017 |
| `CODE_SPARK_KEY` | iFlytek Spark API key | No | - |
| `CODE_SPARK_BASE_URL` | Spark API base URL | No | - |
| `CODE_MOONSHOT_KEY` | Moonshot (Kimi) API key | No | - |
| `CODE_MOONSHOT_BASE_URL` | Moonshot API base URL | No | - |
| `CODE_MOONSHOT_MODEL` | Moonshot model name | No | - |
| `CODE_FREE_MODEL_BASE_URL` | Free model (Ollama) base URL | No | http://127.0.0.1:11434 |
| `CODE_FREE_MODEL` | Free model name | No | llama3.2 |
| `CODE_FREE_MODEL_KEY` | Free model API key (if needed) | No | - |

### Google OAuth (Sign-in)
| Variable | Description | Required | Default |
|----------|-------------|----------|---------|
| `CODE_GOOGLE_CLIENT_ID` | Google OAuth client ID | No* | - |
| `CODE_GOOGLE_CLIENT_SECRET` | Google OAuth client secret | No* | - |
| `CODE_GOOGLE_REDIRECT_PORT` | Loopback port for OAuth callback | No | 17123 |

*Required only if Google sign-in is enabled.

### Stripe Billing
| Variable | Description | Required | Default |
|----------|-------------|----------|---------|
| `CODE_STRIPE_SECRET_KEY` | Stripe secret key (sk_live_...) | Yes* | - |
| `CODE_STRIPE_PUBLISHABLE_KEY` | Stripe publishable key (pk_live_...) | Yes* | - |
| `CODE_STRIPE_PRICE_PLUSPLUSPLUS_MONTHLY` | Stripe Price ID for +++ 5000€/mo (monthly) | Yes* | - |
| `CODE_STRIPE_PRICE_PLUSPLUSPLUS_YEARLY` | Stripe Price ID for +++ 48000€/yr (yearly, 20% off) | Yes* | - |
| `CODE_STRIPE_PRICE_PLUSPLUS_MONTHLY` | Stripe Price ID for ++ 10000€/mo (monthly) | Yes* | - |
| `CODE_STRIPE_PRICE_PLUSPLUS_YEARLY` | Stripe Price ID for ++ 96000€/yr (yearly, 20% off) | Yes* | - |
| `CODE_STRIPE_PRICE_PLUS_MONTHLY` | Stripe Price ID for + 25000€/mo (monthly) | Yes* | - |
| `CODE_STRIPE_PRICE_PLUS_YEARLY` | Stripe Price ID for + 240000€/yr (yearly, 20% off) | Yes* | - |
| `CODE_STRIPE_PRICE_CUSTOM_1` | Stripe Price ID for custom credit top-up | No | - |
| `CODE_BILLING_SUCCESS_URL` | Redirect URL after successful checkout | No | - |
| `CODE_BILLING_CANCEL_URL` | Redirect URL after cancelled checkout | No | - |

*Required only if billing is enabled.

### Security
| Variable | Description | Required | Default |
|----------|-------------|----------|---------|
| `CODE_SIGNING_KEY` | Path to Ed25519 signing key for releases | No | - |
| `CODE_KILL_SWITCH_FILE` | Path to kill switch file (if exists, blocks all operations) | No | - |
| `CODE_POLICY_STORE` | Path to policy store | No | - |

### Organization
| Variable | Description | Required | Default |
|----------|-------------|----------|---------|
| `CODE_ORG_ID` | Organization ID for team features | No | - |
| `CODE_TEAM_ID` | Team ID for team features | No | - |

### CI/CD (GitHub Actions)
| Variable | Description | Required | Default |
|----------|-------------|----------|---------|
| `TAURI_SIGNING_PRIVATE_KEY` | Tauri code signing private key (base64) | Yes* | - |
| `TAURI_SIGNING_KEY_PASSWORD` | Password for signing key | Yes* | - |

*Required for signed releases.

## Subscription Tiers (Custom: +++ 5000€, ++ 10000€, + 25000€)

| Tier | Monthly Price | Yearly Price (20% off) | Monthly Credits | Yearly Credits | DeepSeek Value (mo/yr) | Platform Margin (mo/yr) | Custom Models | Priority Support |
|------|---------------|------------------------|-----------------|----------------|------------------------|-------------------------|---------------|------------------|
| Free | €0 | — | 0 | 0 | 0 | 0 | ❌ | ❌ |
| +++ | €5000 | €48000/yr | 5,000,000,000 µ€ | 60,000,000,000 µ€ | 3,750M / 45,000M µ€ | 1,250M / 15,000M µ€ (25%) | ✅ | ✅ |
| ++ | €10000 | €96000/yr | 10,000,000,000 µ€ | 120,000,000,000 µ€ | 7,500M / 90,000M µ€ | 2,500M / 30,000M µ€ (25%) | ✅ | ✅ |
| + | €25000 | €240000/yr | 25,000,000,000 µ€ | 300,000,000,000 µ€ | 18,750M / 225,000M µ€ | 6,250M / 75,000M µ€ (25%) | ✅ | ✅ |

## Platform Fee Logic

- **DeepSeek V4.1-Flash-1017**: Primary model at $0.00014/1K input, $0.00028/1K output
- **Markup**: 3333 bps (33.33%) → yields 25% platform fee
- **Formula**: `platform_fee = total_cost * 0.25`, `model_cost = total_cost * 0.75`

## Custom Model Building

- **Gate**: +++ tier (€5000/mo) required
- **Base Model**: Must use DeepSeek Flash v4.1
- **Dataset**: Must provide validated dataset ID
- **API**: `model_create_custom(name, dataset_id, base_model)`

## Model Catalog

1. **DeepSeek Flash v4.1** — Main model, free with daily limits (50 req / 200k tokens)
2. **DeepSeek V4.1-Flash-1017** — New enhanced Flash model, subscriber only
3. **DeepSeek V4.1** — Subscriber model, deeper reasoning
4. **Seedance 2.5 (Eco)** — Cloud video generation, marked as Cloud

## Webhook Endpoints (Stripe)

Configure in Stripe Dashboard:
- `POST /api/webhook/stripe` - Handle checkout.session.completed, customer.subscription.updated, invoice.payment_failed
- Webhook signing secret: `whsec_SxRACSjvFQZXImeqASspoUjVsuAiPeaR`

## Deployment Checklist

- [ ] Set all required environment variables
- [ ] Configure Google OAuth in Google Cloud Console
- [ ] Configure Stripe products and prices (3 tiers × 2 cycles = 6 prices)
- [ ] Set up Stripe webhooks
- [ ] Generate and configure Tauri signing keys
- [ ] Configure GitHub Actions secrets
- [ ] Test OAuth flow end-to-end
- [ ] Test Stripe checkout flow end-to-end
- [ ] Verify custom model building (+++ tier)
- [ ] Run full CI/CD pipeline on tag push