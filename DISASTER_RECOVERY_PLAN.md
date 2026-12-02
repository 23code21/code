# Disaster Recovery Plan — code

**Version:** 1.0  
**Last Updated:** 2026-12-01  
**Owner:** Platform Team  
**Review Cycle:** Quarterly

---

## 1. SYSTEM OVERVIEW

| Component | Technology | RTO | RPO |
|-----------|------------|-----|-----|
| Website (Cloudflare Pages) | Static + Functions | 5 min | 0 (git) |
| API (Cloudflare Workers) | Edge Functions | 2 min | 0 (git) |
| Database (SQLite) | Local file | 30 min | 24 hours |
| Evidence Bundles | Local FS + S3 | 1 hour | 1 hour |
| Attestation Keys | Local FS + S3 | 1 hour | 0 |
| Stripe Data | Stripe Dashboard | N/A | N/A (source of truth) |

---

## 2. INCIDENT CLASSIFICATION

| Severity | Definition | Response Time | Escalation |
|----------|------------|---------------|------------|
| SEV-1 | Complete outage (API + Website down) | 15 min | Page on-call + CTO |
| SEV-2 | Partial outage (API down, Website up) | 30 min | Page on-call |
| SEV-3 | Degraded performance (p99 > 2s) | 2 hours | Ticket + Slack |
| SEV-4 | Minor issue (non-critical feature) | Next business day | Ticket |

---

## 3. RUNBOOKS

### 3.1 Website Down (Cloudflare Pages)

**Symptoms:** `code-regalyon.pages.dev` returns 5xx or times out

**Diagnosis:**
```bash
# Check Cloudflare status
curl -I https://code-regalyon.pages.dev/api/health/live

# Check Pages deployment status
wrangler pages deployment list --project-name=code
```

**Resolution:**
1. If deployment failed: `wrangler pages deploy public --project-name=code`
2. If Functions error: Check Cloudflare dashboard → Workers & Pages → Functions logs
3. If DNS issue: Verify `code-regalyon.pages.dev` CNAME in Cloudflare DNS

**Rollback:**
```bash
# Rollback to previous deployment
wrangler pages deployment rollback --project-name=code
```

---

### 3.2 API Down (Cloudflare Workers)

**Symptoms:** `/api/*` returns 5xx, health checks fail

**Diagnosis:**
```bash
# Check Worker status
curl -I https://code-regalyon.pages.dev/api/health/live
curl -I https://code-regalyon.pages.dev/api/health/ready

# View logs
wrangler tail --format=pretty
```

**Resolution:**
1. Check Worker CPU/memory limits in dashboard
2. Verify KV/D1 bindings if used
3. Rollback: `wrangler rollback` or redeploy previous version
4. If Stripe webhook failing: Verify `STRIPE_WEBHOOK_SECRET` in env vars

---

### 3.3 Database Corruption / Loss

**Symptoms:** SQLite errors, `code.db` missing, integrity check fails

**Diagnosis:**
```bash
sqlite3 /var/lib/code/code.db "PRAGMA integrity_check;"
```

**Resolution:**
1. Stop services: `systemctl stop code-*`
2. Restore from latest backup:
   ```bash
   /opt/code/scripts/restore.sh latest
   ```
3. Verify: `sqlite3 /var/lib/code/code.db "PRAGMA integrity_check;"`
4. Restart services: `systemctl start code-*`

**RPO:** 24 hours (daily backups at 02:00 UTC)

---

### 3.4 Evidence Bundle Loss

**Symptoms:** `code evidence verify` fails, bundles missing

**Resolution:**
1. Restore from S3:
   ```bash
   aws s3 sync s3://${BACKUP_S3_BUCKET}/code/ /var/lib/code/ --exclude "*" --include "evidence/*"
   ```
2. Verify chain: `code evidence verify --all`

**RPO:** 1 hour (continuous sync to S3)

---

### 3.5 Attestation Key Compromise / Loss

**Symptoms:** `code release verify` fails, new releases untrusted

**Resolution:**
1. **IMMEDIATE:** Revoke compromised key in GitHub releases
2. Generate new key pair on secure runner (>50GB):
   ```bash
   cargo tauri signer generate -p "code-signing-2026" -w "./tauri-keys-new" --force
   ```
3. Update GitHub secrets: `TAURI_PRIVATE_KEY`, `TAURI_PUBLIC_KEY`
4. Sign and publish new release
5. Notify users via in-app banner + email

**RPO:** 0 (keys never rotate automatically)

---

### 3.6 Stripe Webhook Failure

**Symptoms:** Subscriptions not activating, credits not granted

**Diagnosis:**
```bash
# Check Stripe dashboard → Developers → Webhooks
# Look for failed deliveries to /api/stripe/webhook
```

**Resolution:**
1. Verify `STRIPE_WEBHOOK_SECRET` matches
2. Check Function logs for errors
3. Replay failed events from Stripe dashboard
4. Manually reconcile: `code billing reconcile`

---

### 3.7 Complete Region Outage (Cloudflare)

**Symptoms:** All Cloudflare services unavailable

**Resolution:**
1. Deploy to backup provider (Vercel/Netlify) from same git repo
2. Update DNS to point to backup (TTL 60s)
3. Configure Stripe webhook to new endpoint
4. Estimated recovery: 30 minutes

---

## 4. BACKUP STRATEGY

### 4.1 Schedule
| Data | Frequency | Retention | Location |
|------|-----------|-----------|----------|
| SQLite DB | Daily 02:00 UTC | 30 days | Local + S3 (IA) |
| Evidence bundles | Continuous (on write) | 1 year | Local + S3 (Standard) |
| Attestation keys | On change | Forever | Local + S3 (Glacier) |
| Settings | On change | 30 days | Local + S3 |
| Git repo | Continuous | Forever | GitHub + mirror |

### 4.2 Backup Verification
- **Weekly:** Automated restore test in staging
- **Monthly:** Full DR drill (see Section 6)
- **Quarterly:** Cross-region restore test

---

## 5. MONITORING & ALERTING

### 5.1 Critical Alerts (PagerDuty)
- API health `/ready` failing > 1 min
- Website returning 5xx > 1%
- Database integrity check failure
- Stripe webhook failure rate > 5%
- Evidence verification failure

### 5.2 Warning Alerts (Slack)
- API p99 latency > 1s
- Database size > 80% disk
- Evidence bundles > 10GB
- Backup job failure
- SSL cert expiry < 30 days

### 5.3 Dashboards
- **Grafana/Cloudflare:** `https://dash.cloudflare.com/` (API metrics)
- **Stripe:** `https://dashboard.stripe.com/` (billing metrics)
- **Custom:** `/api/admin/health` (internal diagnostics)

---

## 6. DR DRILL PROCEDURE

**Frequency:** Monthly  
**Duration:** ~2 hours  
**Participants:** Platform team + 1 developer

### Steps:
1. **Announce** drill in #platform channel
2. **Snapshot** production (read-only)
3. **Deploy** to staging environment from backup
4. **Verify**:
   - [ ] Website loads
   - [ ] API health checks pass
   - [ ] Auth flow works (Google OAuth)
   - [ ] Billing checkout works (Stripe test mode)
   - [ ] Evidence verification passes
   - [ ] Release signing works
5. **Document** RTO/RPO actuals
6. **Update** runbooks with findings
7. **Cleanup** staging

---

## 7. CONTACTS

| Role | Primary | Secondary |
|------|---------|-----------|
| On-call Engineer | @platform-oncall | @dev-lead |
| Engineering Lead | Paweł Walawski | — |
| Stripe Contact | stripe-support@code.local | — |
| Cloudflare Support | Enterprise support portal | — |
| Legal/Compliance | dpo@code.local | — |

---

## 8. POST-INCIDENT PROCESS

1. **Incident declared** → Start timeline document
2. **Mitigation** → Restore service per runbook
3. **Root cause analysis** → Within 48 hours
4. **Postmortem** → Blameless, shared with team
5. **Action items** → Tracked in GitHub Issues
6. **Runbook update** → Within 1 week

---

## 9. TESTING CHECKLIST (PRE-DEPLOY)

- [ ] `cargo test --workspace` passes
- [ ] `cargo clippy --workspace -- -D warnings` clean
- [ ] `code.exe doctor` exits 0
- [ ] `code.exe isolation` shows os_sandbox available
- [ ] Website builds: `cd website && node build.js`
- [ ] Health endpoints return 200
- [ ] Stripe webhook test event processed
- [ ] Google OAuth redirect works
- [ ] Backup/restore drill passed this month
- [ ] DR drill passed this quarter

---

*Document controlled by Platform Team. Changes require approval from Engineering Lead.*