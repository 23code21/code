# Monitoring Runbook — code

**Version:** 1.0  
**Last Updated:** 2026-12-01  
**Owner:** Platform Team

---

## 1. KEY METRICS & THRESHOLDS

### 1.1 API Health (Cloudflare Workers)

| Metric | Warning | Critical | Source |
|--------|---------|----------|--------|
| Availability | < 99.9% | < 99.5% | Cloudflare Analytics |
| p50 Latency | > 200ms | > 500ms | Cloudflare Analytics |
| p99 Latency | > 1s | > 2s | Cloudflare Analytics |
| Error Rate (5xx) | > 0.1% | > 1% | Cloudflare Analytics |
| CPU Time | > 50ms | > 100ms | Cloudflare Workers Metrics |

### 1.2 Website (Cloudflare Pages)

| Metric | Warning | Critical | Source |
|--------|---------|----------|--------|
| Availability | < 99.99% | < 99.9% | Cloudflare Analytics |
| TTFB | > 200ms | > 500ms | Cloudflare Analytics |
| LCP | > 2.5s | > 4s | Web Vitals |
| CLS | > 0.1 | > 0.25 | Web Vitals |

### 1.3 Billing (Stripe)

| Metric | Warning | Critical | Source |
|--------|---------|----------|--------|
| Webhook Success Rate | < 99% | < 95% | Stripe Dashboard |
| Failed Payments | > 5% | > 10% | Stripe Dashboard |
| Subscription Churn | > 3%/mo | > 5%/mo | Stripe Dashboard |
| API Latency (Stripe) | > 1s | > 3s | Stripe Dashboard |

### 1.4 Application (Internal)

| Metric | Warning | Critical | Source |
|--------|---------|----------|--------|
| Evidence Verification Failures | > 0/day | > 0/hour | `/api/admin/health` |
| Credit Settlement Failures | > 0/day | > 0/hour | `/api/admin/health` |
| Database Size | > 500MB | > 1GB | SQLite |
| Evidence Bundles | > 5GB | > 10GB | FS |

---

## 2. ALERT ROUTING

### 2.1 PagerDuty (Critical - Page Immediately)
```
Service: code-production
Escalation Policy:
  1. On-call Engineer (0 min)
  2. Engineering Lead (15 min)
  3. CTO (30 min)

Alerts:
  - API /health/ready failing > 1 min
  - Website 5xx rate > 1% for 5 min
  - Database integrity check failure
  - Stripe webhook failure rate > 5%
  - Evidence verification failure (any)
  - Release signing failure
```

### 2.2 Slack #alerts-warning (Warning - Notify in Channel)
```
Channel: #alerts-warning
Alerts:
  - API p99 latency > 1s for 10 min
  - Database size > 80% disk
  - Evidence bundles > 10GB
  - Backup job failure
  - SSL cert expiry < 30 days
  - Stripe failed payment rate > 5%
  - New user signup drop > 50% vs baseline
```

### 2.3 Slack #metrics (Info - Daily Digest)
```
Channel: #metrics
Schedule: Daily 09:00 UTC
Content:
  - Yesterday's API stats (requests, latency, errors)
  - Billing summary (new subs, churn, MRR)
  - Active users (DAU/MAU)
  - Evidence bundles created
  - Deploy count
```

---

## 3. DASHBOARDS

### 3.1 Cloudflare Dashboard
**URL:** https://dash.cloudflare.com/  
**Key Views:**
- Workers & Pages → code → Analytics
- Workers & Pages → code → Functions → Invocations/Errors/Latency
- Analytics → Web Analytics → code-regalyon.pages.dev

### 3.2 Stripe Dashboard
**URL:** https://dashboard.stripe.com/  
**Key Views:**
- Developers → Webhooks → /api/stripe/webhook
- Payments → Failed
- Billing → Subscriptions → Churn

### 3.3 Internal Admin Dashboard
**URL:** https://code-regalyon.pages.dev/admin (auth required)  
**Endpoint:** `/api/admin/health`  
**Metrics:**
- System health (latency, errors, uptime, deploys)
- Revenue by plan
- User/team tables
- Recent errors

### 3.4 Custom Grafana (Optional)
If self-hosted monitoring:
- Import Cloudflare Workers dashboard
- Add SQLite exporter for DB metrics
- Add Node exporter for host metrics

---

## 4. INCIDENT RESPONSE

### 4.1 Severity Definitions

| Severity | Description | Examples |
|----------|-------------|----------|
| SEV-1 | Customer-facing outage | API down, Website down, Payments failing |
| SEV-2 | Major degradation | p99 > 2s, Auth broken, Billing broken |
| SEV-3 | Minor degradation | p99 > 1s, Non-critical feature broken |
| SEV-4 | Low priority | Cosmetic, docs, internal tooling |

### 4.2 Response Process

**SEV-1/2:**
1. On-call paged → Acknowledge within 5 min
2. Open incident channel: `#incident-YYYYMMDD-XXX`
3. Post status: "Investigating [service] - [impact]"
4. Debug using runbooks (Section 3 of DR Plan)
5. Mitigate → Restore service
6. Post status: "Resolved - monitoring"
7. Schedule postmortem within 48h

**SEV-3/4:**
1. Create GitHub Issue with `incident` label
2. Assign to relevant team
3. Fix in next sprint or hotfix
4. Close with resolution note

### 4.3 Communication Templates

**Initial (SEV-1/2):**
```
🚨 INCIDENT: [Service] - [Impact]
Status: Investigating
Impact: [User-facing impact]
Start: [Timestamp]
Lead: @oncall
Channel: #incident-YYYYMMDD-XXX
```

**Update (every 15 min):**
```
🔄 UPDATE: [Service]
Status: [Investigating/Mitigating/Monitoring]
Progress: [What we know / what we're doing]
ETA: [If known]
```

**Resolution:**
```
✅ RESOLVED: [Service]
Root Cause: [Brief]
Impact Duration: [Start] → [End]
Postmortem: [Link to GitHub Issue]
```

---

## 5. DEBUGGING QUICK REFERENCE

### 5.1 Check API Health
```bash
# Liveness
curl https://code-regalyon.pages.dev/api/health/live

# Readiness (dependencies)
curl https://code-regalyon.pages.dev/api/health/ready

# Detailed (admin)
curl -H "Authorization: Bearer $ADMIN_TOKEN" https://code-regalyon.pages.dev/api/health/details
```

### 5.2 View Worker Logs
```bash
# Real-time
wrangler tail --format=pretty

# Filter by level
wrangler tail --format=pretty --grep "ERROR"

# Last 100 lines
wrangler tail --format=pretty --once | tail -100
```

### 5.3 Check Stripe Webhooks
```bash
# List recent events
stripe events list --limit 20

# Get specific event
stripe events retrieve evt_xxx

# Replay failed webhook
stripe webhook_endpoints retry we_xxx --event evt_xxx
```

### 5.4 Database Diagnostics
```bash
# Integrity
sqlite3 /var/lib/code/code.db "PRAGMA integrity_check;"

# Size
ls -lh /var/lib/code/code.db

# Analyze
sqlite3 /var/lib/code/code.db "ANALYZE;"

# Vacuum (reclaim space)
sqlite3 /var/lib/code/code.db "VACUUM;"
```

### 5.5 Evidence Verification
```bash
# Verify all
code evidence verify --all

# Verify specific
code evidence verify --run-id run-xxx

# Check chain
code evidence chain --head
```

---

## 6. ON-CALL HANDOFF CHECKLIST

**Weekly (Monday 09:00 UTC):**

- [ ] Review open incidents from past week
- [ ] Check backup job logs (last 7 days)
- [ ] Verify Stripe webhook health
- [ ] Review error rate trends
- [ ] Check disk space on all servers
- [ ] Verify SSL cert expiry dates
- [ ] Update on-call schedule in PagerDuty
- [ ] Sync with secondary on-call

**Daily (09:00 UTC):**

- [ ] Check overnight alerts
- [ ] Review deploy logs
- [ ] Check billing metrics (new MRR, churn)
- [ ] Verify evidence verification passing
- [ ] Quick scan of error logs

---

## 7. USEFUL QUERIES

### 6.1 Cloudflare Workers Analytics (GraphQL)
```graphql
query {
  viewer {
    accounts(filter: {accountTag: "YOUR_ACCOUNT"}) {
      workersInvocationsAdaptive(
        limit: 100
        filter: {scriptName: "code", datetime_geq: "2026-12-01T00:00:00Z"}
      ) {
        datetimeFiveMinutes
        sum { requests errors subrequests }
        quantiles { p50 p99 }
      }
    }
  }
}
```

### 6.2 Stripe Sigma (Failed Webhooks)
```sql
SELECT
  event_id,
  type,
  created,
  livemode
FROM webhook_events
WHERE status = 'failed'
  AND created >= date_sub(current_date, 7)
ORDER BY created DESC
LIMIT 50;
```

---

## 8. CONTACTS

| System | Contact | Escalation |
|--------|---------|------------|
| Cloudflare | Enterprise Support | dash.cloudflare.com/support |
| Stripe | Support Dashboard | support.stripe.com |
| GitHub | GitHub Support | support.github.com |
| DNS (Cloudflare) | DNS Analytics | dash.cloudflare.com/dns |

---

*Keep this runbook updated. Last review: 2026-12-01*