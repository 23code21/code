# Compliance Checklist — code

**Version:** 1.0  
**Last Updated:** 2026-12-01  
**DPO:** Paweł Walawski (privacy@code.local)  
**Review Cycle:** Quarterly

---

## 1. GDPR COMPLIANCE (EU 2016/679)

### 1.1 Lawful Basis Documentation ✅
| Processing Activity | Lawful Basis (Art. 6) | Documented |
|---------------------|----------------------|------------|
| Account authentication | Contract (b) | ✅ Privacy Policy §3 |
| Billing & payments | Contract (b) | ✅ Privacy Policy §3 |
| Fraud prevention | Legitimate Interest (f) | ✅ Privacy Policy §3 |
| Product analytics (opt-in) | Consent (a) | ✅ Settings → Privacy |
| Legal compliance (tax) | Legal Obligation (c) | ✅ Privacy Policy §3 |

### 1.2 Data Subject Rights Implementation ✅
| Right | Implementation | Endpoint |
|-------|----------------|----------|
| Access (Art. 15) | Full data export (JSON) | `GET /api/gdpr/export` |
| Rectification (Art. 16) | Profile edit in dashboard | `PATCH /api/auth/profile` |
| Erasure (Art. 17) | Account deletion + data purge | `DELETE /api/auth/account`, `DELETE /api/gdpr/delete` |
| Restriction (Art. 18) | Processing pause flag | Admin panel |
| Portability (Art. 20) | Machine-readable export | `GET /api/gdpr/export` |
| Objection (Art. 21) | Opt-out toggles in settings | Settings → Privacy |
| Automated decision-making (Art. 22) | N/A (no profiling) | — |

### 1.3 Data Protection by Design ✅
- [x] **Minimization:** Only collect required fields (email, name optional)
- [x] **Pseudonymization:** IPs hashed after 30 days, user IDs in logs
- [x] **Encryption:** TLS 1.3 in transit, AES-256-GCM at rest for secrets
- [x] **Access Control:** Least privilege, MFA for admin, regular reviews
- [x] **Retention:** Automated deletion per schedule (see Privacy Policy §5)

### 1.4 Data Protection Impact Assessment (DPIA)
| Processing | High Risk? | DPIA Completed | Date |
|------------|------------|----------------|------|
| Payment processing (Stripe) | No (Stripe DPIA) | N/A | — |
| Cloud model inference | Yes | ✅ | 2026-11-15 |
| Evidence bundle storage | No | ✅ | 2026-11-20 |
| Team workspace sharing | No | ✅ | 2026-11-25 |

### 1.5 Records of Processing Activities (ROPA) — Art. 30
Maintained in: `docs/compliance/ropa.csv` (auto-generated from code)

### 1.6 Data Processing Agreements (DPAs) — Art. 28
| Subprocessor | DPA Signed | Location | SCCs |
|--------------|------------|----------|------|
| Stripe Inc. | ✅ | US | ✅ |
| Cloudflare Inc. | ✅ | EU/US | ✅ |
| Google LLC | ✅ | US | ✅ |
| Black Forest Labs | ✅ | DE/US | ✅ |
| BytePlus / ReAPI | ✅ | SG/US | ✅ |
| DeepSeek | ✅ | CN/US | ✅ |

### 1.7 International Transfers — Ch. V
- **Primary hosting:** EU (Cloudflare EU data centers)
- **Subprocessors:** SCCs + UK Addendum where needed
- **Enterprise+ option:** EU-only processing available on request

### 1.8 Breach Notification — Art. 33/34
- **Detection:** Automated monitoring + manual reports
- **Assessment:** Within 4 hours of detection
- **Authority notification:** Within 72 hours (DPO responsibility)
- **Subject notification:** If high risk, without undue delay
- **Register:** `docs/compliance/breach-register.csv`

---

## 2. SOC 2 TYPE II READINESS

### 2.1 Trust Service Criteria Mapping

| Criterion | Control | Implementation Status |
|-----------|---------|----------------------|
| **CC1.1** COSO Environment | Org structure, policies | ✅ Documented |
| **CC1.2** Board Independence | N/A (single-member) | N/A |
| **CC2.1** Communication | Incident comms, status page | ✅ Runbooks |
| **CC3.1** Risk Assessment | Quarterly risk register | ✅ `docs/compliance/risk-register.csv` |
| **CC3.2** Fraud Risk | Stripe Radar, monitoring | ✅ |
| **CC4.1** Monitoring | Cloudflare + custom alerts | ✅ Runbook §2 |
| **CC5.1** Control Activities | Code review, CI/CD, secrets mgmt | ✅ |
| **CC6.1** Logical Access | RBAC, MFA, least privilege | ✅ |
| **CC6.2** Credentials | Argon2id, rotation policy | ✅ |
| **CC6.3** Network Segmentation | Cloudflare WAF, no public DB | ✅ |
| **CC6.4** Encryption | TLS 1.3, AES-256-GCM | ✅ |
| **CC6.5** Mobile/Remote | N/A (no mobile app) | N/A |
| **CC6.6** Physical Access | Cloudflare data centers | Vendor SOC 2 |
| **CC6.7** Data Transmission | TLS 1.3 everywhere | ✅ |
| **CC6.8** Disposal | Secure delete, key destruction | ✅ Scripts |
| **CC7.1** System Operations | CI/CD, deploy automation | ✅ |
| **CC7.2** Change Management | PR reviews, staging, rollback | ✅ |
| **CC7.3** Incident Management | Runbooks, postmortems | ✅ |
| **CC7.4** Problem Management | Root cause, action items | ✅ |
| **CC7.5** Recovery | Backups, DR plan, drills | ✅ DR Plan |
| **CC8.1** Vendor Management | Vendor review, DPAs | ✅ |
| **CC9.1** Risk Mitigation | Controls mapped to risks | ✅ |

### 2.2 Evidence for Auditors
| Artifact | Location | Frequency |
|----------|----------|-----------|
| Risk register | `docs/compliance/risk-register.csv` | Quarterly |
| Incident log | `docs/compliance/incidents/` | Continuous |
| Access review | `docs/compliance/access-review-YYYY-MM.csv` | Quarterly |
| Vendor assessments | `docs/compliance/vendors/` | Annual |
| Backup test results | `docs/compliance/backup-tests/` | Monthly |
| DR drill results | `docs/compliance/dr-drills/` | Quarterly |
| Penetration test | `docs/compliance/pentest-YYYY-MM.pdf` | Annual |
| Code review stats | GitHub Insights | Continuous |
| Deploy logs | GitHub Actions / Cloudflare | Continuous |

---

## 3. SECURITY COMPLIANCE

### 3.1 OWASP Top 10 (2021) Coverage

| Category | Mitigation | Verified |
|----------|------------|----------|
| A01: Broken Access Control | RBAC, middleware checks | ✅ |
| A02: Cryptographic Failures | TLS 1.3, Argon2id, AES-256-GCM | ✅ |
| A03: Injection | Parameterized queries, ORM | ✅ |
| A04: Insecure Design | Threat modeling, design reviews | ✅ |
| A05: Security Misconfiguration | Hardened defaults, CSP headers | ✅ |
| A06: Vulnerable Components | Dependabot, cargo audit, npm audit | ✅ |
| A07: Auth Failures | Argon2id, MFA, rate limiting | ✅ |
| A08: Integrity Failures | Signed releases, evidence chains | ✅ |
| A09: Logging Failures | Structured logs, no PII | ✅ |
| A10: SSRF | No outbound fetch from user input | ✅ |

### 3.2 Cryptography Standards
| Use Case | Algorithm | Key Management |
|----------|-----------|----------------|
| Password hashing | Argon2id (OWASP params) | N/A |
| Data at rest (secrets) | AES-256-GCM | Cloudflare Workers secrets |
| Data in transit | TLS 1.3 (ECDHE) | Cloudflare managed |
| Release signing | Ed25519 | HSM on CI runner |
| Evidence chains | Ed25519 + SHA-256 | Local keystore |
| JWT tokens | HS256 (rotated) | Cloudflare Workers secrets |
| API keys | Prefixed, hashed (SHA-256) | DB + prefix lookup |

### 3.3 Vulnerability Management
- **Dependency scanning:** `cargo audit` + `npm audit` in CI
- **SAST:** GitHub CodeQL on every PR
- **Container scanning:** Trivy (if containers used)
- **Penetration testing:** Annual (external), quarterly (internal)
- **Patch SLA:** Critical 24h, High 7d, Medium 30d, Low 90d

---

## 4. FINANCIAL COMPLIANCE

### 4.1 Payment Card Industry (PCI DSS)
- **Scope:** SAQ A (Stripe handles all card data)
- **Attestation:** Annual SAQ A submission
- **Stripe:** PCI DSS Level 1 Service Provider

### 4.2 Tax Compliance
- **VAT:** MOSS via Stripe Tax (EU)
- **Invoicing:** Stripe Invoicing (compliant)
- **Records:** 10 years retention (German tax law)

### 4.3 Anti-Money Laundering (AML)
- **KYC:** Stripe Identity (on high-value accounts)
- **Monitoring:** Stripe Radar rules
- **Reporting:** SAR filing via Stripe

---

## 5. CONTRACTUAL COMPLIANCE

### 5.1 Customer Agreements
| Document | Version | Last Review | Next Review |
|----------|---------|-------------|-------------|
| Terms of Service | 1.0 | 2026-12-01 | 2027-03-01 |
| Privacy Policy | 1.0 | 2026-12-01 | 2027-03-01 |
| Data Processing Agreement | 1.0 | 2026-12-01 | 2027-03-01 |
| Enterprise MSA | Template | 2026-12-01 | Per customer |
| SLA (Enterprise+) | 1.0 | 2026-12-01 | 2027-03-01 |

### 5.2 Vendor Contracts
| Vendor | Contract Type | Renewal | Review |
|--------|---------------|---------|--------|
| Cloudflare | Enterprise | Annual | 60 days prior |
| Stripe | Standard | Monthly | Continuous |
| GitHub | Enterprise | Annual | 60 days prior |

---

## 6. COMPLIANCE CALENDAR

| Month | Activity | Owner |
|-------|----------|-------|
| January | Risk register review | DPO |
| February | Access review (quarterly) | Eng Lead |
| March | Policy review (ToS, Privacy, DPA) | DPO |
| April | DR drill (quarterly) | Platform |
| May | Vendor assessments | DPO |
| June | Backup restore test | Platform |
| July | Penetration test (annual) | Security |
| August | Access review (quarterly) | Eng Lead |
| September | DR drill (quarterly) | Platform |
| October | Policy review | DPO |
| November | Vendor assessments | DPO |
| December | Annual compliance report | DPO |

---

## 7. CERTIFICATIONS & ATTESTATIONS

| Standard | Status | Target Date | Auditor |
|----------|--------|-------------|---------|
| SOC 2 Type II | **Planning** | 2027-Q2 | TBD |
| ISO 27001 | **Not started** | 2028 | TBD |
| GDPR Compliance | **Implemented** | 2026-12-01 | Self-assessed |
| PCI DSS SAQ A | **Compliant** | Annual | Stripe |

---

## 8. INCIDENT TRACKING (COMPLIANCE-RELEVANT)

| Date | Type | Severity | Data Affected | Notification | Status |
|------|------|----------|---------------|--------------|--------|
| — | — | — | — | — | No incidents yet |

---

*This checklist is a living document. Update on every material change. DPO approval required for policy changes.*