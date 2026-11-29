# ShopFlow — API Purple-Team Lab 🛡️⚔️

An end-to-end **API security project**: I built a deliberately vulnerable REST
API, **attacked** it with a full exploit chain covering the OWASP API Security
Top 10, **detected** every attack with Sigma/Splunk rules mapped to MITRE
ATT&CK, then **remediated** all findings and proved the fixes hold — with a
CI/CD pipeline that keeps them that way.

> This is a **purple-team** project: it shows the offensive *and* the defensive
> side of the same vulnerabilities, which is what SOC / detection-engineering
> work actually looks like.

![architecture](docs/architecture.svg)

---

## 🎯 What this demonstrates

| Skill | Where |
|-------|-------|
| API exploitation (OWASP API Top 10) | `attacks/run_attacks.py` — 7 working exploits |
| Writing a professional pentest report | `report/` — CVSS, repro steps, PDF |
| Detection engineering (Sigma + Splunk) | `detections/` — 6 rules, MITRE ATT&CK |
| Secure coding / remediation | `fixed-api/` — every finding fixed |
| DevSecOps (SAST + DAST + regression) | `.github/workflows/security.yml` |

**Result:** `7/7` exploits succeed on the vulnerable build · `7/7` are blocked
on the hardened build · `7` alerts fire across the attack chain.

---

## 🔍 Findings

| # | Finding | OWASP API | CVSS | Severity |
|---|---------|-----------|------|----------|
| F-01 | Forged JWT via `alg:none` | API2 | 9.1 | 🔴 Critical |
| F-02 | SSRF to internal / file resources | API7 | 8.6 | 🟠 High |
| F-03 | SQL injection (product search) | API8 | 8.6 | 🟠 High |
| F-04 | Weak/guessable JWT signing key | API5 | 8.5 | 🟠 High |
| F-05 | Mass assignment of `role`/`balance` | API3 | 8.1 | 🟠 High |
| F-06 | BOLA / IDOR on users & orders | API1 | 6.5 | 🟡 Medium |
| F-07 | Excessive data exposure (PII) | API3 | 6.5 | 🟡 Medium |

📄 **Full report:** [`report/ShopFlow_API_Pentest_Report.md`](report/ShopFlow_API_Pentest_Report.md)
([PDF](report/ShopFlow_API_Pentest_Report.pdf))

---

## 🚀 Quick start

No dependencies — Python 3 standard library only.

```bash
# 1) Start the vulnerable API
cd vulnerable-api && python3 app.py      # http://127.0.0.1:8000

# 2) In another shell, run the full attack chain
python3 attacks/run_attacks.py           # 7/7 EXPLOITED

# 3) See the blue-team view: fire the detections on the captured log
python3 detections/detect.py vulnerable-api/shopflow_access.log

# 4) Start the hardened API and replay the attacks — now all blocked
cd fixed-api && python3 app.py           # http://127.0.0.1:8001
TARGET=http://127.0.0.1:8001 python3 attacks/run_attacks.py   # 7/7 BLOCKED
```

In **GitHub Codespaces**: click **Code → Codespaces → Create**, then run the
same commands in the built-in terminal. Nothing is installed; nothing leaves the
sandbox.

---

## 🧭 Detection coverage (MITRE ATT&CK)

| Rule | Detects | Technique |
|------|---------|-----------|
| DET-01 | SQL injection | T1190 Exploit Public-Facing Application |
| DET-02 | `alg:none` forged token | T1548 Abuse Elevation Control Mechanism |
| DET-03 | Privileged action, no prior login | T1078 Valid Accounts |
| DET-04 | Mass assignment of privileged fields | T1548 |
| DET-05 | SSRF to internal/metadata/file | T1552.005 Cloud Instance Metadata API |
| DET-06 | Object-ID enumeration (BOLA) | T1087 Account Discovery |

Rules are provided as portable **Sigma** YAML (`detections/sigma/`) and as
ready-to-paste **Splunk SPL** (`detections/splunk/`).

---

## 📁 Repository layout

```
purple-api-lab/
├── vulnerable-api/      # intentionally vulnerable ShopFlow API (:8000)
├── fixed-api/           # hardened build, every finding remediated (:8001)
├── attacks/             # exploit harness (red team)
├── detections/          # Sigma + Splunk rules + detection engine (blue team)
├── report/              # pentest report (Markdown + PDF)
├── evidence/            # real captured output from attack & detection runs
├── docs/                # architecture diagram
└── .github/workflows/   # Semgrep SAST + ZAP DAST + exploit regression
```

---

## ⚠️ Disclaimer

ShopFlow is **deliberately insecure** and exists only for learning inside an
isolated environment. **Never deploy it to a public network**, and only ever
test systems you own or are explicitly authorised to test.

---

*Built by **Ahmed Al abdullah** — Cybersecurity Operations · Threat Hunting ·
Detection Engineering.*
