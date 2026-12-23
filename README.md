# OSINT Commander 🛰️

> *Imagined by a human, created by AI — built with Gemini & Antigravity.*

[![Version](https://img.shields.io/badge/version-1.0.0-10b981?style=flat-square)](https://github.com/johestephan/OSINT-commander/releases)
[![Imagined by a human, created by AI — Gemini & Antigravity](https://img.shields.io/badge/Imagined_by_a_human,_created_by_AI-Gemini_%26_Antigravity-a855f7?style=flat-square)](#)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-3b82f6?style=flat-square)](LICENSE)
[![Podman](https://img.shields.io/badge/Podman-Compose_Stack-892ca0?style=flat-square&logo=podman)](compose.yaml)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python)](services/engine/requirements.txt)
[![Node.js](https://img.shields.io/badge/Node.js-22-339933?style=flat-square&logo=nodedotjs)](services/dashboard/package.json)

**OSINT Commander** is a sovereign, **Podman-native** **OSINT Enrichment & Automated Tool-Chaining** platform with a **Verdant-Nocturne** SOC analyst cockpit.

Submit an **IP address**, **Domain**, **URL**, **Email address**, or **File Hash (MD5/SHA-1/SHA-256)** — OSINT Commander automatically detects the observable type (including defanged IOCs like `hxxps://example[.]com`), runs sovereign keyless OSINT tools in parallel, **chains discovered observables** into deeper lookups, calculates an explainable **0–100 risk score**, and optionally enriches with 3rd-party threat intelligence APIs such as **VirusTotal**, **AbuseIPDB**, **Shodan**, **AlienVault OTX**, **GreyNoise**, **IPinfo**, and **URLScan.io**.

---

## 🏗️ Podman Container Architecture

```mermaid
flowchart LR
    U["Analyst Browser"] -->|"HTTP + Socket.IO (:8080)"| D["osint-dashboard (Node.js 22)"]
    EXT["SIEM / SOAR / n8n / Webhook"] -->|"Bearer / X-API-Key (/api/v1/*)"| D
    D -->|"/api/* Proxy"| E["osint-engine (Python 3.12 FastAPI)"]
    E -->|"TTL Cache + Live Events"| R["osint-redis (Redis 7)"]
    R -->|"Pub/Sub Stream"| D
    E -->|"WAL Persistence"| V[("Podman Volume: osint-data / SQLite")]
    E -.->|"Signed HMAC POST"| WH["Outbound Webhooks"]
```

| Container | Base Image | Purpose |
| :--- | :--- | :--- |
| **`osint-commander-dashboard`** | `node:22-bookworm-slim` | Verdant-Nocturne Web Cockpit, `/api/*` auth-preserving reverse proxy, Socket.IO real-time stream (`:8080`) |
| **`osint-commander-engine`** | `python:3.12-slim` + `whois` + `dnsutils` | Auto-discovered provider registry, DAG tool chainer, explainable risk scorer, token auth, SQLite store |
| **`osint-commander-redis`** | `redis:7-alpine` | Enrichment TTL cache (protects 3rd-party API quotas) and live Pub/Sub pipeline event bus |

---

## 🚀 Quick Start with Podman

### Prerequisites
- `podman` (rootless supported) and `podman-compose` (or `podman compose`)

### Launch
```bash
git clone https://github.com/johestephan/OSINT-commander.git
cd OSINT-commander

# Optional: customize port, cache TTL, or bootstrap API key (never committed to git)
cp .env.example .env

# Build and start all 3 containers
podman-compose -f compose.yaml up -d --build
# or:
make up
```

Open the Cockpit at **`http://localhost:8080`**.

### Useful `Makefile` Targets
| Command | Description |
| :--- | :--- |
| `make up` | Rebuild images and recreate/start the full Podman stack |
| `make down` | Stop and remove containers (preserves SQLite volume `osint-data`) |
| `make logs` | Follow combined container logs |
| `make ps` | Show container status and healthchecks |
| `make test` | Query `/api/health` and display formatted JSON telemetry |
| `make clean` | Stop containers and remove the `osint-data` volume (full reset) |

---

## ⛓️ Built-in Sovereign Tools & Automatic Chaining

OSINT Commander ships with **9 keyless sovereign providers** that work out-of-the-box and automatically pivot across discovered infrastructure (configurable depth `1–3` with cycle protection and node caps):

| Provider | Supported Types | Key Outputs & Automatic Pivots |
| :--- | :--- | :--- |
| **RDAP & WHOIS Registry** | `ip`, `domain` | Live RDAP JSON + native `whois` CLI fallback; CIDR, org, registrar, domain age (flags `≤ 7d` / `≤ 30d`), abuse email |
| **DNS & Email Auth Recon** | `ip`, `domain` | Reverse PTR → **chains to parent domain**; Forward `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, `SPF`, `DMARC` → **chains to primary IPs** |
| **BGP ASN & GeoIP Intel** | `ip` | Team Cymru DNS BGP/ASN prefix + GeoIP location, RIR, ISP |
| **DNSBL & Tor Exit Radar** | `ip` | SpamCop, Spamhaus ZEN (optional DQS key), Barracuda Central, Tor Project DNSEL |
| **Shodan InternetDB** | `ip` | Free passive open ports, CPEs, tags, CVEs, and hostnames → **chains to domains** |
| **TLS & HTTP Inspector** | `ip`, `domain`, `url` | SSRF-guarded port 443 X.509 cert (CN, SANs, issuer, expiry) & HTTP security headers → **chains TLS SANs to domains** |
| **Certificate Transparency (`crt.sh`)** | `domain` | Passive subdomain & certificate issuer discovery |
| **Abuse.ch URLhaus & MalwareBazaar** | `ip`, `domain`, `url`, `hash` | Malware hosting URLs and confirmed malware file hash lookups (optional free Auth-Key) |
| **Email Syntax & Provider Intel** | `email` | Role-account and disposable provider checks → **chains to domain** (MX/SPF/DMARC/WHOIS/IP) |

### Example Chains
- **`1.1.1.1`** → `WHOIS/RDAP` + `ASN/Geo` + `DNSBL/Tor` + `Shodan InternetDB` + `TLS/HTTP` + `PTR` → pivots to `one.one` & `cloudflare-dns.com` → runs Domain WHOIS, DNS, TLS.
- **`github.com`** → `DNS/SPF/DMARC` + `WHOIS` + `TLS/HTTP` + `crt.sh` → pivots to `140.82.121.3` → runs IP BGP/ASN, WHOIS, DNSBL, Shodan InternetDB.
- **`security@github.com`** → `Email Intel` → pivots to `github.com` → pivots to `140.82.121.3`.

---

## 🧩 3rd-Party Enrichment Providers (Configuration Page)

Configure external APIs directly in the Cockpit under **🧩 3rd-Party & Providers**:
- **Auto-Chain Mode**: Enriches automatically during every investigation.
- **On-Demand Mode**: Conserves rate-limited API quotas and displays a one-click **`▶ Run`** button inside each investigation report.
- **🧪 Test Key**: Verifies API credentials live before saving.
- **Masked Secret Storage**: Keys are persisted locally inside the Podman SQLite volume (`osint-data`) and always masked when returned to the UI.

| Provider | Supported Types | Highlights |
| :--- | :--- | :--- |
| **VirusTotal (API v3)** | `ip`, `domain`, `url`, `hash` | 70+ AV/security engine detections, community reputation, flagged vendor breakdown |
| **AbuseIPDB (API v2)** | `ip` | Abuse confidence score, report volume, ISP/usage type, Tor flag |
| **Shodan (REST API)** | `ip` | Full service banners, OS fingerprint, open ports, verified CVEs |
| **AlienVault OTX** | `ip`, `domain`, `hash` | Threat pulses, tags, adversary references |
| **GreyNoise Community** | `ip` | Mass scanner (`noise`) vs benign service (`RIOT`) classification |
| **IPinfo.io** | `ip` | High-accuracy GeoIP, company/ASN, VPN/Proxy/Tor/Hosting flags |
| **URLScan.io** | `ip`, `domain`, `url` | Historical web captures, verdicts, screenshots |

---

## 🧭 Custom Resolvers (Pi-hole, DNS, WHOIS, RDAP, DNSBL & Proxy)

Under **🌐 Resolvers & Chain** in the right-side menu, you can customize all underlying lookup infrastructure without rebuilding containers:
- **Custom DNS Servers**: Point lookups to a local **Pi-hole** (`192.168.1.2`), **Unbound** (`192.168.1.2:5335`), AdGuard Home, or Quad9 (`9.9.9.9`). Includes a **Strict Mode** toggle (disables public DNS fallback), **Allow Private LAN PTR** (query internal `192.168.x.x` reverse hostnames on your Pi-hole), automatic **DNS sinkhole detection** (`0.0.0.0` / `::`), and a live **🧪 Test DNS** diagnostic tool.
- **Custom WHOIS Servers & RDAP**: Set a default WHOIS server (`whois -h`), per-TLD WHOIS server mappings (`de=whois.denic.de`, `nl=whois.sidn.nl`), a custom RDAP base URL, and test connectivity with **🧪 Test WHOIS**.
- **Extra DNSBL Zones & Outbound Proxy**: Add custom RBL/DNSBL zones and an optional outbound HTTP/HTTPS proxy URL.

---

## 📡 Token-Based External REST API & Webhooks (`/api/v1/*`)

Manage scoped API tokens (`investigate`, `read`, `webhook`) and signed outbound webhooks under **🔑 API Tokens & Webhooks** in the Cockpit. See [docs/API.md](docs/API.md) for the complete reference.

```bash
# Synchronous chained enrichment
curl -s -X POST http://localhost:8080/api/v1/enrich \
  -H "Authorization: Bearer oc_live_YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"observable": "1.1.1.1", "max_depth": 2}' | python3 -m json.tool

# Inbound webhook (auto-extracts public IPs, domains, URLs, emails, or hashes from any alert)
curl -s -X POST http://localhost:8080/api/v1/webhook/ingest \
  -H "X-API-Key: oc_live_YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"source": "wazuh", "alert": "Outbound hit to 185.220.101.5 and github.com"}' | python3 -m json.tool
```

---

## 🛡️ Security, Privacy & Accessibility

- **SSRF Guard**: Active TLS/HTTP probing strictly blocks loopback, RFC1918 private, link-local, metadata (`169.254.169.254`), and reserved IP ranges.
- **No Config or Key Leakage**: `.env`, SQLite databases, and secrets are excluded via [`.gitignore`](.gitignore); API tokens are SHA-256 hashed at rest; 3rd-party keys are stored only in your local Podman volume and masked in UI responses.
- **Verdant-Nocturne Accessibility**: Includes always-visible **`A / A+ / A++`** text scaling (`16px` / `18px` / `21px`), a **`0–3` High-Contrast slider** (up to AAA+ `#000`/`#fff`/`#ff0`), `44px` touch targets, right-side collapsible navigation, and symbol+text status indicators.

---

## 📄 License & Credits

*Imagined by a human, created by AI — built with Gemini & Antigravity.*

Copyright © 2026 **Joerg 'PD8JO' Stephan**  
Licensed under the **Apache License 2.0** ([LICENSE](LICENSE) · `SPDX-License-Identifier: Apache-2.0`).
