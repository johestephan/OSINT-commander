# OSINT Commander — External REST API & Webhook Reference

> *Imagined by a human, created by AI — built with Gemini & Antigravity.*

All external automation endpoints are served under **`/api/v1/*`** and require a valid API token.

---

## Authentication

Tokens can be created, scoped, paused, or revoked in the Cockpit under **🔑 API Tokens & Webhooks**.
Only the SHA-256 hash of each token is stored in SQLite; the plaintext value (`oc_live_...`) is displayed once at creation time.

You can also configure an optional bootstrap token via `OSINT_API_KEY` in `.env` (which stays local and is ignored by git).

Pass your token using either header:
- `Authorization: Bearer oc_live_...`
- `X-API-Key: oc_live_...`

*(For legacy inbound webhook senders that cannot attach custom headers, `/api/v1/webhook/ingest` also accepts `?token=oc_live_...`.)*

### Token Scopes
| Scope | Permissions |
| :--- | :--- |
| `read` | `GET /api/v1/whoami`, `GET /api/v1/health`, `GET /api/v1/investigations`, `GET /api/v1/investigations/{id}` |
| `investigate` | `POST /api/v1/enrich`, `POST /api/v1/investigate`, `POST /api/v1/enrich/batch`, `POST /api/v1/investigations/{id}/enrich` |
| `webhook` | `POST /api/v1/webhook/ingest` |
| `admin` | Grants all scopes |

---

## Endpoints

### `GET /api/v1/whoami` (`read`)
Validates your token and returns its name, prefix, scopes, and request count.

### `GET /api/v1/health` (`read`)
Returns engine health, Redis cache telemetry, SQLite storage stats, and provider counts.

### `POST /api/v1/enrich` (alias: `POST /api/v1/investigate`) (`investigate`)
Runs a chained OSINT investigation on a single IP, domain, URL, email, or file hash.

**Request Body:**
```json
{
  "observable": "1.1.1.1",
  "observable_type": null,
  "max_depth": 2,
  "active_probing": true,
  "bypass_cache": false,
  "providers": null,
  "async_mode": false,
  "callback_url": null,
  "callback_secret": null
}
```
- When `async_mode: true` or `callback_url` is set, returns **`202 Accepted`** immediately with `investigation_id` and `poll_url`, then delivers the finished report via signed HTTP POST to `callback_url`.
- Otherwise returns **`200 OK`** with the full enrichment report, chain graph (`nodes` & `edges`), and explainable `risk_factors`.

### `POST /api/v1/enrich/batch` (`investigate`)
Enriches up to **10** observables concurrently in one request. Supports `async_mode` and `callback_url`.

```json
{
  "observables": ["1.1.1.1", "github.com", "security@github.com"],
  "max_depth": 2
}
```

### `GET /api/v1/investigations` (`read`)
Lists historical investigations. Query params: `limit` (1–200), `search`, `obs_type` (`ip|domain|url|email|hash`).

### `GET /api/v1/investigations/{id}` (`read`)
Retrieves the complete stored investigation JSON by ID.

### `POST /api/v1/investigations/{id}/enrich` (`investigate`)
Triggers an on-demand 3rd-party provider (e.g., `virustotal`, `abuseipdb`, `shodan_api`) on an existing investigation and recalculates the risk score.

```json
{
  "provider_id": "virustotal",
  "observable": "1.1.1.1",
  "bypass_cache": true
}
```

### `POST /api/v1/webhook/ingest` (`webhook`)
Universal inbound webhook for SIEMs, SOARs, Wazuh, n8n, Alertmanager, Graylog, or custom alert pipelines.

- Accepts **JSON** or **plain text**.
- Checks explicit keys (`observable`, `observables`, `ioc`, `iocs`, `ip`, `src_ip`, `dst_ip`, `domain`, `url`, `email`, `hash`, `sha256`, `md5`), or automatically extracts public IPv4s, URLs, emails, and hashes from unstructured alert payloads.
- Query params: `max_depth` (1–3), `active_probing` (`true|false`), `async` (`true|false`), `callback_url`.

---

## Outbound Webhooks & HMAC Signature Verification

Outbound webhooks configured in the Cockpit (or supplied per-request via `callback_url`) send a JSON POST with:

- `X-OSINT-Event`: `investigation.completed` | `webhook.completed` | `enrichment.completed` | `batch.completed` | `webhook.test`
- `X-OSINT-Delivery`: unique delivery ID (`dlv_...`)
- `X-OSINT-Signature`: `sha256=<hex_digest>` (included whenever a signing secret is configured)

### Verifying `X-OSINT-Signature` in Python
```python
import hashlib, hmac

def verify_signature(raw_body: bytes, header_sig: str, secret: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header_sig or "")
```
