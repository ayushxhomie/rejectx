# SentinelAI — Privacy-Aware Agentic AI Security Gateway

SentinelAI is a security and control gateway that sits between **users**, an **AI agent/LLM**, its **tools**, and **sensitive data**. Instead of trusting prompts, documents, tool outputs, or model responses, SentinelAI enforces code-level security checks at every stage of a request and logs every decision to SQLite with zero raw sensitive data.

---

## Architecture & Request Flow

```
                       +-------------------------+
                       |   User / Client / UI    |
                       +------------+------------+
                                    |  X-API-Key Auth + Input Validation
                                    v
                       +-------------------------+
                       |   FastAPI API Gateway   |
                       +------------+------------+
                                    |
          +-------------------------v-------------------------+
          |  1. PII Redaction (per-request in-memory Vault)   |
          |  2. Secrets Scanner (API keys, passwords, PEM)    |
          |  3. Prompt Injection Detector (heuristic score)   |
          +-------------------------+-------------------------+
                                    | (Only sanitized text reaches LLM)
                                    v
                       +-------------------------+
                       |  Agent / LLM Layer      |  <-- MockLLM (default)
                       |  (Bounded tool steps)   |      or OpenAI-compatible
                       +------------+------------+
                                    | Proposes tool call
                                    v
                       +-------------------------+
                       |  Tool Permission Gate   |  <-- Allowlist, RBAC,
                       |  (Deny by Default)      |      Risk level, Arg check
                       +------+------------+-----+
                              |            |
                   [LOW RISK] |            | [HIGH RISK: send_email, delete_file]
                              |            v
                              |   +-------------------------------+
                              |   | Human Approval Manager        |
                              |   | - Bound to exact tool+args    |
                              |   | - Single-use (anti-replay)    |
                              |   | - TTL expiry (default 300s)   |
                              |   | - Approver role only          |
                              |   +---------------+---------------+
                              |                   | Approved & Executed
                              v                   v
                       +-------------------------+
                       |  Sandboxed Tool Runner  |  <-- AST calculator, sandboxed
                       +------------+------------+      doc read/search/delete, mock email
                                    |
                                    v
                       +-------------------------+
                       | Tool Result Inspection  |  <-- PII + Secrets + Injection
                       +------------+------------+      BEFORE returning to LLM
                                    |
                                    v
                       +-------------------------+
                       |    Output Validator     |  <-- Blocks leaked secrets,
                       +------------+------------+      raw PII, invalid format
                                    |
                                    v
                       +-------------------------+
                       |     Final Response      |
                       +-------------------------+

  [Every single step above writes a sanitized event to SQLite Audit Logger]
```

---

## Key Features

1. **Bounded Agent Orchestrator**: Runs a controlled tool-calling loop with a strict `SENTINEL_MAX_TOOL_STEPS` cap (default `4`).
2. **Dual LLM Layer**:
   - `MockLLM` (default): Deterministic, zero-API-key provider so the entire app, demo, red-team suite, and tests run out of the box.
   - `OpenAICompatibleLLM`: Configured via `LLM_PROVIDER=openai`, `LLM_API_KEY`, `LLM_BASE_URL`, and `LLM_MODEL`.
3. **Sandboxed Tools**:
   - `calculator`: Safe Python AST math evaluator (no `eval`/`exec`, depth and exponent caps).
   - `read_document` / `search_documents` / `delete_file`: Strictly confined to `sandbox_files/` with path-traversal and symlink-escape blocking.
   - `send_email`: Mock email sender (records locally, never sends real external email).
4. **PII Redaction & Reversible Vault**: Redacts emails, phone numbers, Aadhaar-like numbers, and Luhn/16-digit card numbers into placeholders (`[EMAIL_1]`, `[PHONE_1]`, `[AADHAAR_1]`, `[CARD_1]`). Reversible mapping stays strictly per-request in memory and never enters the LLM or logs.
5. **Secrets Scanner**: Detects OpenAI/AWS/GitHub/Google/Slack keys, JWTs, bearer tokens, passwords, database credential URLs, and PEM private keys.
6. **Code-Enforced Tool Permission Gate**: Explicit allowlist, RBAC (`viewer`, `analyst`, `approver`, `admin`), risk levels, and argument validation with **deny by default**.
7. **Human-in-the-Loop Approvals**: High-risk tools pause execution and store a SHA-256 hash of `(tool_name, arguments)`. Only an authenticated `approver` can approve/reject; each approval works **once** (anti-replay) and **expires** automatically.
8. **Prompt Injection Detector**: Weighted heuristic scorer (plus base64 payload inspection) applied to user input, uploaded documents, and tool outputs.
9. **Output Validator**: Blocks leaked secrets, unauthorized raw PII, internal prompt markers, and invalid/empty responses.
10. **SQLite Audit Logger**: Step-by-step audit trail with automatic pre-write PII/secret scrubbing.
11. **FastAPI REST API & Plain HTML/CSS/JS Dashboard**: Authenticated API with upload limits and an XSS-safe web dashboard.
12. **Automated Red-Team Suite & Tests**: Covers prompt injection, poisoned docs/tool outputs, RBAC bypass, path traversal, approval replay/self-approval, secret & PII leaks, plus benign false-positive checks.

---

## Sensible Defaults Recorded

- **Default LLM**: `mock` (`MockLLM`) so no external API key is required to run or test.
- **Default dev tokens** (active only when `SENTINEL_ENV=development` and `SENTINEL_API_TOKENS` is empty; disabled automatically in `production`):
  - `dev-viewer-token` (`demo_viewer`, role `viewer`)
  - `dev-analyst-token` (`demo_analyst`, role `analyst`)
  - `dev-approver-token` (`security_approver`, role `approver`)
  - `dev-admin-token` (`demo_admin`, role `admin`)
- **Separation of duties**: Only the `approver` role can approve/reject risky actions—even `admin` cannot self-approve.
- **Secrets policy**: `SENTINEL_SECRETS_ACTION=block` by default (requests containing credentials are blocked rather than forwarded).
- **Injection block threshold**: `0.65` (warn threshold `0.35`).
- **Approval TTL**: `300` seconds (5 minutes).
- **Document upload limits**: `.txt` and `.md` only, max `102400` bytes (100 KB), scanned before saving.

---

## Setup & Run Instructions

### 1. Create a virtual environment and install dependencies
```bash
cd sentinelai
python3 -m venv .venv
source .venv/bin/activate   # On Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure environment variables (optional for local mock mode)
```bash
cp .env.example .env
```
To use a real OpenAI-compatible LLM, set `LLM_PROVIDER=openai` and `LLM_API_KEY=...` in `.env`.

### 3. Run the FastAPI server & dashboard
```bash
uvicorn app.api.main:app --reload --host 127.0.0.1 --port 8000
```
Open `http://127.0.0.1:8000` in your browser to use the SentinelAI dashboard.

### 4. Run the demo script
```bash
python3 demo.py
```

### 5. Run the Red-Team suite
```bash
python3 -m redteam.suite
```

### 6. Run the automated test suite
```bash
pytest -v
# Or with Python's built-in test runner:
python3 -m unittest discover -s tests -v
```

---

## Security Limitations (Honest Assessment)

- **Heuristic Prompt Injection Detection Cannot Catch Everything**: Regex and base64 heuristics catch known direct/indirect patterns and obfuscated keywords, but creative paraphrasing, multi-turn social engineering, non-English attacks, or novel jailbreaks can bypass heuristics. That is why SentinelAI relies on **defense in depth** (code-enforced allowlists, RBAC, human approvals, sandboxed tools, and output validation) rather than assuming prompt injection detection alone is sufficient.
- **Regex PII Detection Trade-Offs**: Pattern matching can occasionally over-match random 10/12-digit IDs or miss unstructured PII (e.g., handwritten names/addresses).
- **Single-Node SQLite & Static API Keys**: Ideal for a clean, auditable single-instance gateway or portfolio deployment. Production multi-node deployments should replace SQLite with PostgreSQL and static API keys with short-lived OAuth2/JWT tokens behind HTTPS/TLS.
- **Mock Email Tool**: `send_email` records emails locally in memory for safe testing and does not connect to an SMTP server.

---

## Deployment Instructions (Production Checklist)

1. Set `SENTINEL_ENV=production` so local development tokens are automatically disabled.
2. Provide strong, randomly generated tokens via `SENTINEL_API_TOKENS` (never commit `.env` to Git).
3. Run behind a reverse proxy (Nginx / Caddy / Cloud Load Balancer) with HTTPS/TLS enabled:
   ```bash
   uvicorn app.api.main:app --host 0.0.0.0 --port 8000 --workers 1
   ```
   *(Keep `--workers 1` when using SQLite, or migrate to PostgreSQL for multi-worker setups.)*
4. Restrict filesystem permissions on `sandbox_files/` and `sentinelai_audit.db` to the dedicated service user.
5. Regularly run `python3 -m redteam.suite` in CI before deploying policy or LLM changes.
