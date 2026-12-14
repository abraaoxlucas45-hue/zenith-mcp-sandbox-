# Zenith MCP Sandbox Gateway

A minimal, security-first HTTP gateway implementing the **Model Context Protocol (MCP `2024-11-05`)** in Python (`aiohttp`). It isolates untrusted or semi-trusted AI clients into a strict sandbox endpoint (`/mcp/sandbox`) with an explicit tool allowlist, timing-safe authentication, bounded anti-brute-force protection, and a hardened FIFO inbox with automatic secret redaction and append-only auditing.

---

## Architecture

```text
                       +-------------------------------------------+
                       |        Zenith MCP Sandbox Gateway         |
                       |              (aiohttp / Python)           |
  Trusted Client  ---> |  POST /mcp          (master_token)        |
                       |   -> Auth (timing-safe Bearer)            |
  Sandboxed Agent ---> |  POST /mcp/sandbox  (sandbox_token)       |
                       |   -> Rate Limiter (4096 IP LRU cap)       |
                       |   -> Body Limit (128 KB) & Batch (max 10) |
                       |   -> Tool Allowlist Router                |
                       +---------------------+---------------------+
                                             |
                                             v
                       +-------------------------------------------+
                       |         Isolated State (chmod 600)        |
                       |  - state/inbox.json  (atomic FIFO queue)  |
                       |  - state/audit.jsonl (append-only log)    |
                       +-------------------------------------------+
                                             ^
                                             |
  Local Operator  --->  inbox_send.py (CLI enqueue + secret redaction)
```

---

## Security Model

- **Dual-Tier Endpoints:** `/mcp` (master) and `/mcp/sandbox` (restricted jail) use independent Bearer tokens.
- **Timing-Safe Authentication:** Tokens are validated with `hmac.compare_digest`. Tokens passed in URL query strings (`?token=...`, `?api_key=...`, etc.) are explicitly rejected with `401`.
- **Bounded Anti-Brute-Force:** Failed authentication attempts are tracked per client IP with sliding-window lockout (`429 Too Many Requests`). `X-Forwarded-For` is trusted **only** when the peer socket is a loopback address (`127.0.0.1` / `::1`). Memory usage is capped at `4096` tracked IPs via LRU eviction.
- **Strict Payload Bounds:**
  - Maximum HTTP request body: **128 KB** (`131072` bytes).
  - Maximum JSON-RPC batch size: **10** items.
  - Maximum inbox message length: **2000** characters.
- **Hardened Built-in Sandbox Tools:**
  - `sandbox_ping`: Lightweight liveness check.
  - `inbox_read(limit=1..20)`: Read-only FIFO retrieval from the isolated inbox.
  - `inbox_ack(ids)`: Explicit acknowledgment/removal of up to 20 message IDs per call, returning `acked` and `ignored` lists.
- **Concurrency, Atomicity & Hygiene:**
  - Protected by `threading.Lock` with atomic temp-file + `fsync` + `os.replace` writes.
  - Automatic regex redaction of common secret patterns (Bearer tokens, JWTs, private keys, AWS/GitHub/Slack tokens, generic key-value secrets).
  - Append-only audit log (`state/audit.jsonl`) enforced at mode `0600`.

---

## Installation & Setup

### 1. Clone and install dependencies

```bash
git clone https://github.com/<your-org>/zenith-mcp-sandbox.git
cd zenith-mcp-sandbox
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure tokens

Copy the example configuration and generate strong random tokens:

```bash
cp config.example.json config.json
chmod 600 config.json
python3 -c 'import secrets; print("master :", secrets.token_urlsafe(32)); print("sandbox:", secrets.token_urlsafe(32))'
```

Edit `config.json` and replace `CHANGE_ME_MASTER_TOKEN_MIN_32_CHARS` and `CHANGE_ME_SANDBOX_TOKEN_MIN_32_CHARS` with the generated values.

### 3. Run the gateway

```bash
export MCP_CONFIG="$PWD/config.json"
python3 server.py
```

---

## Usage Examples

### Enqueue a message into the sandbox inbox

```bash
python3 inbox_send.py --sender "ci-bot" --subject "Build ready" --message "Artifact v1.0.0 passed all checks."
```

### Initialize an MCP session (`/mcp/sandbox`)

```bash
curl -sS -X POST http://127.0.0.1:8765/mcp/sandbox \
  -H "Authorization: Bearer YOUR_SANDBOX_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
      "protocolVersion": "2024-11-05",
      "capabilities": {},
      "clientInfo": {"name": "example-client", "version": "1.0"}
    }
  }'
```

### List allowed sandbox tools

```bash
curl -sS -X POST http://127.0.0.1:8765/mcp/sandbox \
  -H "Authorization: Bearer YOUR_SANDBOX_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}'
```

### Call `sandbox_ping`

```bash
curl -sS -X POST http://127.0.0.1:8765/mcp/sandbox \
  -H "Authorization: Bearer YOUR_SANDBOX_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {"name": "sandbox_ping", "arguments": {}}
  }'
```

### Read FIFO inbox messages (`inbox_read`)

```bash
curl -sS -X POST http://127.0.0.1:8765/mcp/sandbox \
  -H "Authorization: Bearer YOUR_SANDBOX_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 4,
    "method": "tools/call",
    "params": {"name": "inbox_read", "arguments": {"limit": 5}}
  }'
```

### Acknowledge processed messages (`inbox_ack`)

```bash
curl -sS -X POST http://127.0.0.1:8765/mcp/sandbox \
  -H "Authorization: Bearer YOUR_SANDBOX_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 5,
    "method": "tools/call",
    "params": {"name": "inbox_ack", "arguments": {"ids": ["msg_0123456789ab"]}}
  }'
```

---

## ☕ Support

If you find this project useful, consider supporting my work on **Ko-fi**:

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/abraaolucas)

---

## 🖼️ Multimodal Image Support (v1.1.0)

The sandbox supports official **MCP multimodal image content blocks** (`type: "image"`, `mimeType`, base64 `data`) with defense-in-depth validation:
- **`sandbox_send_image`**: accepts base64-encoded **PNG, JPEG, or WebP** up to **2 MiB**, validates real magic bytes (blocking SVG/HTML/executables), and stores files under `state/images/` with `0600` permissions.
- **`sandbox_get_image`**: returns an official MCP `{"type": "image", "data": "<base64>", "mimeType": "..."}` block by strict ID regex (`^img_[0-9a-f]{12}$`, preventing path traversal) or lists available IDs via `image_id: "list"`.

```bash
curl -sS -X POST http://127.0.0.1:8765/mcp/sandbox \
  -H "Authorization: Bearer YOUR_SANDBOX_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 6,
    "method": "tools/call",
    "params": {"name": "sandbox_get_image", "arguments": {"image_id": "list"}}
  }'
```

---

## License

MIT License — see [LICENSE](LICENSE).
