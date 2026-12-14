#!/usr/bin/env python3
"""Zenith MCP Sandbox Gateway.

A lightweight, hardened HTTP Model Context Protocol (MCP 2024-11-05) gateway
with separated master (/mcp) and restricted sandbox (/mcp/sandbox) endpoints,
timing-safe Bearer authentication, bounded anti-brute-force protection, and a
built-in isolated FIFO inbox with secret redaction and append-only auditing.
"""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aiohttp import web

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "zenith-mcp-sandbox"
SERVER_VERSION = "1.1.0"

DEFAULT_MAX_BODY_BYTES = 3 * 1024 * 1024  # 3 MiB ceiling (supports 2 MiB base64 images)
DEFAULT_MAX_IMAGE_BYTES = 2 * 1024 * 1024  # 2 MiB decoded binary image cap
DEFAULT_MAX_BATCH_SIZE = 10
DEFAULT_MAX_TRACKED_IPS = 4096
DEFAULT_MAX_MESSAGE_CHARS = 2000
DEFAULT_SANDBOX_ALLOWLIST = [
    "sandbox_ping",
    "inbox_read",
    "inbox_ack",
    "sandbox_send_image",
    "sandbox_get_image",
]
IMAGE_ID_RE = re.compile(r"^img_[0-9a-f]{12}$")


def detect_image_mime(raw: bytes) -> tuple[str | None, str | None]:
    """Strict magic-byte validation: accepts ONLY valid PNG, JPEG, or WebP."""
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", "png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", "jpg"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp", "webp"
    return None, None

# Patterns redacted from inbox payloads and audit entries
SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9-]{10,})\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd)\s*[:=]\s*['\"]?[A-Za-z0-9\-._~+/=]{8,}['\"]?"), r"\1=[REDACTED]"),
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def redact_secrets(text: str) -> str:
    """Mask common credential and secret patterns."""
    result = text
    for pattern, replacement in SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def is_loopback(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str).is_loopback
    except ValueError:
        return False


def ensure_file_mode_600(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def atomic_write_json(path: Path, data: Any) -> None:
    """Atomically write JSON to disk with 0600 permissions."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        ensure_file_mode_600(path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class RateLimiter:
    """Bounded in-memory anti-brute-force tracker with LRU eviction."""

    def __init__(
        self,
        max_failures: int = 10,
        window_seconds: int = 300,
        lockout_seconds: int = 600,
        max_tracked_ips: int = DEFAULT_MAX_TRACKED_IPS,
    ) -> None:
        self.max_failures = max(1, int(max_failures))
        self.window_seconds = max(10, int(window_seconds))
        self.lockout_seconds = max(10, int(lockout_seconds))
        self.max_tracked_ips = max(64, int(max_tracked_ips))
        self._lock = threading.Lock()
        # ip -> {"failures": [timestamps], "locked_until": float}
        self._entries: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def _evict_if_needed(self) -> None:
        while len(self._entries) >= self.max_tracked_ips:
            self._entries.popitem(last=False)

    def is_blocked(self, ip: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(ip)
            if not entry:
                return False, 0
            self._entries.move_to_end(ip)
            locked_until = entry.get("locked_until", 0.0)
            if locked_until > now:
                return True, int(locked_until - now) + 1
            return False, 0

    def record_failure(self, ip: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            entry = self._entries.get(ip)
            if entry is None:
                self._evict_if_needed()
                entry = {"failures": [], "locked_until": 0.0}
                self._entries[ip] = entry
            else:
                self._entries.move_to_end(ip)

            failures = [ts for ts in entry["failures"] if ts >= cutoff]
            failures.append(now)
            entry["failures"] = failures
            if len(failures) >= self.max_failures:
                entry["locked_until"] = now + self.lockout_seconds
                entry["failures"] = []

    def record_success(self, ip: str) -> None:
        with self._lock:
            self._entries.pop(ip, None)


class IsolatedStore:
    """Thread-safe FIFO inbox and append-only audit log."""

    def __init__(self, state_dir: Path, max_message_chars: int = DEFAULT_MAX_MESSAGE_CHARS) -> None:
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass
        self.inbox_path = self.state_dir / "inbox.json"
        self.audit_path = self.state_dir / "audit.jsonl"
        self.max_message_chars = max(64, int(max_message_chars))
        self._lock = threading.Lock()
        self._init_files()

    def _init_files(self) -> None:
        with self._lock:
            if not self.inbox_path.exists():
                atomic_write_json(self.inbox_path, {"messages": []})
            else:
                ensure_file_mode_600(self.inbox_path)
            if not self.audit_path.exists():
                fd = os.open(self.audit_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
                os.close(fd)
            ensure_file_mode_600(self.audit_path)

    def _load_messages_unlocked(self) -> list[dict[str, Any]]:
        if not self.inbox_path.exists():
            return []
        try:
            raw = json.loads(self.inbox_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("messages"), list):
                return raw["messages"]
        except (json.JSONDecodeError, OSError):
            pass
        return []

    def _sanitize_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        body = redact_secrets(str(msg.get("body", "")))[: self.max_message_chars]
        sender = redact_secrets(str(msg.get("sender", "unknown")))[:128]
        subject = redact_secrets(str(msg.get("subject", "")))[:200]
        return {
            "id": str(msg.get("id", "")),
            "timestamp": str(msg.get("timestamp", "")),
            "sender": sender,
            "subject": subject,
            "priority": str(msg.get("priority", "normal")),
            "body": body,
        }

    def read_inbox(self, limit: int = 10) -> dict[str, Any]:
        limit = max(1, min(20, int(limit)))
        with self._lock:
            messages = self._load_messages_unlocked()
            batch = [self._sanitize_message(m) for m in messages[:limit]]
            total = len(messages)
            return {
                "messages": batch,
                "count": len(batch),
                "total": total,
                "remaining": max(0, total - len(batch)),
            }

    def ack_inbox(self, ids: list[str]) -> dict[str, Any]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in ids[:20]:
            s = str(item).strip()
            if s and s not in seen:
                seen.add(s)
                cleaned.append(s)

        with self._lock:
            messages = self._load_messages_unlocked()
            existing_ids = {str(m.get("id", "")) for m in messages}
            acked = [mid for mid in cleaned if mid in existing_ids]
            ignored = [mid for mid in cleaned if mid not in existing_ids]
            if acked:
                acked_set = set(acked)
                remaining = [m for m in messages if str(m.get("id", "")) not in acked_set]
                atomic_write_json(self.inbox_path, {"messages": remaining})
            return {"acked": acked, "ignored": ignored}

    def append_audit(self, entry: dict[str, Any]) -> None:
        record = {
            "ts": utc_now_iso(),
            **{
                k: redact_secrets(v)[:512] if isinstance(v, str) else v
                for k, v in entry.items()
            },
        }
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with self._lock:
            fd = os.open(self.audit_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            ensure_file_mode_600(self.audit_path)

    def save_image(self, image_base64: str, caption: str = "", max_bytes: int = DEFAULT_MAX_IMAGE_BYTES) -> dict[str, Any]:
        if not isinstance(image_base64, str) or not image_base64.strip():
            return {"ok": False, "error": "image_base64 is required"}
        b64 = image_base64.strip()
        if "," in b64[:80] and b64[:12].lower().startswith("data:image/"):
            b64 = b64.split(",", 1)[1].strip()
        if len(b64) > (max_bytes * 4 // 3) + 64:
            return {"ok": False, "error": f"Image exceeds maximum size of {max_bytes} bytes"}
        try:
            raw = base64.b64decode(b64, validate=True)
        except Exception:
            return {"ok": False, "error": "Invalid base64 image payload"}
        if not raw or len(raw) > max_bytes:
            return {"ok": False, "error": f"Decoded image is empty or exceeds {max_bytes} bytes"}

        mime, ext = detect_image_mime(raw)
        if not mime or not ext:
            return {"ok": False, "error": "Unsupported format: only valid PNG, JPEG, or WebP magic bytes are accepted"}

        cap = redact_secrets(str(caption or ""))[:300].strip()
        img_id = f"img_{uuid.uuid4().hex[:12]}"
        images_dir = self.state_dir / "images"
        with self._lock:
            images_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(images_dir, 0o700)
            except OSError:
                pass
            out_path = images_dir / f"{img_id}.{ext}"
            out_path.write_bytes(raw)
            ensure_file_mode_600(out_path)
        return {"ok": True, "id": img_id, "mimeType": mime, "bytes": len(raw), "caption": cap}

    def list_images(self) -> list[str]:
        images_dir = self.state_dir / "images"
        if not images_dir.exists():
            return []
        out = []
        for f in sorted(images_dir.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)[:50]:
            if f.is_file() and IMAGE_ID_RE.match(f.stem):
                out.append(f.stem)
        return out

    def load_image(self, image_id: str, max_bytes: int = DEFAULT_MAX_IMAGE_BYTES) -> tuple[bytes | None, str | None, str | None]:
        key = str(image_id or "").strip()
        if not IMAGE_ID_RE.match(key):
            return None, None, "Invalid image_id format (expected img_<12hex>)"
        images_dir = self.state_dir / "images"
        if not images_dir.exists():
            return None, None, f"Image '{key}' not found"
        for ext in ("png", "jpg", "webp"):
            cand = images_dir / f"{key}.{ext}"
            if cand.is_file():
                raw = cand.read_bytes()
                if len(raw) > max_bytes:
                    return None, None, "Image exceeds max return size"
                mime, _ = detect_image_mime(raw)
                if not mime:
                    return None, None, "Image failed magic-byte verification"
                return raw, mime, None
        return None, None, f"Image '{key}' not found"


TOOL_DEFINITIONS: dict[str, dict[str, Any]] = {
    "sandbox_ping": {
        "name": "sandbox_ping",
        "description": "Health and connectivity check for the MCP gateway.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    "inbox_read": {
        "name": "inbox_read",
        "description": "Read up to 20 oldest messages from the isolated FIFO inbox (read-only).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 20,
                    "default": 10,
                    "description": "Maximum number of FIFO messages to return (1..20).",
                }
            },
            "additionalProperties": False,
        },
    },
    "inbox_ack": {
        "name": "inbox_ack",
        "description": "Acknowledge and remove processed message IDs from the isolated inbox (max 20 IDs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": 20,
                    "description": "List of message IDs to acknowledge (max 20).",
                }
            },
            "required": ["ids"],
            "additionalProperties": False,
        },
    },
    "sandbox_send_image": {
        "name": "sandbox_send_image",
        "description": "Upload a base64-encoded PNG, JPEG, or WebP image (max 2 MiB) into the isolated image store with strict magic-byte validation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "image_base64": {
                    "type": "string",
                    "description": "Base64-encoded PNG/JPEG/WebP image (with or without data URI prefix).",
                },
                "caption": {
                    "type": "string",
                    "description": "Optional short caption (max 300 chars).",
                },
            },
            "required": ["image_base64"],
            "additionalProperties": False,
        },
    },
    "sandbox_get_image": {
        "name": "sandbox_get_image",
        "description": "Retrieve a stored image as an official MCP multimodal image content block (type='image'), or pass image_id='list' to list stored image IDs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "image_id": {
                    "type": "string",
                    "description": "Image ID ('list' or 'img_<12hex>').",
                }
            },
            "required": ["image_id"],
            "additionalProperties": False,
        },
    },
}


class MCPGateway:
    def __init__(self, config: dict[str, Any]) -> None:
        self.host = str(config.get("host", "127.0.0.1"))
        self.port = int(config.get("port", 8765))
        self.master_token = str(config.get("master_token", "")).strip()
        self.sandbox_token = str(config.get("sandbox_token", "")).strip()

        if not self.master_token or self.master_token.startswith("CHANGE_ME"):
            raise ValueError("Invalid master_token in config: set a strong secret token.")
        if not self.sandbox_token or self.sandbox_token.startswith("CHANGE_ME"):
            raise ValueError("Invalid sandbox_token in config: set a strong secret token.")

        allowlist = config.get("sandbox_allowlist", DEFAULT_SANDBOX_ALLOWLIST)
        self.sandbox_allowlist: list[str] = [
            t for t in allowlist if isinstance(t, str) and t in TOOL_DEFINITIONS
        ]
        self.max_body_bytes = min(
            DEFAULT_MAX_BODY_BYTES,
            max(1024, int(config.get("max_body_bytes", DEFAULT_MAX_BODY_BYTES))),
        )
        self.max_batch_size = min(
            DEFAULT_MAX_BATCH_SIZE,
            max(1, int(config.get("max_batch_size", DEFAULT_MAX_BATCH_SIZE))),
        )

        rl_cfg = config.get("rate_limit", {})
        self.rate_limiter = RateLimiter(
            max_failures=int(rl_cfg.get("max_failures", 10)),
            window_seconds=int(rl_cfg.get("window_seconds", 300)),
            lockout_seconds=int(rl_cfg.get("lockout_seconds", 600)),
            max_tracked_ips=min(
                DEFAULT_MAX_TRACKED_IPS,
                int(rl_cfg.get("max_tracked_ips", DEFAULT_MAX_TRACKED_IPS)),
            ),
        )

        state_dir = Path(config.get("state_dir", "state"))
        if not state_dir.is_absolute():
            state_dir = Path(__file__).resolve().parent / state_dir
        self.store = IsolatedStore(
            state_dir=state_dir,
            max_message_chars=int(config.get("max_message_chars", DEFAULT_MAX_MESSAGE_CHARS)),
        )

    def _resolve_client_ip(self, request: web.Request) -> str:
        peer = request.remote or "unknown"
        if is_loopback(peer):
            xff = request.headers.get("X-Forwarded-For", "").strip()
            if xff:
                first_hop = xff.split(",")[0].strip()
                if first_hop:
                    return first_hop
        return peer

    def _authenticate(self, request: web.Request, mode: str) -> tuple[bool, int, str]:
        client_ip = self._resolve_client_ip(request)
        blocked, retry_after = self.rate_limiter.is_blocked(client_ip)
        if blocked:
            self.store.append_audit(
                {
                    "event": "auth_blocked",
                    "mode": mode,
                    "client_ip": client_ip,
                    "retry_after": retry_after,
                }
            )
            return False, 429, f"Too many failed attempts. Retry after {retry_after}s."

        # Reject any attempt to pass tokens via query string
        if any(k.lower() in {"token", "api_key", "apikey", "auth", "access_token"} for k in request.query):
            self.rate_limiter.record_failure(client_ip)
            self.store.append_audit(
                {
                    "event": "auth_query_token_rejected",
                    "mode": mode,
                    "client_ip": client_ip,
                }
            )
            return False, 401, "Tokens in query string are forbidden. Use Authorization: Bearer header."

        auth_header = request.headers.get("Authorization", "")
        parts = auth_header.split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            self.rate_limiter.record_failure(client_ip)
            self.store.append_audit({"event": "auth_missing", "mode": mode, "client_ip": client_ip})
            return False, 401, "Missing or malformed Authorization: Bearer header."

        provided = parts[1].strip()
        expected = self.master_token if mode == "master" else self.sandbox_token
        if not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
            self.rate_limiter.record_failure(client_ip)
            self.store.append_audit({"event": "auth_failed", "mode": mode, "client_ip": client_ip})
            return False, 401, "Invalid credentials."

        self.rate_limiter.record_success(client_ip)
        return True, 200, "ok"

    def _allowed_tools(self, mode: str) -> list[str]:
        if mode == "master":
            return list(TOOL_DEFINITIONS.keys())
        return list(self.sandbox_allowlist)

    def _call_tool(self, name: str, arguments: dict[str, Any], mode: str, client_ip: str) -> dict[str, Any]:
        allowed = self._allowed_tools(mode)
        if name not in allowed:
            self.store.append_audit(
                {
                    "event": "tool_denied",
                    "mode": mode,
                    "client_ip": client_ip,
                    "tool": name,
                }
            )
            return {
                "content": [{"type": "text", "text": json.dumps({"error": f"Tool '{name}' is not permitted."})}],
                "isError": True,
            }

        if name == "sandbox_ping":
            payload = {"status": "ok", "mode": mode, "timestamp": utc_now_iso()}
        elif name == "inbox_read":
            raw_limit = arguments.get("limit", 10)
            if not isinstance(raw_limit, int) or isinstance(raw_limit, bool) or not (1 <= raw_limit <= 20):
                return {
                    "content": [{"type": "text", "text": json.dumps({"error": "limit must be an integer between 1 and 20"})}],
                    "isError": True,
                }
            payload = self.store.read_inbox(limit=raw_limit)
        elif name == "inbox_ack":
            ids = arguments.get("ids")
            if not isinstance(ids, list) or not ids or len(ids) > 20 or not all(isinstance(i, str) for i in ids):
                return {
                    "content": [{"type": "text", "text": json.dumps({"error": "ids must be a list of 1..20 strings"})}],
                    "isError": True,
                }
            payload = self.store.ack_inbox(ids=ids)
        elif name == "sandbox_send_image":
            payload = self.store.save_image(
                image_base64=arguments.get("image_base64", ""),
                caption=arguments.get("caption", ""),
            )
            if not payload.get("ok"):
                self.store.append_audit({"event": "tool_error", "mode": mode, "client_ip": client_ip, "tool": name})
                return {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                    "isError": True,
                }
        elif name == "sandbox_get_image":
            image_id = str(arguments.get("image_id", "list")).strip()
            if not image_id or image_id == "list":
                payload = {"ok": True, "images": self.store.list_images()}
            else:
                raw, mime, err = self.store.load_image(image_id)
                if err or raw is None or mime is None:
                    return {
                        "content": [{"type": "text", "text": json.dumps({"ok": False, "error": err}, ensure_ascii=False)}],
                        "isError": True,
                    }
                self.store.append_audit({"event": "tool_call", "mode": mode, "client_ip": client_ip, "tool": name, "status": "ok"})
                return {
                    "content": [
                        {"type": "text", "text": f"Image '{image_id}' ({mime}, {len(raw)} bytes)"},
                        {"type": "image", "data": base64.b64encode(raw).decode("ascii"), "mimeType": mime},
                    ],
                    "isError": False,
                }
        else:
            return {
                "content": [{"type": "text", "text": json.dumps({"error": f"Unknown tool '{name}'"})}],
                "isError": True,
            }

        self.store.append_audit(
            {
                "event": "tool_call",
                "mode": mode,
                "client_ip": client_ip,
                "tool": name,
                "status": "ok",
            }
        )
        return {
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "isError": False,
        }

    def _handle_rpc_item(self, item: Any, mode: str, client_ip: str) -> dict[str, Any] | None:
        if not isinstance(item, dict) or item.get("jsonrpc") != "2.0" or "method" not in item:
            return {
                "jsonrpc": "2.0",
                "id": item.get("id") if isinstance(item, dict) else None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }

        req_id = item.get("id")
        method = item.get("method")
        params = item.get("params") or {}
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }

        # Notifications have no id
        if method == "notifications/initialized" and "id" not in item:
            return None

        if method == "initialize":
            result = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            }
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            tools = [TOOL_DEFINITIONS[name] for name in self._allowed_tools(mode)]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(arguments, dict):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: expected tool name and arguments object"},
                }
            result = self._call_tool(tool_name, arguments, mode, client_ip)
            return {"jsonrpc": "2.0", "id": req_id, "result": result}

        if "id" not in item:
            return None

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    async def handle_mcp(self, request: web.Request, mode: str) -> web.Response:
        ok, status, message = self._authenticate(request, mode)
        if not ok:
            return web.json_response(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": message}},
                status=status,
            )

        client_ip = self._resolve_client_ip(request)
        raw_body = await request.read()
        if len(raw_body) > self.max_body_bytes:
            return web.json_response(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": f"Payload exceeds {self.max_body_bytes} bytes limit"},
                },
                status=413,
            )

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return web.json_response(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                status=400,
            )

        if isinstance(payload, list):
            if len(payload) == 0 or len(payload) > self.max_batch_size:
                return web.json_response(
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {
                            "code": -32600,
                            "message": f"Batch size must be between 1 and {self.max_batch_size}",
                        },
                    },
                    status=400,
                )
            responses = []
            for item in payload:
                resp = self._handle_rpc_item(item, mode, client_ip)
                if resp is not None:
                    responses.append(resp)
            if not responses:
                return web.Response(status=202)
            return web.json_response(responses)

        resp = self._handle_rpc_item(payload, mode, client_ip)
        if resp is None:
            return web.Response(status=202)
        return web.json_response(resp)

    async def handle_master(self, request: web.Request) -> web.Response:
        return await self.handle_mcp(request, mode="master")

    async def handle_sandbox(self, request: web.Request) -> web.Response:
        return await self.handle_mcp(request, mode="sandbox")

    async def handle_health(self, _request: web.Request) -> web.Response:
        return web.json_response({"status": "ok", "protocol": PROTOCOL_VERSION})

    def create_app(self) -> web.Application:
        app = web.Application(client_max_size=self.max_body_bytes + 1024)
        app.router.add_post("/mcp", self.handle_master)
        app.router.add_post("/mcp/sandbox", self.handle_sandbox)
        app.router.add_get("/health", self.handle_health)
        return app


def load_config() -> dict[str, Any]:
    cfg_path = Path(os.environ.get("MCP_CONFIG", Path(__file__).resolve().parent / "config.json"))
    if not cfg_path.exists():
        raise FileNotFoundError(
            f"Configuration file not found: {cfg_path}. Copy config.example.json to config.json "
            "or set MCP_CONFIG."
        )
    return json.loads(cfg_path.read_text(encoding="utf-8"))


def main() -> None:
    config = load_config()
    gateway = MCPGateway(config)
    app = gateway.create_app()
    web.run_app(app, host=gateway.host, port=gateway.port)


if __name__ == "__main__":
    main()
