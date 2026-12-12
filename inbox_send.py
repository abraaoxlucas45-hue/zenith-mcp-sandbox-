#!/usr/bin/env python3
"""CLI utility to enqueue messages into the Zenith MCP Sandbox isolated inbox."""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

from server import (
    DEFAULT_MAX_MESSAGE_CHARS,
    IsolatedStore,
    atomic_write_json,
    redact_secrets,
    utc_now_iso,
)


def resolve_state_dir(config_path: Path | None) -> tuple[Path, int]:
    cfg_file = config_path or Path(os.environ.get("MCP_CONFIG", Path(__file__).resolve().parent / "config.json"))
    if cfg_file.exists():
        cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        state_dir = Path(cfg.get("state_dir", "state"))
        if not state_dir.is_absolute():
            state_dir = cfg_file.resolve().parent / state_dir
        max_chars = int(cfg.get("max_message_chars", DEFAULT_MAX_MESSAGE_CHARS))
        return state_dir, max_chars
    return Path(__file__).resolve().parent / "state", DEFAULT_MAX_MESSAGE_CHARS


def enqueue_message(
    state_dir: Path,
    sender: str,
    body: str,
    subject: str = "",
    priority: str = "normal",
    max_chars: int = DEFAULT_MAX_MESSAGE_CHARS,
) -> dict[str, Any]:
    store = IsolatedStore(state_dir=state_dir, max_message_chars=max_chars)
    clean_body = redact_secrets(body.strip())[: store.max_message_chars]
    if not clean_body:
        raise ValueError("Message body cannot be empty.")

    msg = {
        "id": f"msg_{uuid.uuid4().hex[:12]}",
        "timestamp": utc_now_iso(),
        "sender": redact_secrets(sender.strip())[:128] or "cli",
        "subject": redact_secrets(subject.strip())[:200],
        "priority": priority,
        "body": clean_body,
    }

    with store._lock:
        messages = store._load_messages_unlocked()
        messages.append(msg)
        atomic_write_json(store.inbox_path, {"messages": messages})

    store.append_audit(
        {
            "event": "inbox_enqueue",
            "id": msg["id"],
            "sender": msg["sender"],
            "priority": msg["priority"],
            "length": len(clean_body),
        }
    )
    return msg


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Enqueue a message into the Zenith MCP Sandbox isolated inbox."
    )
    parser.add_argument("-m", "--message", help="Message body (reads from stdin if omitted or '-')")
    parser.add_argument("-s", "--sender", default="operator", help="Sender label (default: operator)")
    parser.add_argument("--subject", default="", help="Optional short subject line")
    parser.add_argument(
        "--priority",
        choices=["low", "normal", "high"],
        default="normal",
        help="Message priority (default: normal)",
    )
    parser.add_argument("--config", type=Path, default=None, help="Path to config.json (overrides MCP_CONFIG)")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    body = args.message
    if body is None or body == "-":
        if sys.stdin.isatty():
            print("Error: provide --message or pipe message text via stdin.", file=sys.stderr)
            return 1
        body = sys.stdin.read()

    state_dir, max_chars = resolve_state_dir(args.config)
    try:
        msg = enqueue_message(
            state_dir=state_dir,
            sender=args.sender,
            body=body,
            subject=args.subject,
            priority=args.priority,
            max_chars=max_chars,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps({"queued": True, "id": msg["id"], "timestamp": msg["timestamp"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
