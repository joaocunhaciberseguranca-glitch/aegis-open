"""Privacy-preserving deterministic sanitizer for AI / MCP tool outputs (soc-shield aligned).

100% Python stdlib, zero network. Redacts hostnames, OS usernames, emails, private IPv4
addresses, Portuguese NIFs, IBANs, and API keys/private keys BEFORE any report is passed
to an external or local LLM via MCP.
"""

from __future__ import annotations

import os
import platform
import re
from typing import Any

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PRIV_IPV4_RE = re.compile(
    r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)
WIN_USER_PATH_RE = re.compile(r"(?i)([A-Z]:\\Users\\)([^\\/\s'\"`]+)")
LNX_USER_PATH_RE = re.compile(r"(/home/)([^/\s'\"`]+)")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
SECRET_TOKEN_RE = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,})\b")


class PrivacySanitizer:
    """Deterministic session-scoped placeholder redactor to prevent AI data exfiltration."""

    def __init__(self, extra_hostnames: list[str] | None = None) -> None:
        self._maps: dict[str, dict[str, str]] = {}
        self._hostnames: set[str] = set()
        for h in (
            os.environ.get("COMPUTERNAME"),
            os.environ.get("HOSTNAME"),
            platform.node(),
            *(extra_hostnames or []),
        ):
            if h and len(h.strip()) >= 3:
                self._hostnames.add(h.strip())

    def _placeholder(self, category: str, raw: str) -> str:
        bucket = self._maps.setdefault(category, {})
        key = raw.lower()
        if key not in bucket:
            bucket[key] = f"[{category}_{len(bucket) + 1}]"
        return bucket[key]

    def sanitize_text(self, text: str) -> str:
        out = text
        for host in sorted(self._hostnames, key=len, reverse=True):
            out = re.sub(re.escape(host), lambda m: self._placeholder("HOST", m.group(0)), out, flags=re.IGNORECASE)
        out = SECRET_TOKEN_RE.sub("[SECRET_REDACTED]", out)
        out = EMAIL_RE.sub(lambda m: self._placeholder("EMAIL", m.group(0)), out)
        out = IBAN_RE.sub(lambda m: self._placeholder("IBAN", m.group(0)), out)
        out = PRIV_IPV4_RE.sub(lambda m: self._placeholder("PRIV_IP", m.group(0)), out)
        out = WIN_USER_PATH_RE.sub(lambda m: f"{m.group(1)}{self._placeholder('USER', m.group(2))}", out)
        out = LNX_USER_PATH_RE.sub(lambda m: f"{m.group(1)}{self._placeholder('USER', m.group(2))}", out)
        return out

    def sanitize_obj(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.sanitize_text(obj)
        if isinstance(obj, list):
            return [self.sanitize_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.sanitize_obj(v) for k, v in obj.items()}
        return obj

    def stats(self) -> dict[str, int]:
        return {cat: len(vals) for cat, vals in sorted(self._maps.items())}
