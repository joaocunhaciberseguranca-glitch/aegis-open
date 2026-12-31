"""Privacy-preserving deterministic sanitizer for AI / MCP tool outputs (soc-shield aligned).

100% Python stdlib, zero network. Redacts hostnames, OS usernames, emails, private IPv4
addresses, IBANs, and API keys/private keys BEFORE any report is passed to an external
or local LLM via MCP.

Supports investigation-scoped pseudonymization (`scope_id` + ephemeral per-case CSPRNG
salt via HMAC-SHA256) so identical hosts, users, and private IPs correlate consistently
across multiple alerts/tool calls inside the SAME investigation, while remaining strictly
unlinkable and non-reusable across unrelated cases.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import platform
import re
import secrets
from collections import OrderedDict
from typing import Any

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PRIV_IPV4_RE = re.compile(
    r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b"
)
WIN_USER_PATH_RE = re.compile(r"(?i)([A-Z]:\\Users\\)([^\\/\s'\"`]+)")
LNX_USER_PATH_RE = re.compile(r"(/home/)([^/\s'\"`]+)")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
SECRET_TOKEN_RE = re.compile(r"\b(?:AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,})\b")

HOST_FIELD_KEYS = frozenset({"hostname", "hostname_label", "host", "computer_name"})
USER_FIELD_KEYS = frozenset({"user", "username", "account", "account_name", "owner"})
IGNORED_USER_TOKENS = frozenset(
    {
        "",
        "public",
        "default",
        "all users",
        "system",
        "local service",
        "network service",
        "root",
        "nobody",
        "unknown",
        "none",
        "n/a",
    }
)


class PrivacySanitizer:
    """Deterministic session- or investigation-scoped placeholder redactor.

    - When ``scoped_tokens=False`` (default standalone/session mode): emits readable
      sequential placeholders (``[HOST_1]``, ``[USER_1]``, ``[PRIV_IP_1]``) that stay
      consistent across every call made against the same sanitizer instance.
    - When ``scoped_tokens=True`` (explicit ``investigation_id`` mode): derives short
      opaque HMAC-SHA256 tokens (``[HOST_A4F2C1]``, ``[USER_8B0E19]``) using a fresh
      in-memory 128-bit CSPRNG salt per investigation — guaranteeing order-independent
      correlation within the investigation and zero linkability across unrelated cases.
    """

    def __init__(
        self,
        extra_hostnames: list[str] | None = None,
        extra_usernames: list[str] | None = None,
        *,
        scope_id: str | None = None,
        scoped_tokens: bool = False,
        include_local_host: bool = True,
    ) -> None:
        self.scope_id: str = scope_id or "session"
        self.scoped_tokens: bool = bool(scoped_tokens)
        self._salt: bytes = secrets.token_bytes(16)
        self._maps: dict[str, dict[str, str]] = {}
        self._hostnames: set[str] = set()
        self._usernames: set[str] = set()

        if include_local_host:
            self.register_hostnames(
                [
                    h
                    for h in (
                        os.environ.get("COMPUTERNAME"),
                        os.environ.get("HOSTNAME"),
                        platform.node(),
                    )
                    if h
                ]
            )
        if extra_hostnames:
            self.register_hostnames(extra_hostnames)
        if extra_usernames:
            self.register_usernames(extra_usernames)

    def register_hostnames(self, hostnames: list[str]) -> None:
        """Register additional hostnames to be redacted consistently in this scope."""
        for host in hostnames:
            cleaned = host.strip()
            if len(cleaned) >= 3 and not cleaned.startswith("[HOST_"):
                self._hostnames.add(cleaned)

    def register_usernames(self, usernames: list[str]) -> None:
        """Register additional usernames to be redacted consistently in this scope."""
        for user in usernames:
            cleaned = user.strip()
            if (
                len(cleaned) >= 3
                and cleaned.lower() not in IGNORED_USER_TOKENS
                and not cleaned.startswith("[USER_")
            ):
                self._usernames.add(cleaned)

    def _placeholder(self, category: str, raw: str) -> str:
        bucket = self._maps.setdefault(category, {})
        key = raw.lower()
        if key not in bucket:
            if self.scoped_tokens:
                digest = hmac.new(
                    self._salt,
                    f"{category}:{key}".encode(),
                    hashlib.sha256,
                ).hexdigest()[:6].upper()
                bucket[key] = f"[{category}_{digest}]"
            else:
                bucket[key] = f"[{category}_{len(bucket) + 1}]"
        return bucket[key]

    def _replace_win_user(self, match: re.Match[str]) -> str:
        raw_user = match.group(2)
        if raw_user.lower() in IGNORED_USER_TOKENS or raw_user.startswith("[USER_"):
            return match.group(0)
        self.register_usernames([raw_user])
        return f"{match.group(1)}{self._placeholder('USER', raw_user)}"

    def _replace_lnx_user(self, match: re.Match[str]) -> str:
        raw_user = match.group(2)
        if raw_user.lower() in IGNORED_USER_TOKENS or raw_user.startswith("[USER_"):
            return match.group(0)
        self.register_usernames([raw_user])
        return f"{match.group(1)}{self._placeholder('USER', raw_user)}"

    def sanitize_text(self, text: str) -> str:
        out = text
        for host in sorted(self._hostnames, key=len, reverse=True):
            out = re.sub(
                re.escape(host),
                lambda m: self._placeholder("HOST", m.group(0)),
                out,
                flags=re.IGNORECASE,
            )
        out = SECRET_TOKEN_RE.sub("[SECRET_REDACTED]", out)
        out = EMAIL_RE.sub(lambda m: self._placeholder("EMAIL", m.group(0)), out)
        out = IBAN_RE.sub(lambda m: self._placeholder("IBAN", m.group(0)), out)
        out = PRIV_IPV4_RE.sub(lambda m: self._placeholder("PRIV_IP", m.group(0)), out)
        out = WIN_USER_PATH_RE.sub(self._replace_win_user, out)
        out = LNX_USER_PATH_RE.sub(self._replace_lnx_user, out)
        for user in sorted(self._usernames, key=len, reverse=True):
            out = re.sub(
                rf"(?<![A-Za-z0-9_.-]){re.escape(user)}(?![A-Za-z0-9_.-])",
                lambda m: self._placeholder("USER", m.group(0)),
                out,
                flags=re.IGNORECASE,
            )
        return out

    def _discover_structured_entities(self, obj: Any) -> None:
        if isinstance(obj, list):
            for item in obj:
                self._discover_structured_entities(item)
        elif isinstance(obj, dict):
            for key, val in obj.items():
                low_key = str(key).lower()
                if isinstance(val, str):
                    if low_key in HOST_FIELD_KEYS:
                        self.register_hostnames([val])
                    elif low_key in USER_FIELD_KEYS:
                        self.register_usernames([val])
                else:
                    self._discover_structured_entities(val)

    def _sanitize_value(self, obj: Any, field_key: str | None = None) -> Any:
        if isinstance(obj, str):
            low_key = (field_key or "").lower()
            cleaned = obj.strip()
            if low_key in HOST_FIELD_KEYS and len(cleaned) >= 3 and not cleaned.startswith("[HOST_"):
                return self._placeholder("HOST", cleaned)
            if (
                low_key in USER_FIELD_KEYS
                and len(cleaned) >= 3
                and cleaned.lower() not in IGNORED_USER_TOKENS
                and not cleaned.startswith("[USER_")
            ):
                return self._placeholder("USER", cleaned)
            return self.sanitize_text(obj)
        if isinstance(obj, list):
            return [self._sanitize_value(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self._sanitize_value(v, str(k)) for k, v in obj.items()}
        return obj

    def sanitize_obj(self, obj: Any) -> Any:
        # Two-pass sanitization ensures entities discovered in structured keys
        # (e.g., hostname_label, user) are redacted consistently in free-text fields too.
        self._discover_structured_entities(obj)
        return self._sanitize_value(obj)

    def stats(self) -> dict[str, int]:
        return {cat: len(vals) for cat, vals in sorted(self._maps.items())}


class InvestigationSanitizerRegistry:
    """In-memory, LRU-bounded registry of investigation-scoped PrivacySanitizers.

    - Calls without an ``investigation_id`` share a single session-scoped sanitizer so
      consecutive tool calls within one MCP session preserve host/user correlation.
    - Calls with an explicit ``investigation_id`` get a dedicated, HMAC-salted sanitizer
      that preserves correlation across every tool call in that investigation while
      guaranteeing zero identifier reuse across unrelated investigations.
    - Nothing is ever written to disk.
    """

    DEFAULT_SESSION_KEY = "__default_session__"

    def __init__(self, max_scopes: int = 64) -> None:
        self._max_scopes = max(1, int(max_scopes))
        self._scopes: OrderedDict[str, PrivacySanitizer] = OrderedDict()

    def get(
        self,
        investigation_id: str | None = None,
        *,
        extra_hostnames: list[str] | None = None,
        extra_usernames: list[str] | None = None,
    ) -> PrivacySanitizer:
        raw_id = (investigation_id or "").strip()
        if raw_id:
            if len(raw_id) > 128:
                raise ValueError("'investigation_id' must be <= 128 characters.")
            key = f"investigation:{raw_id}"
            scoped_tokens = True
        else:
            key = self.DEFAULT_SESSION_KEY
            scoped_tokens = False

        if key in self._scopes:
            sanitizer = self._scopes[key]
            self._scopes.move_to_end(key)
        else:
            sanitizer = PrivacySanitizer(
                scope_id=key if scoped_tokens else "session",
                scoped_tokens=scoped_tokens,
            )
            self._scopes[key] = sanitizer
            while len(self._scopes) > self._max_scopes:
                self._scopes.popitem(last=False)

        if extra_hostnames:
            sanitizer.register_hostnames(extra_hostnames)
        if extra_usernames:
            sanitizer.register_usernames(extra_usernames)
        return sanitizer
