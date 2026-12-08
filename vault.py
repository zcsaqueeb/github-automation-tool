"""
vault.py — Pure, side-effect-free credential helpers.

Nothing in here talks to Telegram, the network or the disk, so every function
is unit-tested offline (tests/test_vault.py). bot.py owns persistence.

  * validate_github_token / validate_ai_key  — format checks that also reject
    whitespace / control characters (HTTP header-injection) before a secret is
    ever placed in a request.
  * mask                                     — safe display of a secret.
  * AI key vault                             — remember one API key per provider
    so switching provider never needs the key to be typed again.
  * PIN                                      — scrypt-hashed optional app lock
    with escalating lock-out.
  * RateLimiter / FailureTracker             — in-memory abuse controls.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Optional

# ── Format validation ───────────────────────────────────────────────────────

_CTRL = re.compile(r"[\x00-\x20\x7f-\x9f  ​-‏﻿]")
_GH_PATTERNS = (
    re.compile(r"^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,255}$"),   # classic / OAuth / app tokens
    re.compile(r"^github_pat_[A-Za-z0-9_]{40,255}$"),             # fine-grained PAT
    re.compile(r"^[a-f0-9]{40}$"),                                # legacy 40-hex PAT
)


def clean_secret(value: Optional[str]) -> str:
    """Trim surrounding whitespace/quotes that users commonly paste along with a key."""
    return (value or "").strip().strip("\"'`<>").strip()


def validate_github_token(token: Optional[str]) -> tuple[bool, str]:
    """Return (ok, reason). Never echoes the token back."""
    token = clean_secret(token)
    if not token:
        return False, "empty"
    if _CTRL.search(token):
        return False, "contains whitespace or control characters"
    if len(token) < 20 or len(token) > 300:
        return False, "wrong length"
    if not any(p.match(token) for p in _GH_PATTERNS):
        return False, "not a recognised GitHub token format (ghp_…, github_pat_… or gho_…)"
    return True, ""


def validate_ai_key(key: Optional[str]) -> tuple[bool, str]:
    key = clean_secret(key)
    if not key:
        return False, "empty"
    if _CTRL.search(key):
        return False, "contains whitespace or control characters"
    if not (8 <= len(key) <= 512):
        return False, "wrong length"
    if not key.isascii():
        return False, "contains non-ASCII characters"
    return True, ""


def mask(secret: Optional[str], show: int = 4) -> str:
    """'••••abcd' — only the tail is shown, and only for longer secrets."""
    if not secret:
        return "—"
    if len(secret) <= show * 3:
        return "••••••••"
    return "••••" + secret[-show:]


# ── AI key vault ────────────────────────────────────────────────────────────
# u["ai_keys"] = {provider: {"key": str, "model": str, "added_at": iso, "last_used": iso}}

AI_VAULT_FIELD = "ai_keys"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def ai_vault(u: dict) -> dict:
    """Return the (cleaned) vault dict, migrating the legacy single key on first use."""
    raw = u.get(AI_VAULT_FIELD)
    vault: dict = {}
    if isinstance(raw, dict):
        for provider, entry in raw.items():
            if isinstance(entry, dict) and entry.get("key"):
                vault[str(provider)] = {
                    "key": str(entry["key"]),
                    "model": str(entry.get("model") or ""),
                    "added_at": str(entry.get("added_at") or ""),
                    "last_used": str(entry.get("last_used") or ""),
                }
    legacy_provider, legacy_key = u.get("ai_provider"), u.get("ai_key")
    # Migrate the pre-vault single key only once (when no vault exists yet);
    # otherwise removing the active key would silently resurrect it.
    if raw is None and legacy_provider and legacy_key and legacy_provider not in vault:
        vault[legacy_provider] = {
            "key": legacy_key, "model": str(u.get("ai_model") or ""),
            "added_at": _now(), "last_used": _now(),
        }
    u[AI_VAULT_FIELD] = vault
    return vault


def ai_vault_put(u: dict, provider: str, key: str, model: str, activate: bool = True) -> None:
    vault = ai_vault(u)
    prev = vault.get(provider, {})
    vault[provider] = {"key": key, "model": model, "added_at": prev.get("added_at") or _now(),
                       "last_used": _now()}
    if activate:
        u["ai_provider"], u["ai_key"], u["ai_model"] = provider, key, model


def ai_vault_activate(u: dict, provider: str) -> bool:
    """Make a saved provider the active one. Returns False if it isn't saved."""
    entry = ai_vault(u).get(provider)
    if not entry:
        return False
    entry["last_used"] = _now()
    u["ai_provider"], u["ai_key"], u["ai_model"] = provider, entry["key"], entry["model"] or None
    return True


def ai_vault_remove(u: dict, provider: str) -> bool:
    vault = ai_vault(u)
    if provider not in vault:
        return False
    del vault[provider]
    if u.get("ai_provider") == provider:
        u["ai_provider"] = u["ai_key"] = u["ai_model"] = None
        # fall back to another saved provider, otherwise clear
        if vault:
            nxt = sorted(vault, key=lambda p: vault[p].get("last_used", ""), reverse=True)[0]
            ai_vault_activate(u, nxt)
        else:
            u["ai_provider"] = u["ai_key"] = u["ai_model"] = None
    return True


# ── PIN (optional app lock) ─────────────────────────────────────────────────

PIN_RE = re.compile(r"^\d{4,12}$")
_SCRYPT = dict(n=2 ** 14, r=8, p=1, dklen=32)
PIN_UNLOCK_SECONDS = 15 * 60


def valid_pin_format(pin: str) -> bool:
    return bool(PIN_RE.match((pin or "").strip()))


def hash_pin(pin: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(pin.encode(), salt=salt, **_SCRYPT)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_pin(pin: str, stored: Optional[str]) -> bool:
    try:
        scheme, salt_b64, dig_b64 = (stored or "").split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt((pin or "").encode(), salt=base64.b64decode(salt_b64), **_SCRYPT)
        return hmac.compare_digest(digest, base64.b64decode(dig_b64))
    except Exception:
        return False


def pin_lock_seconds(fails: int) -> int:
    """No lock for the first 4 mistakes, then 1 min, 5, 15, 60 (cap)."""
    if fails < 5:
        return 0
    return {5: 60, 6: 300, 7: 900}.get(fails, 3600)


def pin_attempt(u: dict, pin: str, now: Optional[float] = None) -> tuple[str, int]:
    """Check a PIN attempt against u['pin_hash'].

    Returns ("ok"|"bad"|"locked"|"no_pin", seconds_locked_or_attempts_left).
    Mutates u['pin_fails'] / u['pin_locked_until'] (caller persists).
    """
    now = time.time() if now is None else now
    if not u.get("pin_hash"):
        return "no_pin", 0
    until = float(u.get("pin_locked_until") or 0)
    if until > now:
        return "locked", int(until - now) + 1
    if verify_pin(pin, u["pin_hash"]):
        u["pin_fails"], u["pin_locked_until"] = 0, 0
        return "ok", 0
    fails = int(u.get("pin_fails") or 0) + 1
    u["pin_fails"] = fails
    wait = pin_lock_seconds(fails)
    if wait:
        u["pin_locked_until"] = now + wait
        return "locked", wait
    return "bad", max(0, 5 - fails)


# ── In-memory abuse controls ────────────────────────────────────────────────

class RateLimiter:
    """Sliding-window limiter: at most `limit` events per `window` seconds per key."""

    def __init__(self, limit: int, window: float):
        self.limit, self.window = limit, window
        self._hits: dict = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key, now: Optional[float] = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            if len(self._hits) > 5000:          # bound memory
                for k in [k for k, v in self._hits.items() if not v][:1000]:
                    self._hits.pop(k, None)
            return True


class FailureTracker:
    """Lock a key out for `lock` seconds after `max_fails` failures inside `window` seconds."""

    def __init__(self, max_fails: int = 5, window: float = 600, lock: float = 900):
        self.max_fails, self.window, self.lock = max_fails, window, lock
        self._fails: dict = defaultdict(list)
        self._locked: dict = {}
        self._mu = threading.Lock()

    def locked_for(self, key, now: Optional[float] = None) -> int:
        now = time.monotonic() if now is None else now
        with self._mu:
            until = self._locked.get(key, 0)
            if until > now:
                return int(until - now) + 1
            self._locked.pop(key, None)
            return 0

    def fail(self, key, now: Optional[float] = None) -> int:
        """Record a failure; returns lock seconds if this failure triggered a lock, else 0."""
        now = time.monotonic() if now is None else now
        with self._mu:
            recent = [t for t in self._fails[key] if now - t <= self.window] + [now]
            self._fails[key] = recent
            if len(recent) >= self.max_fails:
                self._locked[key] = now + self.lock
                self._fails[key] = []
                return int(self.lock)
            return 0

    def success(self, key) -> None:
        with self._mu:
            self._fails.pop(key, None)
            self._locked.pop(key, None)
