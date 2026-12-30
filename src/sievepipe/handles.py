"""Session-scoped CSPRNG handle cache with true LRU, byte cap, TTL, and tombstone tracking (RT-16)."""

from __future__ import annotations

import secrets
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

from .jcs import compact_json, sha256_text
from .taint import TaintLabel

DEFAULT_MAX_CACHE_BYTES = 24 * 1024 * 1024  # 24 MB
DEFAULT_MAX_ENTRIES = 64
DEFAULT_TTL_S = 900
DEFAULT_MAX_SINGLE_BYTES = 8 * 1024 * 1024  # 8 MB
TOMBSTONE_MAX = 128


class HandleError(KeyError):
    """Typed handle lookup failure with exact error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class HandleEntry:
    handle_id: str  # CSPRNG 128-bit hex prefixed with h_
    session_id: str
    origin_kind: str  # "upstream" | "derived"
    origin_tool: str
    taint: TaintLabel
    raw_text: str
    byte_size: int
    content_sha256: str  # Full 256-bit internal audit hash (never exposed as handle ID!)
    created_at: float
    expires_at: float
    last_accessed_at: float
    parsed_json: Any = None
    has_parsed_json: bool = False
    is_json: bool = False
    raw_structured: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)


class HandleStore:
    """Bounded LRU + byte-cap + TTL handle cache strictly isolated per session (RT-16).

    Explicit invariant: NO automatic argument-keyed response caching across distinct call_read calls.
    """

    def __init__(
        self,
        *,
        max_total_bytes: int = DEFAULT_MAX_CACHE_BYTES,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        ttl_s: int = DEFAULT_TTL_S,
        max_single_bytes: int = DEFAULT_MAX_SINGLE_BYTES,
        clock=time.monotonic,
    ) -> None:
        self.max_total_bytes = max_total_bytes
        self.max_entries = max_entries
        self.ttl_s = ttl_s
        self.max_single_bytes = max_single_bytes
        self._clock = clock
        self._entries: OrderedDict[str, HandleEntry] = OrderedDict()
        self._total_bytes = 0
        self._evicted: deque[str] = deque(maxlen=TOMBSTONE_MAX)
        self._expired: deque[str] = deque(maxlen=TOMBSTONE_MAX)

    def _mint_id(self) -> str:
        # 128-bit CSPRNG -> 32 lowercase hex chars (no collision oracle / taint downgrade!)
        return "h_" + secrets.token_hex(16)

    def _sweep_expired(self) -> None:
        now = self._clock()
        stale = [hid for hid, entry in self._entries.items() if now >= entry.expires_at]
        for hid in stale:
            entry = self._entries.pop(hid)
            self._total_bytes -= entry.byte_size
            self._expired.append(hid)

    def put(
        self,
        *,
        session_id: str,
        origin_kind: str,
        origin_tool: str,
        taint: TaintLabel,
        raw_text: str,
        parsed_json: Any = None,
        has_parsed_json: bool = False,
        is_json: bool = False,
        raw_structured: Any = None,
        metadata: dict[str, Any] | None = None,
    ) -> HandleEntry:
        self._sweep_expired()
        struct_bytes = len(compact_json(raw_structured).encode("utf-8")) if raw_structured is not None else 0
        byte_size = len(raw_text.encode("utf-8")) + struct_bytes
        if byte_size > self.max_single_bytes:
            raise ValueError(f"Single handle size {byte_size} exceeds max_single_bytes={self.max_single_bytes}.")

        # Evict LRU entries until byte cap & count cap fit
        while self._entries and (
            self._total_bytes + byte_size > self.max_total_bytes or len(self._entries) >= self.max_entries
        ):
            ev_id, ev_entry = self._entries.popitem(last=False)
            self._total_bytes -= ev_entry.byte_size
            self._evicted.append(ev_id)

        now = self._clock()
        hid = self._mint_id()
        entry = HandleEntry(
            handle_id=hid,
            session_id=session_id,
            origin_kind=origin_kind,
            origin_tool=origin_tool,
            taint=taint,
            raw_text=raw_text,
            byte_size=byte_size,
            content_sha256=sha256_text(raw_text),
            created_at=now,
            expires_at=now + self.ttl_s,
            last_accessed_at=now,
            parsed_json=parsed_json,
            has_parsed_json=has_parsed_json,
            is_json=is_json,
            raw_structured=raw_structured,
            metadata=dict(metadata or {}),
        )
        self._entries[hid] = entry
        self._total_bytes += byte_size
        return entry

    def get(self, handle_id: str, *, session_id: str) -> HandleEntry:
        self._sweep_expired()
        entry = self._entries.get(handle_id)
        if entry is None:
            if handle_id in self._evicted:
                raise HandleError("HANDLE_EVICTED", f"Handle '{handle_id}' was evicted under LRU/byte pressure.")
            if handle_id in self._expired:
                raise HandleError("HANDLE_EXPIRED", f"Handle '{handle_id}' has expired.")
            raise HandleError("HANDLE_NOT_FOUND", f"Handle '{handle_id}' not found in this session.")
        if entry.session_id != session_id:
            # Never leak cross-session handle existence!
            raise HandleError("HANDLE_NOT_FOUND", f"Handle '{handle_id}' not found in this session.")
        self._entries.move_to_end(handle_id, last=True)
        entry.last_accessed_at = self._clock()
        return entry

    @property
    def total_bytes(self) -> int:
        return self._total_bytes

    def __len__(self) -> int:
        return len(self._entries)
