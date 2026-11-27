"""Dynamic, file-based payload management for VulnSight.

VulnSight loads SQL injection and XSS test payloads from plain-text files on
disk so that operators can add, remove or update payloads without changing
Python code or restarting the application.

Two payload roots are supported and merged:

* ``payload/``   — curated baseline payload library.
* ``payods/``     — dynamically maintained, categorised payload library.

Both roots are scanned recursively for ``*.txt`` files.  Each file is expected
at ``<root>/<vulnerability>/<category>.txt`` and contains one payload per line,
with ``#`` comment lines and blank lines ignored.  Payloads are trimmed of
surrounding whitespace, de-duplicated (first occurrence wins) and kept as
UTF-8 text so special characters are preserved.

Parsed payloads are cached per file signature (path + mtime + size); the cache
is invalidated automatically when a file changes, so updating a payload file
takes effect without restarting the process.  ``reload_payloads()`` forces a
rescan.

Missing files and unreadable / undecodable files are handled gracefully and are
reported through the statistics error list instead of raising.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent

#: Default payload roots scanned by the manager (curated + dynamic + research corpus).
DEFAULT_PAYLOAD_ROOTS: tuple[str, ...] = ("payload", "payods", "PayloadsAllTheThings")

SUPPORTED_SUFFIX = ".txt"

#: PayloadsAllTheThings has its own layout (e.g. SQL Injection/Intruder/*.txt),
#: so classify those files explicitly instead of using the parent directory name.
_PAT_ROOT_NAME = "payloadsallthethings"
_PAT_SQL_CATEGORIES = {
    "generic_errorbased": "error_based",
    "generic_timebased": "time_based",
    "generic_unionselect": "union_based",
    "fuzzdb_mysql-where_time": "time_based",
    "fuzzdb_mssql-where_time": "time_based",
    "auth_bypass": "authentication_testing",
    "auth_bypass2": "authentication_testing",
}

#: Maps loosely named vulnerability directories onto canonical vulnerability keys.
_VULNERABILITY_ALIASES: dict[str, str] = {
    "sqli": "sqli",
    "sql": "sqli",
    "mysql": "sqli",
    "postgresql": "sqli",
    "postgres": "sqli",
    "mssql": "sqli",
    "oracle": "sqli",
    "sqlite": "sqli",
    "xss": "xss",
    "css": "xss",
    "cross_site_scripting": "xss",
}


def canonical_vulnerability(raw: str) -> str:
    """Normalize a vulnerability identifier (directory or operator supplied)."""
    key = (raw or "").strip().lower()
    if not key:
        return "unknown"
    return _VULNERABILITY_ALIASES.get(key, key)


def _pat_vulnerability_and_category(path: Path) -> tuple[str | None, str]:
    """Classify a file from the PayloadsAllTheThings research corpus.

    Only SQL and XSS material is used; unrelated vulnerability categories in
    that repository are ignored so this scanner stays within its declared scope.
    """
    parts = {part.lower() for part in path.parts}
    if "sql injection" in parts:
        vulnerability = "sqli"
    elif "xss injection" in parts:
        vulnerability = "xss"
    else:
        return None, ""

    stem = path.stem.lower()
    if vulnerability == "sqli" and stem in _PAT_SQL_CATEGORIES:
        return vulnerability, _PAT_SQL_CATEGORIES[stem]
    slug = re.sub(r"[^a-z0-9]+", "_", stem).strip("_") or "misc"
    return vulnerability, f"pat_{slug}"


def _project_root() -> Path:
    return PROJECT_ROOT


@dataclass(frozen=True)
class Payload:
    """One normalised, de-duplicated test payload."""

    payload: str
    category: str
    vulnerability: str
    source: str

    def to_dict(self) -> dict[str, Any]:
        """Return the structured representation used by API consumers."""
        return {
            "payload": self.payload,
            "category": self.category,
            "vulnerability": self.vulnerability,
            "source": self.source,
        }


class PayloadManager:
    """File-system driven payload loader with signature-based caching."""

    def __init__(self, roots: Iterable[Path | str] | None = None) -> None:
        if roots is None:
            resolved = [PROJECT_ROOT / name for name in DEFAULT_PAYLOAD_ROOTS]
        else:
            resolved = [Path(root) for root in roots]
        self._roots: list[Path] = resolved
        self._cache_key: tuple | None = None
        self._cache_payloads: list[Payload] = []
        self._last_reload: datetime | None = None
        self._errors: list[str] = []
        self._lock = threading.RLock()

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def reload_payloads(self) -> list[Payload]:
        """Force a payload re-scan from disk and reset the cache."""
        with self._lock:
            self._cache_key = None
            self._last_reload = datetime.now(UTC)
            self._errors = []
        return self.load_all_payloads()

    def load_all_payloads(self) -> list[Payload]:
        """Load every discoverable payload from all configured roots."""
        with self._lock:
            key = self._signature()
            if key is not None and key == self._cache_key:
                return list(self._cache_payloads)
            payloads, errors = self._scan_roots()
            self._cache_key = key
            self._cache_payloads = payloads
            self._errors = errors
            self._last_reload = datetime.now(UTC)
            return list(payloads)

    def load_payloads_by_type(self, vulnerability_type: str) -> list[Payload]:
        """Return all payloads for a vulnerability type (e.g. ``sqli`` / ``xss``)."""
        canonical = canonical_vulnerability(vulnerability_type)
        return [p for p in self.load_all_payloads() if p.vulnerability == canonical]

    def load_payloads_by_category(
        self, category: str, vulnerability_type: str | None = None
    ) -> list[Payload]:
        """Return payloads for one category, optionally scoped to a vulnerability type."""
        wanted = (category or "").strip().lower()
        scoped = canonical_vulnerability(vulnerability_type) if vulnerability_type else None
        found: list[Payload] = []
        for payload in self.load_all_payloads():
            if payload.category != wanted:
                continue
            if scoped is not None and payload.vulnerability != scoped:
                continue
            found.append(payload)
        return found

    def get_payload_statistics(self) -> dict[str, Any]:
        """Return aggregate payload statistics plus the last reload / load errors."""
        payloads = self.load_all_payloads()
        by_vulnerability: dict[str, int] = {}
        by_category: dict[str, int] = {}
        by_source: dict[str, int] = {}
        sources: dict[str, dict[str, Any]] = {}

        for payload in payloads:
            by_vulnerability[payload.vulnerability] = (
                by_vulnerability.get(payload.vulnerability, 0) + 1
            )
            by_category[payload.category] = by_category.get(payload.category, 0) + 1
            source_dir = payload.source.split("/", 1)[0]
            by_source[source_dir] = by_source.get(source_dir, 0) + 1
            entry = sources.setdefault(
                source_dir, {"source": source_dir, "path": source_dir, "count": 0}
            )
            entry["count"] = entry.get("count", 0) + 1

        return {
            "total": len(payloads),
            "by_vulnerability": by_vulnerability,
            "by_category": by_category,
            "by_source": by_source,
            "sources": [sources[name] for name in sorted(sources)],
            "last_reload_utc": self._last_reload.isoformat() if self._last_reload else None,
            "errors": list(self._errors),
        }

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    def _scan_roots(self) -> tuple[list[Payload], list[str]]:
        payloads: list[Payload] = []
        errors: list[str] = []
        seen: set[tuple[str, str, str]] = set()

        for root in self._roots:
            if not root.is_dir():
                # Missing roots are tolerated — the manager degrades gracefully.
                continue
            is_pat = root.name.lower() == _PAT_ROOT_NAME
            for path in sorted(root.rglob(f"*{SUPPORTED_SUFFIX}")):
                if not path.is_file():
                    continue
                if is_pat:
                    vulnerability, category = _pat_vulnerability_and_category(path)
                    if vulnerability is None:
                        continue
                else:
                    vulnerability = canonical_vulnerability(path.parent.name)
                    category = path.stem
                try:
                    source = path.relative_to(_project_root()).as_posix()
                except ValueError:
                    source = path.as_posix()
                try:
                    # Some upstream wordlists contain stray non-UTF-8 bytes.
                    # Decode leniently so the whole library stays usable instead
                    # of dropping the file and showing an error in the UI.
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    errors.append(f"Unreadable payload file {source}: {type(exc).__name__}")
                    continue

                for raw_line in text.splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue  # skip blank lines and comments
                    key = (vulnerability, category, line)
                    if key in seen:
                        continue  # de-duplicate without losing the original payload
                    seen.add(key)
                    payloads.append(
                        Payload(
                            payload=line,
                            category=category,
                            vulnerability=vulnerability,
                            source=source,
                        )
                    )

        return payloads, errors

    def _signature(self) -> tuple | None:
        signatures: list[tuple] = []
        for root in self._roots:
            if not root.is_dir():
                continue
            for path in sorted(root.rglob(f"*{SUPPORTED_SUFFIX}")):
                if not path.is_file():
                    continue
                try:
                    stat = path.stat()
                    signatures.append((str(path), stat.st_mtime_ns, stat.st_size))
                except OSError:
                    continue
        return tuple(sorted(signatures))


_PAYLOAD_MANAGER = PayloadManager()


def load_all_payloads() -> list[Payload]:
    """Load every payload from the configured payload roots."""
    return _PAYLOAD_MANAGER.load_all_payloads()


def load_payloads_by_type(vulnerability_type: str) -> list[Payload]:
    """Load payloads filtered by vulnerability type (``sqli``, ``xss``, ...)."""
    return _PAYLOAD_MANAGER.load_payloads_by_type(vulnerability_type)


def load_payloads_by_category(
    category: str, vulnerability_type: str | None = None
) -> list[Payload]:
    """Load payloads filtered by category (``error_based``, ``reflected_xss``, ...)."""
    return _PAYLOAD_MANAGER.load_payloads_by_category(category, vulnerability_type)


def reload_payloads() -> list[Payload]:
    """Force a payload re-scan from disk."""
    return _PAYLOAD_MANAGER.reload_payloads()


def get_payload_statistics() -> dict[str, Any]:
    """Return aggregate payload statistics plus reload errors."""
    return _PAYLOAD_MANAGER.get_payload_statistics()
