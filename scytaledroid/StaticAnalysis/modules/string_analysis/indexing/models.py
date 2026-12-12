"""Data models for indexed strings."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Collection, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from re import Pattern

from ..origins import canonical_origin_type, origin_matches
from .utils import ensure_pattern


@dataclass(frozen=True)
class IndexedString:
    """Represents a string literal discovered in an APK."""

    value: str
    origin: str = "unknown"
    origin_type: str = "unknown"
    confidence: str = "normal"
    byte_offset: int | None = None
    source_sha256: str | None = None
    source_sha_short: str | None = None
    context: str | None = None
    apk_sha256: str | None = None
    split_id: str = "base"
    apk_offset_kind: str = "byte_offset"
    dex_id: int | None = None
    locale_qualifier: str | None = None
    synthetic: bool = False
    derived_from: tuple[str, ...] | None = None
    sha256: str = field(init=False)

    def __post_init__(self) -> None:  # pragma: no cover - simple hashing
        object.__setattr__(self, "sha256", hashlib.sha256(self.value.encode("utf-8")).hexdigest())
        object.__setattr__(self, "origin_type", canonical_origin_type(self.origin_type))
        if self.source_sha256 and not self.source_sha_short:
            object.__setattr__(self, "source_sha_short", self.source_sha256[:8])

    @property
    def sha_short(self) -> str:
        """Short hash identifier for provenance reporting."""

        if self.source_sha_short:
            return self.source_sha_short
        return self.sha256[:8]

    @property
    def pointer(self) -> str:
        """Return an evidence pointer ``path@offset``."""

        offset = "na" if self.byte_offset is None else str(self.byte_offset)
        return f"{self.origin}@{offset}"

    def clone_with_value(
        self,
        value: str,
        *,
        byte_offset: int | None = None,
        context: str | None = None,
        derived_from: tuple[str, ...] | None = None,
    ) -> IndexedString:
        """Return a new :class:`IndexedString` sharing provenance but a new value."""

        return IndexedString(
            value=value,
            origin=self.origin,
            origin_type=self.origin_type,
            confidence=self.confidence,
            byte_offset=self.byte_offset if byte_offset is None else byte_offset,
            source_sha256=self.source_sha256,
            source_sha_short=self.source_sha_short,
            context=context if context is not None else self.context,
            apk_sha256=self.apk_sha256,
            split_id=self.split_id,
            apk_offset_kind=self.apk_offset_kind,
            dex_id=self.dex_id,
            locale_qualifier=self.locale_qualifier,
            synthetic=True,
            derived_from=derived_from or (self.sha256,),
        )


@dataclass(frozen=True)
class StringIndex:
    """Container with helper lookups for extracted strings."""

    strings: tuple[IndexedString, ...] = ()
    resource_bounds_warnings: tuple[str, ...] = ()
    aapt2_resource_fallback_count: int = 0
    source_read_failures: Mapping[str, int] = field(default_factory=dict)
    _hash_lookup: Mapping[str, IndexedString] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self._hash_lookup:
            return
        lookup: MutableMapping[str, IndexedString] = {}
        for entry in self.strings:
            lookup.setdefault(entry.sha256, entry)
        object.__setattr__(self, "_hash_lookup", dict(lookup))

    def __len__(self) -> int:
        return len(self.strings)

    def is_empty(self) -> bool:
        return not self.strings

    def get_by_hash(self, sha256: str) -> IndexedString | None:
        return self._hash_lookup.get(sha256)

    def values(self) -> Sequence[str]:
        return tuple(entry.value for entry in self.strings)

    def filter(self, predicate: Callable[[IndexedString], bool]) -> tuple[IndexedString, ...]:
        """Return entries matching *predicate*."""

        return tuple(entry for entry in self.strings if predicate(entry))

    def search(
        self,
        pattern: Pattern[str] | str,
        *,
        origin_types: Collection[str] | None = None,
        min_length: int = 0,
        limit: int | None = None,
    ) -> tuple[IndexedString, ...]:
        """Return strings matching *pattern* with optional filters."""

        compiled = ensure_pattern(pattern)
        matches: list[IndexedString] = []
        for entry in self.strings:
            if origin_types and not origin_matches(entry.origin_type, origin_types):
                continue
            if min_length and len(entry.value) < min_length:
                continue
            if not compiled.search(entry.value):
                continue
            matches.append(entry)
            if limit is not None and len(matches) >= limit:
                break
        return tuple(matches)

    def counts_by_origin_type(self) -> Mapping[str, int]:
        """Return a frequency table for recorded origin types."""

        counts: MutableMapping[str, int] = {}
        for entry in self.strings:
            counts[entry.origin_type] = counts.get(entry.origin_type, 0) + 1
        return dict(counts)

    @classmethod
    def empty(cls) -> StringIndex:
        return cls(strings=tuple())


__all__ = ["IndexedString", "StringIndex"]
