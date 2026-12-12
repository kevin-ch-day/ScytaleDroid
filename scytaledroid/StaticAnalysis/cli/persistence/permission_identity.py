"""Preflight exact permission names before writing case-insensitive SQL keys."""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping


def validated_permission_profiles(
    profiles: Mapping[str, Mapping[str, object]],
) -> tuple[tuple[str, Mapping[str, object]], ...]:
    """Reject names the current schema cannot represent without ambiguity.

    The core tables still have case-insensitive unique keys. A collision must
    abort persistence rather than silently remove one exact manifest identity.
    """

    if not isinstance(profiles, Mapping):
        raise ValueError("Permission profiles must be a mapping")
    seen: set[str] = set()
    items: list[tuple[str, Mapping[str, object]]] = []
    for name, profile in profiles.items():
        if not isinstance(name, str) or not isinstance(profile, Mapping):
            raise ValueError("Permission profile entries require a name and an object")
        if (
            not name
            or len(name) > 255
            or any(character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F for character in name)
        ):
            raise ValueError("Permission profile name is blank, over-width, or contains whitespace/control")
        try:
            name.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Permission profile name is not valid UTF-8") from exc
        folded = "".join(
            character
            for character in unicodedata.normalize("NFKD", name).casefold()
            if not unicodedata.combining(character)
        )
        if folded in seen:
            raise ValueError("Permission profile names collide under the current SQL identity")
        seen.add(folded)
        items.append((name, profile))
    return tuple(items)


__all__ = ["validated_permission_profiles"]
