"""Portable, data-only lexical candidate rules shared by independent scanners.

This module has no APK or application dependency. It reports shapes and character
spans, never credential validity, data flow, or observed network use.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

PACK_NAME = "portable-patterns-v1.json"


@lru_cache(maxsize=1)
def load_pack():
    raw = Path(__file__).with_name(PACK_NAME).read_bytes()
    pack = json.loads(raw)
    if (
        pack.get("contract") != "portable-string-patterns-v1"
        or pack.get("regex_dialect") != "python-re-ascii"
        or pack.get("claim_level") != "lexical_candidate"
        or pack.get("max_matches_per_value") != 16
        or not isinstance(pack.get("rules"), list)
        or not 1 <= len(pack["rules"]) <= 32
    ):
        raise ValueError("unsupported portable string rule pack")
    compiled = {}
    for rule in pack["rules"]:
        name = rule.get("id")
        expression = rule.get("regex")
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[a-z][a-z0-9_]{1,63}", name)
            or name in compiled
            or not isinstance(expression, str)
            or not 1 <= len(expression) <= 256
        ):
            raise ValueError("invalid portable string rule")
        compiled[name] = re.compile(expression, re.ASCII)
    return pack, compiled, hashlib.sha256(raw).hexdigest()


def pattern_for(rule_id):
    """Return a compiled Python regex; unknown IDs fail explicitly."""
    return load_pack()[1][rule_id]


def rule_pack_sha256():
    return load_pack()[2]


def scan(value):
    """Return bounded, hash-only lexical candidates in pack order."""
    pack, rules, _ = load_pack()
    matches = []
    limit = pack["max_matches_per_value"]
    truncated = False
    for rule_id, pattern in rules.items():
        for match in pattern.finditer(value):
            if len(matches) >= limit:
                truncated = True
                break
            matches.append(
                {
                    "rule_id": rule_id,
                    "character_span": [match.start(), match.end()],
                    "value_sha256": hashlib.sha256(
                        match.group().encode("utf-8", errors="surrogatepass")
                    ).hexdigest(),
                }
            )
        if truncated:
            break
    return matches, truncated


def control_results():
    """Execute the pack's synthetic shape and boundary controls."""
    pack, _, _ = load_pack()
    results = []
    for control in pack.get("controls", []):
        repeat = control.get("body_repeat")
        body_character = control.get("body_character")
        if (
            type(repeat) is not int
            or not 0 <= repeat <= 128
            or not isinstance(body_character, str)
            or len(body_character) != 1
        ):
            raise ValueError("invalid portable string control")
        value = control["prefix"] + body_character * repeat + control["suffix"]
        matches, truncated = scan(value)
        observed = sorted({row["rule_id"] for row in matches})
        expected = sorted(control["expected_rule_ids"])
        results.append((control["id"], observed, expected, truncated))
    return results
