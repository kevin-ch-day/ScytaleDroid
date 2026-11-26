# Portable lexical string patterns

Scytale's cloud-pattern registry and API-key bucket read three compiled rules
from `scytaledroid/StaticAnalysis/modules/string_analysis/portable-patterns-v1.json`
through the adjacent `portable_rules.py`. Noctivar's `strings-v1` baseline
embeds byte-identical copies of these two files. Neither repository needs the
other at runtime. Static reports record the pack SHA-256 in metadata and the
new default analysis version separates these results from older Scytale runs.

The pack contains generated synthetic controls for exact, embedded, overlong
and case variants. Rules recognize lexical shapes only. Scytale's indexing,
split policy, filtering and local candidate checks still determine which
strings reach a finding; those stages are not shared with Noctivar. A matched
value is not a confirmed credential, use, data flow or security weakness.
The three shared shapes remain visible as `INFO`/`NOTE` candidates even with
low static context; they contribute no credential risk points.

For a rule change, version the data pack, mirror its exact bytes, run both owner
gates, and compare raw rule hits on identical text before comparing APK output.
Use hash-bound APKs and report collector scope, exclusions and denominator.
Keep old reports and pack versions; do not infer precision or recall from
candidate counts. The remaining Scytale regex registry has not been migrated
into this first shared profile.
