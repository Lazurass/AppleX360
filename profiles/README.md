# Exact profiles

One JSON per exact game build. A profile only matches the executable hash
it pins — different region/version/Title Update = different profile. Copy
`example.profile.json`, fill in facts from your own dump
(`python3 -m x360.pipeline inspect <dump>`), and never commit game data.

## Furthest stage

`furthest_stage` is the furthest pipeline stage **verified with evidence**
(on-device log), not coverage %: one of `inspect`, `extract`, `verify`,
`decrypt`, `lift`, `compile`, `boot`, `graphics`, `playable`.
`furthest_stage_detail` + `last_verified` say exactly how far and when.
99.9% lift that doesn't boot is still `lift`.

## Hints file

`hints_file` points at `<game>.hints.json`: hand/runtime-harvested
`entry_points`, `jump_tables`, `hooks`, `unresolved_harvested` the
translator cannot discover alone. Harvest unresolved targets at runtime
(compile-manifest `unresolvedExamples`, crash-diag trace), feed them back
with their source — never bulk-guess. Caps (`max_hints`,
`max_iterations`) are a divergence guard: past the cap it's a
boundary-analysis bug, not more hints. The Python pipeline validates
stage + hints on verify; the iOS app logs both on profile match.
