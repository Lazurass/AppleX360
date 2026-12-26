# Exact profiles

One JSON per exact game build. A profile only matches the executable hash
it pins — different region/version = different profile. Copy
`example.profile.json`, fill in facts from your own dump
(`python3 -m x360.pipeline inspect <dump>`), and never commit game data.
