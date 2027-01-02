# Profiles (data, not code)

One JSON per known xex sha256, validated by `schema.json`. A pin is a
fast path only: unknown games get an auto-generated profile from
`rexglue/tools/auto_manifest.py` and stay `playable:false` until device
evidence promotes the stage. Same title, different revision/TU = new
hash = new profile. Profile updates are data (addresses/flags) and
rebuild without an app update.
