# Workflow embed prep: GuestTemplate.app in CI

Status: **prep only — not applied yet.** The connector cannot edit
`.github/workflows/*` (403, no workflows permission), so this edit
happens in the signed-in phone browser as the repo owner. This
doc is the exact, paste-ready change plus the acceptance checks.
Background and rationale: docs/PACKAGE.md, docs/IBUILDER-NOTES.md.

Goal: CI builds the bare `guest/` shell and embeds it as
`AppleX360.app/GuestTemplate.app` before zipping the builder IPA,
so on-device Package stops printing
`STOP: no guest template embedded in this build` and instead
writes the unsigned guest IPA (export-only, `playable:false`).

Non-goals, honestly: this does **not** compile guest code (no
clang on iOS, Compile stays orange), does not make Deadpool
playable, and does not change signing. The template contains no
`applex360_boot`, no game code, and no game data — the embed
script's taint guard refuses `GameData/`, `basefile.pe`,
`default.xex`, or `lifted-*.c` inside it, because the template
ships in every builder IPA.

## Before editing

- [ ] Signed in on the phone browser as the repo owner
      (**Lazurass**). If sign-in offers to *create* a new GitHub
      account, stop — that is the wrong Google account; back out
      and use the account already linked to Lazurass. Never
      approve a sign-up flow for this edit.
- [ ] Open the workflow file on `main`:
      https://github.com/Lazurass/AppleX360/edit/main/.github/workflows/build-ipa.yml
- [ ] **Edit the remote file in place. Do not paste the local
      `.github/workflows/build-ipa.yml` over it** — the local copy
      is stale (it still says `runs-on: macos-latest`; the live
      workflow runs on `macos-26-intel`, and reverting that
      re-starves the build queue). Only the two insertions below
      change; everything else (runner, icon decode, release
      publish) stays exactly as-is.

## Edit 1: trigger paths

In `on.push.paths`, add the guest shell and the embed script, so
guest-shell changes rebuild the template instead of shipping a
stale one:

```yaml
on:
  push:
    paths:
      - "ios/**"
      - "assets/**"
      - "guest/**"
      - "tools/embed_guest_template.sh"
      - ".github/workflows/build-ipa.yml"
  workflow_dispatch:
```

(Keep any other paths the live file already has; just add the
two new lines.)

## Edit 2: embed + verify steps

Insert **after** the `Build (unsigned)` step and **before** the
`Package IPA` step. Order matters: the embed script needs
XcodeGen (installed by the earlier `Install XcodeGen` step) and
the built `AppleX360.app`; the IPA zip must happen after the
template is inside it.

```yaml
      - name: Embed guest template
        run: |
          APP="ios/DerivedData/Build/Products/Release-iphoneos/AppleX360.app"
          test -d "$APP"
          sh tools/embed_guest_template.sh --builder-app "$APP"
          sh tools/embed_guest_template.sh --builder-app "$APP" --verify-only
          du -sh "$APP/GuestTemplate.app"
```

Notes on the snippet:

- Exact product path, not `find ... | head -1`: DerivedData can
  hold more than one `AppleX360.app` (index/preview products),
  and embedding into the wrong copy would zip an unembedded app
  while CI looks green. If the exact path is missing, `test -d`
  fails the step loudly — that is the desired behaviour; check
  the Build step's `-derivedDataPath`/`-configuration` before
  loosening this.
- `sh tools/...` instead of `./tools/...`: snapshot pushes do
  not guarantee the executable bit survives, and a
  `Permission denied` here would waste a full Intel build cycle.
- No `--force`: a fresh runner has no pre-existing template, so
  "already exists" means something is wrong; let it stop.
- The script stamps `AX360Template.json` (commit,
  `playable:false`, `compiled_guest_code:false`, signer-must-keep
  entitlements) and verifies plist, executable + exec bit, guest
  bundle id, no signature, and the taint guard, twice (staged
  copy and embedded copy).

Then insert **after** `Package IPA` (before the artifact upload)
a zip-content check, so a template that embedded fine but did
not survive zipping fails CI instead of failing on-device:

```yaml
      - name: Verify template in IPA
        run: |
          unzip -Z1 ios/AppleX360-unsigned.ipa > /tmp/ipa-list.txt
          grep -Fxq "Payload/AppleX360.app/GuestTemplate.app/Info.plist" /tmp/ipa-list.txt
          grep -Fxq "Payload/AppleX360.app/GuestTemplate.app/AX360Template.json" /tmp/ipa-list.txt
          grep -Fxq "Payload/AppleX360.app/GuestTemplate.app/Guest" /tmp/ipa-list.txt
          ls -lh ios/AppleX360-unsigned.ipa
```

## Commit and watch

- [ ] Commit directly to `main` with a message like
      `CI: embed GuestTemplate.app for on-device packaging`.
      The workflow file is in its own trigger paths, so this
      commit starts a build by itself — no extra push needed.
- [ ] Watch https://github.com/Lazurass/AppleX360/actions ,
      **reloading the page on every check** (never trust a stale
      elapsed timer). Intel builds usually take ~10–17 min and
      can stall; a dead runner publishes nothing.
- [ ] Verify the release/IPA separately from the workflow
      status: a green run with no new `beta-N` prerelease (or a
      failed run whose release already published) has happened
      before. Send/test only the direct release IPA link, never
      the artifact or nightly.link.
- [ ] After green, edit the release notes with the changelog
      (every app, every release): e.g. "What's new: guest
      template embedded — on-device Package now writes the
      unsigned guest IPA (export-only, playable:false; Compile
      still Mac/CI)." Prerelease, not Latest, unless Lazura says.
- [ ] Delete older releases, keeping only the latest, while
      signed in (standing cleanup rule; tags remain).

## On-device acceptance (first embedded build)

Install the new beta through the usual external signer, run
BUILD on Deadpool (USA), and check the log tail:

- Expected: `[package] on-device unsigned IPA ready ->
  Files/AppleX360/<file> (<bytes> bytes, sha256 …)` followed by
  `[package] export-only (adhoc-export, playable:false): sign
  externally, keep both entitlements. Compiled guest code still
  needs Mac/CI.`
- Expected stages: Inspect/Extract/Verify/Decrypt/Lift/Package
  green, Compile orange — **6/7**. Package green means an IPA
  was written and verified on-device; it does not mean the game
  runs.
- Builder IPA grows by the guest shell size (`du -sh` in the
  embed step logs it; compare with the previous ~1.06 MB).

Failure modes and what they mean:

| Symptom | Meaning / next step |
| --- | --- |
| Embed step: `xcodegen not found` | Step inserted before `Install XcodeGen`; move it after `Build (unsigned)`. |
| Embed step: guest shell build failed, log tail shown | Real guest Swift/compile error; fix `guest/`, push (now triggers via `guest/**`). |
| Embed step: taint guard STOP | Game code/data got into the template; do not bypass — find how it got there. |
| `test -d "$APP"` fails | Build product path changed; read the Build step output, fix the exact path, keep it exact. |
| Verify-in-IPA grep fails | Template embedded but not zipped (step order, or Package step copies a different app). |
| CI green, on-device still `no guest template` | The external signer stripped the nested `GuestTemplate.app`. Fallback: drop `GuestTemplate.app` in Files → AppleX360 (Documents) — `OnDevicePackage.swift` checks there second — and investigate signer settings. Do not claim Package works until the log line above appears. |
| Runner lost communication / no release | Re-trigger (empty `ios/**` change or workflow_dispatch); verify release separately. |

## Rollback

Remove the two inserted steps (paths additions are harmless to
keep). Package returns to the honest loud STOP; the previous
beta stays installable. No app code change is needed either way:
`OnDevicePackage.swift` already handles both states.
