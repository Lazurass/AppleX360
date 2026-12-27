# recompclass notes (sp00nznet/recompclass)

Source: https://github.com/sp00nznet/recompclass — MIT course, 64 modules.
Read 2026-12-27. Key: Module 28 (Xbox 360), 14 (indirect calls),
37 (what "it works" means), 44 (whole-program opt).

## Directly applicable to AppleX360

1. **Runtime dwarfs recompiler.** XenonRecomp is the small part; ReXGlue
   (kernel/XAM shims, D3D9-like→modern GPU, XAudio2/XMA, XInput) is where
   months go. AppleX360 lift ~99.9% is not "almost done" — HLE+GPU is the job.
2. **Function count ≠ work.** Worms Revolution: 88,816 recompiled, only 444
   reached. Deadpool 55,584 functions / 144k dispatch — reachable set is far
   smaller. Compile-less: prune to live set, trap stubs make pruning safe
   (Module 44). Helps our 407MB lifted C compile time.
3. **Hints, not percentages.** Measure discovery by hand-hints needed.
   YDKJ: 14,781 functions, 1 hint. CivRev over-hinting trap: 301 pointer-scan
   hints made it worse, 21 runtime-harvested hints fixed it. Harvest unresolved
   targets at runtime, feed back as profile hints — don't bulk-guess.
4. **Import count triage first.** Parse xam/xboxkrnl ordinals early; that
   number sizes HLE work. (Deadpool: xam 192 slots, xboxkrnl 338 slots.)
5. **VMX everywhere + endianness pervasive.** Wrong VMX/permute byte order =
   subtle corruption, game "runs" wrong. SIMDE-style intrinsic mapping;
   runtime permute control vectors need endian swap.
6. **Indirect calls: three tiers** — static analysis, dispatch table
   (ours: binary search), interpreter fallback. Garbage-pointer problem:
   validate dispatch targets, loud trap on miss (we do).
7. **Evidence ladder (Module 37).** Harness can fake evidence; silent
   fallbacks make "it runs" meaningless. Keep loud stubs, honest scope,
   ten-minute audit: per-title hand-written code should stay tiny so a
   screenshot proves recompiled code drew it.
8. **Bring-up ≠ codegen difficulty.** No correlation in their table:
   zero-hint titles crash in global init; playable one had GPU memexport gap
   (text missing) — runtime feature gap, not missing recompiled code. Learn
   to tell those apart; document ruled-out red herrings.
9. **Tolerance shims move crashes.** Blunt null-tolerance buys a debugger
   session, not a fix.
10. **Scale/build:** incremental builds, PCH, parallel compile are necessities;
    generated C++ 231MB → 80MB exe (CivRev). Chunking (ours) + compile-less.
11. **Legal/packaging:** ship the tool, not the output; verify input hash,
    legible failure, honest status (Modules 45-46) — matches exact profiles,
    bring-your-own dump.
12. **Testing:** differential/oracle before lifter, bisect lifted set,
    trace comparison (Modules 18/38-39) for when Deadpool first boots.

## Their 360 projects (scale reference)
- ydkj: 5MB, 14,781 fn, 1 hint, 0 stubs, title screen.
- civrev: 16.8MB, 40,067 fn, engine init, dies asset loading (D: mount).
- wormsrevolution: playable, text missing (memexport).
- outrun: crash guest global-init. afterburner: built, not booted.

## awesome-decomp-games notes (SubmitGame/awesome-decomp-games)

Source: https://github.com/SubmitGame/awesome-decomp-games — CC0 rated,
auto-refreshed index, read 2026-12-27. ~3,595 projects / 3,475 games,
~1,476 static recompilations. It is a catalog, not code — steal its
taxonomy, scoring, and what the top Xbox 360 entries prove, not its data.

### Strategies to steal for AppleX360

1. **Playability is the headline metric, not coverage.** Their score =
   0.35·playability + 0.25·completeness + 0.2·activity + 0.2·popularity.
   Mirror internally: rate each profile/stage by "can Lazura run it now"
   first, translator % second. A 99.9% lift that doesn't boot scores low —
   same honesty rule as our loud stubs, now with a number.
2. **Taxonomy discipline.** They split matching decomp / static recomp /
   source port / engine remake / browser port and never blur them.
   AppleX360 README/status should keep saying static recomp (not emu,
   not decomp) and label every stage that way; users judge by category.
3. **Bring-your-own-files is the ecosystem norm.** List hosts no ROMs/ISOs/
   assets; top picks (Unleashed Recompiled 4.8/5, Marathon Recompiled
   4.5/5) ship zero game data and require your dump. Validates exact
   profiles + hash verify + no bundled keys/games. Also: region + Title
   Update matter — Unleashed needs US/EU dump + TU, JP unsupported;
   Marathon needs disc + same-region TU. Deadpool profile should record
   region/TU requirement explicitly, reject mismatches loudly.
4. **Two proven 360 stacks — pick consciously.** (a) XenonRecomp
   (CPU→C++, no runtime) + XenosRecomp (shaders→HLSL) + hand-written
   runtime: Unleashed/Marathon, full control, months of runtime work.
   (b) ReXGlue SDK: recomp + Xenia-derived kernel/GPU/input/audio
   runtime, boots faster, early/breaking API, hybrid GPU translation.
   AppleX360 is path (a) on iOS/Metal by necessity; steal ReXGlue's
   runtime checklist (~250 kernel APIs, saves/achievements/DLC as host
   functions, GPU command-stream translation) as our HLE backlog order,
   and expect to replace generic GPU translation with native renderer
   hooks per game later (LibertyDroid/Rayman pattern: hooks by address
   intercept draws → Vulkan/Metal, shaders pre-translated).
5. **Jump-table analysis is a separate pass.** XenonAnalyse finds switch
   tables before XenonRecomp; config TOML per game. Our equivalent:
   profile hints file (jump tables, interior entry points, hooks) fed
   to translator — harvest at runtime, don't bulk-guess (see hints note
   above; CivRev over-hinting trap).
6. **Weak/log stubs to boot, loud stubs to trust.** Rayman runtime:
   unimplemented imports are weak stubs that just log, letting boot
   reach render loop and document kernel semantics. Compromise for us:
   log-and-continue stubs behind a debug flag for bring-up, loud-abort
   default for release claims. Never silent-fake a return value.
7. **Phased status table sells progress honestly.** Rayman README phases:
   translate clean → compile/link → boot (alloc/threads/open archives) →
   graphics/audio/input → native renderer. Copy that table into
   ROADMAP/README per profile; each phase independently verifiable.
   Boot-to-render-loop with null GPU is a real milestone before Metal.
8. **Enhancements are the reward, after correctness.** Top picks lead
   with high framerate, ultrawide, mod support, bug-fix toggles
   (Marathon: original bugs preserved by default, fixes toggleable).
   Our guest shell graphics settings/touch overlay fit; add per-game
   "original vs fixed" toggles in profile, default original.
9. **Catalog hygiene = profile hygiene.** Their pipeline: collect →
   enrich (GitHub API, progress from decomp.dev) → classify → rate →
   validate links, drop dead/forks/low-signal, manual overrides file.
   Steal for a future AppleX360 profile registry: `profiles/*.json`
   (hash, region, TU, hints, hooks, status score) + overrides, generated
   README table, auto-refresh — never hand-edit generated status.
10. **Small games prove the stack first.** Crazy Taxi XBLA: 9,008
    functions, ReXGlue runtime, D3D12 framebuffer, timebase scaling
    (49.875 MHz guest tick — steal for mftb), physical-address MMIO
    offset trick. Deadpool (55,584 fn) is big; a tiny XBLA profile
    would validate HLE/GPU end-to-end far sooner. Consider second
    profile = smallest dump Lazura owns.
11. **Installer/FAQ/save-location polish decides adoption.** Marathon
    shipped FAQ/installer/save docs before public build. For iOS:
    sideload guide, where saves/logs live, exact dump requirements —
    write before first playable, not after.
12. **Anti-AI-slop signal.** Their rating penalizes AI-generated entries;
    community trusts hand-verified status. Keep our evidence ladder:
    screenshot/log proof per claim, no inflated "playable" labels.

### Scale reference from the list
- Unleashed Recompiled: XenonRecomp+XenosRecomp, playable start-to-finish,
  Win/Linux, needs own dump + TU. The existence proof for 360 recomp.
- Marathon Recompiled (Sonic '06): same stack, macOS planned — closest
  analogue to Apple-platform constraints.
- ReXGlue projects (Dante's Inferno beta, Crazy Taxi, LEGO Dimensions):
  faster boot, runtime borrowed from Xenia, native renderer comes later.

## 360tools notes (sp00nznet/360tools)

Source: https://github.com/sp00nznet/360tools — MIT toolkit/playbook around
ReXGlue v0.8.0 (self-contained recompiler+runtime, XenonRecomp no longer
required there), read 2026-12-27. Same author as recompclass. Their stack
is PC/x86-64 + D3D12/Vulkan; steal process, not code. AppleX360 cannot
use ReXGlue runtime on iOS (Metal, no JIT, unsigned IPA), so this is a
checklist of what our hand runtime must eventually cover.

### Strategies to steal

1. **Tiered triage harness.** Their recomp_harness: Tier1 extract→profile
   (seconds), Tier2 +codegen, Tier3 +build (minutes/GB, opt-in),
   Tier4 +boot (flaky, furthest-stage captured). Resumable per-title JSON,
   one failure never aborts batch, REPORT.md aggregates funnel + failure
   catalog. AppleX360 equivalent: our pipeline stages already tiered;
   add per-profile JSON record + furthest-stage field, so status is data
   not log archaeology. Cheap tiers scale, expensive tiers opt-in.
2. **Auto-resolve unresolved calls = hint injection loop.** Codegen clean
   rate 16% → ~99% across 747 XBLA titles just by parsing UnresolvedCall
   targets, injecting entrypoint hints, retrying (avg ~7 hints/title,
   pilot avg 2.8). We already tail-lift branch targets (88,773 entry
   points Deadpool) — same idea, but formalize: hints live in profile,
   harvested, counted. Guard divergence: cap hints/iterations, bail
   loudly (Earthworm Jim: 1,496 hints/16 iters, never converged).
   Divergence = boundary-analysis bug, not more hints.
3. **Import frequency = stub priority.** Cross-title kernel-import table
   sizes HLE backlog. Deadpool: xam 192 slots + xboxkrnl 338 slots.
   Only consistently missing export in their library: XUsbcam (~26% of
   titles, pulled by shared XDK lib, never used) — default stub bundle
   fixes link for 1/4 of library. Lesson: many imports are dead weight;
   stub-by-frequency, implement-by-actual-call. Harvest import names
   from authoritative resolved output, not raw ordinal parse (their
   parse_xex_imports "unreliable ordinals" — matches our HLE pairing bug).
4. **Stub playbook shape.** Missing API = link undefined-symbol, safe
   case: one-line log stub / fixed-return stub; real behavior = typed
   entry fn, guest pointers byte-swap on access (mapped_u32/ppc_ptr).
   Steal for hle.c: generate typed signatures + byte-swapping guest-ptr
   helpers so HLE implementations can't forget endian swap. Override
   pattern: guest sub_ emitted weak, strong definition wins = per-game
   patch/hook mechanism for profiles (license bypass, renderer hooks).
5. **Runtime debugging loop.** Boots-but-crashes is the real work.
   Crash diag first: fault addr vs guest base (base+0 = null deref),
   symbolized sub_ stack, RelWithDebInfo. Then root-cause order:
   (1) missing stub whose zero result was used, (2) failed file/device
   open unchecked (mount path / return expected status), (3) wrong
   function boundary → hint. Tolerance shims (protect_zero off,
   dispatch no-op) only to see what's next; cascade = symptom-chasing,
   find first failure. Our runtime.c needs crash_diag equivalent +
   furthest-stage log before first boot attempt.
6. **Cohorts / failure catalog, not anecdotes.** High-base 0x92000000
   titles build but die at runtime (function table placement);
   emulation-wrapper XBLA = giant-function warnings; undeclared-label
   codegen bug; episodic/DLC packages with no standalone XEX =
   "not a recomp target", reclassified not failed. AppleX360: classify
   Deadpool failures into named cohorts in profile/ROADMAP; giant
   function + high-base checks are cheap profile validation.
7. **Pick small/simple first, again.** Their playable: Simpsons Arcade,
   Vigilante 8, Crazy Taxi (XBLA, 2D/arcade, local MP, no Xbox Live
   stubbing). Extraction+codegen = minutes; runtime is the craft.
   Reinforces tiny-XBLA second profile before Deadpool playable.
8. **Overlay template model.** rexglue init scaffolds; overlay adds
   stubs.cpp, hook reference (GPU config pre-setup, data patches
   post-load, path config), manifest overrides. Our guest/ shell +
   profile should follow: generated scaffold vs hand overlay kept
   separate, hooks named by lifecycle phase, never edit generated code.
9. **Fork-don't-upstream / pin version.** They build against ReXGlue
   v0.8.0, fork as needed, don't push upstream; legacy/ archives old
   XenonRecomp pipeline. For us: pin translator/runtime contract,
   archive superseded stage code instead of deleting history.
10. **Triage tools are fallback, not main path.** extract_stfs (STFS/
    LIVE/PIRS/CON, start_block=0 edge), extract_iso XGD1/XGD2,
    xex_info header dump = best triage. We have XDVDFS+XEX; gaps:
    STFS/GOD unpack, LZX compression variant (Deadpool is basic, other
    titles won't be), ABI-helper/jump-table/vtable scanners as
    analysis pass feeding profile hints.

### Scale reference
- 747 XBLA titles tier-2: extract ~97%, codegen ~99% with auto-resolve.
- Playable via their tools: Simpsons Arcade, Vigilante 8, GH2,
  Crazy Taxi. Saints Row = planning (disc title, like Deadpool scale).
- SDK runtime covers ~2,866 kernel exports; XUsbcam only gap.

## UnleashedRecomp / gtav-recomp / xenonrecomp topic (2026-12-27)
- Unleashed: XenonRecomp+XenosRecomp, hand renderer skipping GPU quirks, async shader compile, installer integrity checks, exact region+TU, enhancements after fidelity, known-issues honesty.
- gtav-recomp: ReXGlue, codegen+clang on user's computer (811 files, 15-30m), phone shell built on PC/Mac (iOS no compiler), shader cache harvest round-trip, hash-verify every file, taint-scan releases, touch controls hidden by controller, 75% 720p, memory/thermal limits.
- Topic: 45 repos, many phone ports (NFS, CoD Android, PES iPad) — pattern: bring-own-disc, per-game exact TU, Vulkan/MoltenVK, small/XBLA first.
- AppleX360 steal: PC/Mac/CI compile path is proven route; shader-cache harvest; installer hash checks; never ship lifted code.

## NativeiOSPorts notes (ibuhs/NativeiOSPorts)

Source: https://github.com/ibuhs/NativeiOSPorts — index repo only
(README, 87 games claimed), read 2026-12-27. Each game is its own repo
with build recipe, app shell, runtime patches, technical notes. Stack:
ReXGlue codegen PPC→C++, clang ARM64, ReXGlue runtime (kernel/XAM/
files/audio/input), Xenos GPU translated at runtime direct-to-Metal
(most titles) or Vulkan/MoltenVK (MVC3). No game code/assets shipped;
own disc + own signing; disc verification pins known revision.
All-in-one app "Xenith" bundles 76 games, library/saves/storage/
playtime in one place. This is the closest existing thing to
AppleX360's end state — proof the iPhone target works at scale, and
a catalog of what per-game bring-up actually costs.

### Strategies to steal

1. **Shared runtime + per-game repo/overlay, measured honestly.**
   One runtime, ~87 thin per-game projects. Status is never
   "playable" bare: FPS vs game cap, session length, windows held,
   GPU %, cores, RAM, thermal (hot/cool phone), longest frame,
   exactly how far tested (opening mission / to first save), and
   "work stopped / not played on iPhone / cause not found" where
   true. Steal the measurement format for AppleX360 profile status:
   windows-of-N at cap, mean FPS, longest frame, cores/RAM/thermal.
   Mac-only results labelled Mac-only — never passed off as phone.
2. **Shader/pipeline harvest is the central workflow.** Repeated
   pattern: on a Mac, use the game's own test/mission-list commands
   + scripted gamepad to open every level/mission, record shaders/
   pipelines (hundreds to 11,664), bundle the recorded store, build
   behind a progress screen at first launch (seconds to ~78s, then
   ~1s). Unrecorded shader = 0.25–2.7s pause / FPS crater. AppleX360:
   guest shell needs first-launch pipeline-build progress screen +
   persistent cache; harvest round-trip (Mac/CI play → cache → phone)
   is a designed feature, not an afterthought. Same as gtav-recomp.
3. **Per-game fixes are small, named, and mostly not CPU.** Recurring
   classes: busy-poll waits (GPU/audio/network/D3D library spinning a
   core → hook sleep; single most common fix), jump tables
   translated wrong / read past end / vtable-only functions needing
   explicit listing (hints again), thread-name races, missing
   memory barriers (Apple silicon stricter than Xenon), audio pacing
   (even request pace, frame-short sounds never reporting finished,
   RemoteIO paced driver), visibility/occlusion queries (strict vs
   fast — wrong choice = missing geometry/flicker), exact-address
   allocs rounded by runtime, profile/save buffer sizes, frame
   pacing (cap uncapped games at even 30/60, vsync intervals).
   Steal as HLE/runtime checklist + hook taxonomy for profiles:
   sleep-hook, jump-table hint, barrier, audio-pace, query mode.
4. **Engine reuse compounds.** Same-engine titles inherit fixes
   (Spider-Man 1→2 audio, Iron Man/Green Lantern FMOD, LEGO TT
   deadlock, Saints Row 3→4 TU/DLC). Profile should record engine/
   middleware (FMOD, UE3, Diesel, id Tech) so fixes transfer.
   Middleware audio (FMOD) repeatedly = most of the work.
5. **Multi-disc / TU / DLC handled by the app, read in place.**
   App keeps both disc images and answers disc-change requests
   itself; install-disc packages read where they are instead of
   copying GBs; title update applied to executable before
   translation and mounted again at launch; add-on packages mounted
   in place; launcher default.xex → start campaign executable
   directly; separate MP executable = unsupported, stated plainly.
   AppleX360 profile needs: executable choice, disc set, TU patch
   step pre-lift, DLC mounts — not just default.xex hash.
6. **Shared shell features are table stakes.** Draggable touch
   layout auto-hidden on gamepad connect (ours: planned), perf HUD
   (FPS/CPU/GPU/RAM/thermal — add thermal+RAM to guest shell),
   Fit/Fill display modes, paced audio, disc-revision verification
   before build. Renderer stops when app backgrounded, resumes on
   return — iOS lifecycle is a runtime feature, test it.
7. **Scale reality check.** Even with mature ReXGlue runtime, most
   titles are opening-mission/prologue playable, several stopped,
   online/MP uniformly unavailable. 87 titles ≠ 87 finished games.
   Reinforces: Deadpool playable = runtime craft over time, small
   title first, honest furthest-stage status. Also: direct Metal
   beat Vulkan/MoltenVK for nearly all — our Metal-first choice
   matches; MoltenVK only as fallback path.

## UnleashedRecompilediOS notes (DevZer0D4Y/UnleashedRecompilediOS)

Source: https://github.com/DevZer0D4Y/UnleashedRecompilediOS — read
2026-12-27. iOS fork of hedge-dev UnleashedRecomp (GPL-3.0, 684
commits): XenonRecomp PPC→C++ + XenosRecomp shaders→HLSL, hand
renderer via plume→Metal (iOS fork of plume), shipped as sideload
IPA, no game assets. US/EU + Title Update only, JP = own recomp.
This is the single-game version of what AppleX360 wants to be as a
builder — steal the iOS-specific fixes, they're a checklist of
exactly what breaks when a desktop recomp lands on iPhone.

### Strategies to steal

1. **No-PC install via Files app.** Open IPA once → app creates
   folders in On My iPhone → user copies `game/` (default.xex…),
   `update/` (default.xexp), `dlc/` (any folder name, auto-renamed
   to expected) → relaunch: app hash-checks, builds patched
   executable itself, starts. No installer screens on phone.
   AppleX360 guest/builder: same pattern — first-launch folder
   scaffold + drop-in game/update/dlc, verify on launch, never
   require PC for the data step (compile is the only PC/CI step).
   Modified files rejected; black screen ≠ reinstall (install
   can't be invalid if checks passed) — say so in UI to cut
   support noise.
2. **Entitlements are load-bearing.** Requests Extended Virtual
   Addressing + Increased Memory Limit — needed for the 4 GB guest
   reservation and to stop iOS killing 4 GB-RAM devices. Our
   runtime.c does 4 GiB PROT_NONE mmap: guest shell project.yml
   must declare both entitlements, and sideload signing must keep
   them (some signers strip). Minimums stated plainly: iOS 15+,
   4 GB RAM min / 6 GB recommended, storage 6 GiB (10 with DLC)
   + temp archive space. Steal the honest minimums table.
3. **BC texture transcode on load.** Most iPhones can't sample
   Xbox BC1–BC7; convert while loading only on devices that need
   it, converters verified against reference decoders. Deadpool
   GPU layer: capability-check BC support per device, CPU/GPU
   transcode path + reference-decoder tests, cache transcoded
   textures (don't redo every launch).
4. **iOS lifecycle/threading fixes are their own bug class.**
   Rendering pauses in background, resumes on return (no GPU in
   background). Apps can't relaunch themselves: save launch
   settings, ask user to reopen, apply on next start (settings
   that need restart use this flow, not a fake restart button).
   Thread sync that worked on desktop failed randomly on Apple
   ARM — retry properly (memory ordering again). Installer→game
   handoff hung on GPU wait — dedicated wait path. Freed memory
   returned to iOS + temp graphics objects cleaned, low-memory
   warning logged, or long sessions grow until jetsam.
   AppleX360 runtime checklist: background/resume, restart-via-
   relaunch, barrier-correct sync, malloc_trim/return-to-OS,
   memory-pressure log line.
5. **Touch controls: XeniOS layout + full editor.** Left stick
   with D-Pad ring (tap arrows), swipe anywhere = camera/right
   stick, ABXY diamond, wide LT/RT, LB/RB/Back/Start top row,
   haptics. Hide on controller use, return on touch (and touching
   must not flip prompts to keyboard/mouse icons). EDIT mode:
   drag move, resize, hide/show (hidden stay faint in editor),
   global alpha, reset; saved to `touch_layout.toml` next to
   `config.toml`, delete file = default. Config file also
   user-editable via Files (language etc.) — settings as plain
   TOML in the visible folder, not hidden plist. Our guest shell
   has overlay+opacity+drag; add: D-Pad ring, swipe camera,
   resize/hide per control, haptics, TOML persistence.
6. **Async shader compile integrated with asset loading.**
   Renderer walks game's rendering structures, compiles pipelines
   in parallel on streaming workers before asset counts as
   loaded; predetermined list (post/2D) compiled at boot in
   background, no shader screen needed. Plus their known-issues
   honesty: first-effect stutters are engine's own, some >60 FPS
   glitches unfixed, ultrawide cutscenes locked 16:9, original
   bugs kept. Steal: pipeline precompile tied to load path +
   boot list, and a "can't be fixed from here" section per
   profile instead of silent known bugs.
7. **Renderer: skip GPU quirks, modern techniques.** Hand
   renderer translates draw calls, multithreaded, bindless
   textures, shader specialization, shadow-map opts, skip
   unneeded texture copies, parallel transfer queues for
   streaming. Enhancements after fidelity: MSAA beyond 2x,
   DoF/motion-blur re-derived at higher res, alpha-to-coverage,
   bicubic GI filtering, reverse-Z precision, 60 FPS default /
   up to 120 Hz ProMotion, ultrawide with UI anchoring choice.
   Validates our path: native Metal renderer hooks, not Xenos
   emulation; graphics settings = these knobs.
8. **Update/save hygiene.** New IPA installs over old, saves+
   config survive, game files unchanged across versions;
   `portable.txt` forces saves into install folder. First launch
   language = phone language if supported. Steal for guest shell:
   versioned app vs immutable game data separation, portable
   marker, locale default.

## Xerenge-iOS (Burnout Revenge)
Source: https://github.com/arnofrxdd/Xerenge-iOS — GPL-3.0, fork,
ReXGlue-based PPC->ARM64 AOT, no interpreter/JIT, claimed locked
60 FPS iPhone 13+ (A15). Two exact retail regions (EU/USA),
each generated from its own default.xex; other dumps unsupported.
No game code/assets shipped; user supplies dump, extracted files
live in app Documents/game/ via Files.

Steal for AppleX360:
1. **Hook D3D calls, skip command processor (plume).** Their GPU
   plugin intercepts title's Direct3D calls directly instead of
   emulating Xenos CP: no texture/RT state caches to keep in
   step, host driver owns it, render targets = real host
   textures. For us: HLE the D3D9-level Vd*/D3D surface where
   profile allows, Metal draws directly; CP emulation only as
   fallback/reference renderer (they keep xenos backend as
   correctness reference when plume differs — dual-renderer
   diffing is the debug strategy).
2. **All shaders AOT, incl. runtime-assembled.** ~120 scanned
   from executable + 64 runtime-assembled rebuilt from disc via
   recipe file of hashes+patch masks only (vertex-fetch patches),
   each hash-verified; dump-ucode mode regenerates recipe.
   Result: every shader present frame 1, zero harvest stutter.
   Steal recipe format for Deadpool profile: hashes/masks in
   repo, shaders generated from user's disc, never shipped.
   Pipelines persistent-cached + 181 prewarmed during logos.
3. **TBDR/memory budget as design constraint.** Render
   1386x640 upscaled, attachments fit A15 32MB SLC, ~580MB
   total under Jetsam, dynamic buffers/draw rings tuned iOS.
   Perceptual LOD: cull planar shadows >35m (30+ passes),
   reflection cubemap only player car. Steal: per-profile
   internal-res + attachment budget + named perceptual cuts
   in graphics settings, measured GPU ms per effect (<0.3ms
   bloom) not vibes.
4. **Pacing authenticity.** Fixed 60Hz sim dt=1/60 synced
   CAMetalLayer; modes that ran 30 on console stay 30
   (2 vblanks) at 1.0x. Steal: per-mode vblank table in
   profile; FPS cap setting must not speed logic.
5. **Bootstrap script pipeline.** check-prerequisites (fail
   early, named missing) -> verify image hash -> extract
   XDVDFS -> setup SDK/deps -> generate+translate+build;
   one-command wrapper + step scripts, installer reruns pull
   +rebuild. Config file read every start (bloom/blur/renderer
   toggles), numbered log pair per run for comparison.
   Steal for Mac/CI compile path: prereq check first,
   resumable steps, per-run numbered logs, plain config.
6. **Fork discipline.** SDK/renderer forks carry title fixes
   (e.g. vector-pack defect), upstream kept as second remote
   for rebasing; three-repo split title/SDK/renderer.
   Steal: keep our runtime fixes upstreamable-shaped,
   record which fork-fix belongs to which layer.
7. **Extras after playable:** achievements read from title
   data + banner overlay, self-hosted lobby replacing dead
   servers, MFi/DualSense/Xbox/Backbone + touch. Online =
   replacement server, not Xbox Live. Note licence GPL-3.0:
   learn strategies, don't copy code into our repo.
