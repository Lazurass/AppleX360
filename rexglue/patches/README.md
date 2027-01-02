# Runtime patches

Patches against pinned ReXGlue 0.13.1 runtime (BSD-3) live here as
`NNNN-short-name.patch`, applied in numeric order by the private-CI
build script (M1). Each patch header must state: upstream base commit,
why it exists, and retain upstream copyright/license notice.

M0: structure only, no patches vendored yet. The proven recipe uses
~17 shared iOS patches; they will be re-derived/verified against the
pinned runtime in M1, not copied from unlicensed ports.
