#!/bin/sh
# Compile AppleX360 lifted C (lifted-*.c + runtime.c + hle.c) on Mac/CI.
#
# Why not `clang -O2 -c lifted-*.c`: Deadpool is ~407 MB of C. At
# 500 emission units/chunk that is ~122 files of ~3 MB. This script
# compiles them in parallel at -O1 (default; -O2 on 3 MB literal-
# translation files is slow and memory-hungry for little gain),
# skips objects that are already newer than their source (resumable
# after a CI timeout), keeps going past failures, and reports the
# first failing files with their logs instead of dying on file #1.
#
# Usage:
#   tools/compile_lifted.sh --dir EXPORT_DIR [--jobs N] [--opt 0|1|2]
#                           [--link OUTPUT] [--weak-stubs] [--clean]
#                           [--ios]  cross-compile arm64 iOS 17 objects
#                           for the guest IPA (Mac only; --link then
#                           archives libguest.a instead of linking)
# Host --link also compiles tools/headless_main.c (next to this
# script) so the result actually boots headless:
#   ./guest-headless /path/to/export/basefile.pe
# --no-main links objects only (you supply main). Prep first:
#   python3 -m x360.compile_prep --export EXPORT_DIR --sample 3
# Env: CC (default clang, else cc), ARCH (default: arm64 on Darwin,
#      native elsewhere), CFLAGS_EXTRA.
# Exit: 0 all compiled (and linked if asked), 1 compile/link failures,
#       2 usage / no sources found.
set -u

DIR="."
JOBS=""
OPT=1
LINK=""
WEAK=0
CLEAN=0
IOS=0
NO_MAIN=0
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR=$2; shift 2 ;;
    --jobs) JOBS=$2; shift 2 ;;
    --opt) OPT=$2; shift 2 ;;
    --link) LINK=$2; shift 2 ;;
    --weak-stubs) WEAK=1; shift ;;
    --clean) CLEAN=1; shift ;;
    --ios) IOS=1; shift ;;
    --no-main) NO_MAIN=1; shift ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

[ -d "$DIR" ] || { echo "no such dir: $DIR" >&2; exit 2; }
cd "$DIR" || exit 2

CC=${CC:-}
if [ -z "$CC" ]; then
  if command -v clang >/dev/null 2>&1; then CC=clang; else CC=cc; fi
fi
ARCH=${ARCH:-}
if [ -z "$ARCH" ] && [ "$(uname -s)" = "Darwin" ]; then ARCH=arm64; fi
ARCHFLAG=""
[ -n "$ARCH" ] && ARCHFLAG="-arch $ARCH"
if [ "$IOS" = 1 ]; then
  [ "$(uname -s)" = "Darwin" ] || { echo "--ios needs a Mac (iphoneos SDK)" >&2; exit 2; }
  SDK=$(xcrun --sdk iphoneos --show-sdk-path) || exit 2
  ARCHFLAG="-target arm64-apple-ios17.0 -isysroot $SDK"
fi
if [ -z "$JOBS" ]; then
  JOBS=$( (command -v nproc >/dev/null && nproc) || sysctl -n hw.ncpu 2>/dev/null || echo 4)
  # Cap default parallelism: each clang on a 3 MB chunk can take
  # >1 GB at -O1; 8 is plenty and avoids CI OOM kills.
  [ "$JOBS" -gt 8 ] && JOBS=8
fi

# shellcheck disable=SC2086
set -- lifted-*.c
[ -e "$1" ] || { echo "no lifted-*.c in $DIR (export from the app first)" >&2; exit 2; }
SOURCES="$*"
for extra in runtime.c hle.c; do
  [ -e "$extra" ] && SOURCES="$SOURCES $extra"
done
TOTAL=$(echo $SOURCES | wc -w | tr -d ' ')
echo "compile_lifted: $TOTAL sources, cc=$CC -O$OPT $ARCHFLAG jobs=$JOBS weak=$WEAK"

mkdir -p obj logs
[ "$CLEAN" = 1 ] && rm -f obj/*.o logs/*.log
FLAGS_STAMP="cc=$CC arch=$ARCHFLAG opt=$OPT weak=$WEAK extra=${CFLAGS_EXTRA:-}"
if [ -f obj/.flags ] && [ "$(cat obj/.flags)" != "$FLAGS_STAMP" ]; then
  echo "compile flags changed — discarding stale objects"
  rm -f obj/*.o
fi
printf '%s' "$FLAGS_STAMP" > obj/.flags

DEFS=""
[ "$WEAK" = 1 ] && DEFS="-DAPPLEX360_WEAK_STUBS=1"
export CC ARCHFLAG OPT DEFS
export CFLAGS_EXTRA=${CFLAGS_EXTRA:-}

# One file per invocation; skip up-to-date objects (resume).
cat > obj/.compile_one.sh <<'EOS'
#!/bin/sh
src=$1
obj="obj/$(basename "$src" .c).o"
if [ -f "$obj" ] && [ "$obj" -nt "$src" ] && [ "$obj" -nt lifted.h ]; then
  echo "skip $src"
  exit 0
fi
# shellcheck disable=SC2086
if $CC -std=c11 -O$OPT $ARCHFLAG $DEFS $CFLAGS_EXTRA \
     -Wno-unused-parameter -Wno-unused-variable -Wno-unused-but-set-variable \
     -c "$src" -o "$obj" >"logs/$(basename "$src" .c).log" 2>&1; then
  echo "ok   $src"
else
  echo "FAIL $src"
  exit 1
fi
EOS
chmod +x obj/.compile_one.sh

# xargs -P for parallelism; collect failures without stopping.
echo $SOURCES | tr ' ' '\n' | \
  xargs -P "$JOBS" -n 1 ./obj/.compile_one.sh > logs/build.log 2>&1
XARGS_RC=$?
OK=$(grep -c '^ok' logs/build.log || true)
SKIP=$(grep -c '^skip' logs/build.log || true)
FAIL=$(grep -c '^FAIL' logs/build.log || true)
echo "compiled=$OK skipped=$SKIP failed=$FAIL of $TOTAL (logs/ per file)"

if [ "$FAIL" -gt 0 ]; then
  echo "first failing files:" >&2
  grep '^FAIL' logs/build.log | head -20 >&2
  FIRST=$(grep '^FAIL' logs/build.log | head -1 | awk '{print $2}')
  echo "--- logs/$(basename "$FIRST" .c).log (head) ---" >&2
  head -40 "logs/$(basename "$FIRST" .c).log" >&2
  exit 1
fi
[ "$XARGS_RC" -ne 0 ] && { echo "xargs rc=$XARGS_RC" >&2; exit 1; }

if [ -n "$LINK" ] && [ "$IOS" = 1 ]; then
  echo "archiving $LINK (iOS objects; guest app links the archive)"
  rm -f "$LINK"
  # shellcheck disable=SC2086
  ar rcs "$LINK" obj/*.o || exit 1
  echo "archived $LINK"
  exit 0
fi
if [ -n "$LINK" ]; then
  echo "linking $LINK"
  MAIN_OBJ=""
  if [ "$NO_MAIN" != 1 ]; then
    [ -f "$ROOT/tools/headless_main.c" ] || {
      echo "STOP: tools/headless_main.c missing (or pass --no-main)" >&2
      exit 1; }
    # shellcheck disable=SC2086
    $CC -std=c11 -O$OPT $ARCHFLAG -c "$ROOT/tools/headless_main.c" \
      -o obj/.headless_main.o >logs/headless_main.log 2>&1 || {
        echo "FAIL headless_main.c; log:" >&2
        cat logs/headless_main.log >&2; exit 1; }
    MAIN_OBJ="obj/.headless_main.o"  # dotfile: never in obj/*.o archive
  fi
  # shellcheck disable=SC2086
  $CC $ARCHFLAG obj/*.o $MAIN_OBJ -lm -lpthread -o "$LINK" || exit 1
  if [ "$NO_MAIN" = 1 ]; then
    echo "linked $LINK (objects only, --no-main: you supply main)"
  else
    echo "linked $LINK (headless: $LINK basefile.pe; bring-up only)"
  fi
fi
exit 0
