#!/usr/bin/env bash
# Builds this program twice, from two copies of the source in different folders, and checks
# that the binaries are identical byte for byte and name no folder of this computer. Prints
# the SHA3-384 checksums, which anyone can compare with those published beside a release. Works on Linux and on Windows (Git
# Bash). The toolchain version comes from rust-toolchain.toml and dependencies from
# Cargo.lock. Usage: reproducible_build.sh [OUTPUT_DIR]
set -euo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-}
PROGRAM=frith-node
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export SOURCE_DATE_EPOCH=0 CARGO_INCREMENTAL=0
TARGET=$(cd "$SRC" && rustc -vV | sed -n 's/^host: //p')
case "$TARGET" in
  *windows*) DOT=.exe; spellings() { cygpath -w "$1"; cygpath -m "$1"; } ;;
  *) DOT=; spellings() { echo "$1"; } ;;
esac
# Windows linkers otherwise stamp the build time into the file.
case "$TARGET" in
  *windows-msvc) LINK="-C link-arg=/Brepro" ;;
  # The GNU toolchain also names its import symbols after random temporary folders.
  *windows-gnu) LINK="-C link-arg=-Wl,--no-insert-timestamp -C strip=symbols" ;;
  *) LINK="" ;;
esac
CARGO_DIR=${CARGO_HOME:-$HOME/.cargo}
# glibc 2.43 gave some float functions new versions, which older systems lack. Linking to a
# stand-in that offers each function as of glibc 2.39 lets the programs start from there on.
if [ "$TARGET" = x86_64-unknown-linux-gnu ]; then
  old=$WORK/lib; mkdir "$old"  # the linker searches "../lib" of it first
  objdump -T "$(cc -print-file-name=libm.so.6)" | tr -d '()' |
    awk '$0 !~ /ABS/ && NF > 5 && $(NF-1) ~ /^GLIBC_[0-9.]+$/ { print $NF, substr($(NF-1), 7) }' | sort -k1,1 -k2,2V |
    awk '{ split($2, v, "."); if (v[2] <= 39) newest[$1] = $2 }
         END { for (n in newest) print newest[n], n }' | sort -V >"$old/names"
  awk '{ print "void " $2 "(void) {}" }' "$old/names" >"$old/m.c"
  awk '$1 != v { if (v) print "};"; v = $1; print "GLIBC_" v " { global:" } { print $2 ";" }
       END { print "};" }' "$old/names" >"$old/m.map"
  cc -shared -nostdlib -fno-builtin -Wl,-soname,libm.so.6 \
    -Wl,--version-script="$old/m.map" -o "$old/libm.so" "$old/m.c"
  export LIBRARY_PATH=$old
fi
# Sources only: no build output, chains, wallets or local results.
cd "$SRC"
tar -cf "$WORK/sources.tar" $(ls -d Cargo.toml Cargo.lock rust-toolchain.toml crates docs \
  src build.rs icon fonts tests examples 2>/dev/null || true)
build() { # folder name
  local dir=$WORK/$1
  mkdir -p "$dir"
  tar -C "$dir" -xf "$WORK/sources.tar"
  # Cargo splits these flags at the character 1f, so a folder name may hold spaces.
  local flags=${LINK// /$'\x1f'} p
  # Windows tools write paths with either slash, so both spellings are replaced.
  while IFS= read -r p; do flags+=$'\x1f'"--remap-path-prefix=$p=/frith"; done < <(spellings "$dir")
  while IFS= read -r p; do flags+=$'\x1f'"--remap-path-prefix=$p=/cargo"; done < <(spellings "$CARGO_DIR")
  flags=${flags#$'\x1f'}
  if ! (cd "$dir" && CARGO_ENCODED_RUSTFLAGS="$flags" cargo build --release --locked -p "$PROGRAM" \
        --target "$TARGET" >"$WORK/$1.log" 2>&1); then
    tail -20 "$WORK/$1.log"; exit 1
  fi
}
sum() { openssl dgst -sha3-384 -r "$1" | cut -d' ' -f1; }
build first
build second-copy
[ -z "$OUT" ] || mkdir -p "$OUT"
BAD=0
for p in "$PROGRAM"; do
  EXE=$p$DOT
  a=$WORK/first/target/$TARGET/release/$EXE
  b=$WORK/second-copy/target/$TARGET/release/$EXE
  if ! cmp -s "$a" "$b"; then
    echo "DIFFERENT: $EXE $(sum "$a") and $(sum "$b")"; BAD=1
    if [ -n "$OUT" ]; then cp "$a" "$OUT/first-$EXE"; cp "$b" "$OUT/second-$EXE"; fi
    continue
  fi
  # A folder name would publish the builder's user name. Symbols spell slashes as "_".
  if grep -aqiE "$(basename "$(dirname "$HOME")")[^a-z0-9]$(basename "$HOME")" "$a"; then
    echo "NAMES THIS COMPUTER'S USER: $EXE"; BAD=1; continue
  fi
  case "$TARGET" in *linux-gnu)
    needs=$(objdump -T "$a" | grep -oE "GLIBC_2\.[0-9]+" | sort -Vu | tail -1)
    if [ "${needs#GLIBC_2.}" -gt 39 ]; then echo "NEEDS $needs: $EXE"; BAD=1; continue; fi ;;
  esac
  echo "SHA3-384 $(sum "$a")  $EXE"
  if [ -n "$OUT" ]; then
    cp "$a" "$OUT/"
    echo "$(sum "$a")  $EXE" >"$OUT/$EXE.sha3-384"
  fi
done
[ "$BAD" = 0 ] || exit 1
echo "identical builds for $TARGET"
