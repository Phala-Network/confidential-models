#!/bin/sh
# check-weights.sh MANIFEST [SNAPSHOT [--structure-only]]
# MANIFEST: lines of 64 lowercase hex, two spaces, and a relative path without whitespace or . or .. components.
# With SNAPSHOT, a Hugging Face cache snapshot (<cache>/models--<owner>--<name>/snapshots/<revision>): it holds
# exactly the paths MANIFEST lists, each a link to a regular file directly in that model's blobs/ directory, and
# each file has its listed SHA-256. A serving snapshot's rendered path ends in the declared revision.
# Its ref must contain those exact bytes. Prepare uses --structure-only for both existing and staged snapshots.
# SNAPSHOT must be an absolute path with no link anywhere in it, and the model's blobs/ and refs/ must not be links:
# the model directory the path names is the boundary every link must stay inside.
set -eu
manifest=$1
fail() { echo "weights check: $*" >&2; exit 1; }
[ -s "$manifest" ] || fail "empty manifest $manifest"
awk 'NF != 2 || length($1) != 64 || $1 !~ /^[0-9a-f]+$/ || length($0) != 66 + length($2) ||
     $2 ~ /^\// || $2 ~ /(^|\/)\.\.?(\/|$)/ { bad = 1 } END { exit bad }' "$manifest" ||
  fail "malformed line in $manifest"
want=$(awk '{ print $2 }' "$manifest" | LC_ALL=C sort)
[ -z "$(printf '%s\n' "$want" | uniq -d)" ] || fail "duplicate path in $manifest"
[ $# -ge 2 ] || exit 0
snapshot=$2
[ ! -L "$snapshot" ] || fail "$snapshot must be a directory, not a link"
cd "$snapshot" 2>/dev/null || fail "no directory $snapshot"
[ "$(pwd -P)" = "$snapshot" ] || fail "$snapshot must be an absolute path without links"
model=$(dirname "$(dirname "$snapshot")")
[ "$(basename "$(dirname "$snapshot")")" = snapshots ] && case $(basename "$model") in models--*) true ;; *) false ;; esac ||
  fail "$snapshot is not in a model's snapshots/ directory"
blobs=$model/blobs
[ -d "$blobs" ] && [ ! -L "$blobs" ] || fail "$blobs must be a directory, not a link"
[ ! -L "$model/refs" ] || fail "$model/refs must not be a link"
revision=$(basename "$snapshot")
if [ "$#" -gt 2 ]; then
  [ "$#" -eq 3 ] && [ "$3" = --structure-only ] || fail "expected --structure-only"
  # Prepare builds .new-<revision> beside the published snapshot. Both use the same ref.
  revision=${revision#.new-}
fi
printf '%s' "$revision" | grep -Eq '^[0-9a-f]{40}$' || fail "expected a revision in $snapshot"
ref=$model/refs/$revision
[ -f "$ref" ] && [ ! -L "$ref" ] || fail "$snapshot has no refs/$revision"
printf '%s' "$revision" | cmp -s - "$ref" || fail "refs/$revision does not name $revision"
entries=$(find . ! -type d) || fail "cannot list $snapshot"
have=$(printf '%s\n' "$entries" | sed 's|^\./||' | LC_ALL=C sort)
[ "$have" = "$want" ] || fail "$snapshot does not hold exactly the files in $manifest"
set -f
for entry in $want; do
  [ -L "$entry" ] || fail "$snapshot/$entry is not a link into $blobs"
  target=$(readlink -f "$entry") || fail "$snapshot/$entry is a broken link"
  case "$target" in
    "$blobs"/*/*) fail "$snapshot/$entry points below $blobs" ;;
    "$blobs"/*) ;;
    *) fail "$snapshot/$entry points outside $blobs" ;;
  esac
  [ -f "$target" ] || fail "$snapshot/$entry does not point to a regular file"
done
[ "${3-}" = --structure-only ] && exit 0
# Pass each line literally as one argument, including any quotes or backslashes in the path.
xargs -d '\n' -n 1 -P 8 sh -c 'printf "%s\n" "$1" | sha256sum --strict --quiet --check -' sh <"$manifest" ||
  fail "a file in $snapshot does not match $manifest"
