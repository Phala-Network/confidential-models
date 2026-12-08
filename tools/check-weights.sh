#!/bin/sh
# check-weights.sh MANIFEST [SNAPSHOT [--structure-only]]
# MANIFEST: lines of 64 lowercase hex, two spaces, and a relative path without whitespace or . or .. components.
# With SNAPSHOT, a Hugging Face cache snapshot (<cache>/models--<owner>--<name>/snapshots/<revision>): it holds
# exactly the paths MANIFEST lists, each a link to a regular file directly in that model's blobs/ directory, and
# each file has its listed SHA-256. A serving snapshot's rendered path ends in the declared revision.
# Its ref must contain those exact bytes. Prepare uses --structure-only for both existing and staged snapshots.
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
blobs=$(cd ../../blobs 2>/dev/null && pwd -P) || fail "$snapshot is not in a model's snapshots/ directory"
revision=$(basename "$snapshot")
if [ "$#" -gt 2 ]; then
  [ "$#" -eq 3 ] && [ "$3" = --structure-only ] || fail "expected --structure-only"
  # Prepare builds .new-<revision> beside the published snapshot. Both use the same ref.
  revision=${revision#.new-}
fi
printf '%s' "$revision" | grep -Eq '^[0-9a-f]{40}$' || fail "expected a revision in $snapshot"
ref=../../refs/$revision
[ -f "$ref" ] && [ ! -L "$ref" ] || fail "$snapshot has no refs/$revision"
printf '%s' "$revision" | cmp -s - "$ref" || fail "refs/$revision does not name $revision"
have=$(find . ! -type d | sed 's|^\./||' | LC_ALL=C sort)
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
sha256sum --strict --quiet --check "$manifest" || fail "a file in $snapshot does not match $manifest"
