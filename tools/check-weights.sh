#!/bin/sh
# check-weights.sh MANIFEST [DIR]
# MANIFEST: lines of 64 lowercase hex, two spaces, and a relative path without whitespace or . or .. components.
# With DIR: DIR holds exactly the regular files MANIFEST lists, each with its listed SHA-256.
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
dir=$2
cd "$dir" 2>/dev/null || fail "no directory $dir"
[ -z "$(find . -mindepth 1 ! -type f ! -type d)" ] || fail "$dir holds a link or special file"
have=$(find . -type f | sed 's|^\./||' | LC_ALL=C sort)
[ "$have" = "$want" ] || fail "$dir does not hold exactly the files in $manifest"
sha256sum --strict --quiet --check "$manifest" || fail "a file in $dir does not match $manifest"
