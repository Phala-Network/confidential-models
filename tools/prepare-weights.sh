#!/bin/sh
# prepare-weights.sh NAME REPOSITORY REVISION MANIFEST
# Assemble the manifest's paths in the Hugging Face cache and bind its ref to REVISION.
# Reuse existing blobs and verify each download before publishing it; missing blobs are downloaded up to
# FETCHES at a time. The engine checks the contents of the entire snapshot on every start, including when prepare
# found a complete cache.
set -eu
FETCHES=8
if [ "${1-}" = --fetch ]; then
  # One download, run by xargs below: REPOSITORY REVISION MODEL WORK MANIFEST "SHA256 PATH".
  repository=$2 revision=$3 model=$4 work=$5 manifest=$6 sum=${7%% *} file=${7#* }
  tmp=$(mktemp "$work/fetch.XXXXXXXX")
  curl -fsS --retry 30 --retry-all-errors --retry-delay 5 --connect-timeout 30 \
    --speed-limit 1048576 --speed-time 120 --proto =https --proto-redir =https -L -o "$tmp" \
    "https://huggingface.co/$repository/resolve/$revision/$file" ||
    { echo "weights prepare: downloading $file from $repository@$revision failed" >&2; exit 1; }
  printf '%s  %s\n' "$sum" "$tmp" | sha256sum --status --check - ||
    { echo "weights prepare: $file from $repository@$revision does not have the SHA-256 in $manifest" >&2; exit 1; }
  mv -Tf "$tmp" "$model/blobs/$sum"
  exit 0
fi
name=$1
repository=$2
revision=$3
manifest=$4
hub=/hub
check=/etc/weights/check.sh
fail() { echo "weights prepare: $*" >&2; exit 1; }
printf '%s' "$revision" | grep -Eq '^[0-9a-f]{40}$' || fail "revision $revision is not a 40-hex commit"
# Refuse a malformed manifest before writing anything.
sh "$check" "$manifest"
model=$hub/models--$(printf '%s' "$repository" | sed 's|/|--|g')
snapshot=$model/snapshots/$revision
digest=$(sha256sum "$manifest" | cut -d' ' -f1)
# Write only inside this model's own directory: refuse a link on the way to it or in it before writing anything.
[ "$(cd "$hub" 2>/dev/null && pwd -P)" = "$hub" ] || fail "$hub must be a directory reached without links"
for directory in "$model" "$model/blobs" "$model/snapshots" "$model/refs"; do
  [ ! -L "$directory" ] || fail "$directory must not be a link"
  [ -d "$directory" ] || mkdir -p "$directory"
done
# A repo's revisions share blobs. Serialize its writers, including retries after a CVM restart.
exec 9<"$model"
flock -x 9
work=$model/.prepare-$revision
new=$model/snapshots/.new-$revision
old=$model/snapshots/.old-$revision
rm -rf "$work" "$new"
if [ -e "$old" ] || [ -L "$old" ]; then
  if [ -e "$snapshot" ] || [ -L "$snapshot" ]; then
    rm -rf "$old"
  else
    mv -T "$old" "$snapshot"
  fi
fi
mkdir "$work"
trap 'rm -rf "$work" "$new"' EXIT
printf '%s' "$revision" > "$work/ref"
mv -Tf "$work/ref" "$model/refs/$revision"
if [ -d "$snapshot" ] && sh "$check" "$manifest" "$snapshot" --structure-only; then
  echo "weights ready group=$name manifest=$digest"
  exit 0
fi
mkdir "$new"
set -f
: > "$work/fetch"
while read -r sum file; do
  blob=$model/blobs/$sum
  if [ ! -f "$blob" ] || [ -L "$blob" ]; then
    printf '%s %s\n' "$sum" "$file" >> "$work/fetch"
  fi
done < "$manifest"
# A blob shared by two paths is fetched once.
LC_ALL=C sort -u -k1,1 "$work/fetch" | xargs -r -d '\n' -n 1 -P "$FETCHES" sh "$0" --fetch "$repository" "$revision" \
  "$model" "$work" "$manifest" || fail "a download failed; the snapshot is unchanged"
while read -r sum file; do
  mkdir -p "$new/$(dirname "$file")"
  up=$(printf '%s' "$file" | awk -F/ '{ for (i = 1; i < NF + 2; i++) printf "../" }')
  ln -s "${up}blobs/$sum" "$new/$file"
done < "$manifest"
# The links resolve the same here as at the final name: check the new snapshot before it replaces anything.
sh "$check" "$manifest" "$new" --structure-only || fail "invalid replacement snapshot for $repository@$revision"
if [ -e "$snapshot" ] || [ -L "$snapshot" ]; then
  mv "$snapshot" "$old"
  mv "$new" "$snapshot"
  rm -rf "$old"
else
  mv "$new" "$snapshot"
fi
echo "weights published group=$name manifest=$digest"
