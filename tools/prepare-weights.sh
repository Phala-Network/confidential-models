#!/bin/sh
# prepare-weights.sh NAME REPOSITORY REVISION MANIFEST
# Assemble the manifest's paths in the Hugging Face cache and bind its ref to REVISION.
# Reuse existing blobs and verify each download before publishing it. The engine checks the
# contents of the entire snapshot on every start, including when prepare found a complete cache.
set -eu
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
mkdir -p "$model/blobs" "$model/snapshots" "$model/refs"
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
while read -r sum file; do
  blob=$model/blobs/$sum
  if [ ! -f "$blob" ] || [ -L "$blob" ]; then
    curl -fsS --retry 3 --proto =https --proto-redir =https -L -o "$work/file" \
      "https://huggingface.co/$repository/resolve/$revision/$file"
    printf '%s  %s\n' "$sum" "$work/file" | sha256sum --status --check - ||
      fail "$file from $repository@$revision does not have the SHA-256 in $manifest"
    mv -Tf "$work/file" "$blob"
  fi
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
