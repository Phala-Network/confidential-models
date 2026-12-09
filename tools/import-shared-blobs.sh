#!/bin/sh
# Dstack's older DeepSeek cache links per-model blobs to a shared store. Keep the
# bytes in place and restore regular files in the repository's blob directory.
set -eu
hub=/hub
shared=$hub/blobs
model=$hub/models--$(printf '%s' "$1" | sed 's|/|--|g')
blobs=$model/blobs
[ -d "$shared" ] && [ -d "$blobs" ] || exit 0
for directory in "$shared" "$blobs"; do
  [ "$(readlink -e -- "$directory")" = "$directory" ] || {
    echo "weights prepare: $directory must be reached without links" >&2
    exit 1
  }
done

exec 9<"$model"
flock -x 9
work=
trap '[ -z "$work" ] || rm -rf -- "$work"' EXIT
imported=0
for blob in "$blobs"/*; do
  [ -L "$blob" ] || continue
  target=$(readlink -e -- "$blob") || continue
  digest=${target##*/}
  [ "$target" = "$shared/$(printf '%.2s' "$digest")/$digest" ] || continue
  printf '%s\n' "$digest" | grep -Eq '^[0-9a-f]{64}$' || continue
  [ -f "$target" ] || continue
  if [ -z "$work" ]; then
    work=$(mktemp -d "$blobs/.import-shared.XXXXXXXX")
  fi
  ln -P -- "$target" "$work/blob"
  mv -Tf -- "$work/blob" "$blob"
  imported=$((imported + 1))
done
if [ "$imported" -gt 0 ]; then
  printf 'weights imported shared_blobs=%s\n' "$imported"
fi
