#!/bin/sh
# prepare-weights.sh NAME REPOSITORY REVISION MANIFEST: publish /weights/<sha256 of MANIFEST> holding the files it lists,
# downloaded from Hugging Face at REVISION and checked before publishing. An existing directory that fails the check
# is replaced.
set -eu
name=$1
repository=$2
revision=$3
manifest=$4
check=/etc/weights/check.sh
digest=$(sha256sum "$manifest" | cut -d' ' -f1)
target=/weights/$digest
if [ -d "$target" ] && sh "$check" "$manifest" "$target"; then
  echo "weights ready group=$name manifest=$digest"
  exit 0
fi
# Refuse a malformed manifest before writing anything.
sh "$check" "$manifest"
mkdir -p /weights/.staging
staging=$(mktemp -d /weights/.staging/XXXXXXXX)
trap 'rm -rf "$staging"' EXIT
while read -r sum path; do
  mkdir -p "$staging/$(dirname "$path")"
  curl -fsS --retry 3 --proto =https --proto-redir =https -L -o "$staging/$path" \
    "https://huggingface.co/$repository/resolve/$revision/$path"
done < "$manifest"
sh "$check" "$manifest" "$staging"
if [ -e "$target" ]; then
  mv "$target" "$staging.old"
fi
mv "$staging" "$target"
trap - EXIT
rm -rf "$staging.old"
echo "weights published group=$name manifest=$digest"
