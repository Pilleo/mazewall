#!/usr/bin/env bash
set -euo pipefail

operation=$1
recipe=$(dirname "$0")/../infra/dev/Containerfile.confined
if [[ "$operation" == base ]]; then
    base=$(sed -nE 's/^ARG MAZEWALL_BASE_IMAGE=(.+)$/\1/p' "$recipe" | head -n 1)
    [[ "$base" =~ ^eclipse-temurin:25-jdk@sha256:[0-9a-f]{64}$ ]] || {
        echo "Unpinned or missing MAZEWALL_BASE_IMAGE in $recipe" >&2
        exit 2
    }
    printf '%s\n' "$base"
    exit 0
fi
base=$2
[[ "$base" =~ ^eclipse-temurin:25-jdk@sha256:[0-9a-f]{64}$ ]]

# The workflow key and manifest share a recipe identity.
stamp=$( { printf '%s\n' "$base"; sha256sum < "$recipe"; sha256sum < "$0"; } | sha256sum | cut -d' ' -f1)
if [[ "$operation" == key ]]; then
    printf '%s\n' "$stamp"
    exit 0
fi
cache=$3
[[ ! -L "$cache" ]]
mkdir -p "$cache"
archive=$cache/image.tar
manifest=$cache/image.manifest
tag=mazewall-confined-ci:$stamp
docker=(docker --host unix:///var/run/docker.sock)

restore_image() {
    local record saved_digest saved_image digest
    [[ -f "$archive" && ! -L "$archive" && -f "$manifest" && ! -L "$manifest" ]] || return 1
    # Three fixed-width ASCII fields, two spaces and one final newline.
    [[ $(stat -c '%s' -- "$manifest") == 202 ]] || return 1
    IFS= read -r -n 202 record < "$manifest" || return 1
    [[ "$record" =~ ^([0-9a-f]{64})\ ([0-9a-f]{64})\ (sha256:[0-9a-f]{64})$ &&
        "${BASH_REMATCH[1]}" == "$stamp" ]] || return 1
    saved_digest=${BASH_REMATCH[2]}
    saved_image=${BASH_REMATCH[3]}
    digest=$(sha256sum < "$archive") || return 1
    [[ ${digest%% *} == "$saved_digest" ]] || return 1
    "${docker[@]}" image load --input "$archive" >&2 || return 1
    [[ $("${docker[@]}" image inspect --format '{{.Id}}' "$tag") == "$saved_image" ]] || return 1
    printf '%s\n' "$saved_image"
}

case "$operation" in
    prepare)
        if image=$(restore_image); then
            printf 'Loaded confined runner image\n' >&2
        else
            printf 'Building confined runner image\n' >&2
            "${docker[@]}" build --provenance=false --build-arg "MAZEWALL_BASE_IMAGE=$base" \
                -t "$tag" -f "$recipe" "$(dirname "$recipe")" >&2
            image=$("${docker[@]}" image inspect --format '{{.Id}}' "$tag")
        fi
        [[ "$image" =~ ^sha256:[0-9a-f]{64}$ ]]
        printf '%s\n' "$image"
        ;;
    export)
        image=$4
        [[ "$image" =~ ^sha256:[0-9a-f]{64}$ ]]
        [[ $("${docker[@]}" image inspect --format '{{.Id}}' "$image") == "$image" ]]
        temporary=$(mktemp -d "$cache/export.XXXXXX")
        trap 'rm -rf -- "$temporary"' EXIT
        "${docker[@]}" image tag "$image" "$tag"
        "${docker[@]}" image save -o "$temporary/image.tar" "$tag"
        digest=$(sha256sum < "$temporary/image.tar")
        printf '%s %s %s\n' "$stamp" "${digest%% *}" "$image" > "$temporary/image.manifest"
        mv -T -- "$temporary/image.tar" "$archive"
        mv -T -- "$temporary/image.manifest" "$manifest"
        ;;
    *) exit 2 ;;
esac
