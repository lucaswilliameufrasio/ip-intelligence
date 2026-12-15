#!/usr/bin/env bash
set -euo pipefail
image=${1:?provide registry image}
shift
revision=$(git rev-parse HEAD)
test -z "$(git status --porcelain)" || { echo "Commit local changes before publishing" >&2; exit 1; }
tags=(--tag "$image:$revision")
for tag in "$@"; do
    if [[ "$tag" != "$revision" ]]; then
        tags+=(--tag "$image:$tag")
    fi
done
docker buildx build --platform linux/amd64,linux/arm64 --push \
    --label "org.opencontainers.image.source=https://github.com/${image#ghcr.io/}" \
    --label "org.opencontainers.image.revision=$revision" \
    "${tags[@]}" .
docker buildx imagetools inspect "$image:$revision"
