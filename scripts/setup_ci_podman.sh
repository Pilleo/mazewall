#!/usr/bin/env bash
set -euo pipefail

mkdir -p "$HOME/.config/containers"
printf '[engine]\nruntime = "runc"\n' > "$HOME/.config/containers/containers.conf"
systemctl --user enable --now podman.socket
printf 'DOCKER_HOST=unix://%s/podman/podman.sock\nMAZEWALL_CONTAINER_ENGINE=podman\n' \
    "${XDG_RUNTIME_DIR:?Missing runner runtime directory}" >> "${GITHUB_ENV:?Missing GitHub Actions environment file}"
