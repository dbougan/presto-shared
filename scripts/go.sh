#!/usr/bin/env bash
# Runs a command in the current folder with the Go that comes with the Android
# source, in the build container. For the build and test scripts of the servers:
#   ../presto-shared/scripts/go.sh 'go vet ./... && go test ./...'
# Settings, all optional: AOSP=DIR, the Android source (default: aosp next to the
# repos); BUILD_BOX=NAME, the distrobox (default android-build; empty: run it here).
set -euo pipefail
[[ $# == 1 ]] || { sed -n 's/^# \?//;2,6p' "$0" >&2; exit 2; }
AOSP=$(cd "${AOSP:-$(dirname "$0")/../../aosp}" && pwd)
go=$AOSP/prebuilts/go/linux-x86/bin
[[ -x $go/go ]] || { echo "STOP: no Go in $go (AOSP=DIR: the Android source)" >&2; exit 1; }
run=$(printf 'cd %q && export PATH=%q:$PATH GOTOOLCHAIN=local CGO_ENABLED=0 && %s' "$PWD" "$go" "$1")
box=${BUILD_BOX-android-build}
if [[ $box && ! -e /run/.containerenv ]]; then exec distrobox enter "$box" -- bash -lc "$run"; else exec bash -c "$run"; fi
