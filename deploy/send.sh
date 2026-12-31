#!/usr/bin/env bash
# Sends a built server to presto-deploy on the Proxmox host. Run on the PC; the deploy.sh of
# each server does it when DEPLOY is set.
#   send.sh HOST SERVICE PROGRAM     HOST: the name for the deploy key in ~/.ssh/config
set -euo pipefail
(($# == 3)) || { echo "use: send.sh HOST SERVICE PROGRAM" >&2; exit 1; }
sha=$(sha256sum "$3" | cut -d' ' -f1)
ssh "$1" put "$2" "$sha" <"$3"
