#!/usr/bin/env bash
# Makes a root key and the certificates of the servers under it, once. Run by
# the owner, in their own terminal, with their password manager open; the scripts that set
# up an installation call it.
#   make-certs.sh PKI "ROOT NAME" "ENTRY IN THE PASSWORD MANAGER" FOLDER=ADDRESS,NAME...
# In PKI: a folder for each server. The first one also gets the root
# certificate and the enrollment CA, with which that server approves phones.
# NAME, a host name for the certificate, may be empty.
# The root key is only in memory (/dev/shm) while this runs and is gone when it
# ends. Nothing is saved until every check has passed.
set -euo pipefail
umask 077
[[ $# -ge 4 ]] || { sed -n 's/^# \?//;2,11p' "$0" >&2; exit 2; }
PKI=$1 name=$2 entry=$3; shift 3
P=$(cd "$(dirname "$0")/.." && pwd)/out/presto-pki
die() { echo "STOP: $*. Nothing was saved." >&2; exit 1; }
[[ -x $P ]] || die "$P is missing (README.md)"
for s in "$@"; do [[ $s == ?*=?*,* ]] || die "not FOLDER=ADDRESS,NAME: $s"; [[ ! -e $PKI/${s%%=*} ]] || die "$PKI/${s%%=*} exists already"; done
first=${1%%=*}
W=$(mktemp -d /dev/shm/make-certs.XXXXXXXX)
trap 'find "${W:?}" -type f -exec shred -u {} +; rm -rf "${W:?}"' EXIT
mkdir "$W/downloads" "$W/to-save" "$W/new"

"$P" init-root -cn "$name" -out "$W/root" >/dev/null
cp "$W/root/root.key" "$W/to-save/$first-root.key"
for s in "$@"; do
    d=${s%%=*}; ip=${s#*=}; host=${ip#*,}; ip=${ip%%,*}
    "$P" server-cert -root "$W/root" -out "$W/new/$d" -ip "$ip" ${host:+-dns "$host"} >/dev/null || die "no certificate for $d"
    openssl verify -CAfile "$W/root/root.crt" -verify_ip "$ip" ${host:+-verify_hostname "$host"} "$W/new/$d/server.crt" >/dev/null ||
        die "the certificate of $d is wrong"
done
"$P" enroll-ca -root "$W/root" -out "$W/new/$first" >/dev/null
cp "$W/root/root.crt" "$W/new/$first/"
openssl verify -CAfile "$W/root/root.crt" "$W/new/$first/enroll-ca.crt" >/dev/null || die "the enrollment CA is wrong"

cat <<T
The root key "$name".
  In your password manager make an entry called "$entry" with this file:
      $W/to-save/$first-root.key
  Then download it from there again, into this folder:
      $W/downloads
  (Another folder also works, but then delete that copy yourself afterwards.)
T
while :; do
    read -rp "Path of the downloaded file: " f || die "no file given"
    f=${f#[\'\"]}; f=${f%[\'\"]}; f=${f/#\~/$HOME}
    if [[ $f -ef $W/to-save/$first-root.key ]]; then
        echo "That is the original, not the copy from the password manager."
    elif cmp -s "$f" "$W/root/root.key"; then
        break
    else
        echo "That is not the same file. Try again, or Ctrl+C to stop."
    fi
done
echo "The saved copy is good. Fingerprint, for the notes of that entry:"
openssl x509 -in "$W/root/root.crt" -noout -fingerprint -sha256 | cut -d= -f2
mkdir -p "$PKI"
cp -r "$W/new/." "$PKI/"
echo "Saved in $PKI: $(ls "$W/new" | paste -sd' '). The root key is only in the password manager."
