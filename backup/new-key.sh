#!/usr/bin/env bash
# Makes the key for the servers' backups. Run it in your own terminal, with the
# password manager open. The secret half goes there and nowhere else; the public
# half goes into the site repo. Usage: new-key.sh ../../presto-site/backup-recipient.txt
set -euo pipefail
OUT=${1:?file for the public key}
KEYGEN=${KEYGEN:-age-keygen}  # program of the package age
[[ -t 0 && -t 1 ]] || { echo "STOP: run this in a terminal" >&2; exit 1; }
command -v "$KEYGEN" >/dev/null || { echo "STOP: no age-keygen (KEYGEN=FILE)" >&2; exit 1; }
[[ ! -e $OUT ]] || { echo "STOP: $OUT exists" >&2; exit 1; }
k=$("$KEYGEN" 2>/dev/null | grep '^AGE-SECRET-KEY-')
pub=$("$KEYGEN" -y <(echo "$k"))
printf "\n1. New entry in the password manager: 'Presto server backup key'. Password:\n\n%s\n\n" "$k"
read -rp "2. Saved? Then press Enter; the screen is cleared. "
unset k
printf '\033[2J\033[3J\033[H'
while :; do
  read -rsp "3. Copy it from the password manager and paste it here (invisible), then Enter: " again; echo
  [[ $("$KEYGEN" -y <(echo "$again") 2>/dev/null) == "$pub" ]] && break
  echo "   That isn't the same key. Try again, or stop with Ctrl-C and start over."
done
unset again
echo "$pub" > "$OUT"
echo "The saved key is right. Public half: $OUT"
