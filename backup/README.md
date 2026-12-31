# Backup of the servers' own data

Every night, from each container: settings, databases, certificates and keys in `/srv/NAME`.
Not in it: programs, the system and its packages, update packages, and anything on a disk of its
own. Each archive is a few kB and is encrypted before it is written to a disk or leaves the host.

| File | Goes to |
|---|---|
| `presto-backup` | Proxmox host, `/usr/local/sbin/` |
| `presto-backup.service`, `.timer` | Proxmox host, `/etc/systemd/system/` |
| `new-key.sh` | makes the key, on the PC; needs `age-keygen` |

`/etc/presto-backup/config` on the host (`recipient.txt`, the public key, lies next to it):
```
CONTAINERS="1000"
RELAY_CT=1001
RELAY_UPLOAD="/usr/local/sbin/upload-backups"
```
Without `RELAY_CT` the archives stay on the host, in `/var/lib/presto-backup` (the last 7 of each
container). With it, each archive is also put into `/data/incoming` of that container, and then
`RELAY_UPLOAD` runs there: a command of your own that sends them on.

**Without the secret key, `Presto server backup key` in the password manager, nobody can open these.**

## Restoring one container

Make the container and install its server first, then in your own terminal, with the archive on the PC
(`HOST`: the Proxmox host):
```bash
HOST=pve CT=1000 NAME=presto-controls SERVICE=presto-controls-server FILE=presto-data-1000-....tar.zst.age
ssh $HOST "pct exec $CT -- systemctl stop $SERVICE"
read -rsp "Key: " K; echo
age -d -i <(echo "$K") "$FILE" | zstd -dc |
  ssh $HOST "pct exec $CT -- sh -c 'rm -f /srv/$NAME/data/*.db-wal /srv/$NAME/data/*.db-shm; tar -C /srv/$NAME -xpf -'"
unset K
ssh $HOST "pct exec $CT -- systemctl start $SERVICE"
```
The archive replaces what is there. Update packages are uploaded again on the Updates page.
