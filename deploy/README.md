# A key that can only deploy

`deploy.sh` of a server normally needs root on the Proxmox host. With this, an SSH key can install
new versions but has no shell and can't read files, settings, databases or logs. For an
automatic job or an assistant that should deploy and nothing more.

| File | Goes to |
|---|---|
| `presto-deploy` | Proxmox host, `/usr/local/sbin/` |
| `send.sh` | stays on the PC, used by each `deploy.sh` |

`/etc/presto-deploy/config` on the host, one line for each server (service, container, folder, mode):
```
presto-controls-server 1000 /srv/presto-controls direct
```
- `direct`: a new version is installed at once.
- `approve`: it only waits on the host, until root runs `presto-deploy activate SERVICE SHA256`.

**What it doesn't protect from:** a new version runs with the server's own rights, so it can read
that server's data. If the key's owner must not be able to do that, use `approve` and check the
version before activating it.

## Setting it up

1. On the PC, a key of its own: `ssh-keygen -t ed25519 -f ~/.ssh/pve-deploy -C deploy`
2. On the host: the script (root, 0755), the configuration, and in `/root/.ssh/authorized_keys`, on one line,
   with the PC's address:
   ```
   restrict,from="192.0.2.10",command="/usr/local/sbin/presto-deploy remote" ssh-ed25519 AAAA... deploy
   ```
3. In `~/.ssh/config` on the PC:
   ```
   Host pve-deploy
       HostName 192.0.2.1
       User root
       IdentityFile ~/.ssh/pve-deploy
       IdentitiesOnly yes
   ```
4. Check: `ssh pve-deploy status presto-controls-server` answers, `ssh pve-deploy cat /etc/hostname` is refused.

Then `DEPLOY=pve-deploy deploy/deploy.sh`. The systemd unit and the settings aren't touched that way:
those still need root (`CT=1000 deploy/deploy.sh --unit`).

Back to the version before: `ssh pve-deploy rollback SERVICE`. That changes the program only, not
the database. What happened is in the host's log: `journalctl -t presto-deploy`.
