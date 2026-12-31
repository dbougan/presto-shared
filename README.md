# presto-shared

Go code for the Presto server and its certificates, and scripts to run it:

| Package | What |
|---|---|
| `wire` | identities, enrollment, control channel envelope, errors, updates |
| `pki` | root, enrollment and server certificates; signing phones' requests |
| `login` | password hashes, a limit on guessing, session tokens |
| `cmd/presto-pki` | command that makes the certificates |
| `scripts/make-certs.sh` | a new root and its servers' certificates, root key straight into your password manager; called by the scripts that set up an installation |
| `backup/` | nightly encrypted backup of the servers' own data, on the Proxmox host |

`scripts/go.sh` runs Go in the build container; its settings `AOSP` and `BUILD_BOX` are
explained in it.

The server's own messages are in the server's repo.

Build `out/presto-pki`:

```bash
scripts/go.sh 'go build -trimpath -o out/presto-pki ./cmd/presto-pki'
```

Test:

```bash
scripts/go.sh 'go vet ./... && go test ./...'
```

## License

Released into the public domain under the Unlicense: see `LICENSE`.
