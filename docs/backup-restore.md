# Backup and restore

## What it is

Backups are **encrypted on the host before they leave it**, into a repository on a **backup node that holds no key**. The
host cuts data into content-defined chunks, compresses them (zstd) and encrypts them (XChaCha20-Poly1305). A chunk's id is a
keyed HMAC, so the node cannot even confirm that it holds known data. Every snapshot is self-contained, a list of references
to chunks: there are no incremental chains to break, and only new chunks are uploaded. The node sees object counts and sizes,
the deduplication graph, snapshot times, and host and jail identity. It never sees file names, contents or keys.

This is **not ZFS send and not ZFS native encryption**. ZFS gives the backup a consistent view (an atomic recursive snapshot).
Replication between hosts you trust is a separate feature that has no API or CLI yet. Design section 9 has the details.

What is in a backup, and what is not: see the last section of [storage.md](storage.md).

## The pieces

| | Where | Program |
|---|---|---|
| The jail host | every host | `jailopsd`, with a `backup:` section in `jailopsd.yaml` |
| The backup node | a machine you trust to be available, not to be secret | `jailops-backupd`, package `jailops-backupd`, needs PostgreSQL and a directory or an S3 bucket |

## 1. Set up the node

    # /usr/local/etc/jailops/backupd.yaml: see packaging/backupd.yaml
    jailops-backupd -c /usr/local/etc/jailops/backupd.yaml init --admin alice
    sysrc jailops_backupd_enable=YES
    service jailops_backupd start

`init` creates the repository, probes the datastore, migrates the database, creates the node's certificate and optionally the
first administrator, and **prints the certificate's fingerprint, which hosts pin**. Keep it.

## 2. Enrol the host

The host authenticates to the node with a client certificate; the node knows the certificate by fingerprint:

    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout /var/db/jailops/backup-client.key -out /var/db/jailops/backup-client.crt -subj /CN=host1 -days 3650
    chown jailops /var/db/jailops/backup-client.*; chmod 600 /var/db/jailops/backup-client.key
    jailops-backupd -c /usr/local/etc/jailops/backupd.yaml hosts enroll host1 \
        --fingerprint <sha256 hex of the client certificate> --scopes backup-push,backup-pull,restore

`hosts list` and `hosts revoke NAME` manage them. A host cannot delete or overwrite its backups: writes are create-only, and
deletion is a request with a delay (`delete request`, default 72 hours) that the node's administrator can cancel.

## 3. Point the host at it

In `jailopsd.yaml` (see [configuration.md](configuration.md)):

    backup:
      node:
        name: vault
        address: backup.example.net:39111
        fingerprint: <the node's fingerprint>
        cert_file: /var/db/jailops/backup-client.crt
        key_file: /var/db/jailops/backup-client.key
      recovery_recipients: []        # age public keys; see the next section

Restart `jailopsd`. Without a `backup:` section every backup call answers `unsupported`.

## 4. The key, and the one thing you must not lose

    jailops backup key create        # prints the recovery key ONCE
    jailops backup key status

The **recovery key** (`JOR1-...`) is shown once, kept nowhere by JailOps and cannot be shown again. It is the only way to restore on
another machine if this host is lost. Store it offline. The host key itself is a file (`backup.key`, default under
`/var/db/jailops`), optionally wrapped with a passphrase (`backup.passphrase_file`; without one the file mode protects it, which
unattended schedules need).

**Escrow** wraps the key to one or more age recipients and uploads it to the node, so a holder of a matching identity can
recover it even when the host and the printed recovery key are gone:

    jailops backup key escrow --recipient age1...

Raw backups are **refused** (`key_not_escrowed`) while the key is not escrowed, unless `backup.allow_unescrowed` is true, which you
should not use outside a test.

## 5. Targets, policies and runs

The key comes first. A policy is refused (`invalid`, with the hint to run `jailops backup key create`, or `backup key import` on a host
that lost its key) while the host has none, and `jailops apply -f` of a `BackupPolicy` is refused the same way: the key is a secret
and not a declarative object, so create or import it before you apply policy files. A target needs no key (a host that lost its key
adds the node first and imports the key from the escrow). A policy that already exists on a host without a key still lists, renames
and deletes, and `jailops doctor` says once (`backup.key`) that the key is missing; the scheduled state backup (`state_schedule`)
does not run until it is there.

A policy selects jails **by label**, so label the jails first:

    jailops label web --project shop backup=yes
    jailops backup target create vault --url https://backup.example.net:39111 --fingerprint <the node's fingerprint>
    jailops backup policy create nightly --project shop --selector backup=yes --target vault \
        --schedule "0 2 * * *" --keep-daily 14 --keep-weekly 8 --keep-monthly 12 \
        --verify-schedule "0 4 * * 0" --verify-mode extract
    jailops backup run --project shop nightly      # now, instead of at 02:00
    jailops backup list --project shop

A jail's backup holds its spec and its whole root, read from an atomic snapshot. A run skips a jail with an unsupported root
layout of JailOps 0.9.2 and names it, and its older backups are refused at restore ([upgrade.md](upgrade.md#jails-with-an-unsupported-root-layout)).
An empty selector matches no jail.

**What a file keeps.** A service that relies on its permissions (Samba, a shared web root) breaks or opens up when a restore
loses them, so a backup records each file's owner, mode, times, file flags, extended attributes and NFSv4 ACL (when the ACL
says more than the mode), and a restore sets them all again. The ACL goes on after the mode, because on ZFS a `chmod`
replaces the ACL with the one the mode gives (`aclmode=discard`, the default), and the restored datasets get the `aclmode`
and `aclinherit` the jail's datasets had. A sparse file comes back sparse: blocks of zeros are not written, so a jail
whose sparse files are larger than its disk limit restores into that limit.

**Retention.** Only the node deletes backups, so that a host that is taken over cannot delete what it backed up. A policy's
`--keep-*` (its `spec.retention`) goes to the node with every backup the policy makes, and the node applies the newest
retention of each policy to that policy's backups of a jail. The node's own retention (`retention:` in `backupd.yaml`,
shipped as daily 14, weekly 8 and monthly 12, or a policy the node's administrator sets for a group) is a floor that no
host can lower: a backup is kept while the node's retention or the policy that made it keeps it. `--keep-daily 90` keeps
ninety days of backups; `--keep-last 3` keeps the last three and whatever the node's retention keeps besides, so to keep
less, lower the node's. Several policies that back up one jail each keep their own backups. A backup that carries no
retention (a policy without `--keep-*`, the host's state) is kept by the node's retention alone, and a node without one
keeps those for good. `jailops-backupd retention --dry-run` shows the plan, with the policy behind each backup it keeps.

**Volumes.** A policy also backs up the volumes of the jails it selects, and the volumes whose own labels match the selector.
A volume is a backup of its own, taken from its own snapshot, so a volume that three jails attach is copied **once** per run,
and a jail's backup holds no volume files. `jailops backup list` shows jail and volume backups with a KIND column
(`--volume NAME` lists one volume's). To leave volumes out, set `--no-volumes` on the policy, or
`jailops backup run nightly --no-volumes` for one run. An encrypted volume is backed up while it is unlocked; a locked one
is reported (`locked`) and backed up by the next run after `jailops volume unlock`. The files go to the node encrypted with
the backup key, like everything else. The node applies retention,
garbage collection (with a grace period, minimum 12 hours) and quarantine of corrupt chunks on its own schedule
(`jailops-backupd gc`, `verify`, `retention`, `quarantine list`, `quarantine add`, `escrow list`, `escrow delete`).

### The host's own state

The jails' data is in the backups above. What the jails stand on is the host's own state: the database (users, tokens, TOTP
secrets, the audit log, the host's UUID), `seal.key`, `secrets.key` (the age identity that opens every `sealed:age:` value), the
TLS material (`tls/`: the generated or uploaded certificate, the ACME account), the configuration objects (projects, networks,
storage, policies, backup targets, pinned certificates) and the small records beside them. The daemon assembles all of it as
one consistent **state bundle**: the database as a `VACUUM INTO` copy without its sessions, the files as they lie, a reference copy
of `jailopsd.yaml`, the host firewall and identity specifications the helper applied (when it answers), and `manifest.json`: the
format, the release, the database schema, the host's UUID and every file with its size and sha256.

The bundle has two consumers. Both are for a global administrator.

    jailops backup state run                      # encrypt with the host key and upload to backup.node, now
    jailops backup state dump                     # write it to backup.state_dump_dir, for a tool of your own
    jailops backup state dump /var/db/jailops-state

- **To the node.** `backup.state_schedule` (default `0 3 * * *`, UTC; `off`, an empty value or a bare key stops it; see
  [configuration.md](configuration.md)) runs it daily with the jitter of the policies, and `backup state run` runs it now. It is a backup unit of its own, no policy's and no
  project's: `backup list` shows it with the kind `state` and the name `host-state` to a global identity, whichever project it
  works in, and `backup verify` reads it back. The same engine, key, escrow, retention and node as the jails; `backup restore`
  refuses it, because it is not a jail.
- **To a directory.** `backup state dump [DIR]` makes the daemon write the bundle on the host, to `DIR` or to
  `backup.state_dump_dir`, and `backup.state_dump_schedule` does it on a cron expression. The command is an operation: it
  waits for the dump, and `--no-wait` does not. The directory is absolute, outside `data_dir`, `state_dir` and `mount_base`,
  a real directory (never a link) owned by the daemon's user that nobody else can enter or write (mode 0700, or 0750 to let
  a group read); a missing one is made with mode 0700. Every write and removal goes through that directory, so a link planted
  inside it cannot take the dump anywhere else. The files are replaced one by one by a rename (a `*.dumping` file exists for a
  moment), `manifest.json` last: one rolling copy and no history, which is the tool's to keep. Only files that an earlier
  manifest of ours listed are ever removed. Point borgmatic, restic or rsync at the directory, and run
  `jailops backup state dump` as its `before_backup` hook rather than on a second schedule: a copy taken while a dump runs can
  mix two states, `manifest.json` has the hashes to tell, and the next copy is whole. Dumps and the backup to the node run one
  at a time. A failed scheduled dump is an error in the log and a warning in `jailops doctor` (`backup.recent`, policy
  `state-dump`). Create the directory for the daemon's user: `install -d -o jailops -g jailops -m 0700 /var/db/jailops-state`. Every directory above it must let
  that user through: `/var/backups` does not (FreeBSD makes it 0750 for root).

**What is not in it.** `backup.key` (it encrypts the bundle: keep it as section 4 says), its passphrase file, the client certificate
of the backup node, the objects of volumes backed by a dataset (each comes back with its volume backup, and a stored object would make that restore refuse the name; the objects of volumes of a host directory are in), the operation journal, the helper's own files (`priv.conf`, the snapshots of host files and the pending change
of host management), the rendered pf anchors and anything else that belongs to this machine alone. The WireGuard keys of the
tunnels are in the helper's directory and not in the bundle: re-key a tunnel on a new host (`jailops wireguard rotate-keys`).
Certificate files named by `listen.https.cert` and `key` are yours, and the manifest says so in its notes.

**The bundle holds secrets in clear.** The files are mode 0600 in directories of mode 0700, owned by the daemon's user, as
`data_dir` itself is. Whoever reads the dump directory holds the keys of the host: let only your backup tool read it, and
encrypt what it copies. The copy that goes to the node is encrypted with the host key before it leaves.

#### Restoring the host's state

A host that is rebuilt after its disk is lost should come back as the same host: with its UUID, so that hubs, fleet
entries and the node know it, with `secrets.key`, so that the sealed values of its jails open, with its users, TOTP and
tokens, and with the TLS key its clients pinned. `jailopsd restore-state` puts a bundle back. It runs as root while
`jailopsd` is stopped, because it replaces the database and the keys the daemon holds open; it refuses while the daemon
runs.

On the new machine, in this order:

1. Install JailOps with the same pool name and run `jailops-setup` ([install.md](install.md)).
2. Fetch the bundle. From a dump, copy the directory your tool keeps onto the host (for example to
   `/root/state-bundle`). From the node, the bundle is encrypted with the host key: point `backup:` of `jailopsd.yaml` at
   the node, enrol the new host there with the scope `restore` and load the key with `jailops backup key import` (the
   recovery key `JOR1-...`, a copy of `backup.key` or the escrow), as [Restore on a new host](#restore-on-a-new-host)
   says. The key is the one thing the restore needs that no backup holds.
3. Stop the daemon and restore:

       service jailopsd stop
       jailopsd restore-state /root/state-bundle      # from a dump
       jailopsd restore-state -from-node              # or: list the state backups on the node
       jailopsd restore-state -from-node ID           # and restore one

   The listing shows every state backup the key opens, newest first, with the UUID of its host; the new host's own (it
   may have backed itself up already) is marked `(this host)`.
4. `service jailopsd start`, then `jailops doctor`, then restore the jails and their volumes as in
   [section 7](#7-restore). Use the tokens and users of the old host from now on: the new host's are gone with its
   database.

What the restore checks and does:

- **Before anything is replaced**, every file is copied next to its place and compared with the size and sha256 of
  `manifest.json`, and the database is opened read-only. A file that differs, is missing, is a symbolic link or lies below
  one, or a path the bundle never has refuses the restore, and nothing is changed.
- **Releases.** A bundle of the same release or an older one is restored as it is, and the next start migrates the
  database and the objects forward, as after an upgrade in place. A bundle of a newer release, a newer bundle format or a
  database schema newer than the binary is refused (`version_skew`): upgrade JailOps first.
- **A host in use.** A host that has objects of its own besides the default storage (projects, networks, images) is
  refused, so a restore on the wrong machine does nothing; `-replace` restores over it.
- **Nothing is lost.** What is replaced (the database with its `-wal`, `seal.key`, `secrets.key`, `tls/`, the objects and
  records of `state_dir`) is moved to a new `replaced-<time>` in `data_dir` and in `state_dir` (`replaced-<time>-2` when a
  restore of the same second left one). The files get the owner of
  `data_dir` and `state_dir` (the daemon's user) with mode 0600, their directories 0750. A step that fails puts back what
  was moved.
- **Not applied.** `jailopsd.yaml` of the bundle and the host firewall and identity specifications (`host/*.json`) are
  put in `restored-<time>` of `data_dir` for reference: the new machine may have another pool, interfaces and listeners.
  Compare them with your configuration, and apply the host specifications with the usual confirmation
  ([appliance.md](appliance.md)) if the new machine should have them. `backup.key` and the backup catalog stay the new
  host's, and so do its passphrase file and the node's client certificate and key, also when `jailopsd.yaml` keeps them
  (or the key) in `data_dir/tls`.

The tunnels need new keys (`jailops wireguard rotate-keys NAME`), and a Network whose uplink does not exist on the new
hardware or a Storage whose dataset is missing is reported by `jailops doctor`. **The old host must not run again:** two
hosts with one identity are not supported.

## 6. Verify

    jailops backup verify --project shop <id>                  # deep: reads and checks every chunk
    jailops backup verify --project shop <id> --depth extract  # restores into a scratch directory
    jailops backup verify --project shop <id> --depth full     # restores and boots a hidden jail with no network, checks it from the inside

`extract` and `full` need the key on the host that runs the check and a scratch location (`backup.scratch_dir`,
`backup.scratch_dataset`). Run verification on a schedule; an untested backup is not a backup. The node verifies the structure of what it holds
without a key (`jailops-backupd verify`).

### Who trusts whom: hosts that share a node

A repository has **one master key**, so one key domain: the node binds itself to the domain of the first host that backs up
or escrows (or to `init --key-domain`) and refuses every host with another key. Hosts that share a node therefore share the
key file: **each of them can read every other's backups**, and each can damage them. Treat the hosts of one node as one trust
group; hosts that do not trust each other need their own node (or their own repository).

What a host of the group can do to the others, and what the node does about it:

- **Plant a wrong chunk.** A chunk's id is a keyed hash of its plaintext, and the node holds no key: it checks only the
  unkeyed trailer of a blob, and it stores every chunk create-only. A host that uploads a self-consistent blob under the id
  of a chunk another host will need first makes the node answer "present" to the honest host, which then never uploads its
  own copy. The node's verify does not see it; a host's verify (`jailops backup verify`, deep by default) and every
  restore do, because they decrypt and recompute the id. The remedy is on the node: `jailops-backupd quarantine add CHUNK`
  (the id from the host's error) moves the blob aside, and the next backup that holds the chunk uploads it again. Run deep
  verification from a host on a schedule; an untested backup is not a backup.
- **Store a wrong escrow blob.** The node accepts only an age file (it checks the header, it cannot open it), create-only,
  and every host has an escrow slot of its own: what a host stores can be neither replaced nor pre-empted by another
  host, and `jailops backup key status` on a host says "escrowed" only for the blob that host stored. Open the escrow
  blob with the recovery identity once, offline, after it is made. A blob that does not open is deleted by an
  administrator of the node (`jailops-backupd escrow delete DOMAIN` removes the blobs of every host, or
  `DELETE /api/v1/escrow/{domain}` as `backup-admin`), and each host stores a new one with `jailops backup key escrow`.

A host can also be given a limit: `host_quota: 500G` in `backupd.yaml` caps what one host has stored on the node (what
its open sessions and its retained snapshots uploaded). A chunk over the limit is refused with `quota_exceeded`; the
default is no limit.

Both remedies are audited. Making the node itself refuse a wrong chunk would need a change of the repository format (a
proof per chunk that the node can check without the key, or one chunk namespace per host at the cost of deduplication
between hosts); it is not built ([design.md](design.md) section 16).

## 7. Restore

Restoring always starts with a **preflight** that lists what is missing (networks, policies, storage), what would be
created and what conflicts. Nothing is touched until you confirm.

    jailops backup restore --project shop <id> --as web-restored --dry-run     # the preflight only
    jailops backup restore --project shop <id> --as web-restored -y

**Volumes in a restore.** A jail restore brings back the volumes the jail attaches that the project does not have, each from
its newest backup, before the jail; a volume the project already has is attached as it is and never touched. `--no-volumes`
restores the jail with no volume attachments at all (attach the volumes afterwards). A volume
backup is restored on its own, as a new volume of the project, and never replaces one:

    jailops backup restore --project shop <volume backup id> --as mail-restored

An encrypted volume needs its passphrase for this (typed twice, or `--passphrase-file`), so it is restored before the
jail, not with it. The preflight lists the volumes a restore would make.

A restore names the project it goes into (`--project`; there is no default) and is admitted like a new jail: the project's
grants and quotas apply, and the network and storage must be granted to it. The jail gets a new UUID and fresh addresses
(`--keep-ip` keeps the fixed addresses, `--network-map` moves its networks). `--replace` destroys an existing jail and needs its name
typed or `--confirm-data-loss`.

### Restore on a new host

The old host is gone: its disk, its `backup.key`, everything but the backup node and what you stored offline. The new host
needs three things, in this order. The key is the last one, because the check of the key asks the node.

1. **Install JailOps** and make the pool, as for any host ([install.md](install.md)).
2. **Point it at the node** (section 3) and **enrol its certificate** on the node (section 2). The node pinned the old host's
   certificate; the new host has a new one, so enrol it as a new host name (`hosts enroll host2 ...`). The node's fingerprint
   in `backup.node.fingerprint` is the one `init` printed.
3. **Load the key.** One of three things lets the new host read the repository:

        # the recovery key, printed once by 'backup key create': typed at a prompt (nothing is echoed)
        jailops backup key import
        # or from a file, or standard input
        jailops backup key import --file recovery-key.txt
        # a copy of the old host's backup.key (add --passphrase-file when it was wrapped with a passphrase)
        jailops backup key import --file old-host-backup.key
        # the escrow on the node, opened with the age identity that matches --recipient of 'backup key escrow'
        jailops backup key import --identity-file recovery-identity.txt

   Before anything is written, the key is checked against what the node recorded: a key of another **key domain** is refused,
   so a wrong key never gets as far as a restore. The key domain is not secret: it is the fingerprint `backup key status`
   shows on a host that has the key, and the import prints it, so you can compare it with what you noted on the old host.
   The key file is written next to where the host's own key lives (mode 0600) and the catalog is
   rebuilt from the repository. `--dry-run` checks the key and writes nothing. The console does the same in **Backup key**,
   **Import recovery key**: it shows the key domain before you confirm.

   A host that already holds this key is left alone. A host that holds a different key refuses the import unless you add
   `--replace`, which keeps the old key file beside the new one (`backup.key.replaced-<unix time>`). A host that is not enrolled
   yet cannot ask the node: `--no-verify` installs the key without the check, and the first backup call after the enrolment
   shows whether it fits.

Then the restore is the one of section 7:

    jailops backup list
    jailops backup restore --project shop <id> --as web --dry-run
    jailops backup restore --project shop <id> --as web -y

The preflight lists what the new host lacks: networks and storage the project is granted must exist (create them first), and volumes the jail attaches come back from their newest
backup. Nothing is touched until you confirm.

**UNVERIFIED:** S3 as a datastore on a real service.
