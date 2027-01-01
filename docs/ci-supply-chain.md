# CI supply chain

What the workflows in `.github/workflows` run that is not ours, and how to pin it. The workflows name actions by a
tag (`@v7`), which the action's owner can move to other code at any time; a full commit SHA cannot move.

## What runs, with what rights

| Workflow | Permissions of `GITHUB_TOKEN` | Actions |
|---|---|---|
| `ci.yml` (every push and pull request) | `contents: read` for every job | `actions/checkout`, `actions/setup-go`, `actions/setup-node`, `actions/cache`, `actions/upload-artifact`, `actions/download-artifact`, **`vmactions/freebsd-vm`** |
| `release.yml` (a tag `v*`) | `contents: read`, and `contents: write`, `id-token: write` and `attestations: write` in the one job that publishes the release (the check job before it cannot write) | `actions/checkout`, `actions/setup-go`, `actions/setup-node`, `actions/attest` (on a tag only), **`goreleaser/goreleaser-action`**; syft as a pinned release download, its sha256 checked |
| `linux-e2e.yml` (every night and on demand; no pull request, not part of `CI ok`) | `contents: read` | `actions/checkout`, `actions/setup-node`, `actions/setup-go` (by commit), **`vmactions/freebsd-vm`** (by tag, like `ci.yml`) |
| `freebsd-ahead.yml` (every Sunday and on demand; no pull request, not part of `CI ok`) | `contents: read` | `actions/checkout`, `actions/setup-node`, `actions/setup-go`, `actions/cache`, `actions/upload-artifact`, `actions/download-artifact`, all by commit; no third-party action: qemu runs the VM |

`release.yml` names every action by its commit and GoReleaser by an exact version. The two in bold come from third parties: `vmactions/freebsd-vm` runs the FreeBSD VM that builds and tests the tree, and
`goreleaser/goreleaser-action` runs with the token that can write the release. They matter most; the `actions/*` ones
are GitHub's own and should be pinned the same way.

The web-e2e job rewrites the runner's apt mirror list as root; every mirror in it is an `https` URL, and apt checks the
signed package indexes whatever the transport.

## What a release publishes, and how to check it

Whoever runs JailOps on many hosts, or answers for its supply chain, needs to know what is inside a release and which
build made it. So every GitHub release carries, next to the archives and the Linux packages:

- `checksums.txt`, the sha256 of every file of the release.
- An SBOM of every archive, named after it: `jailops-host_X_freebsd_amd64.tar.gz.cdx.json` for
  `jailops-host_X_freebsd_amd64.tar.gz`. It is CycloneDX JSON, made by syft from the module information Go embeds in every
  binary: the JailOps module, every Go module with its version, and the Go standard library. A Linux package holds the very
  binaries of the linux archive with the same name, OS and arch (`jailops-client_X_linux_amd64.deb` and
  `jailops-client_X_linux_amd64.tar.gz`), so the SBOM of that archive describes it. The FreeBSD packages on
  `pkg.jailops.net` are built from the same tag and hold the same modules as the freebsd archives.
- The build provenance of every one of these files (archives, packages, SBOMs and `checksums.txt`): a GitHub artifact
  attestation, signed through Sigstore with the identity of the release job, that names the workflow, the commit and the tag
  that made the file. Only the release job may write attestations, and only on a tag: a run by hand builds a snapshot and
  attests nothing, because an attestation is public and permanent. GoReleaser leaves the release a draft and the job
  publishes it after the attestations, so a published release always has its provenance. Check a downloaded file with the
  GitHub CLI, naming the workflow and the tag so that nothing else passes:

      gh attestation verify jailops-host_X_freebsd_amd64.tar.gz --repo jailops/jailops \
          --signer-workflow jailops/jailops/.github/workflows/release.yml --source-ref refs/tags/vX

  `--repo` alone accepts any attestation this repository made.

Not covered: the FreeBSD packages on `pkg.jailops.net` carry no attestation of this repository; the signature of the
package repository vouches for them ([packaging/pkg/README.md](../packaging/pkg/README.md#the-repository)). The SBOM lists
Go modules only: the npm packages of the web consoles are built into the binaries and not listed. There is no signature
with a key of the project (cosign), and the builds are not reproducible beyond `-trimpath`, so the provenance says which run
made a file, not that the source alone gives the same bytes. CI does not scan the SBOM for vulnerabilities.

## The FreeBSD package mirror

The VM image of `vmactions/freebsd-vm` brings `rsync` (the action's own file sync runs on it) and no `curl`. A VM job
looks in the image for what its part needs and reads the package mirror (`pkg.FreeBSD.org`, `FreeBSD-ports`, the
quarterly branch) only for what is missing: `curl`, and for the Go tests and e2e shard 2 a PostgreSQL server. The
prepared image is cached, so a run whose prepare step has the same text does not read the mirror at all. Packages are
checked by pkg against the FreeBSD keys in `/usr/share/keys/pkg`.

When the mirror does not answer, the install is tried three times and then the job fails with the line `the package
mirror ... did not give ... in three attempts`. A mirror outage is not a verdict on the code: run the failed
jobs again (`gh run rerun RUN --failed`).

## The FreeBSD that is not the gate

`freebsd-ahead.yml` runs the end-to-end and packet filter parts every Sunday on the snapshot of `stable/15` and on 16.0-CURRENT. `vmactions/freebsd-vm`
runs releases only, so the workflow starts the VM itself (`scripts/ci-boot-vm.sh`): qemu with KVM on the runner, the official snapshot image of
`download.freebsd.org/snapshots/VM-IMAGES` (the BASIC-CLOUDINIT image with ZFS), its sha256 checked against the checksum file of the same directory, and a
NoCloud seed that gives root the ssh key of the run (a key made for the run and thrown away with the runner). The runner installs `qemu-system-x86`,
`qemu-utils`, `ovmf`, `xz-utils` and `python3-venv` from Ubuntu, and the seed is made with `pycdlib`, pinned to one version, from PyPI in a virtualenv.
Inside the VM, `pkg upgrade` brings the snapshot to the newest packages of its branch; those packages are checked by pkg against the FreeBSD keys. The
workflow has no secret and no write permission, and nothing in it is the gate of a change.

## The nightly Linux jail test

`linux-e2e.yml` runs the Linux jail block of `scripts/ci-freebsd-e2e.sh` (`JAILOPS_E2E_PART=linux`) on its own FreeBSD VM: a Linux jail's own root, a Linux
shell, a volume attached before the start and to the running jail (mounted in the root and below `compat/linux`) and the detach that takes both away. It
builds an Alpine image from `dl-cdn.alpinelinux.org`; when that host does not answer in four tries the script ends with status 75 and the line `SKIPPED`,
and the workflow ends green with a notice. Every other failure is a red run in the Actions tab; no issue is opened.

## Pinning an action to a commit

Run, with the GitHub CLI signed in, for each action and the tag the workflow uses now:

    gh api repos/vmactions/freebsd-vm/commits/v1 --jq .sha
    gh api repos/goreleaser/goreleaser-action/commits/v6 --jq .sha
    gh api repos/actions/checkout/commits/v7 --jq .sha
    gh api repos/actions/setup-go/commits/v7 --jq .sha
    gh api repos/actions/setup-node/commits/v7 --jq .sha
    gh api repos/actions/cache/commits/v4 --jq .sha
    gh api repos/actions/upload-artifact/commits/v7 --jq .sha
    gh api repos/actions/download-artifact/commits/v8 --jq .sha
    gh api repos/actions/attest/commits/v4 --jq .sha

A tag that names a release can also be read as `gh api repos/OWNER/REPO/git/ref/tags/TAG --jq .object.sha`; when that
object is an annotated tag, `gh api repos/OWNER/REPO/git/tags/SHA --jq .object.sha` gives the commit. Both ways must
give the same commit as the first command.

Then replace each `uses:` line, keeping the tag as a comment so that a reader (and an update tool) knows the version:

    - uses: vmactions/freebsd-vm@<40-character sha> # v1

Check before you commit:

    grep -n 'uses:' .github/workflows/*.yml | grep -v '@[0-9a-f]\{40\} # '

prints nothing when every action is pinned.

## Updating a pinned action

Read the action's release notes and the diff between the pinned commit and the new one
(`gh api repos/OWNER/REPO/compare/OLD...NEW --jq '.files[].filename'`), above all for `vmactions/freebsd-vm` and
`goreleaser/goreleaser-action`, then pin the new commit as above.

syft is not an action: `release.yml` downloads one release and checks it. To update it, set `SYFT_VERSION` and take
`SYFT_SHA256` from the line of `syft_VERSION_linux_amd64.tar.gz` in `syft_VERSION_checksums.txt` of that release.
