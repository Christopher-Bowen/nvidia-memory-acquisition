# Public release — v0.1.1

## Publication verified

Published on 2026-12-28 after [PR #2](https://github.com/Christopher-Bowen/nvidia-memory-acquisition/pull/2)
merged as `ccdb4b60f799d17fcfeefe8213fa092aebaffaa2`. The repository is public and
[v0.1.1](https://github.com/Christopher-Bowen/nvidia-memory-acquisition/releases/tag/v0.1.1)
is the latest published release. Its tag points to the tested source commit
`47b421740002e65b5c34a127018b91eb5a090542`.

Anonymous HTTP access, a Git clone with credentials disabled, all four asset
downloads, and both SHA-256/SHA-512 manifests passed. Downloaded assets matched
the exact prepublication digests. The [publication receipt](../provenance/publication-verification-v0.1.1-20261228.json)
records these checks. The full suite was not rerun for publication because the
verified archive bytes are unchanged.

The sections below preserve the preparation and validation history.

## Candidate and licensing

The candidate begins at private main commit
`09c9b79533ac9091ee86428256023abb8bec8918`. It retains the NVIDIA-only scope and
the acquisition implementation. Original Python tooling, tests and documentation
use VSL 1.0 with the owner's approval; existing GPL-2.0 and NVIDIA terms remain.
The version is 0.1.1 so the historical v0.1.0 archive and checksums stay intact.

## Framework dependency

The candidate requires `Christopher-Bowen/volatility-nvidia` at
`155a36a4050373ec3b89fd34d6229d067607428a`. The previous dependency commit
`850248db8b0c87c7f71ed96471a7d16dbf5d0a98` is no longer available under that
repository name. Historical receipts describe the dependency that was actually
tested at the time and are preserved.

The framework became public during preparation on 2026-12-28. Its exact pinned
commit was verified reachable with GitHub tokens and credential helpers
disabled. The initial preparation receipt retains its earlier private status
as a historical observation. A fresh archive installation with credentials
disabled also passed, as recorded in the archive-validation receipt.

## Validation

The checkout passed **466 tests, zero failures, zero errors and zero skips in
87.69 seconds** with the replacement framework installed in a new Python 3.12.3
virtual environment. Dependency consistency and all 59 imported-file hashes
passed. The five pinned NVIDIA source trees and both historical kernel-header
trees supplied the offline build inputs. No acquisition implementation changed.

The [preparation receipt](../provenance/public-release-validation-20261228.json)
records exact timing, report hashes, environment, license choice and history
audit scope. The audit covered six reachable commits and 110 unique blobs,
including decompressed fixture data. It found no matches for the checked
credential patterns, captures, compiled binaries or nonregular Git entries.
This is a scoped check, not a guarantee that every possible secret is absent.
Original fixture build-host labels, timestamps, source repository names and
Git author identity remain in the historical provenance.

The final source archive is built from a committed candidate. Its SHA-256 and
SHA-512 manifests and a separate archive-validation receipt accompany the
candidate assets. That receipt identifies the exact archive tested in a fresh
environment; a checkout result alone does not establish archive validation.
Existing v0.1.0 receipts are historical evidence only.

The final archive from `47b421740002e65b5c34a127018b91eb5a090542` passed **466
tests with zero failures, errors or skips in 83.59 seconds**. Installation used
public PyPI with pip caches/configuration, GitHub tokens and Git system/global
credential configuration disabled. The framework was fetched at the exact pin.
All 101 archive files remained unchanged, no modules came from previous
workspaces, and the five driver source trees remained clean. Host compilers and
kernel headers were reused; this was not a newly provisioned operating system.

The [final archive receipt](../provenance/public-release-archive-validation-20261228.json)
also records the 93-file comparison with the source commit, five packaged license
files, installed-wheel CLI checks and the final scoped history audit. The same
receipt is supplied as `archive-validation.json` alongside the candidate assets.
The archive SHA-256 is
`e4e20fd1f436be50b9146875b86af477349ef563e439d9e107d508f03f6c5b30`.
This final receipt was committed after the tested source commit; it does not
change or regenerate the archive. Publication and anonymous-access verification
were subsequently completed as recorded above.

## Publication sequence (completed)

1. Review the candidate changes, licenses, history/content audit and validation
   receipt while the acquisition repository is private.
2. Verify the separately prepared framework dependency remains public and the
   exact pin can be fetched without GitHub credentials. The initial access check
   passed on 2026-12-28.
3. Install this candidate source archive in a fresh environment without GitHub
   credentials and rerun the suite with the documented NVIDIA sources and kernel
   headers. Confirm zero skips as well as zero failures and errors. This gate
   passed for the archive identified above on 2026-12-28.
4. After the dependency-access gate passes, make the acquisition repository
   public and publish the separately tagged v0.1.1 source archive and checksums.
5. Verify anonymous repository access, release downloads and both checksum
   manifests. Preserve the tested archive bytes; do not regenerate or replace
   an existing published archive under the same tag.

The v0.1.0 release notes identify it as a historical private-development release:
its original framework pin is no longer available under the current repository
name. New users are directed to v0.1.1. Its assets and tag were preserved.

The source release makes no new live-hardware qualification claim. No module
load, GPU-memory read, INFO operation, CUDA workload or acquisition is required
for these offline checks.
