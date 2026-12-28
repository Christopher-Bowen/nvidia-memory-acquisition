# Acquisition validation

## v0.1.1 public release

The published source archive passed **466 tests with zero failures,
errors or skips in 83.59 seconds** after installation in a fresh Python
environment with GitHub credentials disabled. The archive was built from
`47b421740002e65b5c34a127018b91eb5a090542` and uses public framework commit
`155a36a4050373ec3b89fd34d6229d067607428a`.
See the [public-release preparation record](PUBLIC_RELEASE.md) and its
[final archive receipt](../provenance/public-release-archive-validation-20261228.json)
for hashes, scope and anonymous dependency-access evidence. The earlier checkout
run passed 466 tests without skips in 87.69 seconds and is preserved in the
[preparation receipt](../provenance/public-release-validation-20261228.json).
The acquisition repository and v0.1.1 release became public on 2026-12-28.
[Anonymous publication verification](../provenance/publication-verification-v0.1.1-20261228.json)
confirmed repository access, Git cloning, all four asset downloads and both
checksum manifests against the validated archive bytes.
This documentation and receipt were added after the tested archive commit and
do not change the candidate's source archive bytes.

## Final public verification — 2026-12-28

The [final public verification report](../provenance/final-public-verification-20261228.json)
records the check of public `main` at
`e76fd14dd3948d8852d6032146f20618b2ecf86c`. Only `main` remained locally and on
GitHub, and both release tags and published releases were intact, with v0.1.1
still the latest release.

All seven assets were downloaded anonymously. Both releases' SHA-256 and
SHA-512 manifests passed, and their archives matched all 88 and 93 tracked
source files respectively. Release notes, validation documents and receipts
agreed with those artifacts; no inconsistencies were found.

The report is preserved byte-for-byte as a point-in-time record of the state
before this documentation commit. It verified published artifacts and recorded
466-pass test results; it did not rerun the test suites.

### Anonymous report-access verification — 2026-12-28

After the report was committed, an anonymous check at `main` commit
`d54e427431ffb795d948320da4d9e9c5e81fa887` confirmed HTTP 200 access to this
validation document and the final public verification report, both as raw files
and as rendered GitHub pages. The relative report link resolved correctly, and
the downloaded report matched the committed bytes with SHA-256
`9c11de15a36782d737ded28deabc476543da15e78de0dc635d8bcb8561212206`.

Only `main` remained locally and on GitHub, with a clean working tree. Both
`v0.1.0` and `v0.1.1` tags still resolved to the source commits listed below,
and both releases remained published with all seven recorded asset hashes
unchanged. `v0.1.1` remained the latest release.

This records the state before the present documentation update. The follow-up
checked anonymous document access, link resolution, branches, tags and release
metadata; it did not redownload release assets or rerun the test suites.

## Merged-branch cleanup — 2026-12-28

The following fully merged work branches were deleted locally and on GitHub:

- `codex/acquisition-review-20261224` — merged by
  [PR #1](https://github.com/Christopher-Bowen/nvidia-memory-acquisition/pull/1).
- `codex/public-release-preparation-20261228` — merged by
  [PR #2](https://github.com/Christopher-Bowen/nvidia-memory-acquisition/pull/2).

Both branch tips were verified as ancestors of `main` before deletion. Cleanup
left **only `main`** locally and on GitHub, unchanged at
`07d0b4f7dac5c103e20665acb29211d144409390`, with a clean working tree. This is the
state checked before committing this documentation update.

| Release tag | Source commit | Published release assets |
| --- | --- | --- |
| [v0.1.0](https://github.com/Christopher-Bowen/nvidia-memory-acquisition/releases/tag/v0.1.0) | `aafce7e6fee688bc203a728fa0a5ca9d29e428a9` | 3 |
| [v0.1.1](https://github.com/Christopher-Bowen/nvidia-memory-acquisition/releases/tag/v0.1.1) | `47b421740002e65b5c34a127018b91eb5a090542` | 4 |

Both tag references and published releases remained intact. Comparison with
the pre-cleanup GitHub snapshot confirmed unchanged release IDs, titles, notes,
publication status and timestamps, and all seven assets' IDs, sizes and SHA-256
digests. Neither tag was moved, and no release asset was replaced or removed.
This was a branch/reference and release-metadata check; the test suite and
asset downloads were not repeated for cleanup.

## Historical v0.1.0 validation

**466 tests passed, zero failures, zero errors and zero skipped, in 79.13 seconds**
from the published `v0.1.0` source archive in a fresh Python virtual environment.
The tested archive was built from release commit
`aafce7e6fee688bc203a728fa0a5ca9d29e428a9`.
This includes all 17 driver-source tests skipped at initial extraction and 39
additional cases after review. The baseline was 410 passed / 17 skipped. The separate framework remains
pinned to `850248db8b0c87c7f71ed96471a7d16dbf5d0a98`.

See the [review report](reviews/2026-12-24-acquisition-review.md) for findings,
fixes, source commits and scope. The machine-readable receipt is
`provenance/review-validation-20261224.json`.

## Final release consistency check

The [final consistency report](../provenance/final-consistency-v0.1.0-20261226.json)
records the 2026-12-26 check of private `main` at
`4583b788333f3488c1586dee77939c3578230cf9` and `v0.1.0` at
`aafce7e6fee688bc203a728fa0a5ca9d29e428a9`. No inconsistencies were found among
the repository, release notes, freshly downloaded source archive, checksum
manifests and validation records. All 88 tracked source files matched the tag,
and both checksum manifests and all 59 imported-file hashes verified.

The check verified the saved test reports, including the archive run's 466
passes with zero failures, errors or skips; it did not rerun the full suite or
perform live hardware qualification. The report is preserved unchanged as a
point-in-time record: its commit IDs and file counts describe the audited state
before this report was added to the repository.

## Published v0.1.0 archive verification

The published `nvidia_memory_acquisition-0.1.0.tar.gz` was downloaded again from
the [v0.1.0 release](https://github.com/Christopher-Bowen/nvidia-memory-acquisition/releases/tag/v0.1.0).
Its SHA-256 and SHA-512 matched the published checksum manifests. The archive
was installed non-editably, with its development dependencies, into a new
Python 3.12.3 virtual environment with system site-packages disabled. The pinned
framework was fetched and installed afresh; dependency consistency passed.

The complete suite ran with pytest 9.2.0 against a fresh extraction of the
archive, outside a Git checkout. Pytest exited 0 and reported **466 passed in
79.13 seconds**. The JUnit report records 466 tests, zero failures, zero errors,
zero skips and an exact duration of 79.123 seconds. The run imported no modules
from previous workspaces, and all 96 original extracted archive files remained
unchanged.

The five clean NVIDIA source checkouts listed in the receipt were reused as
read-only build inputs and remained unchanged. The run also used the host's
compiler and kernel headers for 6.8.0-106-generic and 6.8.0-107-generic. This
validates a fresh Python installation and source extraction on the existing
host, not a newly provisioned operating system or hardware qualification.
No live acquisition or hardware operations were performed.

The receipt's `release_archive_suite` entry records the release commit, archive
SHA-256, environment boundaries, counts, exact duration, and SHA-256 hashes of
the JUnit report and console log. The earlier merged-main and review results
remain recorded separately below.

## Merged main verification

Before release, the complete suite passed with **466 tests, zero failures, zero
errors and zero skips in 83.60 seconds** after syncing the local checkout to
`origin/main` at `274977043deaa49a6afa9a6577acbe4fe052a69a`, the merge commit
for [PR #1](https://github.com/Christopher-Bowen/nvidia-memory-acquisition/pull/1).
All five pinned NVIDIA source checkouts were clean and both kernel-header trees
were available. Pytest exited 0; its JUnit report records 466 tests with no
failures, errors or skips. The branch remained `main` at the merge commit above,
and the working tree remained clean after the run.

The receipt's `main_branch_suite` entry records this run's exact duration
(83.598 seconds), tested commit, final checkout state and hashes of the JUnit
report and console log. The earlier review-branch result (466 passed, zero
skipped in 83.40 seconds) is preserved in `final_suite`.

## Reproduction

Install the project and development dependencies as described in the README.
Provide clean NVIDIA source checkouts named `ogkm-<version>` for 550.163.01,
570.133.07, 575.64.05, 580.178.04 and 595.71.05 under one directory; their exact
commits are listed in the review report. This validation used Python 3.12.3,
pytest 9.2.0 and GCC 13.3.0. Both installed test-kernel header trees were present.

```sh
NVF_OGKM_DIR=/path/to/driver-sources python -m pytest \
    -o addopts='' -q -ra --tb=short --show-capture=no
python tools/verify_import.py
python -m pip check
python -m build --sdist --wheel
```

The suite covers fake-host capture sequencing/refusal and failure sealing,
multi-GPU selection, shared C reader checks over synthetic RM objects, actual
client builds against each audited driver's headers, mocked client preflight and
control calls, the fake-CUDA canary, profile preparation and layout generation.
Four new bridge integrations use real audited source headers with explicit
fixture profiles and compare generated constants with expected values.

Kernel modules compiled against **6.8.0-106-generic** and
**6.8.0-107-generic** with `W=1 KCFLAGS=-Werror`. Client builds use
`-Wall -Wextra -Werror`. No module was loaded.

## Distribution and provenance

All 59 imported-file hashes pass. Original source hashes are preserved; the
extracted-file hashes and adaptations now record the reviewed changes. Python
compilation, dependency consistency and Git whitespace checks pass.

The source archive and helper wheel build successfully. The archive is checked
against every repository source file and for unwanted acquisition/build output.
The wheel's helpers and entry points are checked from a separate installation
directory outside the checkout, using the installed pinned framework and its
Facts-plugin asset path. The wheel contains Python helpers; the source archive
or checkout remains necessary for the C reader and capture/canary scripts.

No fresh RAM/VRAM acquisition, device open, driver load, INFO operation, CUDA
workload or hardware qualification was performed. Real-source bridge tests use
synthetic profile build identities; they are not live-use profile qualification.
Historical audit documents retain their original scope.

## Initial extraction record (before review)

**410 tests passed; 17 optional driver-source tests skipped.** The combined suite
completed in one run against a separately installed analysis framework pinned to
`850248db8b0c87c7f71ed96471a7d16dbf5d0a98`.

The passing checks cover fake-host capture sequencing and refusal gates,
multi-GPU selection, the shared C reader harness over synthetic RM objects,
layout generation, the fake-CUDA canary and the new analysis-to-acquisition
profile bridge. The kernel-module build checks passed against the installed
6.8.0-106-generic and 6.8.0-107-generic header trees. No module was loaded.

The 17 skips require explicit NVIDIA source checkouts via `NVF_OGKM_DIR`:
four audited client-build configurations, eleven 570 client/preflight cases,
one unaudited-tag build, and one 595 mocked-control case. These skips are not
passing build or hardware evidence.

```sh
python -m pytest -o addopts='' -q -ra --tb=short --show-capture=no
python tools/verify_import.py
python -m pip check
```

The package was installed into an isolated Python environment with the pinned
framework. Both installed entry points and the capture/canary help commands ran.
The framework's installed Facts-plugin path was resolved successfully. All 59
imported files were hash-checked against their source Git object and the
extracted-file manifest. Reader C sources and build files remained byte-for-byte
identical to the pinned preparation source. Source-tree checks found no capture
files, built modules, symlinks or credential-pattern matches.

The source archive was built and checked for the reader, scripts, Python helpers,
fixtures, documentation and licenses. It is a source kit; the Python helper wheel
alone is not the complete acquisition distribution.

No fresh RAM/VRAM acquisition, driver load, INFO operation, CUDA workload or
hardware qualification was performed for this repository split. No real driver
source tree was supplied to exercise the new profile-bridge command end to end;
its positive and negative integration checks use controlled source headers and
explicit test profiles. Historical audit documents retain their original scope.
