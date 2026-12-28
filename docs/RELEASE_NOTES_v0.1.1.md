# v0.1.1 — public release

NVIDIA-only GPU memory acquisition tooling for Linux x86-64.

This public research release includes:

- Original Python tooling, tests and documentation have an explicit Volatility
  Software License 1.0 grant. Existing GPL-2.0 reader and NVIDIA notices remain.
- The analysis-framework dependency is pinned to
  `155a36a4050373ec3b89fd34d6229d067607428a`, the public framework
  release. The former pin is no longer available in that repository.
- Package metadata and documentation describe the source distribution and its
  separate dependencies.
- Copy-checker documentation now describes its existing success, failed-check
  and usage exit statuses correctly; runtime behavior is unchanged.

The source archive includes the kernel reader source, userspace client,
profile preparation and layout helpers, capture coordinator, canary, synthetic
tests, documentation, provenance and licenses. The helper wheel is not a
complete acquisition kit. No memory captures or compiled drivers are included.

Preparation and validation evidence, recorded before publication, are in
[PUBLIC_RELEASE.md](https://github.com/Christopher-Bowen/nvidia-memory-acquisition/blob/6e9579e8fc5a10e4fbd4ab200b2f5f250d7a9c8d/docs/PUBLIC_RELEASE.md) and [VALIDATION.md](https://github.com/Christopher-Bowen/nvidia-memory-acquisition/blob/6e9579e8fc5a10e4fbd4ab200b2f5f250d7a9c8d/docs/VALIDATION.md).
Historical v0.1.0 results remain unchanged and are not results for this release.

The release source archive from `47b421740002e65b5c34a127018b91eb5a090542` passed
**466 tests, zero failures, zero errors and zero skips in 83.59 seconds** after
installation with GitHub credentials disabled. The framework dependency is now
public. The source archive, both checksum manifests and `archive-validation.json`
are attached to this public release.

This is a research source release. Offline tests and kernel builds do not
qualify a GPU/driver/kernel combination for live capture. Use only on systems
you are authorized to examine, with matching source-derived profiles and the
documented acquisition gates. Live reads can disturb a running host and are
not single-instant snapshots.

The v0.1.0 tag and published assets remain historical artifacts. This release
uses its own v0.1.1 tag, source archive and checksum manifests.

Download the attached source archive, checksum manifests and validation receipt. The checksums cover the attached archive, not GitHub’s automatically generated source snapshots.

```sh
sha256sum --check SHA256SUMS
sha512sum --check SHA512SUMS
```

Publication on 2026-12-28 was followed by anonymous repository, Git clone and asset-download checks. Both checksum manifests passed; see the [publication receipt](../provenance/publication-verification-v0.1.1-20261228.json).
