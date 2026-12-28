# v0.1.1 — public-release candidate

NVIDIA-only GPU memory acquisition tooling for Linux x86-64.

This release prepares the existing acquisition toolkit for public distribution:

- Original Python tooling, tests and documentation have an explicit Volatility
  Software License 1.0 grant. Existing GPL-2.0 reader and NVIDIA notices remain.
- The analysis-framework dependency is pinned to
  `155a36a4050373ec3b89fd34d6229d067607428a`, the current prepared framework
  release. The former pin is no longer available in that repository.
- Package metadata and documentation describe the source distribution and its
  separate dependencies.
- Copy-checker documentation now describes its existing success, failed-check
  and usage exit statuses correctly; runtime behavior is unchanged.

The source archive includes the kernel reader source, userspace client,
profile preparation and layout helpers, capture coordinator, canary, synthetic
tests, documentation, provenance and licenses. The helper wheel is not a
complete acquisition kit. No memory captures or compiled drivers are included.

Validation evidence and the publication status are recorded in
[PUBLIC_RELEASE.md](PUBLIC_RELEASE.md) and [VALIDATION.md](VALIDATION.md).
Historical v0.1.0 results remain unchanged and are not results for this candidate.

The candidate archive from `47b421740002e65b5c34a127018b91eb5a090542` passed
**466 tests, zero failures, zero errors and zero skips in 83.59 seconds** after
installation with GitHub credentials disabled. The framework dependency is now
public. The source archive, both checksum manifests and `archive-validation.json`
are staged together; no acquisition-repository visibility change has occurred.

This is a research source release. Offline tests and kernel builds do not
qualify a GPU/driver/kernel combination for live capture. Use only on systems
you are authorized to examine, with matching source-derived profiles and the
documented acquisition gates. Live reads can disturb a running host and are
not single-instant snapshots.

The v0.1.0 tag and published assets remain historical artifacts. Publication
of v0.1.1 must use its own tag, source archive and checksum manifests.
