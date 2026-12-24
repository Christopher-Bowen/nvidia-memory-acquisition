# Initial extraction validation — 2026-12-24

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
