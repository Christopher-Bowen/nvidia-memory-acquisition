# NVIDIA memory acquisition

NVIDIA-only acquisition tooling for Linux x86-64. This repository
contains the `nvf-rmread` kernel reader and userspace client, profile-to-layout
generator, capture coordinator, CUDA canary, copy checks, and offline tests.

The [analysis framework and plugins](https://github.com/Christopher-Bowen/volatility-nvidia)
remain a separate dependency. Their profile parser, acquisition manifest reader,
and `Facts` plugin support preparation and the capture-bound gate. No analysis
plugins, application recovery tools, memory images, machine inventories, driver
binaries, or historical captures are included here. AMD acquisition is out of scope.

## Install

Use a source checkout on Linux with Python 3.10+, Git, a C compiler and Make.
The dependency is pinned to framework commit
`155a36a4050373ec3b89fd34d6229d067607428a` in the public framework repository;
no private-repository credentials are required. From this repository's root:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
make check
python tools/capture/session.py --help
python tools/canary/canary.py --help
```

This is a source distribution: keep the checkout or unpacked source archive for
the C reader and file-based tools. Installing only the Python helper wheel does
not install a kernel module or the capture scripts.

## Prepare acquisition

Generate a matching open-driver profile with the separate framework's profile
builder. Supply an explicit profile; the files in `tests/fixtures` are test
inputs, not qualified live-capture profiles. The release framework omits
acquisition constants, so first create a separate acquisition profile from the
same clean NVIDIA source commit. The original profile is preserved.

```sh
python -m nvf_acquisition.prepare_profile /path/to/analysis-profile \
    --driver-source /path/to/matching-open-gpu-kernel-modules --out /path/to/acquisition-profiles
python -m nvf_acquisition.rmread_layout /path/to/acquisition-profiles/nvidia-TAG-open-x86_64 \
    -o /path/to/run/layout.txt
# Equivalent after installation:
nvf-rmread-layout /path/to/acquisition-profile -o /path/to/another-run/layout.txt
```

Build the module for the exact target kernel and the client against the exact
driver's open-source headers. See the [reader guide](tools/acquire/rmread/README.md)
and [capture workflow](docs/CAPTURE.md). Matching kernel headers, NVIDIA source,
AVML, CUDA libraries and host kernel symbols are separate operator-supplied inputs.

The inherited reader accepts audited open-driver versions **550.163.01,
570.133.07, 580.178.04 and 595.71.05**. This is a source-audit allowlist, not a
promise that every GPU, kernel and driver combination has passed live acquisition.
The reader refuses protected framebuffer regions and unsupported layouts.
Acquisition is a sequential live read and can disturb the host; hashes describe
saved bytes and do not establish a single-instant snapshot.

## Contents

| Path | Purpose |
| --- | --- |
| `tools/acquire/rmread/` | Kernel module, client, shared checks and C harness |
| `nvf_acquisition/` | Layout generation and canary validation support |
| `tools/capture/` | Ordered capture, integrity gates and dense-copy checking |
| `tools/canary/` | Controlled CUDA allocation workload and self-check |
| `tests/` | Fake-host, synthetic-memory, C harness and optional build tests |
| `provenance/import.json` | Source revision and per-file import hashes |
| `docs/VALIDATION.md` | Review validation and limits |

Use `NVF_OGKM_DIR=/path/to/sources` for tests that compile the client; it expects
children named `ogkm-<driver-version>`. Optional build tests skip with a reason
when matching driver sources or the historical test-kernel headers are absent.
The default suite never loads a module or reads GPU memory.

Original Python tooling, tests and documentation are licensed under the
Volatility Software License 1.0. The reader retains its GPL-2.0 terms, and
NVIDIA-derived fixtures retain their existing terms. See [LICENSE.md](LICENSE.md)
and [NOTICE](NOTICE).

See [validation](docs/VALIDATION.md) for measured results and
[public-release preparation](docs/PUBLIC_RELEASE.md) for the publication status
and dependency-access gate.
