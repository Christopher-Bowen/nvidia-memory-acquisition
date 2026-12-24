# Development and repository boundary

The initial import is pinned in `provenance/import.json`. That commit is available
in the local preparation history and is not asserted to be preparation's remote
main. Original source hashes remain alongside hashes of the extracted files.
The C reader, shared checks and build files were imported byte-for-byte.

The initial Python adjustments handled the repository split: acquisition helpers have
their own namespace, capture uses the installed framework's plugin path and
`Acquisition.from_manifest`, and the layout writer uses an acquisition table
adapter. The macro parser and manifest validation functions are selected from
their original modules. Synthetic test helpers and their layouts stay under
`tests`; they are not installed as runtime profile data.

`nvf-acquisition-profile` handles the release framework's omission of acquisition
constants. It verifies a clean driver checkout, matching driver version and
source commit, extracts constants using the inherited parser, checks that the
source remained unchanged, compares each selected header with its Git object,
validates the resulting reader layout, and writes a
new hashed profile. It never modifies the input analysis profile. An existing
output directory is refused. Runtime profile generation needs actual matching
driver source; test fixtures do not extend the audited reader versions.
Profile preparation and layout generation consume private copies of the verified
input bytes, so a concurrent rebuild cannot silently change their provenance.
Post-import fixes and their regression checks are recorded in
`docs/reviews/2026-12-24-acquisition-review.md`.

## Local checks

```sh
make check
python -m build --sdist
```

The checks run without loading a module, reading host/GPU memory or using CUDA.
Matching kernel-header build tests compile a module in pytest's temporary
directory. Optional client build tests use explicitly supplied NVIDIA source
trees via `NVF_OGKM_DIR`. Missing optional inputs produce visible skips.

When changing an imported file, record the reason and update its extracted-file
hash in `provenance/import.json`; keep the original source hash unchanged. The
hash checker verifies identity, not behavioral correctness. Run the relevant
behavior tests as well. Changes to the layout writer invalidate old writer-hash
receipts, so regenerate live-use layouts after such a change.

Keep acquisitions, inventories, compiled readers, driver source/debug archives,
profiles for real machines and credentials outside Git. The repository includes
only source, documentation and explicit test fixtures. Hosted CI is not configured;
local verification is recorded in `docs/VALIDATION.md`.
