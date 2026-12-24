# Acquisition repository review — 2026-12-24

Baseline: `0e76c68b04cf29dd5d4f6723f9e27a077fc36113`, the initial private
acquisition repository. The analysis framework remains pinned to
`850248db8b0c87c7f71ed96471a7d16dbf5d0a98`.

## Scope

Reviewed the client, kernel module, shared object/range checks, RAM adapter,
layout parser and generator, profile bridge, source parser, capture coordinator,
canary, manifest/record helpers, copy checker, build/package configuration,
provenance and operator documentation. Reviewed existing tests and added
regressions for changed behavior. Fixture layouts were exercised and their
import hashes checked; this was not a new source-to-DWARF audit of NVIDIA.

## Findings fixed

| Area | Finding and resulting behavior |
| --- | --- |
| Reader completion | A dense, full-sized output could pass despite a nonzero reader exit, including final flush failure. Every rmread capture path now requires exit 0 in addition to the existing file, identity and health gates. The client closes its output even after a failed fsync. |
| RAM capture | AVML's exit status was discarded and its initial binary hash was not rechecked. RAM1, RAM2 and arm B now record/require a successful exit and compare its binary before and after capture. |
| Profile provenance | Preparation and layout generation reopened verified paths, allowing concurrent rebuilds to change inputs. They now consume private copies of hash-verified bytes and retain the manifest digest that was actually loaded. |
| Source provenance | A clean Git-status report alone did not bind parsed headers to the claimed commit. Each selected header is now compared with its Git object and parsed from a private copy. |
| Layout output | An existence check followed by ordinary writing could overwrite an intervening output. Layout creation now opens exclusively; invalid/missing profiles receive a concise CLI refusal. |
| Canary cleanup | Setup, publication and holding exceptions could leave allocations or the retained context unreleased. Resources are registered as acquired, cleanup attempts each recorded resource, and context release runs on every main-path exit. Failed VMM access setup is unmapped. |
| Canary publication | Publishing another canary could replace an earlier manifest. Publication now uses a complete private temporary file and an exclusive hard link; an existing destination is refused before CUDA is opened. |
| Canary validation | Truthy non-boolean self-check values and invalid identity fields were accepted. Success must be JSON `true`, the PID a positive integer, and the run identifier an unsigned 64-bit value. |
| Evidence permissions | Default session/output permissions depended on a permissive umask. Sessions now use mode 0700, direct reader outputs 0600, and canary manifests 0600. Root-created images become read-only/readable inside the private session before content inspection. Permission-setting failures propagate. |
| Layout arithmetic | The class-ID width check added untrusted unsigned fields. It now checks the shift against the remaining width without addition overflow. |

Regression coverage includes all three rmread paths, all three RAM paths,
failed-session sealing and no retry after acquisition, permissive umasks,
operator access before content checks, changed profile inputs, competing output
creation, source-byte identity, partial canary setup, publication/holding errors,
manifest preservation and invalid identity values.

## Previously skipped tests

All 17 original skips were run successfully against clean NVIDIA source
checkouts whose HEADs match the fixture provenance:

| Driver | Commit | Role |
| --- | --- | --- |
| 550.163.01 | `23e9e7621487fe632040a370249f690a456967dd` | Audited client build and profile bridge |
| 570.133.07 | `c5e439fea4fe81c78d52b95419c30cabe44e48fd` | Audited build, positive/negative preflight and profile bridge |
| 575.64.05 | `d89031330084ad34dbfe15997454a4bb1674e0b1` | Unaudited-version refusal |
| 580.178.04 | `c8e699821c23e4335bf23330a54a23d15cfb95e9` | Audited client build and profile bridge |
| 595.71.05 | `51edebee79919b54f498c19a0be31982cd97646e` | Audited build, mocked GPU-control ABI and profile bridge |

Four additional integration cases exercise the bridge with those real audited
headers and explicit fixture profiles stripped of acquisition constants. These
profiles have synthetic build identity and are not qualified live profiles.

See [validation](../VALIDATION.md) for final suite and packaging results.

## Operational limits

No module was loaded, device opened, INFO operation performed, CUDA workload run,
or RAM/VRAM captured. Offline mocks and kernel builds do not validate live RM
locking, copy-engine behavior, throughput, disturbance or coverage on hardware.
The audited-version allowlist and existing protected-range refusals remain in
place. Existing source audit documents retain their historical scope.

Regenerate reader layouts after updating: their writer digest changed. Keep the
session directory private when copying evidence; read-only root-owned files are
made readable inside it so the operator can run the validation gates. Canary
publication requires a filesystem supporting hard links and fails if unavailable.
