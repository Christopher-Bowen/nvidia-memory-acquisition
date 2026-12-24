# Capture workflow

This is an operator-run workflow for a qualified Linux x86-64 NVIDIA open-driver
configuration. Repository setup and offline tests do not authorize or perform a
capture. The coordinator retains the existing bound, identity, hash, density,
canary, process-holder, free-space and driver-health gates.

## Inputs

Prepare the exact target kernel's build headers and Volatility kernel symbols,
an acquisition profile made with `nvf-acquisition-profile`, its fresh reader
layout, the matching `nvf_rmread.ko` and client, a verified AVML executable,
and the exact loaded driver's `libcuda`. Use the `vol` executable from the same
Python environment as the pinned framework. The coordinator resolves the
framework's installed plugin path; no plugins directory is required in this repo.

Use a dedicated evidence filesystem outside the source checkout. The session
needs two host-RAM images plus the bounded VRAM range and logs. The default refuses
capture on the root filesystem. `--allow-root-filesystem` is an explicit override
with a positive reserve, not the default workflow. Hash prepared binaries and the
layout independently before setting the values used below.

## Ordered session

From the repository root with the Python environment active, set `SESSION` to a
new path whose parent already exists. All paths passed to init should be absolute.
The following capitalized values are operator-supplied parameters, not defaults.

```sh
T() { python tools/capture/session.py --session "$SESSION" "$@"; }
T init --cell "$CELL" --kernel "$KERNEL" --driver "$DRIVER" --reader rmread \
    --avml "$AVML" --avml-sha256 "$AVML_SHA256" --vol "$VOL" \
    --rmread-ko "$READER_MODULE" --rmread-ko-sha256 "$MODULE_SHA256" \
    --rmread-tool "$READER_CLIENT" --rmread-tool-sha256 "$CLIENT_SHA256" \
    --rmread-layout "$LAYOUT" --rmread-layout-sha256 "$LAYOUT_SHA256" \
    --nvidia-profile "$PROFILE" --symbol-dir "$KERNEL_SYMBOLS" \
    --gpu-pci "$GPU_PCI" --require-comm Xorg --forbid-comm "$FORBIDDEN_PROCESS_REGEX"
```

Choose holder expectations for the planned workload. On a deliberately headless
configuration, replace `--require-comm Xorg` with `--no-desktop`. The forbidden
process expression remains required. The coordinator invokes sudo for privileged
operations; its Python process and the canary normally run as the operator.

Init creates or restricts the session directory to mode 0700. The reader creates
VRAM files as 0600; the coordinator makes completed outputs read-only and readable
for inspection inside that private directory. Keep that directory protection
when copying evidence. Both AVML and `nvf-rmread` must exit successfully; file
size and density checks remain additional requirements. AVML is rehashed before
and after each RAM acquisition.

After init passes, start the canary in a second terminal and wait for `READY`:

```sh
python tools/canary/canary.py --libcuda "$LIBCUDA" \
    --manifest "$SESSION/canary.json" --gpu-pci "$GPU_PCI"
```

The canary refuses an existing manifest and releases acquired resources on setup,
publication or holding errors. A failed attempt needs a new manifest path.

Keep it holding while advancing the first terminal:

```sh
T canary
T ram1
T bound --first-boot --split "$SPLIT"
```

The bound step reads RAM1 with the framework's Facts plugin, validates same-boot
identity, region geometry and WPR metadata, and requires the printed bound to be
typed back. `SPLIT` must be an explicitly selected, 64 KiB-aligned value below the
derived bound. Do not copy an address from a different card or historical run.
If using a qualified same-boot reference instead, see `T bound --help` for the
required reference facts, manifest, bound and instance-block band.

Then run each step only after the previous step passes:

```sh
T vram --min-mib-s "$QUALIFIED_MIN_MIB_S"
T ram2
```

Choose a throughput floor already justified for the exact acquisition path.
The historical 550 copy-engine path was much slower than 570/580; a common floor
across those releases is not valid. Monitor kernel health during acquisition and
retain all logs and partial output on a failure. A failed session is not an
accepted capture. Follow any reported module-unload failure before another step.

Type `release` in the canary terminal. After the canary exits, run:

```sh
T seal
T status
```

Sealing records hashes and the observed gates. Acquisition is sequential, so
RAM1, VRAM and RAM2 are different observation windows. Sealing does not turn them
into an atomic snapshot, nor establish full forensic correctness.

## Preserve and consume output

Keep `session.json`, logs, `SHA256SUMS`, the VRAM manifest, RAM images and VRAM
files together. Use dense copies (`cp --sparse=never`) and verify both file hashes
and `python tools/capture/copy_check.py ORIGINAL COPY`; hash equality alone does
not detect a dense zero range becoming a filesystem hole. The copy checker checks
length and density; verify `SHA256SUMS` separately.

Use the separate framework for offline analysis of the resulting RAM and VRAM
manifest. This repo does not ship the research canary-analysis plugin or corpus
registration tools. The coordinator's legacy `dumper`, `armb` and `vramx` paths
remain for compatibility, but the external gpu-tlb dumper is not included.
