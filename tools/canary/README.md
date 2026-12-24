# CUDA acquisition canary

`canary.py` creates known CUDA allocations, fills and reads them back, writes a
manifest, and holds them until release. It supports ordinary, VMM, host-pinned,
registered, managed and freed-control allocations. `--matrix small` is an
explicit smaller workload; the default is larger.

It requires an explicit `--libcuda` matching the loaded driver and an output
`--manifest` path. Use `--gpu-pci` for explicit card selection. The manifest names
the selected GPU and the observed self-check results. An initial self-check is
not verification that a later capture recovered all buffers correctly.

Follow [the capture workflow](../../docs/CAPTURE.md) for hold/release ordering.
The test suite uses a fake CUDA interface and does not allocate GPU memory.
