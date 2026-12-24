# Capture tools

Use [the capture workflow](../../docs/CAPTURE.md).

- `session.py` runs ordered, gated RAM/VRAM acquisition using explicit external
  tools and records the session's evidence and status.
- `copy_check.py` checks copied-file sizes and sparse holes against the original.
  Check `SHA256SUMS` separately for content integrity.
