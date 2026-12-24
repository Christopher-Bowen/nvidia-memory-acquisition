# Test inputs

These layouts and generated tables come from the pinned preparation revision in
`provenance/import.json`. Per-driver provenance and table metadata identify the
NVIDIA source inputs. No memory capture is included. Synthetic tests populate
objects according to these layouts and compare the reader's checks against known
answers. The 575.64.05 fixtures exercise refusal of an unaudited reader tag.

These fixtures are not qualification for the currently installed driver. Build
and verify an explicit profile for the target host before any acquisition.
