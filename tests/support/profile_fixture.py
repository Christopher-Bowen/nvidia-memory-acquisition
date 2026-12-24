"""Pack explicit test inputs with the installed framework's profile API."""
import gzip
import json
import tempfile
from pathlib import Path
from nvforensics import identity, profile

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def _pack(out, tag="570.133.07"):
    isf = FIXTURES / "isf" / f"nvidia-{tag}.json.gz"
    rm = FIXTURES / "rm_tables" / f"{tag}.json"
    gm = FIXTURES / "gmmu_formats" / f"{tag}.json"
    doc = json.loads(gzip.decompress(isf.read_bytes()))
    count = int(doc["symbols"]["NVRM_ID"]["type"]["count"]) - 1
    fixed = f"NVIDIA UNIX Open Kernel Module for x86_64  {tag}  Release Build  (test@)  Thu Oct 23 03:55:14 UTC 2026"
    nvrm = fixed.replace("(test@)", "(test@" + "h" * (count - len(fixed)) + ")")
    assert len(nvrm) == count
    assessment = profile.assess(isf, rm, tag)
    with tempfile.TemporaryDirectory() as tmp:
        layout = Path(tmp) / "layout.json"
        layout.write_text(json.dumps(assessment))
        root = profile.write(Path(out), identity.driver_build(nvrm), {
            "isf": isf, "rm_tables": rm, "gmmu_formats": gm, "layout": layout,
            "provenance": FIXTURES / "isf" / f"nvidia-{tag}.provenance.txt",
        }, {"nvrm_id": nvrm, "how": "synthetic-test-fixture",
            "assessment": {k: assessment[k] for k in ("breaks", "counts")}})
    return profile.Profile.load(root)
