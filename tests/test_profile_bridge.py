"""Extraction-specific integration: analysis profiles become acquisition profiles."""
import hashlib
import json
from pathlib import Path

import pytest
from nvforensics.profile import Profile
from nvf_acquisition import prepare_profile as bridge
from nvf_acquisition.rmread_layout import LayoutRefused, write as write_layout
from nvf_acquisition.source_constants import define_value
from .support.profile_fixture import _pack


@pytest.fixture
def inputs(tmp_path, monkeypatch):
    profile = _pack(tmp_path / "analysis")
    table = json.loads(profile.path("rm_tables").read_text())
    # Match the public builder's output, which deliberately excludes rmread.
    constants = table.pop("rmread")["values"]
    profile.path("rm_tables").write_text(json.dumps(table))
    doc = json.loads((profile.root / "profile.json").read_text())
    doc["files"]["rm_tables"]["sha256"] = hashlib.sha256(profile.path("rm_tables").read_bytes()).hexdigest()
    (profile.root / "profile.json").write_text(json.dumps(doc))
    profile = Profile.load(profile.root)
    tree = tmp_path / "driver"
    (tree / "src").mkdir(parents=True)
    (tree / "version.mk").write_text("NVIDIA_VERSION = 570.133.07\n")
    (tree / "src" / "constants.h").write_text("\n".join(f"#define {k} {v}" for k, v in constants.items()))
    answers = {("rev-parse", "--show-toplevel"): str(tree), ("rev-parse", "HEAD"): table["commit"],
               ("status", "--porcelain", "--untracked-files=all"): ""}
    monkeypatch.setattr(bridge, "_git", lambda tree, *args: answers[args])
    return profile, tree, answers


def test_analysis_profile_gets_a_separate_verified_acquisition_copy(inputs, tmp_path):
    profile, tree, _ = inputs
    before = {p.name: p.read_bytes() for p in profile.root.iterdir()}
    with pytest.raises(LayoutRefused, match="rmread"):
        write_layout(profile.root, tmp_path / "missing.txt")
    result = bridge.prepare(profile.root, tree, tmp_path / "acquisition")
    prepared = Profile.load(result)
    table = json.loads(prepared.path("rm_tables").read_text())
    assert table["rmread"]["values"]["TRANSFER_FLAGS_PREFER_CE"] == 64
    assert table["acquisition_source"]["inputs_sha256"] == {
        "src/constants.h": hashlib.sha256((tree / "src/constants.h").read_bytes()).hexdigest()}
    assert prepared.doc["acquisition_parent"]["profile_json_sha256"] == profile.manifest_sha256
    assert write_layout(result, tmp_path / "layout.txt").read_text().startswith("nvf-rmread-layout 2\n")
    assert before == {p.name: p.read_bytes() for p in profile.root.iterdir()}
    with pytest.raises(ValueError, match="already"):
        bridge.prepare(profile.root, tree, tmp_path / "acquisition")


@pytest.mark.parametrize("defect", ["dirty", "commit", "version", "missing", "duplicate", "symlink"])
def test_bad_source_never_creates_an_acquisition_profile(inputs, tmp_path, defect):
    profile, tree, answers = inputs
    if defect == "dirty":
        answers[("status", "--porcelain", "--untracked-files=all")] = " M src/constants.h"
    elif defect == "commit":
        answers[("rev-parse", "HEAD")] = "0" * 40
    elif defect == "version":
        (tree / "version.mk").write_text("NVIDIA_VERSION = 580.178.04\n")
    elif defect == "missing":
        (tree / "src/constants.h").write_text("")
    elif defect == "duplicate":
        (tree / "src/duplicate.h").write_bytes((tree / "src/constants.h").read_bytes())
    else:
        external = tmp_path / "outside.h"
        (tree / "src/constants.h").rename(external)
        (tree / "src/constants.h").symlink_to(external)
    out = tmp_path / "acquisition"
    with pytest.raises(ValueError):
        bridge.prepare(profile.root, tree, out)
    assert not out.exists()


@pytest.mark.parametrize("text, expected", [
    ("#define FLAG NVBIT64(6)", 64),
    ("#define BASE 6\n#define FLAG (1U << BASE)", 64),
    ("#define BIT(n) (1 << n)\n#define FLAG BIT(6)", 64),
])
def test_inherited_macro_parser(text, expected):
    assert define_value(text, "FLAG", "synthetic.h") == expected


def test_capture_uses_installed_framework_plugin_path():
    from nvforensics.resources import asset
    from .test_capture_session import S
    assert S.framework_asset("plugins") == asset("plugins")
    assert (S.framework_asset("plugins") / "linux/nvidia/facts.py").is_file()
