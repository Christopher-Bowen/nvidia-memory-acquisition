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
from nvf_acquisition import rmread_layout
from nvf_acquisition.profile_snapshot import snapshot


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
    committed = {"src/constants.h": (tree / "src/constants.h").read_bytes()}
    monkeypatch.setattr(bridge, "_committed_bytes", lambda tree, commit, name: committed[name])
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


def test_prepare_copies_the_verified_inputs_when_the_parent_is_rebuilt(inputs, tmp_path, monkeypatch):
    profile, tree, _ = inputs
    original = profile.verified_bytes("provenance")
    extract = bridge.rmread_constants

    def rebuilding(*args):
        profile.path("provenance").write_text("a different build\n")
        return extract(*args)

    monkeypatch.setattr(bridge, "rmread_constants", rebuilding)
    result = Profile.load(bridge.prepare(profile.root, tree, tmp_path / "acquisition"))
    assert result.verified_bytes("provenance") == original
    assert result.doc["acquisition_parent"]["profile_json_sha256"] == profile.manifest_sha256


def test_snapshot_refuses_inputs_changed_since_profile_verification(inputs):
    profile, _, _ = inputs
    profile.path("provenance").write_text("changed\n")
    with pytest.raises(ValueError, match="sha256 changed"):
        with snapshot(profile):
            pytest.fail("changed inputs must not be used")


def test_source_header_must_match_the_recorded_commit_even_when_status_is_clean(inputs, tmp_path):
    profile, tree, _ = inputs
    path = tree / "src/constants.h"
    path.write_text(path.read_text() + "\n/* local edit */\n")
    with pytest.raises(ValueError, match="differs from the recorded commit"):
        bridge.prepare(profile.root, tree, tmp_path / "acquisition")
    assert not (tmp_path / "acquisition").exists()


def test_layout_does_not_replace_a_file_created_during_generation(tmp_path, monkeypatch):
    profile = _pack(tmp_path / "analysis")
    out = tmp_path / "layout.txt"
    generate = rmread_layout.layout

    def competing_writer(*args):
        result = generate(*args)
        out.write_text("existing layout\n")
        return result

    monkeypatch.setattr(rmread_layout, "layout", competing_writer)
    with pytest.raises(LayoutRefused, match="written once"):
        write_layout(profile.root, out)
    assert out.read_text() == "existing layout\n"


def test_layout_cli_reports_a_missing_profile_without_a_traceback(tmp_path, capsys):
    assert rmread_layout.main([str(tmp_path / "missing"), "-o", str(tmp_path / "layout")]) == 1
    assert "no profile.json" in capsys.readouterr().err


@pytest.mark.parametrize("tag", rmread_layout.AUDITED)
def test_profile_bridge_with_the_exact_real_driver_source(tmp_path, tag):
    from .test_rmread import NV_SRC
    tree = NV_SRC / f"ogkm-{tag}"
    if not (tree / ".git").exists():
        pytest.skip(f"set NVF_OGKM_DIR to the parent of ogkm-{tag}")
    profile = _pack(tmp_path / "analysis", tag)
    tables = json.loads(profile.verified_bytes("rm_tables"))
    expected = tables.pop("rmread")["values"]
    profile.path("rm_tables").write_text(json.dumps(tables))
    doc = json.loads((profile.root / "profile.json").read_text())
    doc["files"]["rm_tables"]["sha256"] = hashlib.sha256(profile.path("rm_tables").read_bytes()).hexdigest()
    (profile.root / "profile.json").write_text(json.dumps(doc))
    result = Profile.load(bridge.prepare(profile.root, tree, tmp_path / "acquisition"))
    assert json.loads(result.verified_bytes("rm_tables"))["rmread"]["values"] == expected
    assert write_layout(result.root, tmp_path / "layout.txt").is_file()
