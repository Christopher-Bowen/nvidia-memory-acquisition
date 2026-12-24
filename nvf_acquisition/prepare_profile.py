"""Copy an analysis profile and add source-verified acquisition constants."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from nvforensics.profile import Profile, ProfileError, write
from .rmread_layout import AUDITED, LayoutRefused, layout
from .source_constants import rmread_constants
from .tables import RmTables
from .profile_snapshot import snapshot


def _git(tree, *args):
    return subprocess.check_output(["git", "-C", str(tree), *args], text=True).strip()


def _committed_bytes(tree, commit, name):
    return subprocess.check_output(["git", "-C", str(tree), "show", f"{commit}:{name}"])


def prepare(profile_dir, source_dir, out):
    profile = Profile.load(profile_dir)
    with snapshot(profile) as files:
        return _prepare(profile, files, source_dir, out)


def _prepare(profile, files, source_dir, out):
    tree = Path(source_dir).resolve()
    if profile.tag not in AUDITED:
        raise ValueError(f"driver {profile.tag} is not source-audited for acquisition")
    if Path(_git(tree, "rev-parse", "--show-toplevel")).resolve() != tree:
        raise ValueError("driver source must be the root of its own Git checkout")
    if _git(tree, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("driver source checkout must be clean, including untracked files")
    version = re.search(r"^NVIDIA_VERSION\s*=\s*(\S+)", (tree / "version.mk").read_text(), re.M)
    if version is None or version.group(1) != profile.tag:
        raise ValueError("driver source version does not match the profile")
    raw = json.loads(files["rm_tables"].read_text())
    commit = _git(tree, "rev-parse", "HEAD")
    if raw.get("commit") != commit:
        raise ValueError("driver source commit does not match the profile's RM tables")
    hashes = {}
    header_root = files["rm_tables"].parent / "source-headers"

    def note(name):
        path = tree / name
        if not path.resolve().is_relative_to(tree):
            raise ValueError(f"source header escapes driver checkout: {name}")
        raw_header = path.read_bytes()
        # Git status omits ignored files and can omit tracked worktree changes.
        # Bind the actual parser input to the recorded commit's bytes directly.
        if raw_header != _committed_bytes(tree, commit, name):
            raise ValueError(f"source header differs from the recorded commit: {name}")
        hashes[name] = hashlib.sha256(raw_header).hexdigest()
        copied = header_root / name
        copied.parent.mkdir(parents=True, exist_ok=True)
        copied.write_bytes(raw_header)
        return copied

    try:
        values, headers, absent = rmread_constants(tree, note)
    except SystemExit as exc:
        raise ValueError(str(exc)) from None
    if absent:
        raise ValueError(f"acquisition constants are missing: {absent}")
    raw["rmread"] = {"values": values, "headers": headers}
    raw["acquisition_source"] = {
        "commit": commit, "inputs_sha256": hashes,
        "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "parser_sha256": hashlib.sha256(Path(__file__).with_name("source_constants.py").read_bytes()).hexdigest(),
    }
    # Catch source changes during extraction before creating the destination profile.
    if _git(tree, "rev-parse", "HEAD") != commit or _git(tree, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("driver source changed while extracting acquisition constants")
    for name, digest in hashes.items():
        if hashlib.sha256((tree / name).read_bytes()).hexdigest() != digest:
            raise ValueError(f"source header changed: {name}")
    with tempfile.TemporaryDirectory() as tmp:
        table = Path(tmp) / "rm_tables.json"
        table.write_text(json.dumps(raw, indent=2, sort_keys=True) + "\n")
        from nvforensics.isf import Isf
        layout(Isf.load(files["isf"]), RmTables(profile.tag, path=table))
        files["rm_tables"] = table
        meta = {k: v for k, v in profile.doc.items() if k not in ("schema", "name", "key", "files")}
        meta["acquisition_parent"] = {"profile_json_sha256": profile.manifest_sha256, "source_commit": commit}
        return write(Path(out), profile.key, files, meta)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", help="existing matching analysis profile (never modified)")
    parser.add_argument("--driver-source", required=True, help="clean exact-commit NVIDIA source checkout")
    parser.add_argument("--out", required=True, help="parent for a new acquisition profile directory")
    args = parser.parse_args(argv)
    try:
        path = prepare(args.profile, args.driver_source, args.out)
    except (ValueError, OSError, subprocess.CalledProcessError, ProfileError, LayoutRefused) as exc:
        parser.exit(1, f"profile refused: {exc}\n")
    print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
