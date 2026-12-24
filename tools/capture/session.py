#!/usr/bin/env python3
"""nvf capture session — one held-out capture (Stage 2.6): RAM1 → bounded VRAM dump → RAM2, every step gated.

    T="PYTHONPATH=<repo> <python3> <repo>/tools/capture/session.py --session <dir on the dump drive>"
    $T init --cell C1 --kernel <uname -r> --driver <module version> --avml <path> --avml-sha256 <hex> \\
            --reader dumper|rmread \\
            [--dumper <path> --dumper-sha256 <hex> --dumper-libdir <dir>] \\
            [--rmread-ko <nvf_rmread.ko> --rmread-ko-sha256 <hex> --rmread-tool <nvf-rmread> \\
             --rmread-tool-sha256 <hex> --rmread-layout <layout file> --rmread-layout-sha256 <hex>] \\
            --vol <vol> --require-comm Xorg|--no-desktop --forbid-comm '<regex>'
      (the --reader's arguments are required; the other reader's are given only for vramx; --no-desktop on a boot
      without Xorg: the X driver is 570's, so a new driver's boot runs none)
    (second terminal, unprivileged: tools/canary/canary.py --libcuda <path> --manifest <dir>/canary.json; wait for READY)
    $T canary
    $T ram1
    $T bound --ref-facts <facts of the reference boot> --ref-manifest <its capture manifest> \\
             --bound <hex> --split <hex> --ib-band <hex>:<hex>
      or, on a boot of a driver with no reference capture yet:
    $T bound --first-boot --split <hex>
    $T vram --min-mib-s <N>
    $T ram2
    $T armb                       optional (I3 arm B): a RAM image taken while a second part-A dump runs
    $T vramx --min-mib-s <N>      optional (B1, Stage 4): part A again with the other reader, compared with vram.raw
    (type `release` in the canary's terminal)
    $T seal
    $T status

One subcommand per step, run by the operator one at a time. A step refuses unless the steps before it passed, and
refuses to run twice; a failed gate is recorded in <dir>/session.json, printed as STOP, and ends the session (exit 1).
Nothing is retried. Every input is explicit: there is no built-in path, hash, bound or threshold.

The VRAM bound (MEMORY.md §2–§3): a physical read in the MMU-protected top of the framebuffer raises Xid 31 and wedges
RM's shared copy-engine channel. The region table does not mark the protected range (bProtected reads 0 everywhere).
`bound` takes the operator's bound and refuses it unless this boot's FB region table and GPU identity equal those of
a reference boot on which a capture read up to its bound without an Xid (its manifest), and the bound is no higher
than that one. On a driver with no reference yet, `bound --first-boot` computes the bound from this boot's own table
instead (Stage 4 PR 4-1b, rule (i), C 2026-10-26): the base of the run of reserved regions that ends at the top of the
framebuffer, refused unless the GSP WPR metadata the same RAM image holds agrees (valid, its fbSize the table's end,
the GSP region at or above the bound: facts' gsp.wpr_meta). On 570.133.07 that is 0x2f06b0000: every recorded fault
lies in that run, below the GSP region (box run B0b). Either way the operator then types the bound to confirm it. A
first-boot session has no instance-block band to check during the dump; T1 checks after it (I3, the canary).

Libraries: the box's default user-space libraries are 580.178.04 while the module is 570.133.07. The dumper links
NVML (nvmlInit) and is run as `env LD_LIBRARY_PATH=<--dumper-libdir> dumper …` under sudo; `init` refuses unless its
libnvidia-ml.so.1 resolves to the loaded driver's version, and `canary` refuses a canary whose libcuda is not that
version.

Readers (Stage 4 PR 4-2b-3): `--reader dumper` is gpu-tlb's dumper, every image before Stage 4; `--reader rmread` is
nvf-rmread (tools/acquire/rmread), whose module reads through RM's own memmgrMemRead on the unmodified driver.
`init` gates rmread's three files by hash, the module's vermagic (the running kernel) and that it is not loaded yet,
and the layout file's driver (its tag, flavor, arch and build are the loaded module's, /proc/driver/nvidia/version)
and writer (this commit's rmread_layout.py). Each step that reads hashes the three files again, loads the module
(its srcversion must be the file's; a refused insmod loads nothing and the step may run again), and has the tool
print RM's live region table (`--info`) before any read: it must equal the facts table the bound came from, and the
descriptor must start at 0 and hold the bound; then no new Xid line. Each read run's own table (its log) must be the
facts' too, and the files are hashed once more after the reads. The module is unloaded after the step's reads
whatever happened, Ctrl-C included (the tool is stopped first, rmmod retried while the module is in use); a failed
unload fails a step nothing else failed and is recorded otherwise. The tool's output goes to the terminal and to
`<image>.log`; rmread must exit successfully as well as pass the gates below. A step that acted and failed ends the
session: only seal runs after it, and nothing after seal.
`vramx` reads part A with the reader the session did not use and reports, never gates, how vram.raw and vramx.raw
differ (VRAM changes between two reads): the canary check runs on both images afterwards.

Gates, per image as its kind needs (tools/capture/README.md): before and after every image, the kernel log's Xid
lines unchanged since `init` (compared by line, not by count: gate R125) and the canary still holding; a RAM image:
free disk first, then at least MemTotal; a VRAM file: exact size and no holes (SEEK_HOLE,
nvforensics.acq.file_data_ranges — a filesystem that cannot report holes fails the gate), part A's read rate at least
--min-mib-s, the tail's instance-block band holds data (--ib-band; not in a first-boot session); the written
capture manifest reads back through
nvforensics.acq without an anomaly. Images are made read-only once their gates pass.

Writes only under the session directory, which must not be on the root filesystem. The outputs are evidence and stay
on the box (nvidia-smi's XML holds the GPU UUID).
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
import uuid
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from nvforensics.resources import asset as framework_asset
from nvforensics import identity  # noqa: E402
from nvforensics.pci import normalize_pci  # noqa: E402
from nvforensics.acq import Acquisition, file_data_ranges  # noqa: E402
from nvf_acquisition import rmread_layout  # noqa: E402
from nvf_acquisition import canary_manifest as canary_rules  # noqa: E402

SCHEMA = "nvf-capture-session/1"
MiB = 1 << 20
REQUIRES = {"init": [], "canary": ["init"], "ram1": ["canary"], "bound": ["ram1"], "vram": ["bound"],
            "ram2": ["vram"], "armb": ["ram2"], "vramx": ["ram2"], "seal": ["init"]}
CAPTURE = ("canary", "ram1", "bound", "vram", "ram2")      # the steps a passing capture needs
OPTIONAL = ("armb", "vramx")                               # the steps it may add; seal counts each that ran
READERS = ("dumper", "rmread")
READER_ARGS = {"dumper": ("--dumper", "--dumper-sha256", "--dumper-libdir"),
               "rmread": ("--rmread-ko", "--rmread-ko-sha256", "--rmread-tool", "--rmread-tool-sha256",
                          "--rmread-layout", "--rmread-layout-sha256")}
RMREAD_FILES = ("ko", "tool", "layout")
UNLOAD_TRIES, UNLOAD_WAIT_S = 5, 2.0     # rmmod while the module is still in use (the tool finishing its last read)
XID = re.compile(r"NVRM: Xid")
REGION_KEYS = ("base", "limit", "rsvdSize", "bRsvdRegion", "bProtected", "bInternalHeap", "performance")
RAM_FREE_FACTOR = 1.25         # free space wanted before a RAM image, as a multiple of MemTotal


class Stop(Exception):
    """A gate failed: the session ends here."""


# ---------------------------------------------------------------------------------------------- the machine
def dumper_argv(dumper: str, libdir: str, start: int, length: int, out: Path) -> list[str]:
    """gpu-tlb dumper: -d device, -s FB start, -b LENGTH (a length, not an end: MEMORY.md §2), -o file. It calls
    nvmlInit and is linked with plain -lnvidia-ml, so it must find the NVML of the loaded module's version: run
    through `env LD_LIBRARY_PATH=<libdir>` (sudo resets the environment; llm_capture.sh did the same)."""
    return ["env", f"LD_LIBRARY_PATH={libdir}", dumper, "-d", "0", "-s", f"{start:#x}", "-b", f"{length:#x}",
            "-o", str(out)]


def avml_argv(avml: str, out: Path) -> list[str]:
    return [avml, str(out)]


def rmread_argv(tool: str, layout: str, start: int, length: int, out: Path, gpu_pci: str | None = None) -> list[str]:
    """nvf-rmread (tools/acquire/rmread): -s FB start, -b LENGTH, -o file, as the dumper takes them, and the layout
    file written from the loaded driver's profile."""
    return [tool, "--layout", layout, "-s", f"{start:#x}", "-b", f"{length:#x}", "-o", str(out),
            *(["--gpu-pci", gpu_pci] if gpu_pci else [])]


class Tee:
    """A command whose output (stdout and stderr) reaches the terminal and a log file line by line as it arrives.
    wait() returns its exit code once the last line is written. Interrupted (Ctrl-C) or failing, wait() first stops the
    command: SIGINT (sudo relays it; the tool ends after its current read, one RM call of at most 16 MiB), then SIGTERM
    after STOP_S seconds; the copier is joined and the log closed on every path."""
    STOP_S = 30.0

    def __init__(self, argv: list[str], log: Path):
        self.log = open(log, "w")
        try:
            self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                         errors="replace", bufsize=1)
        except BaseException:
            self.log.close()
            raise
        self.copier = threading.Thread(target=self._copy, daemon=True)
        self.copier.start()

    def _copy(self) -> None:
        try:
            for line in self.proc.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
                self.log.write(line)
                self.log.flush()
        except ValueError:                      # the log closed under us: wait() gave up on a command that would not end
            pass
        finally:
            self.proc.stdout.close()

    def stop(self) -> None:
        for sig in (signal.SIGINT, signal.SIGTERM):
            if self.proc.poll() is not None:
                return
            try:
                self.proc.send_signal(sig)
                self.proc.wait(timeout=self.STOP_S)
                return
            except subprocess.TimeoutExpired:
                continue
            except OSError:
                return

    def wait(self) -> int:
        try:
            return self.proc.wait()
        except BaseException:
            self.stop()
            raise
        finally:
            self.copier.join(timeout=self.STOP_S)
            self.log.close()


class Box:
    """Everything the session asks of the machine (tests replace it). Root only where it must be: avml, the dumper,
    nvf-rmread and its module, dmesg, kallsyms, other processes' fds, chmod of root-owned images."""

    def root(self, argv: list[str], **kw) -> subprocess.CompletedProcess:
        return subprocess.run(["sudo", "--", *argv], **kw)

    def run(self, argv: list[str], **kw) -> subprocess.CompletedProcess:
        return subprocess.run(argv, **kw)

    def dmesg(self) -> str:
        return self.root(["dmesg"], capture_output=True, text=True, check=True).stdout

    def kallsyms(self, symbol: str) -> int | None:
        r = self.root(["grep", "-w", symbol, "/proc/kallsyms"], capture_output=True, text=True)
        for line in r.stdout.splitlines():
            f = line.split()
            if len(f) >= 3 and f[2] == symbol:
                return int(f[0], 16)
        return None

    def holders(self) -> list[tuple[int, str, str]]:
        """(pid, comm, target) for every open fd on a /dev/nvidia* node."""
        r = self.root(["find", "/proc", "-maxdepth", "3", "-path", "/proc/[0-9]*/fd/*", "-lname", "/dev/nvidia*",
                       "-printf", "%p %l\n"], capture_output=True, text=True)
        out = []
        for line in r.stdout.splitlines():
            p, _, target = line.partition(" ")
            pid = int(p.split("/")[2])
            out.append((pid, self.comm(pid) or "?", target))
        return out

    def comm(self, pid: int) -> str | None:
        try:
            return Path(f"/proc/{pid}/comm").read_text().strip()
        except OSError:
            return None

    def alive(self, pid: int) -> bool:
        return Path(f"/proc/{pid}").exists()

    def read(self, path: str) -> str | None:
        try:
            return Path(path).read_text()
        except OSError:
            return None

    def memtotal(self) -> int:
        m = re.search(r"^MemTotal:\s+(\d+) kB", self.read("/proc/meminfo"), re.MULTILINE)
        return int(m.group(1)) * 1024

    def free(self, path: Path) -> int:
        return shutil.disk_usage(path).free

    def on_root_fs(self, path: Path) -> bool:
        return os.stat(path).st_dev == os.stat("/").st_dev

    def avml(self, avml: str, out: Path) -> int:
        return self.root(avml_argv(avml, out), check=False).returncode

    def dump(self, dumper: str, libdir: str, start: int, length: int, out: Path) -> int:
        return self.root(dumper_argv(dumper, libdir, start, length, out), check=False).returncode

    def dump_start(self, dumper: str, libdir: str, start: int, length: int, out: Path) -> subprocess.Popen:
        return subprocess.Popen(["sudo", "--", *dumper_argv(dumper, libdir, start, length, out)])

    def modinfo(self, ko: str) -> dict[str, str]:
        """A module file's fields as modinfo prints them (name, vermagic, srcversion, ...; the first of a repeated
        one)."""
        r = self.run(["modinfo", ko], capture_output=True, text=True)
        out: dict[str, str] = {}
        for line in r.stdout.splitlines():
            k, sep, v = line.partition(":")
            if sep and k.strip() and k.strip() not in out:
                out[k.strip()] = v.strip()
        return out

    def insmod(self, ko: str) -> subprocess.CompletedProcess:
        return self.root(["insmod", ko], capture_output=True, text=True)

    def rmmod(self, name: str) -> subprocess.CompletedProcess:
        return self.root(["rmmod", name], capture_output=True, text=True)

    def rmread_info(self, tool: str, layout: str, gpu_pci: str | None = None) -> subprocess.CompletedProcess:
        return self.root([tool, "--layout", layout, "--info", *(["--gpu-pci", gpu_pci] if gpu_pci else [])],
                         capture_output=True, text=True)

    def rmread_start(self, tool: str, layout: str, start: int, length: int, out: Path, log: Path,
                     gpu_pci: str | None = None) -> Tee:
        return Tee(["sudo", "--", *rmread_argv(tool, layout, start, length, out, gpu_pci)], log)

    def rmread(self, tool: str, layout: str, start: int, length: int, out: Path, log: Path,
               gpu_pci: str | None = None) -> int:
        return self.rmread_start(tool, layout, start, length, out, log, gpu_pci).wait()

    def pause(self, seconds: float) -> None:
        time.sleep(seconds)

    def resolve_lib(self, binary: str, libdir: str, soname: str) -> str | None:
        """The file the dynamic loader gives `binary` for `soname` with LD_LIBRARY_PATH=libdir (ldd), symlinks
        resolved; None if not found."""
        r = self.run(["env", f"LD_LIBRARY_PATH={libdir}", "ldd", binary], capture_output=True, text=True)
        for line in r.stdout.splitlines():
            name, sep, rest = line.strip().partition("=>")
            if sep and name.strip() == soname:
                path = rest.split("(")[0].strip()
                return os.path.realpath(path) if path and path != "not found" else None
        return None

    def seal_file(self, path: Path) -> None:
        """Read-only for everyone, root's: avml writes its image 0600 as root, and `a-w` alone left it unreadable to
        the operator (box session 2026-10-22: Volatility and the seal could not open it)."""
        self.root(["chmod", "0444", str(path)], check=True)

    def ask(self, prompt: str) -> str:
        return input(prompt)

    def now(self) -> str:
        return datetime.now().astimezone().isoformat(timespec="seconds")

    def clock(self) -> float:
        return time.monotonic()


# ---------------------------------------------------------------------------------------------- the session
class Session:
    def __init__(self, directory: Path, box: Box):
        self.dir, self.box = Path(directory), box
        self.path = self.dir / "session.json"
        self.doc = json.loads(self.path.read_text()) if self.path.exists() else None
        self.current: dict | None = None          # the running step's record (an interrupt is written into it)

    def log(self, msg: str) -> None:
        line = f"{self.box.now()} {msg}"
        print(line, flush=True)
        if self.dir.is_dir():
            with open(self.dir / "session.log", "a") as f:
                f.write(line + "\n")

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.doc, indent=1) + "\n")
        os.replace(tmp, self.path)

    def begin(self, step: str) -> dict:
        """A step runs once. One that failed before it acted (read the GPU, took an image) may be run again; one that
        failed after it acted is final."""
        if step != "init" and self.doc is None:
            raise Stop(f"{self.dir}: no session here (run init first)")
        steps = self.doc["steps"] if self.doc else {}
        prev = steps.get(step)
        if prev is not None and (prev["pass"] or prev.get("acted")):
            raise Stop(f"step {step} already ran ({'passed' if prev['pass'] else 'FAILED after it acted'}); "
                       "a step runs once")
        if self.doc is not None and self.doc.get("sealed"):
            raise Stop(f"the session is sealed: no step runs after seal ({step} refused)")
        over = [k for k, r in steps.items() if r.get("acted") and not r["pass"]]
        if over and step != "seal":            # a failure after acting ends the session (PR 4-2b-3: armb, vramx)
            raise Stop(f"step {', '.join(over)} failed after it acted: the session is over, only seal runs now")
        for need in REQUIRES[step]:
            if not steps.get(need, {}).get("pass"):
                raise Stop(f"step {step} needs {need} to have passed first")
        rec = {"started": self.box.now(), "pass": False, "gates": {}}
        if self.doc is not None:
            self.doc["steps"][step] = rec
            self.save()
        self.current = rec
        if step not in ("init", "seal"):
            current = {"boot_id": (self.box.read("/proc/sys/kernel/random/boot_id") or "").strip(),
                       "driver": (self.box.read("/sys/module/nvidia/version") or "").strip()}
            expected = {k: self.doc.get("boot", {}).get(k) for k in current}
            self.gate(rec, "selected_boot_unchanged", all(current.values()) and current == expected,
                      {"current": current, "at_init": expected})
        return rec

    def gate(self, rec: dict, name: str, ok: bool, value) -> None:
        rec["gates"][name] = {"ok": bool(ok), "value": value}
        self.log(f"  {'ok  ' if ok else 'FAIL'} {name}: {value}")
        if not ok:
            rec["ended"] = self.box.now()
            self.save()
            raise Stop(f"gate {name} failed: {value}")

    def act(self, rec: dict, what: str) -> None:
        """From here the step has touched the GPU or written an image: a failure is final."""
        rec["acted"] = what
        self.save()

    def end(self, rec: dict) -> None:
        rec["pass"], rec["ended"] = True, self.box.now()
        self.save()

    # -------------------------------------------------------------------------------------- shared checks
    def xid(self) -> tuple[int, list[str]]:
        lines = self.box.dmesg().splitlines()
        return sum(1 for x in lines if XID.search(x)), [x for x in lines if "NVRM" in x or "nvidia-uvm" in x
                                                         or "nvf_rmread" in x]

    def xid_lines(self) -> list[str]:
        return [x for x in self.box.dmesg().splitlines() if XID.search(x)]

    def xid_gate(self, rec: dict, when: str) -> None:
        """No Xid since init. The lines are compared, not counted (gate R125): a kernel-log ring that wrapped during
        the dump could evict a pre-init Xid line while a new one arrived and keep the count. A new line fails; a
        baseline line no longer visible means the ring wrapped past it and the gate cannot vouch — it fails too."""
        n, nv = self.xid()
        base = self.doc["xid0"]
        base_lines = self.doc.get("xid_lines0", [])
        cur = self.xid_lines()
        new = [x for x in cur if x not in set(base_lines)]
        lost = [x for x in base_lines if x not in set(cur)]
        nvrm_new = [x for x in nv if x not in set(self.doc.get("nvrm_lines_init", []))]
        rec.setdefault("nvrm_new", {})[when] = nvrm_new[-20:]
        self.gate(rec, f"xid_{when}", not new and not lost,
                  {"count": n, "at_init": base, "new": new[:5], "baseline_lines_lost": len(lost)})

    def canary_gate(self, rec: dict) -> None:
        pid = self.doc["canary"]["pid"]
        self.gate(rec, "canary_holding", self.box.alive(pid), {"pid": pid, "comm": self.box.comm(pid)})

    def holders_gate(self, rec: dict, at_init: bool = False) -> None:
        """Every process holding /dev/nvidia*: the required ones there, no forbidden one; with --no-desktop, none at
        init (the canary, started after it, holds the GPU from then on)."""
        hs = self.box.holders()
        by = {}
        for pid, comm, _t in hs:
            by.setdefault(f"{comm}/{pid}", 0)
            by[f"{comm}/{pid}"] += 1
        a = self.doc["args"]["init"]
        forbid = re.compile(a["forbid_comm"])
        need = [c for c in a.get("require_comm") or [] if not any(comm == c for _p, comm, _t in hs)]
        bad = sorted(k for k in by if forbid.search(k.rsplit("/", 1)[0]))
        held = sorted(by) if a.get("no_desktop") and at_init else []
        rec["holders"] = by
        self.gate(rec, "nvidia_fd_holders", not need and not bad and not held,
                  {"missing": need, "forbidden": bad, "holders": by,
                   **({"no_desktop": True, "held_at_init": held} if a.get("no_desktop") else {})})

    def image_gates(self, rec: dict, name: str, path: Path, size: int, base: int) -> dict:
        """Size, holes, allocated bytes and the last MiB's non-zero bytes of one VRAM file (llm_capture's gate
        fields). Gates size and holes; returns the fields."""
        st = path.stat() if path.exists() else None
        got = st.st_size if st else None
        self.gate(rec, f"{name}_size", got == size, {"expected": size, "file": got})
        data = file_data_ranges(str(path))
        self.gate(rec, f"{name}_holes_scannable", data is not None,
                  "the filesystem reports holes" if data is not None else "cannot tell holes from data here")
        first_hole = next((a for a, _ in _gaps(data, size)), size)
        g = {"size_ok": True, "first_hole_fb": f"{base + first_hole:#x}", "no_holes": data == [(0, size)],
             "alloc_bytes": st.st_blocks * 512, "last_MiB_nonzero_bytes": _nonzero(path, max(0, size - MiB), size)}
        self.gate(rec, f"{name}_no_holes", g["no_holes"], {"data_ranges": [[hex(a), hex(b)] for a, b in data][:8]})
        return g


def _gaps(data: list[tuple[int, int]], size: int):
    pos = 0
    for a, b in data:
        if a > pos:
            yield pos, a
        pos = b
    if pos < size:
        yield pos, size


def _nonzero(path: Path, lo: int, hi: int) -> int:
    n = 0
    with open(path, "rb") as f:
        f.seek(lo)
        left = hi - lo
        while left > 0:
            b = f.read(min(left, 16 * MiB))
            if not b:
                break
            n += len(b) - b.count(0)
            left -= len(b)
    return n


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(16 * MiB), b""):
            h.update(b)
    return h.hexdigest()


def _hex(s: str) -> int:
    return int(s, 16)


def _band(s: str) -> tuple[int, int]:
    lo, _, hi = s.partition(":")
    return int(lo, 16), int(hi, 16)


# ---------------------------------------------------------------------------------------------- the readers
def layout_file(path: Path) -> tuple[str | None, dict[str, str], dict[str, str]]:
    """An nvf-rmread layout file's schema line, its `meta.<k> <text>` lines and its `<key> 0x<hex>` lines, as text
    (the tool's reader, nvf_rmread_layoutfile.h, is the strict one; the session reads the driver, the writer and the
    page size from it)."""
    try:
        lines = path.read_text().splitlines()
    except (OSError, UnicodeDecodeError):
        return None, {}, {}
    meta, values = {}, {}
    for ln in lines[1:]:
        k, _, v = ln.partition(" ")
        if k.startswith("meta."):
            meta[k[5:]] = v
        else:
            values[k] = v
    return (lines[0] if lines else None), meta, values


_INFO_SETUP = re.compile(r"^setup: owner (\S+), descriptor \[(0x[0-9a-f]+|0), \+(0x[0-9a-f]+|0)\), end "
                         r"(0x[0-9a-f]+|0), fbTotalMemSizeMb (\d+), (\d+) GPU\(s\)", re.MULTILINE)
_INFO_REGION = re.compile(r"^  region (\d+): \[(0x[0-9a-f]+|0+), (0x[0-9a-f]+|0+)\) rsvd (\d+) protected (\d+)$",
                          re.MULTILINE)
_INFO_GPU = re.compile(r"^gpu: pci ([0-9a-f:.]+), id (0x[0-9a-f]+), minor (\d+), device (\d+), "
                       r"subdevice (\d+), verified (0x[0-9a-f]+)$", re.MULTILINE)


def rmread_info(text: str) -> dict:
    """RM's live descriptor and FB region table as `nvf-rmread --info` prints them (PR 4-2b-2's tool printed a zero
    as 0 or 00000000000; 4-2b-3's prints 0x0). Raises ValueError when the lines are not all there."""
    m = _INFO_SETUP.search(text)
    if m is None:
        raise ValueError("nvf-rmread --info printed no `setup:` line")
    regions = [{"base": int(r[2], 16), "end": int(r[3], 16), "bRsvdRegion": int(r[4]), "bProtected": int(r[5])}
               for r in _INFO_REGION.finditer(text)]
    numbers = [int(r[1]) for r in _INFO_REGION.finditer(text)]
    if not regions or numbers != list(range(len(regions))):
        raise ValueError(f"nvf-rmread --info printed regions {numbers}, not 0 to n-1")
    result = {"owner": m[1], "desc_base": int(m[2], 16), "fb_size": int(m[3], 16), "end": int(m[4], 16),
              "fbTotalMemSizeMb": int(m[5]), "gpus": int(m[6]), "regions": regions}
    gpu = list(_INFO_GPU.finditer(text))
    if len(gpu) > 1:
        raise ValueError("nvf-rmread printed more than one GPU identity")
    if gpu:
        g = gpu[0]
        result["gpu"] = {"pci": normalize_pci(g[1]), "gpuId": int(g[2], 16), "minor": int(g[3]),
                         "device": int(g[4]), "subdevice": int(g[5]), "verified": int(g[6], 16)}
    return result


def check_rmread_info(live: dict, table: list[dict], fb_total_mb, bound: int, target: dict | None = None) -> list[str]:
    """Why RM's live state, as the module read it once loaded, is not the facts' the bound came from, or cannot hold
    the session's images ([] = it is and it can): the same region table, field by field; one GPU, of the facts' size;
    a descriptor that starts at 0 (file offset + 0 = FB address) and reaches the bound."""
    why = []
    if live["desc_base"] != 0:
        why.append(f"RM's descriptor starts at {live['desc_base']:#x}, not at 0")
    if live["desc_base"] + live["fb_size"] < bound:
        why.append(f"RM's descriptor ends at {live['desc_base'] + live['fb_size']:#x}, below the bound {bound:#x}")
    if target:
        gpu = live.get("gpu") or {}
        for k in ("pci", "gpuId"):
            if gpu.get(k) != target.get(k) or target.get(k) is None:
                why.append(f"selected GPU {k}: RM {gpu.get(k)!r}, facts {target.get(k)!r}")
        if gpu.get("verified") != target.get("gpuId") or gpu.get("verified") is None:
            why.append("kernel-verified GPU id differs from the selected GPU's facts")
        if live["gpus"] < 1:
            why.append("the module counts no GPUs")
    elif live["gpus"] != 1:
        why.append(f"the module counts {live['gpus']} GPUs (one expected)")
    if live["fbTotalMemSizeMb"] != fb_total_mb:
        why.append(f"fbTotalMemSizeMb: RM {live['fbTotalMemSizeMb']}, the facts {fb_total_mb!r}")
    if len(live["regions"]) != len(table):
        why.append(f"RM has {len(live['regions'])} FB regions, the facts {len(table)}")
    for n, (r, f) in enumerate(zip(live["regions"], table)):
        end = f["limit"] + 1 if isinstance(f["limit"], int) else None
        for k, here, there in (("base", r["base"], f["base"]), ("end", r["end"], end),
                               ("bRsvdRegion", r["bRsvdRegion"], f["bRsvdRegion"]),
                               ("bProtected", r["bProtected"], f["bProtected"])):
            if here != there:
                show = (lambda v: f"{v:#x}" if isinstance(v, int) else repr(v)) if k in ("base", "end") else repr
                why.append(f"region {n} {k}: RM {show(here)}, the facts {show(there)}")
    return why


def compare_images(a: Path, b: Path, size: int, table: list[dict], page: int, first: int = 16,
                   block: int = 16 * MiB) -> dict:
    """[0, size) of two images of the same FB range (file offset = FB address), page by page: how many pages
    differ, in which FB region (the facts' table), and the first `first` of them. Reported, not judged. The files
    are read `block` bytes at a time (a whole number of pages)."""
    bases = [r["base"] for r in table]
    block = max(page, block // page * page)
    differ, firsts, by = 0, [], {}
    with open(a, "rb") as fa, open(b, "rb") as fb:
        off = 0
        while off < size:
            x, y = fa.read(min(block, size - off)), fb.read(min(block, size - off))
            if not x or len(x) != len(y):
                raise ValueError(f"{a.name} and {b.name} do not both hold [{off:#x}, {size:#x})")
            if x != y:
                mx, my = memoryview(x), memoryview(y)
                for p in range(0, len(x), page):
                    if mx[p:p + page] != my[p:p + page]:
                        differ += 1
                        if len(firsts) < first:
                            firsts.append(f"{off + p:#x}")
                        n = str(bisect.bisect_right(bases, off + p) - 1)
                        by[n] = by.get(n, 0) + 1
            off += len(x)
    return {"bytes": size, "page": page, "pages": -(-size // page), "differing_pages": differ,
            "differing_pages_by_region": by, "first_differing": firsts}


def _init_rmread(s: "Session", rec: dict, a, kern: str, nvrm: str, tools: dict) -> dict:
    """init's gates for nvf-rmread: the three files by hash, the module's fields (vermagic: the running kernel), not
    loaded yet, and the layout file's schema, driver and writer. Returns what later steps check against."""
    r: dict = {}
    for key, path, want in (("ko", a.rmread_ko, a.rmread_ko_sha256), ("tool", a.rmread_tool, a.rmread_tool_sha256),
                            ("layout", a.rmread_layout, a.rmread_layout_sha256)):
        p = Path(path).resolve()
        got = _sha256(p) if p.is_file() else None
        tools[str(p)] = got
        s.gate(rec, f"rmread_{key}_sha256", got == want.lower(), {"path": str(p), "expected": want, "file": got})
        r[key], r[f"{key}_sha256"] = str(p), got
    mi = s.box.modinfo(r["ko"])
    r["module"], r["vermagic"], r["srcversion"] = mi.get("name"), mi.get("vermagic"), mi.get("srcversion")
    s.gate(rec, "rmread_ko_modinfo", bool(r["module"]) and bool(r["srcversion"]),
           {"name": r["module"], "srcversion": r["srcversion"]})
    vm = (r["vermagic"] or "").split()
    s.gate(rec, "rmread_ko_vermagic", bool(vm) and vm[0] == kern, {"vermagic": r["vermagic"], "running": kern})
    state = s.box.read(f"/sys/module/{r['module']}/initstate")
    s.gate(rec, "rmread_not_loaded", state is None,
           {"module": r["module"], "initstate": None if state is None else state.strip()})
    schema, meta, values = layout_file(Path(r["layout"]))
    page = values.get("tool.RM_PAGE_SIZE")
    try:
        page_ok = page.startswith("0x") and int(page, 16) > 0 and not int(page, 16) & (int(page, 16) - 1)
    except (AttributeError, ValueError):
        page_ok = False
    s.gate(rec, "rmread_layout_schema", schema == rmread_layout.SCHEMA and page_ok,
           {"first_line": schema, "expected": rmread_layout.SCHEMA, "tool.RM_PAGE_SIZE": page})
    key = identity.driver_build(nvrm) or {}
    loaded = {"flavor": key.get("flavor"), "arch": key.get("arch"), "tag": key.get("version"), "build": key.get("build")}
    lay = {k: meta.get(k) for k in loaded}
    s.gate(rec, "rmread_layout_driver", lay == loaded and lay["tag"] == a.driver,
           {"layout": lay, "loaded": loaded, "nvrm": nvrm, "driver": a.driver})
    writer = _sha256(Path(rmread_layout.__file__))
    s.gate(rec, "rmread_layout_writer", meta.get("writer_sha256") == writer,
           {"layout": meta.get("writer_sha256"), "this_commit": writer})
    r["layout_meta"] = meta
    r["rm_page_size"] = page
    return r


def reader_files_unchanged(s: "Session", rec: dict, when: str = "") -> None:
    """nvf-rmread's three files still init's (hashed again: a step may run hours after init, and they live in a build
    directory). Before a step loads the module, also no copy of it loaded; after its reads (when "_after"), the
    files the reads ran are still the ones hashed."""
    r = s.doc["readers"]["rmread"]
    for key in RMREAD_FILES:
        p = Path(r[key])
        got = _sha256(p) if p.is_file() else None
        s.gate(rec, f"rmread_{key}_unchanged{when}", got == r[f"{key}_sha256"],
               {"path": r[key], "at_init": r[f"{key}_sha256"], "now": got})
    if not when:
        state = s.box.read(f"/sys/module/{r['module']}/initstate")
        s.gate(rec, "rmread_not_loaded", state is None,
               {"module": r["module"], "initstate": None if state is None else state.strip()})


def dumper_unchanged(s: "Session", rec: dict) -> None:
    """Before a step reads with the dumper: the dumper is still the file init hashed."""
    path = s.doc["args"]["init"]["dumper"]
    want = s.doc["tools"].get(path)
    got = _sha256(Path(path)) if Path(path).is_file() else None
    s.gate(rec, "dumper_unchanged", got is not None and got == want, {"path": path, "at_init": want, "now": got})


def avml_unchanged(s: "Session", rec: dict, when: str = "") -> None:
    path = s.doc["args"]["init"]["avml"]
    want = s.doc["tools"].get(path)
    got = _sha256(Path(path)) if Path(path).is_file() else None
    s.gate(rec, f"avml_unchanged{when}", got is not None and got == want,
           {"path": path, "at_init": want, "now": got})


def _bound_table(s: "Session") -> tuple[list[dict] | None, str | None]:
    """The FB region table the bound was taken from (facts1, hashed again), or why it cannot be had."""
    fj = s.dir / "facts1" / "nvidia_facts.json"
    got = _sha256(fj) if fj.is_file() else None
    if got != s.doc["bound"]["facts_sha256"]:
        return None, f"{fj.name} is not the facts the bound came from (sha256 {got}, at bound {s.doc['bound']['facts_sha256']})"
    return regions(json.loads(fj.read_text()), s.doc["args"]["init"].get("gpu_pci"))[1], None


def _live_against_facts(s: "Session", text: str) -> tuple[dict | None, list[str]]:
    """RM's live descriptor and table as the tool printed them (its --info, or the head of a read run's log), and why
    they are not the bound's facts' ([] = they are)."""
    why: list[str] = []
    live = None
    try:
        live = rmread_info(text)
    except ValueError as e:
        why.append(str(e))
    table, bad = _bound_table(s)
    if bad:
        why.append(bad)
    if live is not None and table is not None:
        target = s.doc["gpu"] if s.doc["args"]["init"].get("gpu_pci") else None
        why += check_rmread_info(live, table, s.doc["gpu"].get("fbTotalMemSizeMb"), _hex(s.doc["bound"]["bound"]), target)
    return live, why


def rmread_run_gate(s: "Session", rec: dict, name: str, ran: dict) -> None:
    """A read run's own SETUP (the tool prints RM's table and descriptor on every run, to <image>.log) saw the facts'
    table too: the --info check, repeated for the run that wrote `name`."""
    if ran.get("reader") != "rmread":
        return
    # A complete, dense file does not establish successful fsync/close. This
    # client's nonzero status is a failure in addition to the evidence gates.
    s.gate(rec, f"{name}_reader_exit", ran.get("exit") == 0, {"exit": ran.get("exit")})
    log = s.dir / ran["log"]
    _live, why = _live_against_facts(s, log.read_text(errors="replace") if log.is_file() else "")
    s.gate(rec, f"{name}_regions_are_the_facts", not why, why or f"{ran['log']}: the facts' table")


def _unload(s: "Session", rec: dict, r: dict, gate: bool) -> None:
    """rmmod, retried while the module is in use (an interrupted tool still finishing its last read), and recorded in
    the step's record either way: a gate when nothing else failed, a gate entry saved without stopping otherwise."""
    log = rec.setdefault("rmread", {})
    state = s.box.read(f"/sys/module/{r['module']}/initstate")
    if state is None:
        log["rmmod"] = {"exit": None, "note": "not loaded", "still_loaded": False, "attempts": 0}
    else:
        for attempt in range(1, UNLOAD_TRIES + 1):
            res = s.box.rmmod(r["module"])
            state = s.box.read(f"/sys/module/{r['module']}/initstate")
            if state is None or attempt == UNLOAD_TRIES:
                break
            s.box.pause(UNLOAD_WAIT_S)
        log["rmmod"] = {"exit": res.returncode, "stderr": (res.stderr or "").strip()[-400:],
                        "still_loaded": state is not None, "attempts": attempt}
    if gate:
        s.gate(rec, "rmread_unloaded", state is None, log["rmmod"])
        return
    rec["gates"]["rmread_unloaded"] = {"ok": state is None, "value": log["rmmod"]}
    s.save()
    s.log(f"  {'ok  ' if state is None else 'FAIL'} rmread_unloaded: {log['rmmod']}")
    if state is not None:
        s.log(f"  {r['module']} is still loaded after rmmod: unload it (sudo rmmod {r['module']}) before anything else")


@contextmanager
def reader_loaded(s: "Session", rec: dict, which: str, step: str, act: str):
    """The reader ready for the step's reads, for the length of the block; `act` is recorded (s.act) once the GPU or
    the kernel has been touched. The dumper needs nothing here. nvf-rmread: insmod (a refused one loads nothing, so
    the step may run again), the loaded module's srcversion the file's, then `--info` before any read: RM's live
    region table must be the facts' the bound came from and its descriptor must start at 0 and hold the bound; then
    no new Xid line (--info took RM's locks and made an allocation). After the reads, the three files still the ones
    hashed. The module is unloaded when the block ends, however it ends (an interrupt too); a failed unload is a gate
    when nothing else failed, and recorded otherwise."""
    if which != "rmread":
        s.act(rec, act)
        yield
        return
    r, b = s.doc["readers"]["rmread"], s.box
    try:
        res = b.insmod(r["ko"])
        rec.setdefault("rmread", {})["insmod"] = {"exit": res.returncode, "stderr": (res.stderr or "").strip()[-400:]}
        state = b.read(f"/sys/module/{r['module']}/initstate")
        src = (b.read(f"/sys/module/{r['module']}/srcversion") or "").strip() or None
        value = {"module": r["module"], "srcversion": src, "file": r["srcversion"], "insmod_exit": res.returncode}
        if state is None:                       # nothing was loaded: the step has not acted
            s.gate(rec, "rmread_loaded", False, value)
        s.act(rec, act)
        s.gate(rec, "rmread_loaded", src is not None and src == r["srcversion"], value)
        info = b.rmread_info(r["tool"], r["layout"], **selected_args(s))
        out = s.dir / f"rmread_info_{step}.txt"
        out.write_text(info.stdout + info.stderr + f"exit {info.returncode}\n")
        rec["rmread"]["info"] = {"file": out.name, "exit": info.returncode}
        live, why = _live_against_facts(s, info.stdout)
        if info.returncode != 0:
            why.append(f"nvf-rmread --info exited {info.returncode}")
        s.gate(rec, "rmread_regions_are_the_facts", not why, why or {
            "descriptor": [f"{live['desc_base']:#x}", f"{live['fb_size']:#x}"], "regions": len(live["regions"]),
            "bound": s.doc["bound"]["bound"], "owner": live["owner"]})
        s.xid_gate(rec, "after_info")
        yield
        reader_files_unchanged(s, rec, "_after")
    except BaseException:
        _unload(s, rec, r, gate=False)
        raise
    else:
        _unload(s, rec, r, gate=True)


def read_part(s: "Session", which: str, start: int, length: int, out: Path) -> dict:
    """Record one read. rmread_run_gate also requires this client's successful exit;
    the legacy external dumper retains its file and kernel-log verdicts."""
    b, a = s.box, s.doc["args"]["init"]
    if which == "dumper":
        return {"reader": "dumper", "exit": b.dump(a["dumper"], a["dumper_libdir"], start, length, out)}
    r = s.doc["readers"]["rmread"]
    log = out.with_name(out.name + ".log")
    return {"reader": "rmread", "exit": b.rmread(r["tool"], r["layout"], start, length, out, log, **selected_args(s)),
            "log": log.name}


def start_part(s: "Session", which: str, start: int, length: int, out: Path):
    """read_part, started and left running (arm B): the caller waits on what it returns."""
    b, a = s.box, s.doc["args"]["init"]
    if which == "dumper":
        return b.dump_start(a["dumper"], a["dumper_libdir"], start, length, out)
    r = s.doc["readers"]["rmread"]
    return b.rmread_start(r["tool"], r["layout"], start, length, out, out.with_name(out.name + ".log"), **selected_args(s))


def selected_args(s: "Session") -> dict:
    pci = s.doc["args"]["init"].get("gpu_pci")
    return {"gpu_pci": pci} if pci else {}


def disk_gate(s: "Session", rec: dict, need: int) -> None:
    reserve = (s.doc.get("storage") or {}).get("reserve_bytes", 0)
    free = s.box.free(s.dir)
    s.gate(rec, "disk_free", free >= need + reserve,
           {"free": free, "need": need + reserve, "capture_bytes": need, "reserve_bytes": reserve})


def smi_target(xml: str, pci: str) -> dict:
    matches = []
    for gpu in ET.fromstring(xml).findall("gpu"):
        address = normalize_pci(gpu.findtext("pci/pci_bus_id") or gpu.get("id") or "")
        if address == pci:
            uuid = gpu.findtext("uuid") or ""
            minor = int(gpu.findtext("minor_number") or "-1")
            total = gpu.findtext("fb_memory_usage/total") or ""
            if not re.fullmatch(r"GPU-[0-9a-fA-F-]{36}", uuid) or minor < 0 or not re.fullmatch(r"\d+ MiB", total):
                raise ValueError("nvidia-smi has incomplete identity or memory size for the selected GPU")
            matches.append({"pci": pci, "uuid": uuid.lower(), "minor": minor,
                            "reported_memory_bytes": int(total.split()[0]) * MiB})
    if len(matches) != 1:
        raise ValueError(f"nvidia-smi lists {len(matches)} matches for {pci}")
    return matches[0]


def part_running(proc) -> bool:
    """Whether what start_part started is still running (a Tee's command, or the dumper's Popen)."""
    p = getattr(proc, "proc", proc)
    return p.poll() is None


def stop_part(proc) -> None:
    """Stop what start_part started (R-b A-L1: arm B's avml interrupted or failing left the reader running, and the
    module could not be unloaded under it). A Tee stops its command and closes its log; a plain process (the dumper)
    gets SIGINT, then SIGTERM, as Tee.stop does."""
    if hasattr(proc, "stop"):
        proc.stop()
        if hasattr(proc, "copier"):
            proc.wait()
        return
    for sig in (signal.SIGINT, signal.SIGTERM):
        if proc.poll() is not None:
            return
        try:
            proc.send_signal(sig)
            proc.wait(timeout=Tee.STOP_S)
            return
        except subprocess.TimeoutExpired:
            continue
        except OSError:
            return


# ---------------------------------------------------------------------------------------------- the steps
def step_init(s: Session, a) -> None:
    b = s.box
    redo = s.doc is not None and not s.doc["steps"].get("init", {}).get("pass") and list(s.doc["steps"]) == ["init"]
    if s.dir.exists() and any(s.dir.iterdir()) and not redo:
        raise Stop(f"{s.dir} exists and is not empty: a session starts in a new directory")
    if not s.dir.parent.is_dir():
        raise Stop(f"{s.dir.parent} does not exist (is the dump drive mounted?)")
    on_root = b.on_root_fs(s.dir.parent)
    if on_root and not a.allow_root_filesystem:
        raise Stop(f"{s.dir.parent} is on the root filesystem: images go on the dump drive, nothing large on /")
    s.dir.mkdir(mode=0o700, exist_ok=True)
    # This also restricts an existing empty directory or a retried init. Some
    # root-owned capture files must become readable by the operator at seal.
    s.dir.chmod(0o700)
    # Hash and later execute the same file, including when the supplied spelling
    # is relative or contains no slash (sudo may use a different PATH).
    a.avml = str(Path(a.avml).resolve())
    args = {k: v for k, v in vars(a).items() if k not in ("func", "session")}
    s.doc = {"schema": SCHEMA, "cell": a.cell, "created": b.now(), "dir": str(s.dir), "args": {"init": args},
             "steps": {}}
    rec = s.begin("init")
    reserve = a.disk_reserve_gib * (1 << 30) if a.allow_root_filesystem else 0
    s.doc["storage"] = {"root_filesystem": on_root, "explicit_root_opt_in": a.allow_root_filesystem,
                        "reserve_bytes": reserve}
    s.log(f"init {a.cell} in {s.dir}")
    try:
        revision = b.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True)
        status = b.run(["git", "-C", str(REPO), "status", "--porcelain"], capture_output=True, text=True)
    except OSError as error:
        s.gate(rec, "repo_provenance", False, {"error": str(error)})
    s.gate(rec, "repo_provenance", revision.returncode == 0 and status.returncode == 0
           and bool(revision.stdout.strip()),
           {"revision_exit": revision.returncode, "status_exit": status.returncode,
            "revision_error": revision.stderr, "status_error": status.stderr})
    commit, dirty = revision.stdout.strip(), status.stdout.strip()
    s.doc["repo"] = {"path": str(REPO), "commit": commit, "dirty": bool(dirty)}
    s.doc["reader"] = a.reader
    tools = {}
    readers: dict = {}
    for name, path, want in (("avml", a.avml, a.avml_sha256), ("dumper", a.dumper, a.dumper_sha256)):
        if path is None:                        # no dumper: an rmread session that runs no vramx with the dumper
            continue
        got = _sha256(Path(path)) if Path(path).is_file() else None
        tools[path] = got
        s.gate(rec, f"{name}_sha256", got == want.lower(), {"path": path, "expected": want, "file": got})
    s.doc["tools"] = tools
    if a.dumper is not None:
        nvml = b.resolve_lib(a.dumper, a.dumper_libdir, "libnvidia-ml.so.1")
        s.gate(rec, "dumper_nvml", bool(nvml) and nvml.endswith(f".so.{a.driver}"),
               {"libdir": a.dumper_libdir, "libnvidia-ml.so.1": nvml, "must end": f".so.{a.driver}"})
        tools[nvml] = _sha256(Path(nvml))
        readers["dumper"] = {"dumper": a.dumper, "sha256": tools[a.dumper], "libdir": a.dumper_libdir}
    kern = b.run(["uname", "-r"], capture_output=True, text=True).stdout.strip()
    s.gate(rec, "kernel", kern == a.kernel, {"expected": a.kernel, "running": kern})
    drv = (b.read("/sys/module/nvidia/version") or "").strip() or None
    s.gate(rec, "driver", drv == a.driver, {"expected": a.driver, "loaded": drv})
    boot = {"uptime_s": b.run(["uptime", "-s"], capture_output=True, text=True).stdout.strip(),
            "boot_id": (b.read("/proc/sys/kernel/random/boot_id") or "").strip(), "kernel": kern, "driver": drv,
            "nvrm": ((b.read("/proc/driver/nvidia/version") or "").splitlines() or [""])[0].strip()}
    for mod in ("nvidia", "nvidia_uvm"):
        boot[f"{mod}_srcversion"] = (b.read(f"/sys/module/{mod}/srcversion") or "").strip() or None
    s.doc["boot"] = boot
    if a.rmread_ko is not None:
        readers["rmread"] = _init_rmread(s, rec, a, kern, boot["nvrm"], tools)
    s.doc["readers"] = readers
    if a.nvidia_profile:
        from nvforensics.profile import Profile, ProfileError
        try:
            profile = Profile.load(a.nvidia_profile)
            build = identity.driver_build(boot["nvrm"])
            if not profile.matches(build):
                raise ValueError("NVIDIA profile does not match the loaded driver build")
            paths = [profile.root / "profile.json", *(profile.path(k) for k in profile.doc["files"])]
            s.doc["profile"] = {"root": str(profile.root.resolve()), "files": {str(p.resolve()): _sha256(p) for p in paths}}
        except (ValueError, OSError, ProfileError) as e:
            s.gate(rec, "nvidia_profile", False, str(e))
        s.gate(rec, "nvidia_profile", True, {"path": str(profile.root), "key": profile.key})
    lib = [] if a.dumper_libdir is None else ["env", f"LD_LIBRARY_PATH={a.dumper_libdir}"]
    smi = b.run([*lib, "nvidia-smi", "-q", "-x"], capture_output=True, text=True)
    (s.dir / "nvidia_smi_init.xml").write_text(smi.stdout)
    s.doc["nvidia_smi"] = {"exit": smi.returncode, "stderr": (smi.stderr or "").strip()[-400:],
                           "libdir": a.dumper_libdir}
    s.doc["memtotal"] = b.memtotal()
    if a.gpu_pci:
        try:
            if smi.returncode != 0:
                raise ValueError(f"nvidia-smi exited {smi.returncode}")
            s.doc["target"] = smi_target(smi.stdout, a.gpu_pci)
        except (ValueError, ET.ParseError) as e:
            s.gate(rec, "gpu_selection", False, str(e))
        s.gate(rec, "gpu_selection", True, s.doc["target"])
    if a.allow_root_filesystem:
        # Includes both RAM images plus space for VRAM. NVML's number estimates
        # disk demand only; it never supplies the read bound.
        estimate = (s.doc.get("target") or {}).get("reported_memory_bytes", 0)
        disk_gate(s, rec, int(2 * s.doc["memtotal"] * RAM_FREE_FACTOR) + 2 * estimate)
    base = b.kallsyms("g_clientListBehindGpusLock")
    s.gate(rec, "kallsyms_base", bool(base), None if base is None else f"{base:#x}")   # 0: kptr_restrict hid it
    s.doc["base"] = f"{base:#x}"
    n, nv = s.xid()
    s.doc["xid0"], s.doc["nvrm_lines0"] = n, len(nv)
    s.doc["xid_lines0"], s.doc["nvrm_lines_init"] = s.xid_lines(), nv[-200:]     # the lines, for the gates (R125)
    s.log(f"  Xid lines in dmesg at init: {n}")
    s.holders_gate(rec, at_init=True)
    s.end(rec)
    s.log(f"init passed: boot {boot['uptime_s']}, base {s.doc['base']}, MemTotal {s.doc['memtotal']:,} B, reader "
          f"{a.reader}" + (f" (vramx: {', '.join(x for x in readers if x != a.reader)})" if len(readers) > 1 else ""))


def step_canary(s: Session, a) -> None:
    rec = s.begin("canary")
    p = s.dir / "canary.json"
    s.gate(rec, "manifest_present", p.is_file(), str(p))
    try:
        man = canary_rules.load_manifest(p)
    except ValueError as e:
        s.gate(rec, "manifest_valid", False, str(e))
    s.doc["canary"] = {"manifest": str(p), "sha256": _sha256(p), "run_id": man["run_id"], "pid": int(man["pid"]),
                       "matrix": man.get("matrix"), "buffers": len(man["buffers"]), "totals": man.get("totals"),
                       "libcuda": man.get("libcuda")}
    lib = (man.get("libcuda") or {}).get("path") or ""
    drv = s.doc["args"]["init"]["driver"]
    target = s.doc.get("target")
    if target:
        dev = man.get("device") or {}
        s.gate(rec, "canary_gpu", dev.get("pci") == target["pci"] and dev.get("uuid", "").lower() == target["uuid"],
               {"canary": dev, "target": target})
    s.gate(rec, "canary_libcuda", lib.endswith(f".so.{drv}"), {"libcuda": lib, "must end": f".so.{drv}"})
    s.canary_gate(rec)
    s.holders_gate(rec)
    s.end(rec)
    s.log(f"canary passed: run {man['run_id']}, pid {man['pid']}, {len(man['buffers'])} buffers")


def _ram(s: Session, step: str, name: str) -> None:
    rec = s.begin(step)
    b, out = s.box, s.dir / name
    s.xid_gate(rec, "before")
    s.canary_gate(rec)
    need = int(s.doc["memtotal"] * RAM_FREE_FACTOR)
    disk_gate(s, rec, need)
    avml_unchanged(s, rec)
    s.act(rec, f"avml {name}")
    t0, c0 = b.now(), b.clock()
    exit_code = b.avml(s.doc["args"]["init"]["avml"], out)
    t1, sec = b.now(), b.clock() - c0
    size = out.stat().st_size if out.exists() else None
    rec["image"] = {"file": name, "bytes": size, "times": [t0, t1], "seconds": round(sec, 1), "exit": exit_code}
    s.xid_gate(rec, "after")                 # first after the read: every other gate failing still leaves its verdict
    s.gate(rec, "avml_exit", exit_code == 0, {"exit": exit_code})
    avml_unchanged(s, rec, "_after")
    s.gate(rec, "ram_size", size is not None and size >= s.doc["memtotal"], {"bytes": size,
                                                                             "memtotal": s.doc["memtotal"]})
    s.canary_gate(rec)
    b.seal_file(out)
    s.end(rec)
    s.log(f"{step} passed: {name} {size:,} B in {sec:.0f} s")


def step_ram1(s: Session, a) -> None:
    _ram(s, "ram1", "ram1.lime")


def step_ram2(s: Session, a) -> None:
    _ram(s, "ram2", "ram2.lime")


def _norm(v):
    """Hex strings as numbers: facts documents from different commits may render a field either way."""
    if isinstance(v, str) and v.lower().startswith("0x"):
        try:
            return int(v, 16)
        except ValueError:
            return v
    return v


def fact_pci(gpu: dict) -> str:
    raw = _norm((gpu.get("busInfo") or {}).get("nvDomainBusDeviceFunc"))
    if not isinstance(raw, int) or not 0 <= raw < 1 << 64:
        raise ValueError("facts have no readable GPU PCI address")
    # RM's packed field stores the PCI slot; it does not store the function.
    return normalize_pci(f"{raw >> 32:04x}:{(raw >> 8) & 255:02x}:{raw & 255:02x}.0")


def selected_fact(facts: dict, pci: str | None = None) -> dict:
    gpus = facts.get("gpus") or []
    if pci:
        gpus = [g for g in gpus if fact_pci(g) == pci]
        if len(gpus) != 1:
            raise ValueError(f"facts list {len(gpus)} GPUs at {pci} (one expected)")
    elif len(gpus) != 1:
        raise ValueError(f"facts list {len(gpus)} GPUs (one expected)")
    return gpus[0]


def regions(facts: dict, pci: str | None = None) -> tuple[dict, list[dict]]:
    """The selected GPU's identity and FB regions. An omitted selector requires exactly one GPU."""
    g = selected_fact(facts, pci)
    mm = g.get("memoryManager") or {}
    ram = mm.get("Ram") or {}
    ident = {k: _norm(v) for k, v in (("halImpl", g.get("halImpl")), ("chipId0", g.get("chipId0")),
                                      ("chipId1", g.get("chipId1")), ("fbTotalMemSizeMb", ram.get("fbTotalMemSizeMb")),
                                      ("reservedMemSize", ram.get("reservedMemSize")),
                                      ("numFBRegions", ram.get("numFBRegions")))}
    if pci:
        gid = _norm(g.get("gpuId"))
        guuid = g.get("gpuUuid") or {}
        if not isinstance(gid, int) or not 0 <= gid < 1 << 32 or guuid.get("isInitialized") not in (True, 1):
            raise ValueError("selected GPU facts have no valid GPU id / initialized UUID")
        try:
            uid = "gpu-" + str(uuid.UUID(guuid.get("uuid") or ""))
        except ValueError:
            raise ValueError("selected GPU facts have no valid UUID") from None
        ident.update(pci=pci, gpuId=gid, uuid=uid)
    table = [{k: _norm(r.get(k)) for k in REGION_KEYS} for r in mm.get("fbRegion") or []]
    if not table:
        raise ValueError("facts hold no FB region table")
    for n, r in enumerate(table):
        bad = [k for k in ("base", "limit") if not isinstance(r[k], int)]
        if bad:
            raise ValueError(f"FB region {n} has no numeric {' / '.join(bad)} ({', '.join(repr(r[k]) for k in bad)}): "
                             "the facts document cannot bound a dump")
    return ident, table


def boot_id_of_manifest(path: Path, manifest: dict) -> tuple[str | None, str]:
    """The boot id a reference capture's manifest was taken on, and where it was read: the manifest's own `boot_id`
    (sessions from the Stage 3 gate on), else the session document the manifest names beside it (`session`: a
    session.py capture before the gate kept the boot id only there, `boot.boot_id` — the 2.6 canary capture). None
    when neither records it (the 2026-10-14 captures): such a reference cannot be tied (review of the gate's G4-3)."""
    if manifest.get("boot_id"):
        return manifest["boot_id"], "manifest"
    name = manifest.get("session")
    sp = Path(path).parent / name if name else None
    if sp is not None and sp.is_file():
        b = (json.loads(sp.read_text()).get("boot") or {}).get("boot_id")
        if b:
            return b, f"{name} beside the manifest"
    return None, "not recorded"


def boot_id_of_facts(facts: dict) -> str | None:
    """The boot id linux.nvidia.facts read from its RAM image (`kernel.boot_id`, the kernel's sysctl_bootid), or
    None for a document from a plugin that did not record it."""
    k = facts.get("kernel") or {}
    return k.get("boot_id") or None


def compare_boots(facts: dict, ref: dict, pci: str | None = None) -> list[str]:
    """What differs between this boot's GPU identity and FB region table and the reference boot's ([] = same)."""
    (i1, t1), (i0, t0) = regions(facts, pci), regions(ref, pci)
    diff = [f"{k}: {i1[k]!r} here, {i0[k]!r} on the reference boot" for k in i1 if i1[k] != i0[k]]
    if len(t1) != len(t0):
        diff.append(f"{len(t1)} FB regions here, {len(t0)} on the reference boot")
    for n, (r1, r0) in enumerate(zip(t1, t0)):
        diff += [f"region {n} {k}: {r1[k]!r} here, {r0[k]!r} on the reference boot" for k in REGION_KEYS
                 if r1[k] != r0[k]]
    return diff


def check_bound(bound: int, split: int, band: tuple[int, int], ref_bound: int, table: list[dict]) -> list[str]:
    """Why a bound/split/band cannot be used ([] = usable)."""
    why = []
    if bound > ref_bound:
        why.append(f"bound {bound:#x} is above the reference boot's {ref_bound:#x}")
    if not 0 < split < bound:
        why.append(f"split {split:#x} must lie in (0, bound)")
    for name, v in (("bound", bound), ("split", split)):
        if v % (64 << 10):
            why.append(f"{name} {v:#x} is not 64 KiB aligned (the region table's granularity)")
    lo, hi = band
    if not split <= lo < hi <= bound:
        why.append(f"instance-block band [{lo:#x}, {hi:#x}) must lie in the tail [{split:#x}, {bound:#x})")
    top = max(r["limit"] for r in table) + 1
    if bound > top:
        why.append(f"bound {bound:#x} is above the framebuffer's last region ({top:#x})")
    return why


HEAP_PREMISE = ("the heap's end limits the bound only as far as the table's bInternalHeap flags are CPU-RM's own: on a "
                "GSP client RM copies GSP's table with bInternalHeap cleared (mem_mgr_gsp_client.c) and sets it only on "
                "what it carves from regions GSP left unreserved; a table that flagged a faulting region as heap would "
                "pass (R-b review of G4 PR 1, LOW-1)")


def first_boot_bound(table: list[dict], wpr: dict | None) -> tuple[int | None, list[str], dict]:
    """The bound on a boot with no reference (rule (i)): the base of the run of reserved regions that ends at the top
    of the framebuffer, from this boot's own table, limited from above by RM's internal heap (the run must reach down
    to the heap's end: no unreserved region between them) and checked for consistency against the GSP WPR metadata of
    the same RAM image (facts' gsp.wpr_meta: valid, fbSize the table's end, the GSP region from gspFwRsvdStart at or
    above the bound).
    Returns (the bound or None, why it cannot be used, what was checked)."""
    why: list[str] = []
    pos = 0
    for n, r in enumerate(table):
        if r["base"] != pos:
            why.append(f"region {n} starts at {r['base']:#x}, not at {pos:#x}: the regions do not tile the framebuffer "
                       "(a gap, an overlap or out of order)")
            break
        if r["limit"] < r["base"]:
            why.append(f"region {n} ends ({r['limit']:#x}) before it starts ({r['base']:#x})")
            break
        pos = r["limit"] + 1
    run = []
    for n in range(len(table) - 1, -1, -1):
        if not table[n]["bRsvdRegion"]:
            break
        run.insert(0, n)
    bound = table[run[0]]["base"] if run and not why else None
    if not run:
        why.append(f"the top region ({len(table) - 1}) is not reserved: no reserved run ends at the top")
    fb_end = f"{pos:#x}" if not why else None
    # The limit from above (G4, R-b A-M1): the WPR page bounds the run only by the GSP region, and every recorded fault
    # (570, region 5) lies below that. What keeps the faulting range out is that the run reaches down to RM's internal
    # heap: every region between the heap's end and the top must be in it. A table that leaves a region above the heap
    # unreserved, or marks no heap, gives a bound nothing in the image limits from above: refused.
    heap = [n for n, r in enumerate(table) if r.get("bInternalHeap")]
    heap_end = table[heap[-1]]["limit"] + 1 if heap else None
    if not heap:
        why.append("the table marks no region as RM's internal heap (bInternalHeap): nothing limits the reserved run "
                   "from below the GSP region")
    elif heap != list(range(heap[0], heap[-1] + 1)):
        why.append(f"the regions marked RM's internal heap ({heap}) are not one run: the heap's end is not defined")
    elif bound is not None and bound > heap_end:
        why.append(f"the reserved run starts at {bound:#x}, above the end of RM's internal heap {heap_end:#x} (region "
                   f"{heap[-1]}): regions {list(range(heap[-1] + 1, run[0]))} between the heap and the run are not "
                   "reserved, and a faulting range can lie there")
    checked: dict = {"rule": "first-boot", "fb_end": fb_end, "reserved_run": run,
                     "bound": f"{bound:#x}" if bound is not None else None, "internal_heap": heap,
                     "heap_end": f"{heap_end:#x}" if heap_end is not None else None,
                     "heap_premise": HEAP_PREMISE}
    w = wpr if isinstance(wpr, dict) else {}
    checked["wpr_meta"] = {k: w.get(k) for k in ("valid", "why", "fbSize", "gspFwRsvdStart", "gspFwWprStart",
                                                 "gspFwWprEnd")}
    if not w:
        why.append("the facts record no GSP WPR metadata (gpus[0].gsp.wpr_meta: a facts document from before PR 4-1a)")
    elif w.get("valid") is not True:
        why.append(f"the GSP WPR metadata is not valid ({w.get('valid')}: {w.get('why') or w.get('error')})")
    elif bound is not None:
        fb, rsvd = _norm(w.get("fbSize")), _norm(w.get("gspFwRsvdStart"))
        acr = w.get("acr_layout") or {}
        if acr.get("enabled") is True:
            checked["wpr_meta"]["acr_layout"] = acr
            afb, start, frts = (_norm(acr.get(k)) for k in ("fbSize", "nonWprHeapOffset", "frtsOffset"))
            # Secure firmware lays out Hopper/Blackwell's WPR. Its reported
            # non-WPR heap is the bottom of the GSP reservation (GH100 layout
            # diagram); CPU-RM copies it and FRTS into pWprMeta after boot.
            # Require agreement, sane ordering, and containment in reserved FB.
            if acr.get("source") != "KernelGsp.gspStaticInfo":
                why.append("the ACR layout has no firmware static-config source")
            if fb not in (0, afb) or rsvd not in (0, start):
                why.append("the CPU WPR metadata conflicts with the ACR layout")
            for key in ("nonWprHeapOffset", "frtsOffset"):
                if _norm(w.get(key)) != _norm(acr.get(key)):
                    why.append(f"the CPU WPR metadata's {key} differs from the ACR layout")
            if not all(isinstance(v, int) for v in (afb, start, frts)) or not 0 < start < frts < afb:
                why.append("the ACR layout offsets are missing, zero or out of order")
            fb, rsvd = afb, start
        if fb != pos:
            why.append(f"the WPR metadata's fbSize {fb!r} is not the region table's end {pos:#x}")
        if not isinstance(rsvd, int) or rsvd < bound:
            why.append(f"the GSP region starts at {rsvd!r}, below the bound {bound:#x}")
        elif heap_end is not None and heap_end > rsvd:
            why.append(f"RM's internal heap ends at {heap_end:#x}, inside the GSP region (from {rsvd:#x}): the heap "
                       "cannot limit the run")
    return bound, why, checked


def check_split(bound: int, split: int) -> list[str]:
    """Why a first-boot session's split cannot be used with its computed bound ([] = usable)."""
    why = []
    if not 0 < split < bound:
        why.append(f"split {split:#x} must lie in (0, bound {bound:#x})")
    for name, v in (("bound", bound), ("split", split)):
        if v % (64 << 10):
            why.append(f"{name} {v:#x} is not 64 KiB aligned (the region table's granularity)")
    return why


def step_bound(s: Session, a) -> None:
    rec = s.begin("bound")
    s.doc["args"]["bound"] = {k: v for k, v in vars(a).items() if k not in ("func", "session")}
    b = s.box
    pci = s.doc["args"]["init"].get("gpu_pci")
    out = s.dir / "facts1"
    out.mkdir(exist_ok=True)
    cfg = s.dir / f"vol_{s.doc['cell']}.json"
    vol = s.doc["args"]["init"]["vol"]
    cmd = [vol, "-q", "--save-config", str(cfg), "-p", str(framework_asset("plugins")), "-f", str(s.dir / "ram1.lime"),
           "-o", str(out), "-r", "csv", "linux.nvidia.facts.Facts", "--json", "--base", s.doc["base"]]
    opts = s.doc["args"]["init"]
    if opts.get("symbol_dir"):
        cmd[1:1] = ["-s", opts["symbol_dir"]]
    if s.doc.get("profile"):
        changed = [p for p, h in s.doc["profile"]["files"].items() if not Path(p).is_file() or _sha256(Path(p)) != h]
        s.gate(rec, "nvidia_profile_unchanged", not changed, changed)
        cmd += ["--nvidia-profile", s.doc["profile"]["root"]]
    env = dict(os.environ, PYTHONPATH=str(REPO) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    s.log("  $ " + " ".join(cmd))
    r = b.run(cmd, capture_output=True, text=True, env=env)
    (out / "facts.csv").write_text(r.stdout)
    (out / "facts.err").write_text(r.stderr)
    fj = out / "nvidia_facts.json"
    s.gate(rec, "facts_run", r.returncode == 0 and fj.is_file() and cfg.is_file(),
           {"exit": r.returncode, "facts": fj.is_file(), "config": cfg.is_file()})
    facts = json.loads(fj.read_text())
    if a.first_boot:
        try:
            ident, table = regions(facts, pci)
        except ValueError as e:
            s.gate(rec, "facts_usable", False, str(e))
        here = boot_id_of_facts(facts)
        s.gate(rec, "facts_are_this_boot", bool(here) and here == s.doc["boot"]["boot_id"],
               {"facts_boot_id": here, "this_boot": s.doc["boot"]["boot_id"]})
        s.doc["gpu"] = ident
        _log_regions(s, table)
        wpr = (selected_fact(facts, pci).get("gsp") or {}).get("wpr_meta")
        bound, why, checked = first_boot_bound(table, wpr)
        s.doc["bound_first_boot"] = checked
        s.gate(rec, "first_boot_bound", not why, why or checked)
        split, band = _hex(a.split), None
        why = check_split(bound, split)
        s.gate(rec, "bound_usable", not why, why or {"bound": f"{bound:#x}", "split": f"{split:#x}"})
    else:
        ref = json.loads(Path(a.ref_facts).read_text())
        refm = json.loads(Path(a.ref_manifest).read_text())
        try:
            ident, table = regions(facts, pci)
            regions(ref, pci)
        except ValueError as e:
            s.gate(rec, "facts_usable", False, str(e))
        s.doc["bound_ref"] = {"facts": a.ref_facts, "facts_sha256": _sha256(Path(a.ref_facts)),
                              "manifest": a.ref_manifest, "manifest_sha256": _sha256(Path(a.ref_manifest)),
                              "bound": refm.get("bound"), "split": refm.get("split"), "PASS": refm.get("PASS"),
                              "xid_delta_zero": (refm.get("gates") or {}).get("xid_delta_zero")}
        s.gate(rec, "reference_capture_clean", refm.get("PASS") is True and
               (refm.get("gates") or {}).get("xid_delta_zero") is True and "bound" in refm,
               {k: s.doc["bound_ref"][k] for k in ("bound", "PASS", "xid_delta_zero")})
        # gate R124: the reference facts (the region table) and the reference manifest (the bound) were never related;
        # a facts document of boot X beside a clean manifest of boot Y passed both gates. Both carry the boot id now.
        rb_facts = boot_id_of_facts(ref)
        rb_man, rb_from = boot_id_of_manifest(Path(a.ref_manifest), refm)
        s.doc["bound_ref"]["boot_id"] = {"facts": rb_facts, "manifest": rb_man}
        s.gate(rec, "reference_pair_same_boot", bool(rb_facts) and bool(rb_man) and rb_facts == rb_man,
               {"facts_boot_id": rb_facts, "manifest_boot_id": rb_man, "manifest_boot_id_from": rb_from,
                "note": None if rb_facts and rb_man else "a reference without a boot id cannot be tied: regenerate "
                "the facts with the current plugin (kernel.boot_id) / use a manifest that records boot_id"})
        here = boot_id_of_facts(facts)
        s.gate(rec, "facts_are_this_boot", bool(here) and here == s.doc["boot"]["boot_id"],
               {"facts_boot_id": here, "this_boot": s.doc["boot"]["boot_id"]})
        s.doc["gpu"] = ident
        _log_regions(s, table)
        diff = compare_boots(facts, ref, pci)
        s.gate(rec, "same_gpu_and_region_table_as_reference", not diff, diff or "identical")
        # R-b A-L2: the protected range lies in GSP-RM's reserved memory, which is the firmware's: a reference lends
        # its bound only to a boot of the same driver (the facts' tag, and the manifest's banner the session wrote).
        tags, banners = (facts.get("tag"), ref.get("tag")), (s.doc["boot"].get("nvrm"), refm.get("driver"))
        s.gate(rec, "reference_same_driver", all(tags) and tags[0] == tags[1] and all(banners)
               and banners[0] == banners[1],
               {"facts_tag": tags[0], "reference_facts_tag": tags[1], "banner": banners[0],
                "reference_banner": banners[1],
                "note": None if all(tags) and all(banners) else "a reference that names no driver cannot be tied to "
                "this one: regenerate its facts with the current plugin (tag) / use a manifest that records driver"})
        bound, split, band = _hex(a.bound), _hex(a.split), _band(a.ib_band)
        why = check_bound(bound, split, band, _hex(refm["bound"]), table)
        s.gate(rec, "bound_usable", not why, why or {"bound": f"{bound:#x}", "split": f"{split:#x}",
                                                     "ib_band": [f"{band[0]:#x}", f"{band[1]:#x}"]})
    if pci:
        target = s.doc["target"]
        s.gate(rec, "bound_gpu_identity", ident["pci"] == target["pci"] and ident["uuid"] == target["uuid"],
               {"facts": ident, "at_init": target})
        if not a.first_boot:
            rgpu = refm.get("gpu") or {}
            s.gate(rec, "reference_gpu_identity", all(rgpu.get(k) == ident[k] for k in ("pci", "uuid")),
                   {"reference_manifest": rgpu, "facts": ident})
    typed = b.ask(f"Reads will stop at {bound:#x} (part A [0, {split:#x}), tail [{split:#x}, {bound:#x})). "
                  "Type the bound to confirm: ").strip().lower()
    s.gate(rec, "bound_confirmed", typed == f"{bound:#x}", {"typed": typed, "bound": f"{bound:#x}"})
    s.doc["bound"] = {"bound": f"{bound:#x}", "split": f"{split:#x}",
                      "ib_band": None if band is None else [f"{band[0]:#x}", f"{band[1]:#x}"],
                      "rule": "first-boot" if a.first_boot else "reference",
                      "confirmed": b.now(), "config": cfg.name, "facts_sha256": _sha256(fj)}
    s.end(rec)
    s.log(f"bound passed ({s.doc['bound']['rule']}): {bound:#x} (split {split:#x}), config {cfg.name}")


def _log_regions(s: Session, table: list[dict]) -> None:
    for n, reg in enumerate(table):
        s.log(f"  region {n}: [{reg['base']:#011x}, {reg['limit'] + 1:#011x}) rsvd {reg['bRsvdRegion']} "
              f"heap {reg['bInternalHeap']} protected {reg['bProtected']}")


def step_vram(s: Session, a) -> None:
    rec = s.begin("vram")
    s.doc["args"]["vram"] = {"min_mib_s": a.min_mib_s}
    b, which = s.box, s.doc.get("reader", "dumper")       # sessions before PR 4-2b-3 had only the dumper
    bound, split = _hex(s.doc["bound"]["bound"]), _hex(s.doc["bound"]["split"])
    band = s.doc["bound"].get("ib_band")                 # None in a first-boot session: unknown before the dump
    s.xid_gate(rec, "before")
    s.canary_gate(rec)
    s.holders_gate(rec)
    need = bound + int(s.doc["memtotal"] * RAM_FREE_FACTOR)            # and room for RAM2 after it
    disk_gate(s, rec, need)
    if which == "rmread":
        reader_files_unchanged(s, rec)
    else:
        dumper_unchanged(s, rec)
    gates, times = {}, {}
    with reader_loaded(s, rec, which, "vram", act=which):
        for name, start, length in (("vram.raw", 0, split), ("vram_tail.raw", split, bound - split)):
            out = s.dir / name
            t0, c0 = b.now(), b.clock()
            s.log(f"  {which} {name}: [{start:#x}, {start + length:#x})")
            rec.setdefault("reads", {})[name] = read_part(s, which, start, length, out)
            sec = b.clock() - c0
            times[name] = [t0, b.now()]
            s.xid_gate(rec, f"after_{name}")     # first (R-b A-L3: B5's rate gate failed and left no Xid verdict)
            if out.exists():
                b.seal_file(out)  # root's 0600 output must be readable before content/density checks
            g = s.image_gates(rec, name, out, length, start)
            rmread_run_gate(s, rec, name, rec["reads"][name])
            g["seconds"] = round(sec, 1)
            g["MiB_s"] = round(length / MiB / sec, 1) if sec > 0 else None
            if name == "vram.raw":
                s.gate(rec, "part_a_rate", g["MiB_s"] is not None and g["MiB_s"] >= a.min_mib_s,
                       {"MiB_s": g["MiB_s"], "min": a.min_mib_s})
            elif band is None:
                g["ib_band"] = "not checked: a first-boot session (T1 checks after the dump: I3, the canary)"
            else:
                lo, hi = (_hex(x) for x in band)
                g["ib_band_nonzero_bytes"] = _nonzero(out, lo - split, hi - split)
                s.gate(rec, "ib_band_holds_data", g["ib_band_nonzero_bytes"] > 0,
                       {"band": [f"{lo:#x}", f"{hi:#x}"], "nonzero_bytes": g["ib_band_nonzero_bytes"]})
            gates[name] = g
    s.canary_gate(rec)
    ram1 = s.doc["steps"]["ram1"]["image"]
    gates["ram_bytes"] = ram1["bytes"]
    gates["xid_delta_zero"] = True
    man = {"state": s.doc["cell"], "written": b.now(), "kernel": s.doc["boot"]["kernel"], "driver": s.doc["boot"]["nvrm"],
           "bound": f"{bound:#x}", "split": f"{split:#x}", "bound_rule": s.doc["bound"].get("rule", "reference"),
           "reader": which,
           "files": {"vram.raw": ["0x0", f"{split:#x}"], "vram_tail.raw": [f"{split:#x}", f"{bound:#x}"]},
           "note": "linear FB image = vram.raw || vram_tail.raw (file offset + base = FB physical address)",
           "boot_id": s.doc["boot"]["boot_id"],
           "xid_before": s.doc["xid0"], "xid_after": s.xid()[0], "times": {"ram": ram1["times"], **times},
           "gates": gates, "tools": s.doc["tools"], "ram": "ram1.lime", "session": "session.json",
           "canary": {k: s.doc["canary"][k] for k in ("manifest", "sha256", "run_id", "pid")}, "PASS": True}
    if s.doc.get("target"):
        man["gpu"] = s.doc["gpu"]
    mp = s.dir / "manifest.json"
    mp.write_text(json.dumps(man, indent=1) + "\n")
    acq = Acquisition.from_manifest(mp)
    s.gate(rec, "manifest_reads_back", not acq.anomalies and acq.copied() == [(0, bound)],
           {"anomalies": [str(x) for x in acq.anomalies], "copied": [[hex(x), hex(y)] for x, y in acq.copied()]})
    s.doc["vram_manifest"] = {"file": mp.name, "sha256": _sha256(mp)}
    s.end(rec)
    s.log(f"vram passed ({which}): [0, {bound:#x}) in two files, part A {gates['vram.raw']['MiB_s']} MiB/s; {mp.name}")


def step_armb(s: Session, a) -> None:
    """I3 arm B: a RAM image taken while a second part-A read runs (the reader's staging is mapped only then), with
    the session's reader."""
    rec = s.begin("armb")
    b, which = s.box, s.doc.get("reader", "dumper")
    split = _hex(s.doc["bound"]["split"])
    s.xid_gate(rec, "before")
    s.canary_gate(rec)
    s.holders_gate(rec)                      # R-b A-L6: armb reads VRAM, as vram and vramx do
    need = split + int(s.doc["memtotal"] * RAM_FREE_FACTOR)
    disk_gate(s, rec, need)
    avml_unchanged(s, rec)
    if which == "rmread":
        reader_files_unchanged(s, rec)
    else:
        dumper_unchanged(s, rec)
    vb, rb = s.dir / "vram_b.raw", s.dir / "ramB.lime"
    with reader_loaded(s, rec, which, "armb", act=f"{which} + avml"):
        c0, t0 = b.clock(), b.now()
        proc = start_part(s, which, 0, split, vb)
        try:
            a0 = b.clock()
            avml_exit = b.avml(s.doc["args"]["init"]["avml"], rb)
            a1 = b.clock()
            inside = part_running(proc)      # the reader still reading when avml returned: avml was inside the dump
        except BaseException:                # R-b A-L1: avml interrupted or failing: the reader stops before unload
            stop_part(proc)
            raise
        rc = proc.wait()
        d1 = b.clock()
        rec["reads"] = {"vram_b.raw": {"reader": which, "exit": rc}}
        rec["avml"] = {"exit": avml_exit}
        if which == "rmread":
            rec["reads"]["vram_b.raw"]["log"] = "vram_b.raw.log"
        # avml_ended_before_dump was `a1 <= d1`, true by construction (d1 is read after wait()): G4 PR 1's review
        rec["overlap"] = {"dump_s": round(d1 - c0, 1), "avml_start_s": round(a0 - c0, 1),
                          "avml_end_s": round(a1 - c0, 1), "avml_ended_before_dump": inside, "times": [t0, b.now()]}
        s.log(f"  {which} {d1 - c0:.0f} s; avml from {a0 - c0:.0f} s to {a1 - c0:.0f} s")
        s.xid_gate(rec, "after")             # first after the reads (R-b A-L3)
        s.gate(rec, "avml_exit", avml_exit == 0, {"exit": avml_exit})
        avml_unchanged(s, rec, "_after")
        if vb.exists():
            b.seal_file(vb)
        rec["vram_b"] = s.image_gates(rec, "vram_b.raw", vb, split, 0)
        rmread_run_gate(s, rec, "vram_b.raw", rec["reads"]["vram_b.raw"])
        size = rb.stat().st_size if rb.exists() else None
        s.gate(rec, "ram_size", size is not None and size >= s.doc["memtotal"], {"bytes": size})
    s.canary_gate(rec)
    b.seal_file(rb)
    s.end(rec)
    s.log(f"armb passed: avml {'inside' if rec['overlap']['avml_ended_before_dump'] else 'outlasted'} the dump")


def step_vramx(s: Session, a) -> None:
    """B1 (Stage 4 PR 4-2b-3): part A [0, split) again, with the reader the session did not use, into vramx.raw,
    under part A's gates; then vram.raw and vramx.raw compared page by page. The comparison is reported, never
    gated: VRAM changes between two reads (the desktop draws, RM works). What must agree, every canary page, is
    checked afterwards on both images (the canary check with --vram vramx.raw@0x0 vram_tail.raw@<split>)."""
    if s.doc is not None:                    # a session that cannot run vramx records nothing (seal stays as it is)
        which = "dumper" if s.doc.get("reader", "dumper") == "rmread" else "rmread"
        readers = s.doc.get("readers") or {}
        if which not in readers:
            raise Stop(f"vramx reads with the other reader, the {which}, and init was not given its arguments "
                       f"(this session has {', '.join(sorted(readers)) or 'none'})")
    rec = s.begin("vramx")
    s.doc["args"]["vramx"] = {"min_mib_s": a.min_mib_s}
    b = s.box
    split = _hex(s.doc["bound"]["split"])
    s.xid_gate(rec, "before")
    s.canary_gate(rec)
    s.holders_gate(rec)
    disk_gate(s, rec, split)
    if which == "rmread":
        reader_files_unchanged(s, rec)
    else:
        dumper_unchanged(s, rec)
    out = s.dir / "vramx.raw"
    with reader_loaded(s, rec, which, "vramx", act=which):
        t0, c0 = b.now(), b.clock()
        s.log(f"  {which} vramx.raw: [0x0, {split:#x})")
        rec["reads"] = {"vramx.raw": read_part(s, which, 0, split, out)}
        sec = b.clock() - c0
        s.xid_gate(rec, "after")             # first after the read (R-b A-L3)
        if out.exists():
            b.seal_file(out)
        g = s.image_gates(rec, "vramx.raw", out, split, 0)
        rmread_run_gate(s, rec, "vramx.raw", rec["reads"]["vramx.raw"])
        g["seconds"], g["times"] = round(sec, 1), [t0, b.now()]
        g["MiB_s"] = round(split / MiB / sec, 1) if sec > 0 else None
        s.gate(rec, "vramx_rate", g["MiB_s"] is not None and g["MiB_s"] >= a.min_mib_s,
               {"MiB_s": g["MiB_s"], "min": a.min_mib_s})
        rec["image"] = g
    s.canary_gate(rec)
    table, bad = _bound_table(s)
    page = int(readers["rmread"]["rm_page_size"], 16)
    s.log(f"  comparing vram.raw and vramx.raw, {page:#x}-byte pages (reported, not gated)")
    rec["compare"] = dict(compare_images(s.dir / "vram.raw", out, split, table or [], page),
                          readers={"vram.raw": s.doc.get("reader", "dumper"), "vramx.raw": which},
                          table=bad or "the bound's facts")
    s.end(rec)
    c = rec["compare"]
    s.log(f"vramx passed ({which}): {c['differing_pages']} of {c['pages']} pages differ from vram.raw "
          f"(by FB region: {c['differing_pages_by_region'] or 'none'})")


def step_seal(s: Session, a) -> None:
    rec = s.begin("seal")
    pid = s.doc.get("canary", {}).get("pid")
    if pid is not None:
        s.gate(rec, "canary_released", not s.box.alive(pid), {"pid": pid})
    s.xid_gate(rec, "at_seal")
    rm = (s.doc.get("readers") or {}).get("rmread")
    if rm:
        state = s.box.read(f"/sys/module/{rm['module']}/initstate")
        s.gate(rec, "rmread_not_loaded", state is None,
               {"module": rm["module"], "initstate": None if state is None else state.strip()})
    files = [x for x in sorted(s.dir.rglob("*")) if x.is_file()
             and x.name not in ("SHA256SUMS", "session.json", "session.log", "session.tmp")]
    unreadable = [str(x.relative_to(s.dir)) for x in files if not os.access(x, os.R_OK)]
    s.gate(rec, "files_readable", not unreadable, unreadable or f"{len(files)} files")
    sums = []
    for p in files:
        s.log(f"  sha256 {p.relative_to(s.dir)}")
        sums.append(f"{_sha256(p)}  {p.relative_to(s.dir)}")
    (s.dir / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    steps = s.doc["steps"]
    ran = [x for x in OPTIONAL if x in steps and (steps[x]["pass"] or steps[x].get("acted"))]   # refused ones not
    s.doc["sealed"] = {"files": len(sums), "SHA256SUMS": _sha256(s.dir / "SHA256SUMS"),
                       "capture_pass": all(steps.get(x, {}).get("pass") for x in CAPTURE)
                       and all(steps[x]["pass"] for x in ran)}
    s.end(rec)
    s.log(f"seal: {len(sums)} files hashed; capture {'PASS' if s.doc['sealed']['capture_pass'] else 'FAILED'}")


def step_status(s: Session, a) -> None:
    if s.doc is None:
        print(f"{s.dir}: no session")
        return
    print(f"{s.doc['cell']} in {s.dir} (created {s.doc['created']})")
    for name in REQUIRES:
        r = s.doc["steps"].get(name)
        state = "-" if r is None else ("passed" if r["pass"] else "FAILED")
        bad = [] if r is None else [k for k, g in r["gates"].items() if not g["ok"]]
        bad += ["interrupted"] if r is not None and r.get("interrupted") else []
        print(f"  {name:7s} {state}{'  ' + ', '.join(bad) if bad else ''}")


# ---------------------------------------------------------------------------------------------- CLI
def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--session", required=True, type=Path, help="the session directory (on the dump drive)")
    sub = ap.add_subparsers(dest="step", required=True)
    p = sub.add_parser("init")
    for opt in ("--cell", "--kernel", "--driver", "--avml", "--avml-sha256", "--vol", "--forbid-comm"):
        p.add_argument(opt, required=True)
    p.add_argument("--reader", required=True, choices=READERS, help="what reads VRAM in vram and armb: gpu-tlb's "
                   "dumper, or nvf-rmread through nvf_rmread.ko (tools/acquire/rmread: RM's own memmgrMemRead on the "
                   "unmodified driver). Its arguments are required; the other reader's are given only for vramx")
    p.add_argument("--dumper", help="gpu-tlb's dumper")
    p.add_argument("--dumper-sha256")
    p.add_argument("--dumper-libdir", help="directory whose libnvidia-ml.so.1 is the loaded module's version (the "
                   "box: /opt/nv570; the system default there is 580); nvidia-smi uses it too when given")
    p.add_argument("--rmread-ko", help="nvf_rmread.ko, built for the running kernel")
    p.add_argument("--rmread-ko-sha256")
    p.add_argument("--rmread-tool", help="nvf-rmread, built with the loaded driver's headers")
    p.add_argument("--rmread-tool-sha256")
    p.add_argument("--rmread-layout", help="the layout file written from the loaded driver's profile "
                   "(nvf_acquisition.rmread_layout)")
    p.add_argument("--rmread-layout-sha256")
    p.add_argument("--gpu-pci", help="capture this PCI GPU; required on a multi-GPU host (rmread only)")
    p.add_argument("--nvidia-profile", help="exact-driver profile directory used to read the bound's facts")
    p.add_argument("--symbol-dir", help="Volatility symbols directory containing the running kernel's ISF")
    p.add_argument("--allow-root-filesystem", action="store_true", help="explicitly permit capture on the root filesystem")
    p.add_argument("--disk-reserve-gib", type=int, default=64,
                   help="space to retain on disk with --allow-root-filesystem (default: 64 GiB; positive)")
    p.add_argument("--require-comm", action="append", help="a process that must hold /dev/nvidia* (Xorg: the "
                   "desktop stays up, as in the corpus); repeatable. Required unless --no-desktop")
    p.add_argument("--no-desktop", action="store_true", help="no process need hold /dev/nvidia*: a boot whose module "
                   "the X driver cannot run on (Stage 4's new drivers), taken without Xorg; recorded in every "
                   "holders gate. The forbidden processes are still refused")
    p.set_defaults(func=step_init)
    sub.add_parser("canary").set_defaults(func=step_canary)
    sub.add_parser("ram1").set_defaults(func=step_ram1)
    p = sub.add_parser("bound")
    p.add_argument("--first-boot", action="store_true", help="no reference capture for this driver yet: the bound is "
                   "computed from this boot's region table and checked against its GSP WPR metadata (with --split only)")
    p.add_argument("--split", required=True)
    for opt in ("--ref-facts", "--ref-manifest", "--bound", "--ib-band"):
        p.add_argument(opt, help="required without --first-boot, refused with it")
    p.set_defaults(func=step_bound)
    p = sub.add_parser("vram")
    p.add_argument("--min-mib-s", required=True, type=float, help="part A's read rate must reach this (MiB/s)")
    p.set_defaults(func=step_vram)
    sub.add_parser("ram2").set_defaults(func=step_ram2)
    sub.add_parser("armb").set_defaults(func=step_armb)
    p = sub.add_parser("vramx")
    p.add_argument("--min-mib-s", required=True, type=float, help="vramx.raw's read rate must reach this (MiB/s)")
    p.set_defaults(func=step_vramx)
    sub.add_parser("seal").set_defaults(func=step_seal)
    sub.add_parser("status").set_defaults(func=step_status)
    return ap


def main(argv=None, box: Box | None = None) -> int:
    ap = parser()
    a = ap.parse_args(argv)
    if a.step == "init":                      # each reader's arguments all or none; the session's reader's all
        if a.allow_root_filesystem and a.disk_reserve_gib <= 0:
            ap.error("--allow-root-filesystem requires a positive --disk-reserve-gib")
        if a.gpu_pci:
            try:
                a.gpu_pci = normalize_pci(a.gpu_pci)
            except ValueError as e:
                ap.error(str(e))
            if not a.gpu_pci.endswith(".0"):
                ap.error("facts record PCI slots only; selected capture currently requires function 0")
            if a.reader != "rmread" or a.dumper is not None:
                ap.error("--gpu-pci requires rmread without a dumper (the dumper has no verified PCI selection)")
        if a.no_desktop == bool(a.require_comm):
            ap.error("init takes --require-comm <process> (the desktop holds the GPU) or --no-desktop (no Xorg on "
                     "this boot), one of the two")
        for name, opts in READER_ARGS.items():
            given = [o for o in opts if getattr(a, o[2:].replace("-", "_")) is not None]
            if given and len(given) != len(opts):
                ap.error(f"init: the {name} reader takes {', '.join(opts)} together; "
                         f"{', '.join(o for o in opts if o not in given)} missing")
            if name == a.reader and not given:
                ap.error(f"init --reader {name} needs {', '.join(opts)}")
    if a.step == "bound":                     # the two modes' arguments, refused before the session is touched
        opts = {"--ref-facts": a.ref_facts, "--ref-manifest": a.ref_manifest, "--bound": a.bound, "--ib-band": a.ib_band}
        given = [o for o, v in opts.items() if v is not None]
        if a.first_boot and given:
            ap.error(f"bound --first-boot computes the bound: {', '.join(given)} not accepted with it")
        if not a.first_boot and len(given) != len(opts):
            ap.error(f"bound needs {', '.join(o for o in opts if o not in given)} (or --first-boot)")
    s = Session(a.session, box or Box())
    try:
        a.func(s, a)
    except Stop as e:
        s.log(f"STOP: {e}")
        return 1
    except KeyboardInterrupt:
        rec = s.current
        if rec is not None and s.doc is not None:
            rec["interrupted"] = rec["ended"] = s.box.now()
            s.save()
        s.log(f"STOP: interrupted (Ctrl-C) in {a.step}" + (" after it acted: the step is final"
                                                           if rec is not None and rec.get("acted") else ""))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
