"""Stage 2.6 capture session (tools/capture/session.py) against a fake machine: the step order, the run-once rule,
every gate that stops a session (Xid, holes, rate, the instance-block band, the bound refused, the desktop app holding
the GPU, Xorg down), and the one property that matters most: no dump ever reads past the confirmed bound. Stage 4 PR
4-2b-3: the same session with nvf-rmread as its reader (the module's files, its load and unload, RM's live region
table against the facts), and vramx (part A again with the other reader, compared with vram.raw). The Stage 4 gate
(G4): a case for each gate call site the gate's two reviews found no test turned red (eleven, then nine more and three
Xid placements); see tools/capture/README.md, Tests."""
import importlib.util
import json
import os
from pathlib import Path

import pytest

from nvforensics.acq import Acquisition

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("session", ROOT / "tools" / "capture" / "session.py")
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)

KiB = 1 << 10
SPLIT, BOUND, BAND = 0x200000, 0x280000, (0x260000, 0x270000)
MEMTOTAL = 64 * KiB
CANARY_PID, XORG_PID = 4242, 1592
FAKE_COMMIT = "0123456789abcdef0123456789abcdef01234567"
BANNER = ("NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  570.133.07  Release Build  "
          "(dvs-builder@U16-I1-N08-12-3)  Fri Mar 14 01:42:18 UTC 2025")
MODINFO = {"name": "nvf_rmread", "vermagic": "6.8.0-107-generic SMP preempt mod_unload modversions",
           "srcversion": "8F899A73A224CF391CF35EA", "license": "GPL"}


def _facts(regions=None, boot_id="b00t", wpr=None):
    regions = regions or [("0x0", "0x1fffff", 0, 0), ("0x200000", "0x24ffff", 1, 1), ("0x250000", "0x2fffff", 1, 0)]
    g = {"halImpl": 46, "chipId0": "0xb76000a1", "chipId1": "0x176a1000",
         "memoryManager": {"Ram": {"fbTotalMemSizeMb": 3, "reservedMemSize": "0x100000", "numFBRegions": len(regions)},
                           "fbRegion": [{"base": b, "limit": lim, "rsvdSize": 0, "bRsvdRegion": r, "bProtected": 0,
                                         "bInternalHeap": h, "performance": 0} for b, lim, r, h in regions]}}
    if wpr is not None:
        g["gsp"] = {"addr": "0xffff8d37a2ca0020", "wpr_meta": wpr}
    return {"schema": "nvforensics-facts/2", "tag": "570.133.07", "kernel": {"boot_id": boot_id}, "gpus": [g]}


FIRST = 0x200000                # the fake table's top reserved run (regions 1-2) starts here: the first-boot bound


def _wpr(**kw):
    """facts' gsp.wpr_meta for the fake table: valid, the GSP region in region 2 (above FIRST), fbSize its end."""
    w = {"pWprMeta": "0xffff8d379c4bd000", "magic": "0xdc3aae21371a60b3", "revision": 1, "fbSize": "0x300000",
         "gspFwRsvdStart": "0x260000", "nonWprHeapOffset": "0x260000", "gspFwWprStart": "0x270000",
         "frtsOffset": "0x2e0000", "gspFwWprEnd": "0x2f0000", "vgaWorkspaceOffset": "0x2f0000", "valid": True}
    w.update(kw)
    return {k: v for k, v in w.items() if v is not None or k == "valid"}


def _acr_wpr():
    return _wpr(fbSize=0, gspFwRsvdStart=0, gspFwWprStart=0, gspFwWprEnd=0,
                acr_layout={"enabled": True, "source": "KernelGsp.gspStaticInfo", "fbSize": "0x300000",
                            "nonWprHeapOffset": "0x260000", "frtsOffset": "0x2e0000"})


def test_first_boot_acr_layout_uses_firmware_offsets_without_rewriting_cpu_record():
    wpr = _acr_wpr()
    _, table = S.regions(_facts(wpr=wpr))
    bound, why, checked = S.first_boot_bound(table, wpr)
    assert bound == FIRST and why == []
    assert checked['wpr_meta']['fbSize'] == 0
    assert checked['wpr_meta']['acr_layout']['fbSize'] == '0x300000'


@pytest.mark.parametrize('field,value', [('enabled', False), ('source', 'guessed'), ('fbSize', None),
                                      ('fbSize', '0x400000'), ('nonWprHeapOffset', 0),
                                      ('nonWprHeapOffset', '0x240000'), ('frtsOffset', None),
                                      ('frtsOffset', '0x310000')])
def test_first_boot_acr_layout_refuses_unproved_or_conflicting_offsets(field, value):
    wpr = _acr_wpr()
    wpr['acr_layout'][field] = value
    _, table = S.regions(_facts(wpr=wpr))
    assert S.first_boot_bound(table, wpr)[1]


def test_first_boot_acr_layout_does_not_override_conflicting_legacy_metadata():
    wpr = _acr_wpr()
    wpr['gspFwRsvdStart'] = '0x270000'
    _, table = S.regions(_facts(wpr=wpr))
    assert 'conflicts' in ' '.join(S.first_boot_bound(table, wpr)[1])


class FakeBox(S.Box):
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.libdirs = []
        self.repo_status = ""
        self.nvml = tmp / "libnvidia-ml.so.570.133.07"
        self.nvml.write_bytes(b"nvml 570")
        self.xids = 0
        self.alive_pids = {CANARY_PID: "python3", XORG_PID: "Xorg"}
        self.fd_holders = [(XORG_PID, "Xorg", "/dev/nvidia0"), (CANARY_PID, "python3", "/dev/nvidiactl")]
        self.dumps: list[tuple[int, int, str]] = []
        self.typed = f"{BOUND:#x}"
        self.facts = _facts()
        self.hole_in = None             # a file name the dumper leaves a hole in
        self.xid_after = None           # a file name after whose dump an Xid appears
        self.band_zero = False
        self.t = 0.0
        self.fb = bytes((i * 7 + 1) & 0xFF or 1 for i in range(BOUND))
        # nvf-rmread (PR 4-2b-3)
        self.ran: list[list[str]] = []          # every unprivileged command line
        self.calls: list[tuple] = []            # insmod / info / rmread / rmmod, in order
        self.modinfo_fields = dict(MODINFO)
        self.loaded: dict[str, str] = {}        # module name -> srcversion, while loaded
        self.load_srcversion = None             # what insmod loads (None: the file's own)
        self.insmod_fails = self.rmmod_fails = False
        self.info_text = None                   # what --info prints (None: this boot's table, from self.facts)
        self.rmread_exit = 0
        self.fb_x = None                        # the FB as vramx reads it (None: as the session read it)
        self.klog: list[str] = []               # the module's kernel-log lines, as they accumulate
        self.xid_on_info = False                # an Xid line appears when --info runs
        self.run_text = None                    # what a read run prints before reading (None: the --info text)
        self.interrupt_on = None                # a file name whose read the operator interrupts (Ctrl-C)
        self.insmod_interrupt = False
        self.rmmod_busy = 0                     # rmmod fails "in use" this many times first
        self.on_read = None                     # called with the file name as a read starts
        self.paused = 0.0
        # G4 (R-b A-M3, A-L5, A-L1): faults for the gates no test turned red
        self.xid_in_avml: set[str] = set()      # image names whose avml run an Xid line appears during
        self.short_avml: set[str] = set()       # image names avml writes short
        self.avml_interrupt: set[str] = set()   # image names whose avml the operator interrupts (Ctrl-C)
        self.free_bytes = 1 << 40
        self.vol_exit = 0
        self.canary_dies_in: set[str] = set()   # image names whose avml run the canary dies during
        self.part_running = True                # arm B's reader still reading when avml returns

    # the machine
    def run(self, argv, **kw):
        import subprocess
        self.ran.append(list(argv))
        while argv[0] == "env" or "=" in argv[0]:                # env LD_LIBRARY_PATH=… cmd
            argv = argv[1:]
        if argv[0] == "git":
            # The fake capture machine has explicit synthetic source provenance.
            # Mutation scratch trees intentionally have no .git directory.
            assert argv[:3] == ["git", "-C", str(S.REPO)]
            if argv[3:] == ["rev-parse", "HEAD"]:
                return subprocess.CompletedProcess(argv, 0, FAKE_COMMIT + "\n", "")
            assert argv[3:] == ["status", "--porcelain"]
            return subprocess.CompletedProcess(argv, 0, self.repo_status, "")
        out = {"uname": "6.8.0-107-generic\n", "uptime": "2026-10-23 09:00:00\n", "nvidia-smi": "<nvidia_smi_log/>\n"}
        if argv[0] in out:
            return subprocess.CompletedProcess(argv, 0, out[argv[0]], "")
        if argv[0] == "vol":
            o = Path(argv[argv.index("-o") + 1])
            Path(argv[argv.index("--save-config") + 1]).write_text("{}")
            (o / "nvidia_facts.json").write_text(json.dumps(self.facts))
            return subprocess.CompletedProcess(argv, self.vol_exit, "csv\n", "banner\n")
        raise AssertionError(argv)

    def root(self, argv, **kw):
        raise AssertionError(f"unexpected root command {argv}")

    def dmesg(self):
        return "\n".join(["[1.0] NVRM: loading NVIDIA UNIX Open Kernel Module"] + self.klog +
                         [f"[9.{i}] NVRM: Xid (PCI:0000:01:00): 31, pid=1592" for i in range(self.xids)])

    def kallsyms(self, symbol):
        return 0xffffffffc0e1b420

    def holders(self):
        return list(self.fd_holders)

    def comm(self, pid):
        return self.alive_pids.get(pid)

    def alive(self, pid):
        return pid in self.alive_pids

    def read(self, path):
        for name, src in self.loaded.items():
            if path == f"/sys/module/{name}/initstate":
                return "live\n"
            if path == f"/sys/module/{name}/srcversion":
                return src + "\n"
        return {"/sys/module/nvidia/version": "570.133.07\n", "/proc/sys/kernel/random/boot_id": "b00t\n",
                "/proc/driver/nvidia/version": BANNER + "\nGCC version:  gcc version 12.3.0\n",
                "/sys/module/nvidia/srcversion": "ABC\n", "/sys/module/nvidia_uvm/srcversion": "DEF\n"}.get(path)

    def memtotal(self):
        return MEMTOTAL

    def free(self, path):
        return self.free_bytes

    def on_root_fs(self, path):
        return False

    def avml(self, avml, out):
        if out.name in self.avml_interrupt:
            out.write_bytes(b"\x01" * 4096)
            raise KeyboardInterrupt
        out.write_bytes(b"\x01" * (MEMTOTAL // 2 if out.name in self.short_avml else MEMTOTAL + 4096))
        if out.name in self.xid_in_avml:
            self.xids += 1
        if out.name in self.canary_dies_in:
            self.alive_pids.pop(CANARY_PID, None)
        return getattr(self, "avml_exit", 0)

    def resolve_lib(self, binary, libdir, soname):
        self.libdirs.append(libdir)
        return str(self.nvml)

    def dump(self, dumper, libdir, start, length, out):
        assert libdir == "/opt/nv570"
        if self.on_read:
            self.on_read(out.name)
        self.dumps.append((start, length, out.name))
        fb = self.fb_x if (self.fb_x is not None and out.name == "vramx.raw") else self.fb
        data = bytearray(fb[start:start + length])
        if self.band_zero and start <= BAND[0] < start + length:
            data[BAND[0] - start:BAND[1] - start] = bytes(BAND[1] - BAND[0])
        with open(out, "wb") as f:
            if self.hole_in == out.name:
                f.write(data[:length // 2])
                f.truncate(length)             # the dumper's ftruncate over what it never wrote: a hole
            else:
                f.write(data)
        if self.xid_after == out.name:
            self.xids += 1

    def dump_start(self, dumper, libdir, start, length, out):
        self.dump(dumper, libdir, start, length, out)
        return self._part(0, out)

    def _part(self, rc, out):                   # what start_part returns: waited on, or stopped (A-L1)
        calls, box = self.calls, self
        return type("P", (), {"wait": lambda self: rc, "stop": lambda self: calls.append(("stop", out.name)),
                              "poll": lambda self: None if box.part_running else rc})()

    # nvf-rmread and its module
    def modinfo(self, ko):
        return dict(self.modinfo_fields)

    def insmod(self, ko):
        import subprocess
        self.calls.append(("insmod", Path(ko).name))
        if self.insmod_interrupt:
            self.loaded[self.modinfo_fields["name"]] = self.modinfo_fields["srcversion"]    # loaded, then Ctrl-C
            raise KeyboardInterrupt
        if self.insmod_fails:
            return subprocess.CompletedProcess(["insmod", ko], 1, "", "insmod: ERROR: could not insert module: "
                                               "Invalid module format\n")
        self.loaded[self.modinfo_fields["name"]] = self.load_srcversion or self.modinfo_fields["srcversion"]
        return subprocess.CompletedProcess(["insmod", ko], 0, "", "")

    def rmmod(self, name):
        import subprocess
        self.calls.append(("rmmod", name))
        if self.rmmod_busy:
            self.rmmod_busy -= 1
            return subprocess.CompletedProcess(["rmmod", name], 1, "", f"rmmod: ERROR: Module {name} is in use\n")
        if self.rmmod_fails or name not in self.loaded:
            return subprocess.CompletedProcess(["rmmod", name], 1, "", f"rmmod: ERROR: Module {name} is in use\n")
        del self.loaded[name]
        return subprocess.CompletedProcess(["rmmod", name], 0, "", "")

    def rmread_info(self, tool, layout):
        import subprocess
        assert self.loaded, "--info without the module"
        self.calls.append(("info",))
        self.klog.append(f"[2{len(self.klog)}.0] nvf_rmread: configured: descriptor [0x0, +0x300000), end 0x300000, "
                         "3 FB regions, 1 GPU(s)")
        text = self.info_text if self.info_text is not None else _info(self.facts)
        if self.xid_on_info:
            self.xids += 1
        return subprocess.CompletedProcess([tool, "--layout", layout, "--info"], 0, text, "")

    def rmread(self, tool, layout, start, length, out, log):
        assert self.loaded, "a read without the module"
        self.calls.append(("rmread", start, length, out.name))
        if self.on_read:
            self.on_read(out.name)
        if self.interrupt_on == out.name:
            out.write_bytes(self.fb[start:start + length // 4])      # what the tool wrote before it stopped
            raise KeyboardInterrupt
        self.dumps.append((start, length, out.name))
        fb = self.fb_x if (self.fb_x is not None and out.name == "vramx.raw") else self.fb
        data = fb[start:start + length]
        with open(out, "wb") as f:
            if self.hole_in == out.name:
                f.write(data[:length // 2])
                f.truncate(length)
            else:
                f.write(data)
        head = self.run_text if self.run_text is not None else _info(self.facts)       # every run prints the table
        log.write_text(head + f"read [{start:#x}, {start + length:#x}): {length:#x} of {length:#x} bytes\n")
        if self.xid_after == out.name:
            self.xids += 1
        return self.rmread_exit

    def rmread_start(self, tool, layout, start, length, out, log):
        rc = self.rmread(tool, layout, start, length, out, log)
        return self._part(rc, out)

    def pause(self, seconds):
        self.paused += seconds

    def seal_file(self, path):
        os.chmod(path, 0o444)

    def ask(self, prompt):
        return self.typed

    def now(self):
        return "2026-10-23T09:00:00-05:00"

    def clock(self):
        self.t += 0.5
        return self.t


def _info(facts, desc_base=0, fb_size=0x300000, mb=3, gpus=1):
    """`nvf-rmread --info` as PR 4-2b-3's tool prints it, for a facts document's table (zero as 0x0)."""
    t = facts["gpus"][0]["memoryManager"]["fbRegion"]
    out = ["layout /t/layout.txt: tag 570.133.07, profile nvidia-570.133.07-open-x86_64, isf c7a33b9f3e01316b, "
           "rm_tables 55e33487a76e1947", f"memSize {fb_size:#x} (0.00 GiB)",
           f"setup: owner nvidia, descriptor [{desc_base:#x}, +{fb_size:#x}), end {fb_size:#x}, fbTotalMemSizeMb {mb}, "
           f"{gpus} GPU(s), IBT off, CeUtils present"]
    for n, r in enumerate(t):
        out.append(f"  region {n}: [0x{int(r['base'], 16):09x}, 0x{int(r['limit'], 16) + 1:09x}) rsvd "
                   f"{r['bRsvdRegion']} protected {r['bProtected']}")
    return "\n".join(out + ["top reserved run from 0x200000 (regions 1-2): the session's first-boot bound, rule (i)"]) + "\n"


WRITER = S._sha256(ROOT / "nvf_acquisition" / "rmread_layout.py")


def _layout(path, schema=S.rmread_layout.SCHEMA, page="0x1000", **meta):
    """A layout file as the writer writes it, as far as the session reads one: the schema line, the meta lines, the
    page size."""
    m = {"arch": "x86_64", "build": "Release", "flavor": "open", "tag": "570.133.07", "writer_sha256": WRITER,
         "profile": "nvidia-570.133.07-open-x86_64"}
    m.update(meta)
    lines = [schema] + [f"meta.{k} {v}" for k, v in sorted(m.items()) if v is not None]
    lines += ["memdesc.Size 0x30"] + ([f"tool.RM_PAGE_SIZE {page}"] if page is not None else [])
    path.write_text("\n".join(lines) + "\n")
    return path


@pytest.fixture
def env(tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "avml").write_bytes(b"avml binary")
    (tools / "dumper").write_bytes(b"dumper binary")
    (tools / "nvf_rmread.ko").write_bytes(b"module for 6.8.0-107")
    (tools / "nvf-rmread").write_bytes(b"tool with 570.133.07's headers")
    _layout(tools / "layout.txt")
    ref = tmp_path / "ref"
    ref.mkdir()
    (ref / "facts.json").write_text(json.dumps(_facts()))
    (ref / "manifest.json").write_text(json.dumps({"bound": f"{BOUND:#x}", "split": f"{SPLIT:#x}", "PASS": True,
                                                   "boot_id": "b00t", "gates": {"xid_delta_zero": True},
                                                   "driver": BANNER}))
    drive = tmp_path / "drive"
    drive.mkdir()
    box = FakeBox(tmp_path)
    sess = drive / "C1"

    def T(*argv):
        return S.main(["--session", str(sess), *argv], box=box)

    def init(reader="dumper", dumper=True, rmread=None, **kw):
        """init with the dumper's arguments (dumper=False: none) and nvf-rmread's (by default only when it is the
        session's reader); a keyword set to None drops that argument."""
        a = {"--cell": "C1", "--kernel": "6.8.0-107-generic", "--driver": "570.133.07",
             "--avml": str(tools / "avml"), "--avml-sha256": S._sha256(tools / "avml"), "--vol": "vol",
             "--require-comm": "Xorg", "--forbid-comm": "^(claude|Claude|electron)", "--reader": reader}
        if dumper:
            a.update({"--dumper": str(tools / "dumper"), "--dumper-sha256": S._sha256(tools / "dumper"),
                      "--dumper-libdir": "/opt/nv570"})
        if rmread if rmread is not None else reader == "rmread":
            for opt, name in (("ko", "nvf_rmread.ko"), ("tool", "nvf-rmread"), ("layout", "layout.txt")):
                a[f"--rmread-{opt}"] = str(tools / name)
                a[f"--rmread-{opt}-sha256"] = S._sha256(tools / name)
        a.update(kw)
        return T("init", *[x for k, v in a.items() if v is not None for x in ((k,) if v is True else (k, v))])

    def canary(libcuda="/usr/lib/x86_64-linux-gnu/libcuda.so.570.133.07"):
        sess.joinpath("canary.json").write_text(json.dumps({
            "schema": "nvf-canary/2", "run_id": "0x5eed5eed5eed5eed", "pid": CANARY_PID, "self_check_ok": True,
            "libcuda": {"path": libcuda, "sha256": "984fdb4240fb9205"},
            "matrix": "small", "buffers": [{"id": 1, "name": "malloc_4k", "kind": "cumemalloc", "size": 4096}],
            "totals": {"held_bytes": 4096}}))
        return T("canary")

    def bound(**kw):
        a = {"--ref-facts": str(ref / "facts.json"), "--ref-manifest": str(ref / "manifest.json"),
             "--bound": f"{BOUND:#x}", "--split": f"{SPLIT:#x}", "--ib-band": f"{BAND[0]:#x}:{BAND[1]:#x}"}
        a.update(kw)
        return T("bound", *[x for k, v in a.items() for x in (k, v)])

    def doc():
        return json.loads((sess / "session.json").read_text())

    return type("Env", (), dict(T=staticmethod(T), init=staticmethod(init), canary=staticmethod(canary),
                                bound=staticmethod(bound), doc=staticmethod(doc), box=box, sess=sess, ref=ref,
                                tools=tools))


def _to_bound(e):
    assert e.init() == 0 and e.canary() == 0 and e.T("ram1") == 0 and e.bound() == 0


# ---------------------------------------------------------------------------------------------- the whole session
def test_a_session_runs_every_step_and_never_reads_past_the_bound(env, capsys):
    _to_bound(env)
    assert env.T("vram", "--min-mib-s", "1") == 0
    assert env.T("ram2") == 0 and env.T("armb") == 0
    assert env.T("seal") == 1                                   # the canary still holds: seal waits for the release
    del env.box.alive_pids[CANARY_PID]
    assert env.T("seal") == 0
    d = env.doc()
    assert all(r["pass"] for r in d["steps"].values()) and d["sealed"]["capture_pass"]
    assert env.box.dumps == [(0, SPLIT, "vram.raw"), (SPLIT, BOUND - SPLIT, "vram_tail.raw"), (0, SPLIT, "vram_b.raw")]
    assert max(a + n for a, n, _ in env.box.dumps) == BOUND
    acq = Acquisition.from_manifest(env.sess / "manifest.json")         # T1 and the plugins read it as-is
    assert acq.copied() == [(0, BOUND)] and not acq.anomalies
    m = json.loads((env.sess / "manifest.json").read_text())
    assert m["gates"]["vram_tail.raw"]["ib_band_nonzero_bytes"] == BAND[1] - BAND[0]
    assert m["gates"]["vram.raw"]["no_holes"] and m["canary"]["pid"] == CANARY_PID and m["PASS"]
    sums = (env.sess / "SHA256SUMS").read_text()
    for f in ("ram1.lime", "ram2.lime", "ramB.lime", "vram.raw", "vram_tail.raw", "vram_b.raw", "manifest.json",
              "canary.json", "vol_C1.json", "facts1/nvidia_facts.json"):
        assert f"  {f}\n" in sums, f
    assert not os.access(env.sess / "vram.raw", os.W_OK) or os.geteuid() == 0
    assert d["base"] == "0xffffffffc0e1b420" and d["gpu"]["halImpl"] == 46
    capsys.readouterr()
    env.T("status")
    assert "vram    passed" in capsys.readouterr().out


def test_steps_run_in_order_and_once(env):
    assert env.T("ram1") == 1                                   # no session yet
    assert env.init() == 0
    assert env.T("ram1") == 1                                   # the canary first
    assert env.T("canary") == 1                                 # no manifest yet: failed before acting
    assert env.canary() == 0                                    # so it may run again
    assert env.T("ram1") == 0 and env.T("ram1") == 1            # a step that passed never runs again
    assert env.T("vram", "--min-mib-s", "1") == 1               # the bound first
    assert env.box.dumps == []


# ---------------------------------------------------------------------------------------------- the gates
def test_an_xid_after_part_a_stops_before_the_tail_and_for_good(env):
    _to_bound(env)
    env.box.xid_after = "vram.raw"
    assert env.T("vram", "--min-mib-s", "1") == 1
    assert env.box.dumps == [(0, SPLIT, "vram.raw")]            # the tail was never read
    env.box.xids = 0
    assert env.T("vram", "--min-mib-s", "1") == 1               # it acted: no second try
    assert env.box.dumps == [(0, SPLIT, "vram.raw")]
    g = env.doc()["steps"]["vram"]["gates"]
    assert not g["xid_after_vram.raw"]["ok"]


@pytest.mark.parametrize("fault,gate", [("hole", "vram.raw_no_holes"), ("short", "vram.raw_size"),
                                        ("rate", "part_a_rate"), ("readback", "manifest_reads_back"),
                                        ("band", "ib_band_holds_data"), ("canary", "canary_holding"),
                                        ("xid", "xid_before"), ("desktop", "nvidia_fd_holders")])
def test_each_vram_gate_stops_the_session(env, fault, gate, monkeypatch):
    _to_bound(env)
    rate = "1"
    if fault == "hole":
        env.box.hole_in = "vram.raw"
    elif fault == "short":
        dump = env.box.dump
        monkeypatch.setattr(env.box, "dump", lambda d, lib, a, n, out: dump(d, lib, a, n - 0x10000, out))
    elif fault == "readback":                                   # the written manifest does not read back as written
        real = S.Acquisition.from_manifest
        monkeypatch.setattr(S.Acquisition, "from_manifest",
                            lambda m: real(m).with_status([(0, 0x1000)], "absent", "planted"))
    elif fault == "rate":
        rate = "1000000"
    elif fault == "band":
        env.box.band_zero = True
    elif fault == "canary":
        del env.box.alive_pids[CANARY_PID]
    elif fault == "xid":
        env.box.xids = 1
    elif fault == "desktop":
        env.box.fd_holders.append((7001, "claude", "/dev/nvidia0"))
    assert env.T("vram", "--min-mib-s", rate) == 1
    g = env.doc()["steps"]["vram"]["gates"]
    assert not g[gate]["ok"] and [k for k, v in g.items() if not v["ok"]] == [gate]
    assert (env.sess / "manifest.json").exists() == (fault == "readback")    # written only once every image passed
    if fault in ("canary", "xid", "desktop"):
        assert env.box.dumps == []                              # refused before reading anything


@pytest.mark.parametrize("change,gate", [
    ({"facts": _facts([("0x0", "0x1fffff", 0, 0), ("0x200000", "0x25ffff", 1, 1), ("0x260000", "0x2fffff", 1, 0)])},
     "same_gpu_and_region_table_as_reference"),
    ({"--bound": "0x290000"}, "bound_usable"),                  # above the reference boot's bound
    ({"--ib-band": "0x100000:0x110000"}, "bound_usable"),       # the band is not in the tail
    ({"--split": "0x200800"}, "bound_usable"),                  # not 64 KiB aligned
    ({"typed": "0x2800000"}, "bound_confirmed"),                # a typo at the confirmation
])
def test_a_bound_is_refused_unless_this_boot_matches_the_reference(env, change, gate):
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    env.box.facts = change.pop("facts", env.box.facts)
    env.box.typed = change.pop("typed", env.box.typed)
    assert env.bound(**change) == 1
    assert not env.doc()["steps"]["bound"]["gates"][gate]["ok"]
    assert env.T("vram", "--min-mib-s", "1") == 1 and env.box.dumps == []
    env.box.facts, env.box.typed = _facts(), f"{BOUND:#x}"
    assert env.bound() == 0                                     # reading RAM1 is not acting: it may be run again


def test_a_short_ram_image_stops_the_session(env, monkeypatch):
    assert env.init() == 0 and env.canary() == 0
    monkeypatch.setattr(env.box, "avml", lambda avml, out: (out.write_bytes(b"\x01" * (MEMTOTAL // 2)), 0)[1])
    assert env.T("ram1") == 1
    assert not env.doc()["steps"]["ram1"]["gates"]["ram_size"]["ok"]
    assert env.T("ram1") == 1                                   # it acted: final


def test_the_reference_facts_and_manifest_must_be_one_boots(env):
    """Gate R124: the reference region table (facts) and the reference bound (manifest) were loaded and gated
    separately and never related — facts of boot X beside a clean manifest of boot Y lent Y's bound to a table from
    X. Both carry a boot id now and must agree; a reference without one cannot be tied. This boot's own facts must
    be this boot's too."""
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    (env.ref / "facts.json").write_text(json.dumps(_facts(boot_id="0ther")))   # same table, another boot
    assert env.bound() == 1
    g = env.doc()["steps"]["bound"]["gates"]
    assert g["reference_capture_clean"]["ok"] and not g["reference_pair_same_boot"]["ok"]   # the tie stops it
    assert g["reference_pair_same_boot"]["value"]["facts_boot_id"] == "0ther"
    (env.ref / "facts.json").write_text(json.dumps({**_facts(), "kernel": {}}))  # an old facts document: untied
    assert env.bound() == 1
    g = env.doc()["steps"]["bound"]["gates"]["reference_pair_same_boot"]
    assert not g["ok"] and "regenerate the facts" in g["value"]["note"]
    (env.ref / "facts.json").write_text(json.dumps(_facts()))
    env.box.facts = _facts(boot_id="n0t-this")                                 # RAM1 read on another boot?
    assert env.bound() == 1 and not env.doc()["steps"]["bound"]["gates"]["facts_are_this_boot"]["ok"]
    env.box.facts = _facts()
    assert env.bound() == 0
    assert env.doc()["bound_ref"]["boot_id"] == {"facts": "b00t", "manifest": "b00t"}


def test_a_reference_session_from_before_the_gate_is_tied_by_its_session_document(env):
    """Review of G4-3: the tie needs the manifest's boot id, and every capture before the gate lacks the field — the
    2.6 canary session kept it only in its session.json (the manifest names it), the 10-14 captures nowhere. The
    session document beside the manifest is read; a manifest that names none, or one whose boot differs, stays
    refused."""
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    m = json.loads((env.ref / "manifest.json").read_text())
    del m["boot_id"]
    (env.ref / "manifest.json").write_text(json.dumps(m))                        # names no session: untied
    assert env.bound() == 1
    g = env.doc()["steps"]["bound"]["gates"]["reference_pair_same_boot"]
    assert not g["ok"] and g["value"]["manifest_boot_id_from"] == "not recorded"
    (env.ref / "manifest.json").write_text(json.dumps({**m, "session": "session.json"}))
    (env.ref / "session.json").write_text(json.dumps({"boot": {"boot_id": "0ther"}}))   # another boot's session
    assert env.bound() == 1 and not env.doc()["steps"]["bound"]["gates"]["reference_pair_same_boot"]["ok"]
    (env.ref / "session.json").write_text(json.dumps({"boot": {"boot_id": "b00t"}}))
    assert env.bound() == 0                                                      # a step that passed is final
    g = env.doc()["steps"]["bound"]["gates"]["reference_pair_same_boot"]
    assert g["ok"] and g["value"]["manifest_boot_id_from"] == "session.json beside the manifest"


def test_the_xid_gate_compares_lines_so_a_wrapped_ring_cannot_hide_an_xid(env):
    """Gate R125: the gate used to compare the count of `NVRM: Xid` lines with init's. A kernel-log ring that wrapped
    during the dump could lose a pre-init Xid line while a new one arrived and keep the count. Lines are compared:
    a new line fails; a baseline line that is no longer visible (the ring wrapped past it) fails too."""
    env.box.xids = 1                                            # one Xid before the session: the baseline
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0 and env.bound() == 0
    assert env.doc()["xid0"] == 1 and len(env.doc()["xid_lines0"]) == 1
    base = env.box.dmesg

    def wrapped():                                              # the old Xid gone, a new one logged: count still 1
        return "\n".join(["[1.0] NVRM: loading NVIDIA UNIX Open Kernel Module",
                          "[99.0] NVRM: Xid (PCI:0000:01:00): 79, pid=4242"])
    env.box.dmesg = wrapped
    assert env.T("vram", "--min-mib-s", "1") == 1
    g = env.doc()["steps"]["vram"]["gates"]
    xid = [v for k, v in g.items() if k.startswith("xid_")][0]
    assert not xid["ok"] and xid["value"]["count"] == 1 and xid["value"]["new"] and xid["value"]["baseline_lines_lost"] == 1
    env.box.dmesg = base


def test_a_region_row_without_a_limit_is_a_gate_not_a_traceback(env):
    """Gate R135: a facts region row whose limit is missing (None) ended check_bound in a TypeError; regions()
    refuses it by name and the bound step records facts_usable FAIL."""
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    f = _facts()
    f["gpus"][0]["memoryManager"]["fbRegion"][1]["limit"] = None
    env.box.facts = f
    assert env.bound() == 1
    g = env.doc()["steps"]["bound"]["gates"]["facts_usable"]
    assert not g["ok"] and "FB region 1 has no numeric limit" in g["value"]
    with pytest.raises(ValueError, match="FB region 1 has no numeric limit"):
        S.regions(f)


def test_a_reference_capture_that_was_not_clean_cannot_lend_its_bound(env):
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    (env.ref / "manifest.json").write_text(json.dumps({"bound": f"{BOUND:#x}", "PASS": True, "boot_id": "b00t",
                                                       "gates": {"xid_delta_zero": False}, "driver": BANNER}))
    assert env.bound() == 1
    assert not env.doc()["steps"]["bound"]["gates"]["reference_capture_clean"]["ok"]


@pytest.mark.parametrize("kw,gate", [({"--avml-sha256": "00" * 32}, "avml_sha256"),
                                     ({"--kernel": "6.8.0-147-generic"}, "kernel"),
                                     ({"--require-comm": "Xwayland"}, "nvidia_fd_holders"),
                                     ({"--forbid-comm": "^python"}, "nvidia_fd_holders")])
def test_init_refuses_the_wrong_tools_kernel_or_desktop_and_may_be_rerun(env, kw, gate):
    assert env.init(**kw) == 1
    assert not env.doc()["steps"]["init"]["gates"][gate]["ok"]
    assert env.init() == 0                                      # nothing was read: init runs again in place


def test_init_refuses_a_hidden_kallsyms_address(env, monkeypatch):
    monkeypatch.setattr(env.box, "kallsyms", lambda sym: 0)          # kptr_restrict=2 prints zeros even to root
    assert env.init() == 1
    assert not env.doc()["steps"]["init"]["gates"]["kallsyms_base"]["ok"]


def test_init_refuses_the_root_filesystem_and_a_used_directory(env, monkeypatch):
    monkeypatch.setattr(env.box, "on_root_fs", lambda p: True)
    assert env.init() == 1 and not env.sess.exists()
    monkeypatch.setattr(env.box, "on_root_fs", lambda p: False)
    env.sess.mkdir()
    (env.sess / "old.lime").write_bytes(b"x")
    assert env.init() == 1


def test_check_bound_names_every_reason():
    table = S.regions(_facts())[1]
    assert S.check_bound(BOUND, SPLIT, BAND, BOUND, table) == []
    assert S.check_bound(BOUND, BOUND, (BOUND - 0x10000, BOUND), BOUND, table) == [
        f"split {BOUND:#x} must lie in (0, bound)",
        f"instance-block band [{BOUND - 0x10000:#x}, {BOUND:#x}) must lie in the tail [{BOUND:#x}, {BOUND:#x})"]
    assert S.check_bound(0x310000, SPLIT, BAND, 0x400000, table) == [
        "bound 0x310000 is above the framebuffer's last region (0x300000)"]


def test_the_command_lines_pass_a_length_never_an_end():
    assert S.dumper_argv("/d", "/opt/nv570", 0x2f0000000, 0x2800000, Path("t.raw")) == [
        "env", "LD_LIBRARY_PATH=/opt/nv570", "/d", "-d", "0", "-s", "0x2f0000000", "-b", "0x2800000", "-o", "t.raw"]
    assert S.avml_argv("/a", Path("r.lime")) == ["/a", "r.lime"]


def test_the_reference_boot_comparison_names_what_moved():
    moved = _facts([("0x0", "0x1fffff", 0, 0), ("0x200000", "0x25ffff", 1, 1), ("0x260000", "0x2fffff", 1, 0)])
    diff = S.compare_boots(moved, _facts())
    assert diff == ["region 1 limit: 2490367 here, 2424831 on the reference boot",
                    "region 2 base: 2490368 here, 2424832 on the reference boot"]
    other = _facts()
    other["gpus"][0]["halImpl"] = 47
    assert S.compare_boots(other, _facts()) == ["halImpl: 47 here, 46 on the reference boot"]
    same = _facts()
    same["gpus"][0]["memoryManager"]["fbRegion"][1]["limit"] = 0x24ffff     # rendered as a number by another commit
    same["gpus"][0]["chipId0"] = 0xb76000a1
    assert S.compare_boots(same, _facts()) == []
    with pytest.raises(ValueError, match="2 GPUs"):
        S.regions({"gpus": [{}, {}]})


def test_the_dumper_must_find_the_modules_nvml_and_the_canary_its_libcuda(env, tmp_path, monkeypatch):
    """The box's default user libraries are 580.178.04, the module 570.133.07: the dumper (nvmlInit) and the canary
    must each load the 570 library, or the dump fails after it started (2026-10-22, nvidia-smi: version mismatch)."""
    wrong = tmp_path / "libnvidia-ml.so.580.178.04"
    wrong.write_bytes(b"nvml 580")
    monkeypatch.setattr(env.box, "resolve_lib", lambda binary, libdir, soname: str(wrong))
    assert env.init() == 1
    assert not env.doc()["steps"]["init"]["gates"]["dumper_nvml"]["ok"]
    monkeypatch.setattr(env.box, "resolve_lib", lambda binary, libdir, soname: None)          # not found at all
    assert env.init() == 1
    monkeypatch.undo()
    assert env.init() == 0 and env.box.libdirs == ["/opt/nv570"]
    assert any(k.endswith("libnvidia-ml.so.570.133.07") for k in env.doc()["tools"])
    assert env.canary(libcuda="/usr/lib/x86_64-linux-gnu/libcuda.so.580.178.04") == 1
    assert not env.doc()["steps"]["canary"]["gates"]["canary_libcuda"]["ok"]
    assert env.canary() == 0                                     # nothing was read: it may be run again
    assert env.doc()["canary"]["libcuda"]["path"].endswith("libcuda.so.570.133.07")


def test_resolve_lib_reads_ldd(monkeypatch, tmp_path):
    lib = tmp_path / "libnvidia-ml.so.570.133.07"
    lib.write_bytes(b"x")
    link = tmp_path / "libnvidia-ml.so.1"
    link.symlink_to(lib.name)
    out = (f"\tlinux-vdso.so.1 (0x00007ffd)\n\tlibnvidia-ml.so.1 => {link} (0x00007938fc600000)\n"
           "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x0000)\n")
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        import subprocess
        return subprocess.CompletedProcess(argv, 0, out, "")
    box = S.Box()
    monkeypatch.setattr(box, "run", run)
    assert box.resolve_lib("/d", "/opt/nv570", "libnvidia-ml.so.1") == str(lib)            # symlink resolved
    assert calls == [["env", "LD_LIBRARY_PATH=/opt/nv570", "ldd", "/d"]]
    assert box.resolve_lib("/d", "/opt/nv570", "libcuda.so.1") is None
    monkeypatch.setattr(box, "run", lambda argv, **kw: __import__("subprocess").CompletedProcess(
        argv, 0, "\tlibnvidia-ml.so.1 => not found\n", ""))
    assert box.resolve_lib("/d", "/opt/nv570", "libnvidia-ml.so.1") is None


def test_images_are_sealed_readable_and_seal_names_an_unreadable_file(env, monkeypatch):
    """Box session 2026-10-22: avml writes 0600 as root; `chmod a-w` left ram1.lime unreadable to the operator, so
    Volatility could not open it and the seal crashed on ram2.lime. Images are now sealed 0444, and an unreadable file
    stops the seal with its name (retryable: the seal reads nothing from the GPU)."""
    calls = []
    box = S.Box()
    monkeypatch.setattr(box, "root", lambda argv, **kw: calls.append(argv))
    box.seal_file(Path("/x/ram1.lime"))
    assert calls == [["chmod", "0444", "/x/ram1.lime"]]
    _to_bound(env)
    assert env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    del env.box.alive_pids[CANARY_PID]
    real = S.os.access
    monkeypatch.setattr(S.os, "access", lambda p, m: not str(p).endswith("ram2.lime") and real(p, m))
    assert env.T("seal") == 1
    assert env.doc()["steps"]["seal"]["gates"]["files_readable"]["value"] == ["ram2.lime"]
    monkeypatch.setattr(S.os, "access", real)
    assert env.T("seal") == 0



# ---------------------------------------------------------------------------------------------- the first-boot bound
# Stage 4 PR 4-1b (rule (i), C 2026-10-26): a driver with no reference capture yet takes its bound from its own region
# table, the base of the reserved run at the top, checked against the GSP WPR metadata of the same RAM image.
def _first(env, split=f"{FIRST // 2:#x}", *extra):
    return env.T("bound", "--first-boot", "--split", split, *extra)


def _to_first_bound(env, **wpr):
    env.box.facts, env.box.typed = _facts(wpr=_wpr(**wpr)), f"{FIRST:#x}"
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    return _first(env)


def test_a_first_boot_session_takes_its_bound_from_its_own_table_and_never_reads_past_it(env):
    assert _to_first_bound(env) == 0
    d = env.doc()
    assert d["bound"]["rule"] == "first-boot" and d["bound"]["bound"] == f"{FIRST:#x}" and d["bound"]["ib_band"] is None
    fb = d["bound_first_boot"]
    assert fb["reserved_run"] == [1, 2] and fb["fb_end"] == "0x300000" and fb["wpr_meta"]["valid"] is True
    assert "bound_ref" not in d                                  # no reference was read
    assert env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    del env.box.alive_pids[CANARY_PID]
    assert env.T("seal") == 0 and env.doc()["sealed"]["capture_pass"]
    assert env.box.dumps == [(0, FIRST // 2, "vram.raw"), (FIRST // 2, FIRST // 2, "vram_tail.raw")]
    assert max(a + n for a, n, _ in env.box.dumps) == FIRST
    m = json.loads((env.sess / "manifest.json").read_text())
    assert m["bound"] == f"{FIRST:#x}" and m["bound_rule"] == "first-boot" and m["PASS"]
    assert m["gates"]["vram_tail.raw"]["ib_band"].startswith("not checked: a first-boot session")
    assert "ib_band_nonzero_bytes" not in m["gates"]["vram_tail.raw"]
    assert Acquisition.from_manifest(env.sess / "manifest.json").copied() == [(0, FIRST)]


@pytest.mark.parametrize("facts,says", [
    (_facts([("0x0", "0x1fffff", 0, 0), ("0x210000", "0x24ffff", 1, 1), ("0x250000", "0x2fffff", 1, 0)], wpr=_wpr()),
     "region 1 starts at 0x210000, not at 0x200000"),                          # a gap
    (_facts([("0x0", "0x20ffff", 0, 0), ("0x200000", "0x24ffff", 1, 1), ("0x250000", "0x2fffff", 1, 0)], wpr=_wpr()),
     "region 1 starts at 0x200000, not at 0x210000"),                          # an overlap
    (_facts([("0x200000", "0x24ffff", 1, 1), ("0x0", "0x1fffff", 0, 0), ("0x250000", "0x2fffff", 1, 0)], wpr=_wpr()),
     "region 0 starts at 0x200000, not at 0x0"),                               # out of order
    (_facts([("0x0", "0x1fffff", 0, 0), ("0x200000", "0x24ffff", 1, 1), ("0x250000", "0x2fffff", 0, 0)], wpr=_wpr()),
     "the top region (2) is not reserved"),
    (_facts(), "the facts record no GSP WPR metadata"),
    (_facts(wpr=_wpr(valid=False, why="magic 0x1, the tag's GSP_FW_WPR_META_MAGIC is 0xdc3aae21371a60b3")),
     "the GSP WPR metadata is not valid (False: magic 0x1"),
    (_facts(wpr=_wpr(valid=None, why="the GspFwWprMeta page at 0x0 does not read")),
     "the GSP WPR metadata is not valid (None: the GspFwWprMeta page"),
    (_facts(wpr={"error": "ISF: KernelGsp has no member pWprMeta"}), "the GSP WPR metadata is not valid (None: ISF:"),
    (_facts(wpr=_wpr(fbSize="0x400000")), "fbSize 4194304 is not the region table's end 0x300000"),
    (_facts(wpr=_wpr(gspFwRsvdStart="0x1f0000")), "the GSP region starts at 2031616, below the bound 0x200000"),
    (_facts([("0x0", "0x1fffff", 0, 0), ("0x200000", "0x24ffff", 1, 0), ("0x250000", "0x2fffff", 1, 0)], wpr=_wpr()),
     "the table marks no region as RM's internal heap"),
    (_facts([("0x0", "0x1fffff", 0, 1), ("0x200000", "0x24ffff", 0, 0), ("0x250000", "0x2fffff", 1, 0)], wpr=_wpr()),
     "the reserved run starts at 0x250000, above the end of RM's internal heap 0x200000 (region 0): regions [1]"),
])
def test_a_first_boot_bound_is_refused_unless_the_table_and_the_wpr_metadata_agree(env, facts, says):
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    env.box.facts, env.box.typed = facts, f"{FIRST:#x}"
    assert _first(env) == 1
    g = env.doc()["steps"]["bound"]["gates"]["first_boot_bound"]
    assert not g["ok"] and any(says in w for w in g["value"]), g
    assert env.T("vram", "--min-mib-s", "1") == 1 and env.box.dumps == []
    env.box.facts = _facts(wpr=_wpr())
    assert _first(env) == 0                                      # reading RAM1 is not acting: it may be run again


@pytest.mark.parametrize("split,typed,facts_boot,gate", [
    (f"{FIRST:#x}", f"{FIRST:#x}", "b00t", "bound_usable"),             # the split must lie below the bound
    ("0x100800", f"{FIRST:#x}", "b00t", "bound_usable"),                # not 64 KiB aligned
    ("0x100000", "0x2000000", "b00t", "bound_confirmed"),                # a typo at the confirmation
    ("0x100000", f"{FIRST:#x}", "another", "facts_are_this_boot"),       # facts of another boot
])
def test_a_first_boot_split_confirmation_and_boot_are_gated(env, split, typed, facts_boot, gate):
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    env.box.facts, env.box.typed = _facts(boot_id=facts_boot, wpr=_wpr()), typed
    assert _first(env, split) == 1
    assert not env.doc()["steps"]["bound"]["gates"][gate]["ok"]
    assert env.T("vram", "--min-mib-s", "1") == 1 and env.box.dumps == []


@pytest.mark.parametrize("argv,says", [
    (["--first-boot", "--split", "0x100000", "--bound", "0x200000"], "--bound not accepted with it"),
    (["--first-boot", "--split", "0x100000", "--ref-facts", "f", "--ib-band", "0x1:0x2"],
     "--ref-facts, --ib-band not accepted with it"),
    (["--split", "0x100000", "--bound", "0x200000"], "bound needs --ref-facts, --ref-manifest, --ib-band"),
])
def test_the_two_bound_modes_take_their_own_arguments_and_nothing_is_recorded_otherwise(env, capsys, argv, says):
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    with pytest.raises(SystemExit) as e:
        env.T("bound", *argv)
    assert e.value.code == 2 and says in capsys.readouterr().err
    assert "bound" not in env.doc()["steps"]


# The three Stage 4 boots' tables and WPR pages (sessions b1, b3, b5r, facts1; numbers in docs/runs B1, B3, B5r): rows
# (base, end, bRsvdRegion, bInternalHeap); the WPR page's gspFwRsvdStart; the bound each session took.
REAL_TABLES = {
    "570.133.07": ([(0x0, 0x870000, 1, 0), (0x870000, 0x3a10000, 1, 0), (0x3a10000, 0x2ec1e0000, 0, 0),
                    (0x2ec1e0000, 0x2f06b0000, 0, 1), (0x2f06b0000, 0x2f06e0000, 1, 1), (0x2f06e0000, 0x2f3e90000, 1, 0),
                    (0x2f3e90000, 0x2f3f00000, 1, 0), (0x2f3f00000, 0x300000000, 1, 0)], 0x2f3f00000, 0x2f06b0000),
    "580.178.04": ([(0x0, 0x870000, 1, 0), (0x870000, 0x3a10000, 1, 0), (0x3a10000, 0x2eb6e0000, 0, 0),
                    (0x2eb6e0000, 0x2efbb0000, 0, 1), (0x2efbb0000, 0x2efbe0000, 1, 1), (0x2efbe0000, 0x2f3390000, 1, 0),
                    (0x2f3390000, 0x2f3400000, 1, 0), (0x2f3400000, 0x300000000, 1, 0)], 0x2f3400000, 0x2efbb0000),
    "550.163.01": ([(0x0, 0x870000, 1, 0), (0x870000, 0x3ad0000, 1, 0), (0x3ad0000, 0x2e62d0000, 0, 0),
                    (0x2e62d0000, 0x2f1fb0000, 0, 1), (0x2f1fb0000, 0x2f1fe0000, 1, 1), (0x2f1fe0000, 0x2f5790000, 1, 0),
                    (0x2f5790000, 0x2f5800000, 1, 0), (0x2f5800000, 0x300000000, 1, 0)], 0x2f5800000, 0x2f1fb0000),
}


def _real(tag, flags=None):
    rows, rsvd, _ = REAL_TABLES[tag]
    table = [{"base": b, "limit": e - 1, "bRsvdRegion": r, "bInternalHeap": h} for b, e, r, h in rows]
    for n, kw in (flags or {}).items():
        table[n].update(kw)
    return table, {"valid": True, "fbSize": "0x300000000", "gspFwRsvdStart": f"{rsvd:#x}"}


@pytest.mark.parametrize("tag", sorted(REAL_TABLES))
def test_the_rule_gives_each_stage_4_boot_its_bound_from_its_table(env, tag):
    """The bound each session took, from its own table; the reserved run is regions 4-7, reaching down to the end of RM's
    internal heap (regions 3-4); the GSP region starts at region 7's base."""
    table, wpr = _real(tag)
    bound, why, checked = S.first_boot_bound(table, wpr)
    assert (bound, why, checked["reserved_run"], checked["fb_end"]) == (REAL_TABLES[tag][2], [], [4, 5, 6, 7],
                                                                         "0x300000000")
    assert checked["internal_heap"] == [3, 4] and int(checked["heap_end"], 16) == table[5]["base"]
    if tag == "570.133.07":
        for fault in (0x2f3000000, 0x2f3400000, 0x2f3600000):   # MEMORY.md §3: every recorded fault is above it
            assert bound <= fault < 0x2f3f00000


@pytest.mark.parametrize("flags,says", [
    # R-b A-M1: the same firmware layout, fewer top regions reserved. The WPR check alone accepted both, with every
    # recorded fault below the bound (0x2f3e90000 and 0x2f3f00000).
    ({4: {"bRsvdRegion": 0}, 5: {"bRsvdRegion": 0}},
     "the reserved run starts at 0x2f3e90000, above the end of RM's internal heap 0x2f06e0000 (region 4): regions [5]"),
    ({4: {"bRsvdRegion": 0}, 5: {"bRsvdRegion": 0}, 6: {"bRsvdRegion": 0}},
     "the reserved run starts at 0x2f3f00000, above the end of RM's internal heap 0x2f06e0000 (region 4): regions [5, 6]"),
    ({3: {"bInternalHeap": 0}, 4: {"bInternalHeap": 0}}, "the table marks no region as RM's internal heap"),
    ({4: {"bInternalHeap": 0}, 5: {"bInternalHeap": 1}}, "the regions marked RM's internal heap ([3, 5]) are not one run"),
    ({5: {"bInternalHeap": 1}, 6: {"bInternalHeap": 1}, 7: {"bInternalHeap": 1}},
     "RM's internal heap ends at 0x300000000, inside the GSP region (from 0x2f3f00000)"),
])
def test_the_rule_refuses_a_run_that_does_not_reach_down_to_rms_internal_heap(env, flags, says):
    table, wpr = _real("570.133.07", flags)
    bound, why, _ = S.first_boot_bound(table, wpr)
    assert any(says in w for w in why), why


# ---------------------------------------------------------------------------------------------- the readers
# Stage 4 PR 4-2b-3: nvf-rmread (tools/acquire/rmread) as the session's reader, its module loaded for a step's reads
# and unloaded after, RM's live region table checked against the facts the bound came from, and vramx (part A again
# with the other reader, compared with vram.raw: reported, not gated).
def _rm(env, first_boot=False, **kw):
    """init with nvf-rmread as the reader, the canary, RAM1 and the bound (the reference rule, or rule (i))."""
    if first_boot:
        env.box.facts, env.box.typed = _facts(wpr=_wpr()), f"{FIRST:#x}"
    assert env.init(reader="rmread", **kw) == 0 and env.canary() == 0 and env.T("ram1") == 0
    assert (_first(env) if first_boot else env.bound()) == 0


@pytest.mark.parametrize("first_boot", [False, True])
def test_an_rmread_session_reads_through_the_module_and_never_past_the_bound(env, first_boot):
    _rm(env, first_boot, dumper=False)
    bound, split = (FIRST, FIRST // 2) if first_boot else (BOUND, SPLIT)
    assert env.T("vram", "--min-mib-s", "1") == 0
    assert env.T("ram2") == 0 and env.T("armb") == 0
    del env.box.alive_pids[CANARY_PID]
    assert env.T("seal") == 0
    d = env.doc()
    assert d["sealed"]["capture_pass"] and all(r["pass"] for r in d["steps"].values())
    ko, mod = ("insmod", "nvf_rmread.ko"), ("rmmod", "nvf_rmread")
    assert env.box.calls == [ko, ("info",), ("rmread", 0, split, "vram.raw"),
                             ("rmread", split, bound - split, "vram_tail.raw"), mod,
                             ko, ("info",), ("rmread", 0, split, "vram_b.raw"), mod]
    assert max(a + n for a, n, _ in env.box.dumps) == bound and not env.box.loaded
    m = json.loads((env.sess / "manifest.json").read_text())
    assert m["reader"] == "rmread" and m["PASS"] and m["bound"] == f"{bound:#x}"
    assert Acquisition.from_manifest(env.sess / "manifest.json").copied() == [(0, bound)]
    v = d["steps"]["vram"]
    assert v["reads"]["vram.raw"] == {"reader": "rmread", "exit": 0, "log": "vram.raw.log"}
    assert v["rmread"]["rmmod"] == {"exit": 0, "stderr": "", "still_loaded": False, "attempts": 1}
    assert v["rmread"]["info"] == {"file": "rmread_info_vram.txt", "exit": 0}
    for gate in ("rmread_ko_unchanged", "rmread_not_loaded", "rmread_loaded", "rmread_regions_are_the_facts",
                 "xid_after_info", "vram.raw_regions_are_the_facts", "vram_tail.raw_regions_are_the_facts",
                 "rmread_ko_unchanged_after", "rmread_unloaded"):
        assert v["gates"][gate]["ok"], gate
    assert any("nvf_rmread: configured" in x for x in v["nvrm_new"]["after_vram.raw"])   # the module's own line
    sums = (env.sess / "SHA256SUMS").read_text()
    for f in ("vram.raw.log", "vram_tail.raw.log", "vram_b.raw.log", "rmread_info_vram.txt", "rmread_info_armb.txt"):
        assert f"  {f}\n" in sums, f
    r = d["readers"]["rmread"]
    assert (r["module"], r["srcversion"], r["rm_page_size"]) == ("nvf_rmread", MODINFO["srcversion"], "0x1000")
    assert r["layout_meta"]["tag"] == "570.133.07" and r["ko"] == str((env.tools / "nvf_rmread.ko").resolve())
    assert d["reader"] == "rmread" and "dumper" not in d["readers"] and "dumper_nvml" not in d["steps"]["init"]["gates"]
    assert ["nvidia-smi", "-q", "-x"] in env.box.ran                 # no --dumper-libdir: the system's libraries


def _relayout(env, **kw):
    _layout(env.tools / "layout.txt", **kw)


@pytest.mark.parametrize("case,gate", [
    ("ko_sha", "rmread_ko_sha256"), ("tool_sha", "rmread_tool_sha256"), ("layout_sha", "rmread_layout_sha256"),
    ("no_srcversion", "rmread_ko_modinfo"), ("vermagic_106", "rmread_ko_vermagic"), ("loaded", "rmread_not_loaded"),
    ("schema", "rmread_layout_schema"), ("no_page", "rmread_layout_schema"), ("odd_page", "rmread_layout_schema"),
    ("page_no_0x", "rmread_layout_schema"),
    ("tag", "rmread_layout_driver"), ("arch", "rmread_layout_driver"), ("build", "rmread_layout_driver"),
    ("flavor", "rmread_layout_driver"), ("banner", "rmread_layout_driver"), ("writer", "rmread_layout_writer"),
])
def test_init_gates_nvf_rmreads_files_its_module_and_its_layout_and_may_be_rerun(env, case, gate, monkeypatch):
    kw = {}
    if case.endswith("_sha"):
        kw[f"--rmread-{case[:-4]}-sha256"] = "00" * 32
    elif case == "no_srcversion":
        del env.box.modinfo_fields["srcversion"]
    elif case == "vermagic_106":
        env.box.modinfo_fields["vermagic"] = "6.8.0-106-generic SMP preempt mod_unload modversions"
    elif case == "loaded":
        env.box.loaded["nvf_rmread"] = "OLDSRC"
    elif case == "schema":
        _relayout(env, schema="nvf-rmread-layout 3")
    elif case == "no_page":
        _relayout(env, page=None)
    elif case == "odd_page":
        _relayout(env, page="0x1800")
    elif case == "page_no_0x":                  # "1000" is not the writer's 0x<hex>: read as hex it would pass
        _relayout(env, page="1000")
    elif case in ("tag", "arch", "build", "flavor"):
        _relayout(env, **{case: {"tag": "580.178.04", "arch": "aarch64", "build": "Debug", "flavor": "closed"}[case]})
    elif case == "banner":                      # /sys says 570 (the driver gate passes); the module's banner says 580
        real = env.box.read
        monkeypatch.setattr(env.box, "read", lambda p: BANNER.replace("570.133.07", "580.178.04") + "\n"
                            if p == "/proc/driver/nvidia/version" else real(p))
    elif case == "writer":
        _relayout(env, writer_sha256="ab" * 32)
    assert env.init(reader="rmread", **kw) == 1
    g = env.doc()["steps"]["init"]["gates"]
    assert not g[gate]["ok"] and [k for k, v in g.items() if not v["ok"]] == [gate], g
    monkeypatch.undo()
    env.box.modinfo_fields, env.box.loaded = dict(MODINFO), {}
    _relayout(env)
    assert env.init(reader="rmread") == 0                       # nothing was read or loaded: init runs again


@pytest.mark.parametrize("kw,says", [
    ({"reader": "rmread", "rmread": False}, "init --reader rmread needs --rmread-ko, --rmread-ko-sha256"),
    ({"reader": "dumper", "dumper": False}, "init --reader dumper needs --dumper, --dumper-sha256, --dumper-libdir"),
    ({"reader": "rmread", "--rmread-layout-sha256": None}, "the rmread reader takes --rmread-ko, "),
    ({"reader": "rmread", "--dumper-libdir": None}, "--dumper-libdir missing"),
    ({"reader": "nvfbce"}, "invalid choice: 'nvfbce'"),
    ({"--require-comm": None}, "--require-comm <process> (the desktop holds the GPU) or --no-desktop"),
    ({"--no-desktop": True}, "--require-comm <process> (the desktop holds the GPU) or --no-desktop"),
])
def test_init_takes_each_readers_arguments_together_and_records_nothing_otherwise(env, capsys, kw, says):
    with pytest.raises(SystemExit) as e:
        env.init(**kw)
    assert e.value.code == 2 and says in capsys.readouterr().err
    assert not (env.sess / "session.json").exists()


def test_an_rmread_session_without_xorg_says_so_and_needs_no_holder(env):
    """The 580 slot boots without Xorg (the X driver is 570's): nothing holds /dev/nvidia* at init, so the session
    takes --no-desktop instead of --require-comm, and every holders gate records it. Forbidden processes still stop
    it."""
    env.box.fd_holders = []
    assert env.init(reader="rmread", dumper=False) == 1          # --require-comm Xorg: no Xorg holds the GPU
    assert env.doc()["steps"]["init"]["gates"]["nvidia_fd_holders"]["value"]["missing"] == ["Xorg"]
    assert env.init(reader="rmread", dumper=False, **{"--require-comm": None, "--no-desktop": True}) == 0
    g = env.doc()["steps"]["init"]["gates"]["nvidia_fd_holders"]
    assert g["ok"] and g["value"]["no_desktop"] is True and g["value"]["missing"] == []
    env.box.fd_holders = [(CANARY_PID, "python3", "/dev/nvidiactl"), (7001, "claude", "/dev/nvidia0")]
    assert env.canary() == 1                                    # the desktop app holds the GPU: still refused
    env.box.fd_holders = [(CANARY_PID, "python3", "/dev/nvidiactl")]
    env.box.facts, env.box.typed = _facts(wpr=_wpr()), f"{FIRST:#x}"
    assert env.canary() == 0 and env.T("ram1") == 0 and _first(env) == 0
    assert env.T("vram", "--min-mib-s", "1") == 0
    assert env.doc()["steps"]["vram"]["gates"]["nvidia_fd_holders"]["value"]["no_desktop"] is True


@pytest.mark.parametrize("case,gate", [
    ("ko_changed", "rmread_ko_unchanged"), ("tool_changed", "rmread_tool_unchanged"),
    ("layout_changed", "rmread_layout_unchanged"), ("loaded", "rmread_not_loaded"),
    ("insmod_fails", "rmread_loaded"), ("srcversion", "rmread_loaded"),
    ("region_moved", "rmread_regions_are_the_facts"), ("desc_base", "rmread_regions_are_the_facts"),
    ("desc_short", "rmread_regions_are_the_facts"), ("two_gpus", "rmread_regions_are_the_facts"),
    ("fb_mb", "rmread_regions_are_the_facts"), ("facts_changed", "rmread_regions_are_the_facts"),
    ("no_setup_line", "rmread_regions_are_the_facts"),
    ("hole", "vram.raw_no_holes"), ("xid", "xid_after_vram.raw"), ("rmmod_fails", "rmread_unloaded"),
])
def test_each_rmread_gate_in_vram_stops_the_session_and_the_module_is_unloaded(env, case, gate):
    _rm(env, dumper=False)
    before_act = case in ("ko_changed", "tool_changed", "layout_changed", "loaded", "insmod_fails")
    names = {"ko_changed": "nvf_rmread.ko", "tool_changed": "nvf-rmread", "layout_changed": "layout.txt"}
    if case in names:
        f = env.tools / names[case]
        kept = f.read_bytes()
        f.write_bytes(kept + b"\n# rebuilt since init\n")
    elif case == "loaded":
        env.box.loaded["nvf_rmread"] = MODINFO["srcversion"]          # loaded by hand since init
    elif case == "insmod_fails":
        env.box.insmod_fails = True
    elif case == "srcversion":
        env.box.load_srcversion = "0THERSRCVERSION"
    elif case == "region_moved":
        env.box.info_text = _info(_facts([("0x0", "0x1fffff", 0, 0), ("0x200000", "0x25ffff", 1, 1),
                                          ("0x260000", "0x2fffff", 1, 0)]))
    elif case in ("desc_base", "desc_short", "two_gpus", "fb_mb"):
        env.box.info_text = _info(env.box.facts, **{"desc_base": {"desc_base": 0x100000},
                                                    "desc_short": {"fb_size": BOUND - 0x10000},
                                                    "two_gpus": {"gpus": 2}, "fb_mb": {"mb": 4}}[case])
    elif case == "facts_changed":
        fj = env.sess / "facts1" / "nvidia_facts.json"
        fj.write_text(fj.read_text() + " ")
    elif case == "no_setup_line":
        env.box.info_text = "nvf-rmread: SETUP refused (Operation not permitted): no reason given\n"
    elif case == "hole":
        env.box.hole_in = "vram.raw"
    elif case == "xid":
        env.box.xid_after = "vram.raw"
    elif case == "rmmod_fails":
        env.box.rmmod_fails = True
    assert env.T("vram", "--min-mib-s", "1") == 1
    rec = env.doc()["steps"]["vram"]
    assert not rec["gates"][gate]["ok"] and [k for k, v in rec["gates"].items() if not v["ok"]] == [gate]
    assert ("acted" in rec) != before_act and not (env.sess / "manifest.json").exists()
    calls = [c[0] for c in env.box.calls]
    reads = [c[3] for c in env.box.calls if c[0] == "rmread"]
    if case == "insmod_fails":
        assert calls == ["insmod"]                              # nothing loaded: nothing to unload, nothing acted
    elif before_act:
        assert calls == [] and reads == []                      # refused before anything was loaded
    else:
        assert calls[0] == "insmod" and calls[-1] == "rmmod"    # unloaded, whatever stopped the step
        assert reads == {"hole": ["vram.raw"], "xid": ["vram.raw"],
                         "rmmod_fails": ["vram.raw", "vram_tail.raw"]}.get(case, [])
    assert bool(env.box.loaded) == (case in ("loaded", "rmmod_fails"))
    if case in names:
        (env.tools / names[case]).write_bytes(kept)
    if before_act:
        env.box.loaded, env.box.insmod_fails = {}, False
        assert env.T("vram", "--min-mib-s", "1") == 0           # nothing loaded or read: it may run again


@pytest.mark.parametrize("step,name", [("vram", "vram.raw"), ("armb", "vram_b.raw"), ("vramx", "vramx.raw")])
def test_rmread_failure_refuses_even_a_complete_dense_file(env, step, name):
    if step == "vramx":
        assert env.init(reader="dumper", rmread=True) == 0 and env.canary() == 0
        assert env.T("ram1") == 0 and env.bound() == 0
    else:
        _rm(env, dumper=False)
    if step != "vram":
        assert env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    env.box.rmread_exit = 2
    args = [] if step == "armb" else ["--min-mib-s", "1"]
    assert env.T(step, *args) == 1
    rec = env.doc()["steps"][step]
    assert rec["reads"][name]["exit"] == 2 and not rec["pass"]
    assert rec["gates"][f"{name}_no_holes"]["ok"]
    assert not rec["gates"][f"{name}_reader_exit"]["ok"]
    assert not env.box.loaded
    assert env.T(step, *args) == 1  # no retry after reading
    del env.box.alive_pids[CANARY_PID]
    assert env.T("seal") == 0 and not env.doc()["sealed"]["capture_pass"]


@pytest.mark.parametrize("existing", [False, True])
def test_session_directory_is_private_even_with_a_permissive_umask(env, existing):
    if existing:
        env.sess.mkdir(mode=0o755)
    previous = os.umask(0)
    try:
        assert env.init() == 0
    finally:
        os.umask(previous)
    assert env.sess.stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("step", ["ram1", "ram2", "armb"])
@pytest.mark.parametrize("failure", ["changed_binary", "nonzero_exit"])
def test_ram_steps_refuse_changed_or_failed_avml(env, step, failure):
    assert env.init() == 0 and env.canary() == 0
    if step != "ram1":
        assert env.T("ram1") == 0 and env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0
    if step == "armb":
        assert env.T("ram2") == 0
    if failure == "changed_binary":
        (env.tools / "avml").write_bytes(b"a different AVML build")
    else:
        env.box.avml_exit = 1
    assert env.T(step) == 1
    rec = env.doc()["steps"][step]
    gate = "avml_unchanged" if failure == "changed_binary" else "avml_exit"
    assert not rec["gates"][gate]["ok"] and not rec["pass"]
    assert bool(rec.get("acted")) == (failure == "nonzero_exit")


@pytest.mark.parametrize("step", ["vram", "armb", "vramx"])
def test_root_owned_vram_is_readable_before_content_checks(env, monkeypatch, step):
    assert env.init(reader="dumper" if step == "vramx" else "rmread", rmread=True) == 0
    assert env.canary() == 0 and env.T("ram1") == 0 and env.bound() == 0
    if step != "vram":
        assert env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    capture = env.box.rmread

    def private_output(tool, layout, start, length, out, log):
        result = capture(tool, layout, start, length, out, log)
        out.chmod(0o600)
        return result

    monkeypatch.setattr(env.box, "rmread", private_output)
    read = S._nonzero

    def operator_read(path, *args):
        assert path.stat().st_mode & 0o444 == 0o444, "root-owned bytes are not yet readable by the operator"
        return read(path, *args)

    monkeypatch.setattr(S, "_nonzero", operator_read)
    args = [] if step == "armb" else ["--min-mib-s", "1"]
    assert env.T(step, *args) == 0


def test_armb_reads_with_the_sessions_reader_and_unloads_it_after_a_failed_gate(env):
    _rm(env, dumper=False)
    assert env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    env.box.hole_in = "vram_b.raw"
    assert env.T("armb") == 1
    g = env.doc()["steps"]["armb"]["gates"]
    assert not g["vram_b.raw_no_holes"]["ok"] and env.box.calls[-1] == ("rmmod", "nvf_rmread") and not env.box.loaded


@pytest.mark.parametrize("reader,other", [("rmread", "dumper"), ("dumper", "rmread")])
def test_vramx_reads_part_a_with_the_other_reader_and_reports_how_the_images_differ(env, reader, other):
    assert env.init(reader=reader, rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
    assert env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    fb = bytearray(env.box.fb)
    for a in (0x1000, 0x5000, SPLIT - 0x1000):                  # three pages changed between the two reads
        fb[a + 7] ^= 0xFF
    env.box.fb_x = bytes(fb)
    n = len(env.box.calls)
    assert env.T("vramx", "--min-mib-s", "1") == 0
    rec = env.doc()["steps"]["vramx"]
    c = rec["compare"]
    assert (c["differing_pages"], c["pages"], c["page"]) == (3, SPLIT // 0x1000, 0x1000)
    assert c["first_differing"] == ["0x1000", "0x5000", f"{SPLIT - 0x1000:#x}"]
    assert c["differing_pages_by_region"] == {"0": 3} and c["readers"] == {"vram.raw": reader, "vramx.raw": other}
    assert env.box.dumps[-1] == (0, SPLIT, "vramx.raw") and rec["reads"]["vramx.raw"]["reader"] == other
    assert env.box.calls[n:] == ([("insmod", "nvf_rmread.ko"), ("info",), ("rmread", 0, SPLIT, "vramx.raw"),
                                  ("rmmod", "nvf_rmread")] if other == "rmread" else [])
    del env.box.alive_pids[CANARY_PID]
    assert env.T("seal") == 0 and env.doc()["sealed"]["capture_pass"]
    assert "  vramx.raw\n" in (env.sess / "SHA256SUMS").read_text()


def test_vramx_needs_ram2(env):
    assert env.init(reader="dumper", rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
    assert env.bound() == 0
    assert env.T("vramx", "--min-mib-s", "1") == 1 and "vramx" not in env.doc()["steps"]   # ram2 first


def test_vramx_without_the_other_reader_is_refused_and_records_nothing(env, capsys):
    """B3's session has no dumper: a vramx typed there is refused before anything is recorded, so the capture still
    seals as passed (the review of 4-2b-3: recorded, the refusal failed the capture for good)."""
    _rm(env, dumper=False)                                      # nvf-rmread only, as B3
    assert env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    n = len(env.box.dumps)
    capsys.readouterr()
    assert env.T("vramx", "--min-mib-s", "1") == 1
    assert "vramx reads with the other reader, the dumper, and init was not given its arguments" in \
        capsys.readouterr().out
    assert "vramx" not in env.doc()["steps"] and len(env.box.dumps) == n
    del env.box.alive_pids[CANARY_PID]
    assert env.T("seal") == 0 and env.doc()["sealed"]["capture_pass"] is True


@pytest.mark.parametrize("case,gate", [("hole", "vramx.raw_no_holes"), ("rate", "vramx_rate"),
                                       ("xid", "xid_after"), ("canary", "canary_holding")])
def test_each_vramx_gate_stops_it_unloads_the_module_and_fails_the_capture(env, case, gate):
    assert env.init(reader="dumper", rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
    assert env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    rate = "1"
    if case == "hole":
        env.box.hole_in = "vramx.raw"
    elif case == "rate":
        rate = "1000000"
    elif case == "xid":
        env.box.xid_after = "vramx.raw"
    elif case == "canary":
        del env.box.alive_pids[CANARY_PID]
    assert env.T("vramx", "--min-mib-s", rate) == 1
    g = env.doc()["steps"]["vramx"]["gates"]
    assert not g[gate]["ok"] and [k for k, v in g.items() if not v["ok"]] == [gate]
    assert not env.box.loaded and "compare" not in env.doc()["steps"]["vramx"]
    env.box.alive_pids.pop(CANARY_PID, None)
    env.box.xids = 0
    acted = "acted" in env.doc()["steps"]["vramx"]
    assert acted == (case != "canary")                          # the canary gone: refused before it read
    assert env.T("seal") == 0 and env.doc()["sealed"]["capture_pass"] is (not acted)


# B1a's --info output (2026-10-26, 570.133.07 on 6.8.0-107; docs/runs): PR 4-2b-2's tool printed a zero as 0 and
# 00000000000. The regions are B0b's.
B1A_INFO = """layout /home/open/nvf_runs/b1a/layout.txt: tag 570.133.07, profile nvidia-570.133.07-open-x86_64, isf c7a33b9f3e01316b, rm_tables 55e33487a76e1947
memSize 0x300000000 (12.00 GiB)
setup: owner nvidia, descriptor [0, +0x300000000), end 0x300000000, fbTotalMemSizeMb 12288, 1 GPU(s), IBT off, CeUtils present
  region 0: [00000000000, 0x000870000) rsvd 1 protected 0
  region 1: [0x000870000, 0x003a10000) rsvd 1 protected 0
  region 2: [0x003a10000, 0x2ec1e0000) rsvd 0 protected 0
  region 3: [0x2ec1e0000, 0x2f06b0000) rsvd 0 protected 0
  region 4: [0x2f06b0000, 0x2f06e0000) rsvd 1 protected 0
  region 5: [0x2f06e0000, 0x2f3e90000) rsvd 1 protected 0
  region 6: [0x2f3e90000, 0x2f3f00000) rsvd 1 protected 0
  region 7: [0x2f3f00000, 0x300000000) rsvd 1 protected 0
top reserved run from 0x2f06b0000 (regions 4-7): the session's first-boot bound, rule (i)
rc=0
"""
B0B = [(0x0, 0x870000, 1), (0x870000, 0x3a10000, 1), (0x3a10000, 0x2ec1e0000, 0), (0x2ec1e0000, 0x2f06b0000, 0),
       (0x2f06b0000, 0x2f06e0000, 1), (0x2f06e0000, 0x2f3e90000, 1), (0x2f3e90000, 0x2f3f00000, 1),
       (0x2f3f00000, 0x300000000, 1)]


def test_the_info_reader_takes_both_tools_output_and_b1as_table_is_b0bs():
    live = S.rmread_info(B1A_INFO)
    assert (live["owner"], live["desc_base"], live["fb_size"], live["end"], live["fbTotalMemSizeMb"], live["gpus"]) \
        == ("nvidia", 0, 0x300000000, 0x300000000, 12288, 1)
    assert [(r["base"], r["end"], r["bRsvdRegion"]) for r in live["regions"]] == B0B
    table = [{"base": b, "limit": e - 1, "bRsvdRegion": r, "bProtected": 0} for b, e, r in B0B]
    assert S.check_rmread_info(live, table, 12288, 0x2f06b0000) == []
    new = B1A_INFO.replace("descriptor [0,", "descriptor [0x0,").replace("[00000000000,", "[0x000000000,")
    assert S.rmread_info(new) == live                            # 4-2b-3's tool: zero as 0x0
    assert S.rmread_info(_info(_facts()))["regions"][2] == {"base": 0x250000, "end": 0x300000, "bRsvdRegion": 1,
                                                             "bProtected": 0}
    with pytest.raises(ValueError, match="no `setup:` line"):
        S.rmread_info("nvf-rmread: SETUP refused (Operation not permitted): no reason given\n")
    with pytest.raises(ValueError, match=r"regions \[1, 2\], not 0 to n-1"):
        S.rmread_info("\n".join(ln for ln in B1A_INFO.splitlines() if "region 0:" not in ln
                                and not ln.startswith("  region 3") and not ln.startswith("  region 4")
                                and not ln.startswith("  region 5") and not ln.startswith("  region 6")
                                and not ln.startswith("  region 7")))


def test_the_info_check_names_every_difference():
    live = S.rmread_info(B1A_INFO)
    table = [{"base": b, "limit": e - 1, "bRsvdRegion": r, "bProtected": 0} for b, e, r in B0B]
    moved = [dict(r) for r in table]
    moved[5]["limit"] += 0x10000
    moved[6]["base"] += 0x10000
    moved[7]["bRsvdRegion"], moved[7]["bProtected"] = 0, 1
    assert S.check_rmread_info(live, moved, 12288, 0x2f06b0000) == [
        "region 5 end: RM 0x2f3e90000, the facts 0x2f3ea0000", "region 6 base: RM 0x2f3e90000, the facts 0x2f3ea0000",
        "region 7 bRsvdRegion: RM 1, the facts 0", "region 7 bProtected: RM 0, the facts 1"]
    other = dict(live, desc_base=0x100000, fb_size=0x2f0000000, gpus=2, fbTotalMemSizeMb=8192)
    assert S.check_rmread_info(other, table[:7], 12288, 0x2f06b0000) == [
        "RM's descriptor starts at 0x100000, not at 0",
        "RM's descriptor ends at 0x2f0100000, below the bound 0x2f06b0000",
        "the module counts 2 GPUs (one expected)", "fbTotalMemSizeMb: RM 8192, the facts 12288",
        "RM has 8 FB regions, the facts 7"]


def test_the_comparison_counts_differing_pages_by_region_across_blocks(tmp_path):
    a, b = tmp_path / "a.raw", tmp_path / "b.raw"
    data = bytes((i * 13 + 5) & 0xFF for i in range(0x10000))
    a.write_bytes(data)
    changed = bytearray(data)
    for off in (0x1000, 0x5000, 0x8000, 0xf000, 0xf001):        # 0x8000 is region 2's base; 0xf000 twice: one page
        changed[off] ^= 0x5A
    b.write_bytes(changed)
    table = [{"base": 0x0}, {"base": 0x4000}, {"base": 0x8000}]
    c = S.compare_images(a, b, 0x10000, table, 0x1000, first=3, block=0x3000)
    assert c == {"bytes": 0x10000, "page": 0x1000, "pages": 16, "differing_pages": 4,
                 "differing_pages_by_region": {"0": 1, "1": 1, "2": 2}, "first_differing": ["0x1000", "0x5000", "0x8000"]}
    assert S.compare_images(a, a, 0x10000, table, 0x1000)["differing_pages"] == 0
    b.write_bytes(changed[:0x8000])
    with pytest.raises(ValueError, match="do not both hold"):
        S.compare_images(a, b, 0x10000, table, 0x1000, block=0x3000)


def test_tee_gives_the_terminal_and_the_log_each_line_and_the_exit_code(tmp_path, capsys):
    log = tmp_path / "x.log"
    assert S.Tee(["sh", "-c", "echo one; echo two >&2; exit 3"], log).wait() == 3
    assert log.read_text() == "one\ntwo\n" and "one\ntwo\n" in capsys.readouterr().out


def test_box_modinfo_takes_the_first_of_each_field(monkeypatch):
    import subprocess
    out = ("filename:       /x/nvf_rmread.ko\nlicense:        GPL\nsrcversion:     8F899A73A224CF391CF35EA\n"
           "depends:        \nname:           nvf_rmread\nretpoline:      Y\n"
           "vermagic:       6.8.0-107-generic SMP preempt mod_unload modversions \nparm:           a:first (int)\n"
           "parm:           b:second (int)\n")
    calls = []
    box = S.Box()
    monkeypatch.setattr(box, "run", lambda argv, **kw: calls.append(argv) or subprocess.CompletedProcess(argv, 0, out, ""))
    mi = box.modinfo("/x/nvf_rmread.ko")
    assert calls == [["modinfo", "/x/nvf_rmread.ko"]]
    assert (mi["name"], mi["srcversion"], mi["depends"], mi["parm"]) == ("nvf_rmread", "8F899A73A224CF391CF35EA", "",
                                                                         "a:first (int)")
    assert mi["vermagic"] == "6.8.0-107-generic SMP preempt mod_unload modversions"


def test_the_readers_command_lines_pass_a_length_never_an_end():
    assert S.rmread_argv("/t/nvf-rmread", "/t/layout.txt", 0x2f0000000, 0x6b0000, Path("t.raw")) == [
        "/t/nvf-rmread", "--layout", "/t/layout.txt", "-s", "0x2f0000000", "-b", "0x6b0000", "-o", "t.raw"]


# ---------------------------------------------------------------------------------------------- the review of 4-2b-3
# An R-b review (read only) of the first build: no read outside [0, bound), six should-fix findings on the failure
# paths. Each test below failed on that build (a9ddf26).
def test_ctrl_c_during_a_read_unloads_the_module_and_ends_the_step_with_its_record(env, capsys):
    """B1's runbook says: on a new Xid line, Ctrl-C. The interrupt reaches the tool (Tee.wait stops it), the module is
    unloaded once the tool lets go of it (rmmod retried while it is in use), and the step's record says so."""
    _rm(env, dumper=False)
    env.box.interrupt_on, env.box.rmmod_busy = "vram.raw", 2
    assert env.T("vram", "--min-mib-s", "1") == 1
    rec = env.doc()["steps"]["vram"]
    assert rec["interrupted"] and rec["ended"] and rec["acted"] == "rmread" and not rec["pass"]
    assert rec["gates"]["rmread_unloaded"] == {"ok": True, "value": {"exit": 0, "stderr": "", "still_loaded": False,
                                                                     "attempts": 3}}
    assert env.box.paused == 2 * S.UNLOAD_WAIT_S and not env.box.loaded
    assert [c[0] for c in env.box.calls] == ["insmod", "info", "rmread", "rmmod", "rmmod", "rmmod"]
    out = capsys.readouterr().out
    assert "STOP: interrupted (Ctrl-C) in vram after it acted: the step is final" in out
    env.T("status")
    assert "vram    FAILED  interrupted" in capsys.readouterr().out
    assert env.T("vram", "--min-mib-s", "1") == 1 and env.T("ram2") == 1     # final: the session is over


def test_ctrl_c_during_insmod_still_unloads(env):
    _rm(env, dumper=False)
    env.box.insmod_interrupt = True
    assert env.T("vram", "--min-mib-s", "1") == 1
    assert not env.box.loaded and env.box.calls[-1] == ("rmmod", "nvf_rmread")
    assert env.doc()["steps"]["vram"]["interrupted"]


def test_a_module_that_stays_loaded_is_recorded_when_another_gate_stopped_the_step(env):
    _rm(env, dumper=False)
    env.box.xid_after, env.box.rmmod_fails = "vram.raw", True
    assert env.T("vram", "--min-mib-s", "1") == 1
    g = env.doc()["steps"]["vram"]["gates"]
    assert not g["xid_after_vram.raw"]["ok"]
    assert g["rmread_unloaded"]["ok"] is False and g["rmread_unloaded"]["value"]["still_loaded"] is True
    assert g["rmread_unloaded"]["value"]["attempts"] == S.UNLOAD_TRIES


def test_an_xid_from_info_stops_the_step_before_the_first_read(env):
    _rm(env, dumper=False)
    env.box.xid_on_info = True
    assert env.T("vram", "--min-mib-s", "1") == 1
    g = env.doc()["steps"]["vram"]["gates"]
    assert not g["xid_after_info"]["ok"] and [c[0] for c in env.box.calls] == ["insmod", "info", "rmmod"]


@pytest.mark.parametrize("first,then", [("armb", "vramx"), ("vramx", "armb")])
def test_a_step_that_acted_and_failed_ends_the_session(env, first, then, capsys):
    assert env.init(reader="rmread", rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
    assert env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    env.box.hole_in = "vram_b.raw" if first == "armb" else "vramx.raw"
    assert env.T(first, *(["--min-mib-s", "1"] if first == "vramx" else [])) == 1
    n = len(env.box.dumps)
    capsys.readouterr()
    assert env.T(then, *(["--min-mib-s", "1"] if then == "vramx" else [])) == 1
    assert f"step {first} failed after it acted: the session is over, only seal runs now" in capsys.readouterr().out
    assert len(env.box.dumps) == n and then not in env.doc()["steps"]
    del env.box.alive_pids[CANARY_PID]
    assert env.T("seal") == 0 and env.doc()["sealed"]["capture_pass"] is False
    assert env.T("vramx", "--min-mib-s", "1") == 1 and "vramx" not in env.doc()["steps"] or first == "vramx"


def test_no_step_runs_after_seal(env, capsys):
    assert env.init(reader="rmread", rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
    assert env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    del env.box.alive_pids[CANARY_PID]
    assert env.T("seal") == 0
    n = len(env.box.dumps)
    capsys.readouterr()
    assert env.T("vramx", "--min-mib-s", "1") == 1 and env.T("armb") == 1
    assert "the session is sealed: no step runs after seal" in capsys.readouterr().out and len(env.box.dumps) == n


@pytest.mark.parametrize("step,change,gate", [
    ("armb", "nvf_rmread.ko", "rmread_ko_unchanged"), ("armb", "layout.txt", "rmread_layout_unchanged"),
    ("vramx", "nvf-rmread", "rmread_tool_unchanged"), ("vramx", "dumper", "dumper_unchanged"),
    ("vram", "dumper", "dumper_unchanged"), ("armb", "dumper", "dumper_unchanged"),
])
def test_armb_vramx_and_the_dumper_check_their_files_before_they_act(env, step, change, gate):
    session_reader = {"armb": "rmread" if change != "dumper" else "dumper",
                      "vramx": "dumper" if change != "dumper" else "rmread", "vram": "dumper"}[step]
    assert env.init(reader=session_reader, rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
    assert env.bound() == 0
    if step != "vram":
        assert env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    f = env.tools / change
    kept = f.read_bytes()
    f.write_bytes(kept + b"\n# rebuilt\n")
    n, calls = len(env.box.dumps), len(env.box.calls)
    assert env.T(step, *(["--min-mib-s", "1"] if step in ("vram", "vramx") else [])) == 1
    rec = env.doc()["steps"][step]
    assert not rec["gates"][gate]["ok"] and "acted" not in rec
    assert len(env.box.dumps) == n and len(env.box.calls) == calls      # nothing loaded, nothing read
    f.write_bytes(kept)
    assert env.T(step, *(["--min-mib-s", "1"] if step in ("vram", "vramx") else [])) == 0     # it may run again


def test_a_reader_file_changed_during_the_reads_fails_the_step(env):
    _rm(env, dumper=False)
    env.box.on_read = lambda name: (env.tools / "layout.txt").write_text(
        (env.tools / "layout.txt").read_text() + "# edited\n") if name == "vram_tail.raw" else None
    assert env.T("vram", "--min-mib-s", "1") == 1
    g = env.doc()["steps"]["vram"]["gates"]
    assert not g["rmread_layout_unchanged_after"]["ok"] and not env.box.loaded


def test_each_read_runs_own_table_is_checked_against_the_facts(env):
    _rm(env, dumper=False)
    env.box.run_text = _info(_facts([("0x0", "0x1fffff", 0, 0), ("0x200000", "0x25ffff", 1, 1),
                                      ("0x260000", "0x2fffff", 1, 0)]))
    assert env.T("vram", "--min-mib-s", "1") == 1
    g = env.doc()["steps"]["vram"]["gates"]
    assert g["rmread_regions_are_the_facts"]["ok"] and not g["vram.raw_regions_are_the_facts"]["ok"]
    assert "region 1 end: RM 0x260000, the facts 0x250000" in g["vram.raw_regions_are_the_facts"]["value"]


def test_no_desktop_means_nothing_holds_the_gpu_at_init(env):
    assert env.init(reader="rmread", dumper=False, **{"--require-comm": None, "--no-desktop": True}) == 1
    g = env.doc()["steps"]["init"]["gates"]["nvidia_fd_holders"]
    assert not g["ok"] and g["value"]["held_at_init"] == [f"Xorg/{XORG_PID}", f"python3/{CANARY_PID}"]


def test_seal_refuses_while_the_module_is_loaded(env):
    _rm(env, dumper=False)
    assert env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    del env.box.alive_pids[CANARY_PID]
    env.box.loaded["nvf_rmread"] = MODINFO["srcversion"]                 # loaded by hand after the session's step
    assert env.T("seal") == 1 and not env.doc()["steps"]["seal"]["gates"]["rmread_not_loaded"]["ok"]
    env.box.loaded = {}
    assert env.T("seal") == 0                                            # seal reads nothing: it may run again


def test_vramx_compares_in_the_layouts_page_size(env):
    _layout(env.tools / "layout.txt", page="0x10000")
    assert env.init(reader="dumper", rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
    assert env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    fb = bytearray(env.box.fb)
    fb[0x12345] ^= 0xFF
    env.box.fb_x = bytes(fb)
    assert env.T("vramx", "--min-mib-s", "1") == 0
    c = env.doc()["steps"]["vramx"]["compare"]
    assert (c["page"], c["pages"], c["first_differing"]) == (0x10000, SPLIT // 0x10000, ["0x10000"])


@pytest.mark.parametrize("case,gate", [("xid_before", "xid_before"), ("desktop", "nvidia_fd_holders")])
def test_vramx_checks_the_kernel_log_and_the_gpus_holders_before_it_reads(env, case, gate):
    assert env.init(reader="dumper", rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
    assert env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    if case == "xid_before":
        env.box.xids = 1
    else:
        env.box.fd_holders.append((7001, "claude", "/dev/nvidia0"))
    n = len(env.box.calls)
    assert env.T("vramx", "--min-mib-s", "1") == 1
    assert not env.doc()["steps"]["vramx"]["gates"][gate]["ok"] and len(env.box.calls) == n


def test_init_records_nvidia_smi_and_runs_it_with_the_dumpers_libraries(env):
    assert env.init() == 0
    assert ["env", "LD_LIBRARY_PATH=/opt/nv570", "nvidia-smi", "-q", "-x"] in env.box.ran
    assert env.doc()["nvidia_smi"] == {"exit": 0, "stderr": "", "libdir": "/opt/nv570"}


def test_the_box_runs_nvf_rmread_and_its_module_with_these_command_lines(monkeypatch, tmp_path):
    import subprocess
    seen = []

    class Rec:
        def __init__(self, argv, log):
            seen.append(argv)

        def wait(self):
            return 0
    monkeypatch.setattr(S, "Tee", Rec)
    box = S.Box()
    roots = []
    monkeypatch.setattr(box, "root", lambda argv, **kw: roots.append(argv) or subprocess.CompletedProcess(argv, 0, "", ""))
    out, log = tmp_path / "vram_tail.raw", tmp_path / "vram_tail.raw.log"
    assert box.rmread("/t/nvf-rmread", "/t/layout.txt", 0x2F0000000, 0x6B0000, out, log) == 0
    assert seen == [["sudo", "--", "/t/nvf-rmread", "--layout", "/t/layout.txt", "-s", "0x2f0000000", "-b", "0x6b0000",
                     "-o", str(out)]]
    box.insmod("/t/nvf_rmread.ko")
    box.rmread_info("/t/nvf-rmread", "/t/layout.txt")
    box.rmmod("nvf_rmread")
    assert roots == [["insmod", "/t/nvf_rmread.ko"], ["/t/nvf-rmread", "--layout", "/t/layout.txt", "--info"],
                     ["rmmod", "nvf_rmread"]]


def test_the_tee_copies_each_line_as_it_comes(tmp_path):
    """The tool line-buffers its stdout so the operator sees a read's progress (one line a GiB): the tee must pass a
    line on while the command still runs, not when it ends."""
    import threading
    import time
    flag, log = tmp_path / "go", tmp_path / "t.log"
    t = S.Tee(["sh", "-c", f"echo one; while [ ! -e {flag} ]; do sleep 0.05; done; echo two"], log)
    done = threading.Event()
    rc = []
    threading.Thread(target=lambda: (rc.append(t.wait()), done.set()), daemon=True).start()
    deadline = time.monotonic() + 10
    while "one" not in log.read_text() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert log.read_text() == "one\n" and not done.is_set()              # the command still runs
    flag.write_text("")
    assert done.wait(10) and rc == [0] and log.read_text() == "one\ntwo\n"


def test_an_interrupted_tee_stops_its_command(tmp_path, monkeypatch):
    log = tmp_path / "t.log"
    t = S.Tee(["sh", "-c", "trap 'echo stopped; exit 5' INT TERM; echo up; while :; do sleep 0.05; done"], log)
    real = t.proc.wait
    calls = []

    def wait(timeout=None):
        calls.append(timeout)
        if len(calls) == 1:                   # the first wait is the operator's: Ctrl-C arrives in it
            raise KeyboardInterrupt
        return real(timeout=timeout)
    monkeypatch.setattr(t.proc, "wait", wait)
    with pytest.raises(KeyboardInterrupt):
        t.wait()
    assert t.proc.poll() is not None and calls[1] == S.Tee.STOP_S and t.log.closed


# ---------------------------------------------------------------------------------------------- G4: each gate's own case
# The Stage 4 gate's review deleted each of these call sites in turn and the file stayed green (R-b A-M3, A-L5; G2 #12).
# One case per site: the fault that site alone must catch.
def _to_ram2(env, rmread=False):
    if rmread:
        _rm(env, dumper=False)
    else:
        _to_bound(env)
    assert env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0


def _failed(env, step):
    return [k for k, v in env.doc()["steps"][step]["gates"].items() if not v["ok"]]


@pytest.mark.parametrize("step", ["ram1", "ram2"])
def test_an_xid_during_a_ram_image_stops_that_step(env, step):
    assert env.init() == 0 and env.canary() == 0
    if step == "ram2":
        assert env.T("ram1") == 0 and env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0
    env.box.xid_in_avml.add(f"{step}.lime")
    assert env.T(step) == 1 and _failed(env, step) == ["xid_after"]
    assert env.T(step) == 1                                     # it acted: final


def test_an_xid_after_the_tail_stops_the_step_before_the_manifest(env):
    _to_bound(env)
    env.box.xid_after = "vram_tail.raw"
    assert env.T("vram", "--min-mib-s", "1") == 1 and _failed(env, "vram") == ["xid_after_vram_tail.raw"]
    assert not (env.sess / "manifest.json").exists()


def test_a_read_whose_rate_gate_fails_still_gets_its_xid_verdict(env):
    """R-b A-L3: B5's part A failed its rate gate, and the step's record had no Xid verdict for the 25-minute read."""
    _to_bound(env)
    assert env.T("vram", "--min-mib-s", "1000000") == 1
    g = env.doc()["steps"]["vram"]["gates"]
    assert g["xid_after_vram.raw"]["ok"] and _failed(env, "vram") == ["part_a_rate"]
    assert list(g).index("xid_after_vram.raw") < list(g).index("vram.raw_size")


@pytest.mark.parametrize("rmread", [False, True])
def test_an_xid_before_or_during_armb_stops_it(env, rmread):
    _to_ram2(env, rmread)
    env.box.xids = 1                                            # before armb: it reads nothing
    n = len(env.box.dumps)
    assert env.T("armb") == 1 and _failed(env, "armb") == ["xid_before"] and len(env.box.dumps) == n
    assert not (env.sess / "ramB.lime").exists()


@pytest.mark.parametrize("rmread", [False, True])
def test_an_xid_during_armbs_ram_image_stops_it_and_the_module_is_unloaded(env, rmread):
    _to_ram2(env, rmread)
    env.box.xid_in_avml.add("ramB.lime")
    assert env.T("armb") == 1 and _failed(env, "armb") == ["xid_after"] and not env.box.loaded


def test_an_xid_before_seal_fails_the_seal_and_nothing_is_sealed(env):
    _to_ram2(env)
    del env.box.alive_pids[CANARY_PID]
    env.box.xids = 1
    assert env.T("seal") == 1 and _failed(env, "seal") == ["xid_at_seal"]
    assert "sealed" not in env.doc() and not (env.sess / "SHA256SUMS").exists()


def test_armb_refuses_a_forbidden_holder_before_it_reads(env):
    """R-b A-L6: vram and vramx refused a forbidden process holding /dev/nvidia*; armb did not."""
    _to_ram2(env)
    env.box.fd_holders.append((7001, "claude", "/dev/nvidia0"))
    n = len(env.box.dumps)
    assert env.T("armb") == 1 and _failed(env, "armb") == ["nvidia_fd_holders"] and len(env.box.dumps) == n


@pytest.mark.parametrize("rmread", [False, True])
def test_ctrl_c_during_armbs_ram_image_stops_the_reader_before_the_module_is_unloaded(env, rmread, capsys):
    """R-b A-L1: an interrupt inside armb's avml went straight to the unload; the reader kept reading part A and the
    module stayed loaded under it."""
    _to_ram2(env, rmread)
    env.box.avml_interrupt.add("ramB.lime")
    assert env.T("armb") == 1
    calls = env.box.calls
    assert ("stop", "vram_b.raw") in calls
    if rmread:
        assert calls.index(("stop", "vram_b.raw")) < len(calls) - 1 - calls[::-1].index(("rmmod", "nvf_rmread"))
        assert not env.box.loaded
    rec = env.doc()["steps"]["armb"]
    assert rec["interrupted"] and not rec["pass"]
    assert "STOP: interrupted (Ctrl-C) in armb after it acted" in capsys.readouterr().out


@pytest.mark.parametrize("change,value", [
    ("tag", {"facts_tag": "570.133.07", "reference_facts_tag": "580.178.04"}),
    ("banner", {"reference_banner": BANNER.replace("570.133.07", "570.211.01")}),
    ("none", {"reference_banner": None}),
])
def test_a_reference_boot_of_another_driver_cannot_lend_its_bound(env, change, value):
    """R-b A-L2: identity and region table were compared, the driver never; the protected range lies in GSP-RM's
    reserved memory, which is the firmware's."""
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    m = json.loads((env.ref / "manifest.json").read_text())
    if change == "tag":
        (env.ref / "facts.json").write_text(json.dumps({**_facts(), "tag": "580.178.04"}))
    elif change == "banner":
        (env.ref / "manifest.json").write_text(json.dumps({**m, "driver": value["reference_banner"]}))
    else:
        (env.ref / "manifest.json").write_text(json.dumps({k: v for k, v in m.items() if k != "driver"}))
    assert env.bound() == 1 and _failed(env, "bound") == ["reference_same_driver"]
    g = env.doc()["steps"]["bound"]["gates"]["reference_same_driver"]["value"]
    assert {k: g[k] for k in value} == value and (g["note"] is None) == (change != "none")
    (env.ref / "facts.json").write_text(json.dumps(_facts()))
    (env.ref / "manifest.json").write_text(json.dumps(m))
    assert env.bound() == 0


def test_the_rule_refuses_a_region_that_ends_before_it_starts(env):
    table, wpr = _real("570.133.07", {5: {"limit": 0x2f06e0000 - 0x10000}})
    bound, why, checked = S.first_boot_bound(table, wpr)
    assert "region 5 ends (0x2f06d0000) before it starts (0x2f06e0000)" in why and checked["fb_end"] is None


@pytest.mark.parametrize("step", ["armb", "vramx"])
def test_armbs_and_vramxs_read_runs_are_checked_against_the_facts(env, step):
    if step == "armb":
        _to_ram2(env, rmread=True)
    else:
        assert env.init(reader="dumper", rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
        assert env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    env.box.run_text = _info(_facts([("0x0", "0x1fffff", 0, 0), ("0x200000", "0x25ffff", 1, 1),
                                      ("0x260000", "0x2fffff", 1, 0)]))
    args = ["--min-mib-s", "1"] if step == "vramx" else []
    assert env.T(step, *args) == 1
    name = "vram_b.raw" if step == "armb" else "vramx.raw"
    assert _failed(env, step) == [f"{name}_regions_are_the_facts"] and not env.box.loaded


def test_vramx_needs_room_for_part_a(env):
    assert env.init(reader="dumper", rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
    assert env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0
    env.box.free_bytes = SPLIT - 1
    n = len(env.box.calls)
    assert env.T("vramx", "--min-mib-s", "1") == 1 and _failed(env, "vramx") == ["disk_free"]
    assert len(env.box.calls) == n


def test_a_short_ram_image_in_armb_fails_it(env):
    _to_ram2(env)
    env.box.short_avml.add("ramB.lime")
    assert env.T("armb") == 1 and _failed(env, "armb") == ["ram_size"]


def test_init_refuses_another_loaded_driver(env, monkeypatch):
    read = env.box.read
    monkeypatch.setattr(env.box, "read", lambda p: "580.178.04\n" if p == "/sys/module/nvidia/version" else read(p))
    assert env.init() == 1 and _failed(env, "init") == ["driver"]


def test_the_canary_step_needs_the_canary_running(env):
    assert env.init() == 0
    del env.box.alive_pids[CANARY_PID]
    assert env.canary() == 1 and _failed(env, "canary") == ["canary_holding"]


def test_a_facts_run_that_exits_non_zero_refuses_the_bound(env):
    assert env.init() == 0 and env.canary() == 0 and env.T("ram1") == 0
    env.box.vol_exit = 1
    assert env.bound() == 1 and _failed(env, "bound") == ["facts_run"]
    assert env.doc()["steps"]["bound"]["gates"]["facts_run"]["value"]["exit"] == 1
    env.box.vol_exit = 0
    assert env.bound() == 0


def test_armbs_overlap_record_and_vramxs_table_are_what_happened(env):
    """G2 #12: the overlap record's numbers and vramx's table note could be anything and the file stayed green."""
    _rm(env)                                         # nvf-rmread reads; vramx with the dumper (no --info check)
    assert env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0 and env.T("armb") == 0
    o = env.doc()["steps"]["armb"]["overlap"]        # FakeBox's clock: 0.5 s a tick; dump started, avml, dump waited
    assert {k: o[k] for k in ("dump_s", "avml_start_s", "avml_end_s", "avml_ended_before_dump")} == \
        {"dump_s": 1.5, "avml_start_s": 0.5, "avml_end_s": 1.0, "avml_ended_before_dump": True}
    facts1 = env.sess / "facts1" / "nvidia_facts.json"
    facts1.write_text(facts1.read_text() + "\n")      # not the facts the bound came from: the comparison says so
    assert env.T("vramx", "--min-mib-s", "1") == 0
    c = env.doc()["steps"]["vramx"]["compare"]
    assert c["table"].startswith("nvidia_facts.json is not the facts the bound came from")


# ---------------------------------------------------------------------------------------------- G4 PR 1's review (MED-1)
# Nine gate call sites and three Xid placements the first round left without a case: the canary and the disk in the
# RAM steps, vram and armb, vramx's canary after its read; the Xid gate first after the RAM steps', armb's and vramx's
# reads, each shown by an Xid together with a failing size or rate gate (only the Xid may be named).
def _step_to(env, step, rmread=False):
    """The session up to just before `step`."""
    if step == "ram1":
        assert env.init() == 0 and env.canary() == 0
    elif step == "ram2":
        _to_bound(env)
        assert env.T("vram", "--min-mib-s", "1") == 0
    elif step == "vram":
        _to_bound(env)
    elif step == "armb":
        _to_ram2(env, rmread)
    elif step == "vramx":
        assert env.init(reader="dumper", rmread=True) == 0 and env.canary() == 0 and env.T("ram1") == 0
        assert env.bound() == 0 and env.T("vram", "--min-mib-s", "1") == 0 and env.T("ram2") == 0


def _run(env, step, rate="1"):
    return env.T(step, "--min-mib-s", rate) if step in ("vram", "vramx") else env.T(step)


@pytest.mark.parametrize("step", ["ram1", "ram2", "vram", "armb"])
def test_a_step_that_reads_refuses_a_disk_without_room_before_it_reads(env, step):
    _step_to(env, step)
    env.box.free_bytes = 0
    n = len(env.box.dumps)
    assert _run(env, step) == 1 and _failed(env, step) == ["disk_free"] and len(env.box.dumps) == n
    assert not any((env.sess / f).exists() for f in ("ramB.lime", "vram_b.raw") if step == "armb")


@pytest.mark.parametrize("step", ["ram1", "ram2", "armb"])
def test_a_step_refuses_a_canary_that_is_gone_before_it_reads(env, step):
    _step_to(env, step)
    del env.box.alive_pids[CANARY_PID]
    n = len(env.box.dumps)
    assert _run(env, step) == 1 and _failed(env, step) == ["canary_holding"] and len(env.box.dumps) == n
    assert not (env.sess / {"ram1": "ram1.lime", "ram2": "ram2.lime", "armb": "ramB.lime"}[step]).exists()


@pytest.mark.parametrize("step", ["ram1", "ram2", "vram", "armb", "vramx"])
def test_a_canary_that_dies_during_a_steps_reads_fails_the_step(env, step):
    _step_to(env, step)
    if step in ("ram1", "ram2", "armb"):
        env.box.canary_dies_in.add({"ram1": "ram1.lime", "ram2": "ram2.lime", "armb": "ramB.lime"}[step])
    else:
        last = "vram_tail.raw" if step == "vram" else "vramx.raw"
        env.box.on_read = lambda name: env.box.alive_pids.pop(CANARY_PID, None) if name == last else None
    assert _run(env, step) == 1 and _failed(env, step) == ["canary_holding"]
    assert not env.box.loaded
    if step == "vram":
        assert not (env.sess / "manifest.json").exists()


@pytest.mark.parametrize("step", ["ram1", "ram2", "armb", "vramx"])
def test_the_xid_verdict_comes_before_the_size_or_rate_gate(env, step):
    _step_to(env, step)
    if step == "vramx":
        env.box.xid_after = "vramx.raw"
        rc = _run(env, step, rate="1000000")                # the rate gate would fail too
    else:
        img = {"ram1": "ram1.lime", "ram2": "ram2.lime", "armb": "ramB.lime"}[step]
        env.box.xid_in_avml.add(img)
        env.box.short_avml.add(img)                       # the size gate would fail too
        rc = _run(env, step)
    assert rc == 1 and _failed(env, step) == ["xid_after"]


# ---------------------------------------------------------------------------------------------- G4 PR 1's review (LOW-4)
def test_a_bound_exactly_at_the_heaps_end_is_accepted(env):
    """The limit's boundary: region 4 not heap, so the heap ends where the reserved run begins."""
    table, wpr = _real("570.133.07", {4: {"bInternalHeap": 0}})
    bound, why, checked = S.first_boot_bound(table, wpr)
    assert (bound, why, checked["heap_end"]) == (0x2f06b0000, [], "0x2f06b0000")
    assert "bInternalHeap flags are CPU-RM's own" in checked["heap_premise"]


def test_armb_records_whether_avml_ran_inside_the_dump(env):
    """avml_ended_before_dump was `a1 <= d1`, true by construction (d1 is read after wait()); it is whether the reader
    still ran when avml returned."""
    _to_ram2(env)
    env.box.part_running = False                       # the dump ended first: avml outlasted it
    assert env.T("armb") == 0 and env.doc()["steps"]["armb"]["overlap"]["avml_ended_before_dump"] is False


def test_stop_part_stops_a_real_process_and_a_real_tee(tmp_path):
    """The dumper's armb part is a plain Popen (no .stop): SIGINT, then SIGTERM; a Tee stops its command and closes its
    log. The fake machine's part has .stop, so neither branch was reached before."""
    import subprocess
    import time
    p = subprocess.Popen(["sleep", "30"])
    t0 = time.monotonic()
    S.stop_part(p)
    assert p.poll() is not None and time.monotonic() - t0 < 10 and not S.part_running(p)
    t = S.Tee(["sleep", "30"], tmp_path / "log")
    assert S.part_running(t)
    S.stop_part(t)
    assert t.proc.poll() is not None and t.log.closed and not t.copier.is_alive()


def test_relative_avml_is_hashed_and_executed_by_same_absolute_path(env, monkeypatch):
    monkeypatch.chdir(env.tools)
    assert env.init(**{"--avml": "avml"}) == 0
    expected = str((env.tools / "avml").resolve())
    assert env.doc()["args"]["init"]["avml"] == expected
    assert expected in env.doc()["tools"]
    called = []
    original = env.box.avml
    monkeypatch.setattr(env.box, "avml", lambda avml, out: (called.append(avml), original(avml, out))[1])
    assert env.canary() == 0 and env.T("ram1") == 0
    assert called == [expected]


@pytest.mark.parametrize("field,value", [("boot_id", "another"), ("driver", "another"), ("boot_id", "")])
def test_single_gpu_session_refuses_boot_or_driver_change_before_capture(env, monkeypatch, field, value):
    assert env.init() == 0 and env.canary() == 0
    assert "target" not in env.doc()
    path = "/proc/sys/kernel/random/boot_id" if field == "boot_id" else "/sys/module/nvidia/version"
    original = env.box.read
    monkeypatch.setattr(env.box, "read", lambda p: value if p == path else original(p))
    assert env.T("ram1") == 1
    step = env.doc()["steps"]["ram1"]
    assert not step["gates"]["selected_boot_unchanged"]["ok"] and not step.get("acted")
    assert not (env.sess / "ram1.lime").exists()


@pytest.mark.parametrize("status", ["", " M synthetic.py\n"])
def test_init_records_explicit_fake_source_provenance(env, status):
    env.box.repo_status = status
    assert env.init() == 0
    assert env.doc()["repo"] == {"path": str(S.REPO), "commit": FAKE_COMMIT, "dirty": bool(status)}
    assert [a for a in env.box.ran if a[0] == "git"] == [
        ["git", "-C", str(S.REPO), "rev-parse", "HEAD"],
        ["git", "-C", str(S.REPO), "status", "--porcelain"]]


def test_init_rejects_empty_git_revision(env, monkeypatch):
    import subprocess
    original = env.box.run
    def run(argv, **kw):
        if argv[0] == "git" and "rev-parse" in argv:
            return subprocess.CompletedProcess(argv, 0, "\n", "")
        return original(argv, **kw)
    monkeypatch.setattr(env.box, "run", run)
    assert env.init() == 1 and "repo" not in env.doc()
    assert not env.doc()["steps"]["init"]["gates"]["repo_provenance"]["ok"]


@pytest.mark.parametrize("command", ["rev-parse", "status"])
def test_init_rejects_failed_git_provenance(env, monkeypatch, command):
    import subprocess
    original = env.box.run
    def run(argv, **kw):
        if argv[0] == "git" and command in argv:
            return subprocess.CompletedProcess(argv, 128, "", "not a repository")
        return original(argv, **kw)
    monkeypatch.setattr(env.box, "run", run)
    assert env.init() == 1
    assert not env.doc()["steps"]["init"]["gates"]["repo_provenance"]["ok"]
    assert "repo" not in env.doc()


def test_init_rejects_unavailable_git(env, monkeypatch):
    original = env.box.run
    def run(argv, **kw):
        if argv[0] == "git":
            raise FileNotFoundError("git unavailable")
        return original(argv, **kw)
    monkeypatch.setattr(env.box, "run", run)
    assert env.init() == 1 and "repo" not in env.doc()
    assert not env.doc()["steps"]["init"]["gates"]["repo_provenance"]["ok"]


def test_session_without_recorded_boot_cannot_resume_capture(env):
    assert env.init() == 0 and env.canary() == 0
    doc = env.doc()
    del doc['boot']
    (env.sess / 'session.json').write_text(json.dumps(doc))
    assert env.T('ram1') == 1
    assert not env.doc()['steps']['ram1']['gates']['selected_boot_unchanged']['ok']
    assert not (env.sess / 'ram1.lime').exists()
