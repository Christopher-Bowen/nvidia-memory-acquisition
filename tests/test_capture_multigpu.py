"""Selected acquisition refuses a wrong card even when VRAM size and regions match."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from nvforensics.pci import normalize_pci
from nvforensics.profile import Profile, activate, deactivate
from . import test_rmread as R
from .test_rmread import harness  # noqa: F401
from .test_capture_session import S, env, _facts, _info, _wpr, FIRST, CANARY_PID  # noqa: F401

PCI = "0000:42:00.0"
UUID = "gpu-12345678-1234-5678-9abc-123456789abc"


@pytest.mark.parametrize("value", ["0000:42:00.0", "00000000:42:00.0", "0000:4A:1f.7"])
def test_pci_canonical(value):
    assert normalize_pci(value) == ("0000:4a:1f.7" if "4A" in value else PCI)


@pytest.mark.parametrize("value", ["42:00.0", "-001:42:00.0", "0000:42:20.0", "0000:42:00.8", PCI + "\n"])
def test_pci_refuses_malformed(value):
    with pytest.raises(ValueError):
        normalize_pci(value)


@pytest.fixture(scope="module")
def selector(tmp_path_factory):
    out = tmp_path_factory.mktemp("pci-selector")
    source = out / "selector.c"
    source.write_text('''
#include <stdint.h>
typedef struct { unsigned domain; unsigned char bus, slot, function; } pci_t;
typedef struct { unsigned char valid; pci_t pci_info; unsigned gpu_id, minor_number; } nv_ioctl_card_info_t;
#include "nvf_rmread_gpu.h"
int main(int argc, char **argv) {
    nv_ioctl_card_info_t cards[8] = {0};
    struct nvf_pci p;
    char why[256];
    int selected;
    cards[0] = (nv_ioctl_card_info_t){1, {0, 0xa2, 0, 0}, 0xa200, 0};
    cards[5] = (nv_ioctl_card_info_t){1, {0, 0x42, 0, 0}, 0x4200, 1};
    if (argc > 1 && nvf_pci_parse(argv[1], &p)) return 2;
    if (argc > 2) cards[7] = cards[5];
    selected = nvf_select_gpu(cards, 8, argc > 1 ? &p : NULL, why, sizeof(why));
    if (selected < 0) { puts(why); return 1; }
    printf("%d %u %x\\n", selected, cards[selected].minor_number, cards[selected].gpu_id);
    return 0;
}
''')
    exe = out / "selector"
    subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-I", str(R.SRC), str(source), "-o", str(exe)],
                   check=True)
    return exe


def test_c_selector_uses_pci_not_ordinal_or_minor(selector):
    result = subprocess.run([selector, "00000000:42:00.0"], capture_output=True, text=True)
    assert result.returncode == 0 and result.stdout == "5 1 4200\n"
    for args in ([], ["0000:41:00.0"], [PCI, "duplicate"]):
        assert subprocess.run([selector, *args], capture_output=True).returncode == 1
    for value in ("0000:42:20.0", "0000:42:00.8", PCI + "tail", "-001:42:00.0"):
        assert subprocess.run([selector, value], capture_output=True).returncode == 2


def test_real_tool_gpu_control_uses_returned_instances_and_refuses_bad_replies(tmp_path):
    src = R.NV_SRC / "ogkm-595.71.05"
    if not src.is_dir():
        pytest.skip("set NVF_OGKM_DIR to the directory containing ogkm-595.71.05")
    c = tmp_path / "control.c"
    c.write_text('''
#define ioctl mock_ioctl
#define main tool_main
#include "nvf-rmread.c"
#undef ioctl
#undef main
static int mode;
int mock_ioctl(int fd, unsigned long req, ...) {
    va_list ap;
    NVOS54_PARAMETERS *p;
    NV0000_CTRL_GPU_GET_ID_INFO_V2_PARAMS *info;
    va_start(ap, req); p = va_arg(ap, NVOS54_PARAMETERS *); va_end(ap);
    if (fd != 42 || req != _IOWR(NV_IOCTL_MAGIC, NV_ESC_RM_CONTROL, NVOS54_PARAMETERS) ||
        p->hClient != 0xce100000 || p->hObject != p->hClient ||
        p->cmd != NV0000_CTRL_CMD_GPU_GET_ID_INFO_V2 || p->paramsSize != sizeof(*info)) abort();
    info = (void *)(uintptr_t)p->params;
    if (info->gpuId != 0x4200) abort();
    info->deviceInstance = 7;
    info->subDeviceInstance = 2;
    if (mode == 1) info->gpuId = 0xa200;
    if (mode == 2) info->deviceInstance = NV_MAX_DEVICES;
    if (mode == 3) info->subDeviceInstance = NV2080_MAX_SUBDEVICES;
    if (mode == 4) info->gpuFlags = DRF_DEF(0000, _CTRL_GPU_ID_INFO, _LINKED_INTO_SLI_DEVICE, _TRUE);
    if (mode == 5) p->status = NV_ERR_INVALID_ARGUMENT;
    if (mode == 6) { errno = EIO; return -1; }
    return 0;
}
int main(int argc, char **argv) {
    NV0000_CTRL_GPU_GET_ID_INFO_V2_PARAMS info;
    ctl = 42;
    mode = argc > 1 ? atoi(argv[1]) : 0;
    gpu_instances(0xce100000, 0x4200, &info);
    printf("%u %u\\n", info.deviceInstance, info.subDeviceInstance);
    return 0;
}
''')
    exe = tmp_path / "control"
    includes = [R.SRC, src / "src/common/sdk/nvidia/inc", src / "kernel-open/common/inc",
                src / "src/nvidia/arch/nvalloc/unix/include", src / "src/common/inc"]
    subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-DNV_LINUX",
                    *(arg for p in includes for arg in ("-I", str(p))), str(c), "-o", str(exe)], check=True)
    r = subprocess.run([exe], capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout == "7 2\n"
    for mode in range(1, 7):
        r = subprocess.run([exe, str(mode)], capture_output=True, text=True)
        assert r.returncode == 1 and "GPU_GET_ID_INFO_V2:" in r.stderr


@pytest.mark.parametrize("tag", ["570.133.07", "615.78.08"])
def test_kernel_binds_descriptor_to_selected_gpu_with_two_identical_cards(tmp_path, harness, tag):
    w = R.World(tag)
    second = w.rs.gpu(w.tables, chip="GA106", pci_ids=(0x10de, 0x2504, 0x1458, 0x4074),
                      fb_size=R.FB, bus=0xa2, gpu_id=0xa200, regions=w.regions)
    w.rs.stamp("OBJGPU", second["objgpu"])
    # The trimmed matrix ISFs omit nv_linux_state_t.next. Populate the RM
    # manager list that the kernel reader actually follows, target in slot 1.
    mgr = w.lists["gpu_mgr"]
    off, ty = w.isf.member("OBJGPUMGR", "gpuHandleIDList")
    stride = w.isf.type_size(ty["subtype"])
    for i, gpu in enumerate((second, w.g)):
        w.rs._putp(mgr + off + i * stride, "GPU_HANDLE_ID", "pGpu", gpu["objgpu"])
        w.rs._putp(mgr + off + i * stride, "GPU_HANDLE_ID", "gpuInstance", i)
    w.rs._putp(mgr, "OBJGPUMGR", "numGpuHandles", 2)
    rc, text = w.run(tmp_path, harness, (0, 4096))
    assert rc == 0 and R._out(text)["ngpus"] == 2, text
    rc, text = w.run(tmp_path, harness, (0, 4096), gpu_id=second["gpu_id"])
    assert rc != 0 and "descriptor belongs to GPU id" in text, text
    assert "read " not in text


def test_exact_595_profile_layout_and_chase(tmp_path, harness, monkeypatch):
    path = os.environ.get("NVF_RMREAD_595_PROFILE")
    if path:
        profile = Profile.load(path)
    else:
        from .support.profile_fixture import _pack
        profile = _pack(tmp_path / "matrix-profile", "595.71.05")
    assert profile.tag == "595.71.05"
    shutil.copyfile(profile.path("isf"), tmp_path / "nvidia-595.71.05.json.gz")
    monkeypatch.setattr(R, "MATRIX", tmp_path)
    activate(profile)
    try:
        layout = R.rl.write(profile.root, tmp_path / "exact-layout.txt")
        w = R.World("595.71.05")
        rc, text = w.run(tmp_path, harness, (0, 4096), layout=layout)
        assert rc == 0, text
        rc, text = w.run(tmp_path, harness, (0, 4096), layout=layout, gpu_id=0xa200)
        assert rc != 0 and "selected card id" in text
    finally:
        deactivate()


def target_facts():
    facts = _facts(wpr=_wpr())
    target = facts["gpus"][0]
    target.update(gpuId="0x4200", busInfo={"nvDomainBusDeviceFunc": "0x4200"},
                  gpuUuid={"isInitialized": True, "uuid": UUID[4:].replace("-", "")})
    other = copy.deepcopy(target)
    other["gpuId"] = "0xa200"
    other["busInfo"]["nvDomainBusDeviceFunc"] = "0xa200"
    other["gpuUuid"]["uuid"] = "1" * 32
    other["gsp"]["wpr_meta"] = {"valid": False}  # using GPU[0] for WPR would now fail
    facts["gpus"] = [other, target]
    return facts


def live_info(facts):
    return (f"gpu: pci {PCI}, id 0x4200, minor 1, device 7, subdevice 0, verified 0x4200\n" +
            _info({"gpus": [facts["gpus"][1]]}, gpus=2))


def prepare_selected(env, monkeypatch):
    facts = target_facts()
    env.box.facts = facts
    original_run = env.box.run
    xml = (f'<nvidia_smi_log><gpu id="00000000:42:00.0"><uuid>{UUID.upper().replace("GPU", "GPU")}</uuid>'
           '<minor_number>1</minor_number><fb_memory_usage><total>3 MiB</total></fb_memory_usage></gpu></nvidia_smi_log>')

    def run(argv, **kw):
        if argv[0] == "nvidia-smi":
            return subprocess.CompletedProcess(argv, 0, xml, "")
        return original_run(argv, **kw)
    monkeypatch.setattr(env.box, "run", run)
    selected_calls = []
    original_info, original_read = env.box.rmread_info, env.box.rmread

    def info(tool, layout, gpu_pci=None):
        selected_calls.append(gpu_pci)
        return original_info(tool, layout)

    def read(tool, layout, start, length, out, log, gpu_pci=None):
        selected_calls.append(gpu_pci)
        return original_read(tool, layout, start, length, out, log)
    monkeypatch.setattr(env.box, "rmread_info", info)
    monkeypatch.setattr(env.box, "rmread", read)
    env.box.info_text = live_info(facts)
    env.box.run_text = live_info(facts)
    assert env.init(reader="rmread", dumper=False, **{"--gpu-pci": "00000000:42:00.0"}) == 0
    assert env.doc()["target"]["minor"] == 1
    # Create the existing fixture's canary, then add the explicit identity. A
    # refused pre-action canary gate can be retried with the corrected manifest.
    assert env.canary() == 1
    p = env.sess / "canary.json"
    doc = json.loads(p.read_text())
    doc["device"] = {"pci": PCI, "uuid": UUID}
    p.write_text(json.dumps(doc))
    assert env.T("canary") == 0
    assert env.T("ram1") == 0
    env.box.typed = hex(FIRST)
    return facts, selected_calls


def test_selected_session_uses_target_wpr_and_passes_pci_to_every_read(env, monkeypatch):
    facts, calls = prepare_selected(env, monkeypatch)
    assert env.T("bound", "--first-boot", "--split", "0x100000") == 0
    assert env.doc()["gpu"]["gpuId"] == 0x4200
    assert env.T("vram", "--min-mib-s", "1") == 0
    assert calls == [PCI, PCI, PCI]
    assert json.loads((env.sess / "manifest.json").read_text())["gpu"]["pci"] == PCI


@pytest.mark.parametrize("change", ["pci", "id", "verified", "missing"])
def test_wrong_gpu_info_refuses_before_read_even_with_identical_regions(env, monkeypatch, change):
    facts, calls = prepare_selected(env, monkeypatch)
    assert env.T("bound", "--first-boot", "--split", "0x100000") == 0
    if change == "missing":
        env.box.info_text = _info({"gpus": [facts["gpus"][1]]}, gpus=2)
    else:
        old, new = {"pci": (PCI, "0000:a2:00.0"), "id": ("id 0x4200", "id 0xa200"),
                    "verified": ("verified 0x4200", "verified 0xa200")}[change]
        env.box.info_text = env.box.info_text.replace(old, new)
    assert env.T("vram", "--min-mib-s", "1") == 1
    assert not env.box.dumps and not env.box.loaded


def test_fact_selection_refuses_missing_duplicate_or_uninitialized_identity():
    facts = target_facts()
    ident, table = S.regions(facts, PCI)
    assert ident["uuid"] == UUID and ident["gpuId"] == 0x4200
    with pytest.raises(ValueError, match="one expected"):
        S.regions(facts)
    with pytest.raises(ValueError, match="one expected"):
        S.regions(facts, "0000:43:00.0")
    facts["gpus"].append(copy.deepcopy(facts["gpus"][1]))
    with pytest.raises(ValueError, match="one expected"):
        S.regions(facts, PCI)
    facts["gpus"].pop()
    facts["gpus"][1]["gpuUuid"]["isInitialized"] = False
    with pytest.raises(ValueError, match="initialized UUID"):
        S.regions(facts, PCI)


def test_selected_capture_refuses_a_reboot_before_loading_reader(env, monkeypatch):
    prepare_selected(env, monkeypatch)
    assert env.T("bound", "--first-boot", "--split", "0x100000") == 0
    original = env.box.read
    monkeypatch.setattr(env.box, "read", lambda p: "another-boot\n" if p == "/proc/sys/kernel/random/boot_id"
                        else original(p))
    assert env.T("vram", "--min-mib-s", "1") == 1
    assert not env.box.loaded and not env.box.dumps and not env.box.calls


def test_root_filesystem_opt_in_retains_reserve_at_ram_step(env, monkeypatch):
    monkeypatch.setattr(env.box, "on_root_fs", lambda p: True)
    assert env.init(**{"--allow-root-filesystem": True, "--disk-reserve-gib": "64"}) == 0
    assert env.canary() == 0
    env.box.free_bytes = 64 << 30  # reserve is free, but there is no room beyond it
    assert env.T("ram1") == 1
    assert not (env.sess / "ram1.lime").exists()
    assert env.doc()["steps"]["ram1"]["gates"]["disk_free"]["value"]["reserve_bytes"] == 64 << 30


def test_root_filesystem_init_refuses_insufficient_campaign_space(env, monkeypatch):
    monkeypatch.setattr(env.box, "on_root_fs", lambda p: True)
    env.box.free_bytes = 64 << 30
    assert env.init(**{"--allow-root-filesystem": True}) == 1
    assert not env.box.dumps


def test_selector_cannot_be_used_with_unported_dumper(env):
    with pytest.raises(SystemExit):
        env.init(**{"--gpu-pci": PCI})
    assert not env.sess.exists()


def test_root_filesystem_reserve_is_checked_again_before_vram(env, monkeypatch):
    monkeypatch.setattr(env.box, "on_root_fs", lambda p: True)
    env.box.facts = _facts(wpr=_wpr())
    assert env.init(reader="rmread", dumper=False, **{"--allow-root-filesystem": True}) == 0
    assert env.canary() == 0
    assert env.T("ram1") == 0
    env.box.typed = hex(FIRST)
    assert env.T("bound", "--first-boot", "--split", "0x100000") == 0
    env.box.free_bytes = 64 << 30
    assert env.T("vram", "--min-mib-s", "1") == 1
    assert not env.box.loaded and not env.box.dumps


def test_explicit_profile_and_kernel_symbols_reach_facts_and_profile_is_rechecked(env, tmp_path):
    profile = R._pack(tmp_path / "profile")
    env.box.facts = _facts(wpr=_wpr())
    assert env.init(reader="rmread", dumper=False,
                    **{"--nvidia-profile": str(profile.root), "--symbol-dir": str(tmp_path / "symbols")}) == 0
    assert env.canary() == 0
    assert env.T("ram1") == 0
    p = profile.root / "profile.json"
    original = p.read_text()
    p.write_text(original + "\n")
    assert env.T("bound", "--first-boot", "--split", "0x100000") == 1
    assert not any(args[0] == "vol" for args in env.box.ran)
    p.write_text(original)
    env.box.typed = hex(FIRST)
    assert env.T("bound", "--first-boot", "--split", "0x100000") == 0
    argv = next(args for args in env.box.ran if args[0] == "vol")
    assert argv[argv.index("-s") + 1] == str(tmp_path / "symbols")
    assert argv[argv.index("--nvidia-profile") + 1] == str(profile.root)


def test_cuda_resolves_pci_independently_of_ordinal_before_creating_context(monkeypatch):
    import ctypes
    import uuid
    from .test_canary import canary
    calls = []
    returned_pci = PCI

    def call(self, fn, *args):
        calls.append((fn, args))
        if fn == "cuDeviceGetByPCIBusId":
            assert args[1] == PCI.encode()
            ctypes.cast(args[0], ctypes.POINTER(ctypes.c_int))[0] = 7
        elif fn == "cuDeviceGetPCIBusId":
            args[0].value = returned_pci.encode()
            assert args[2] == 7
        elif fn == "cuDeviceGetUuid":
            ctypes.memmove(args[0], uuid.UUID(UUID[4:]).bytes, 16)
        elif fn == "cuDevicePrimaryCtxRetain":
            assert args[1] == 7
        elif fn == "cuDeviceGet":
            pytest.fail("selected by CUDA ordinal instead of PCI")
    monkeypatch.setattr(canary.ctypes, "CDLL", lambda path: object())
    monkeypatch.setattr(canary.Cuda, "_call", call)
    cuda = canary.Cuda("unused", pci=PCI)
    assert cuda.dev == 7 and cuda.pci == PCI and cuda.uuid == UUID
    calls.clear()
    returned_pci = "0000:a2:00.0"
    with pytest.raises(canary.CudaError, match="requested"):
        canary.Cuda("unused", pci=PCI)
    assert "cuDevicePrimaryCtxRetain" not in [fn for fn, _ in calls]
