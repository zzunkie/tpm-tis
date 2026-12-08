"""Parser for the TCG2 crypto-agile event log (TCG PC Client Platform
Firmware Profile) and for the frames tcg-probe.efi writes to debugcon."""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

ALG_NAMES = {0x0004: "sha1", 0x000B: "sha256", 0x000C: "sha384", 0x000D: "sha512"}

EVENT_TYPES = {
    0x00000001: "EV_POST_CODE", 0x00000003: "EV_NO_ACTION", 0x00000004: "EV_SEPARATOR",
    0x00000005: "EV_ACTION", 0x00000007: "EV_S_CRTM_CONTENTS", 0x00000008: "EV_S_CRTM_VERSION",
    0x0000000D: "EV_IPL", 0x80000001: "EV_EFI_VARIABLE_DRIVER_CONFIG",
    0x80000002: "EV_EFI_VARIABLE_BOOT", 0x80000003: "EV_EFI_BOOT_SERVICES_APPLICATION",
    0x80000004: "EV_EFI_BOOT_SERVICES_DRIVER", 0x80000005: "EV_EFI_RUNTIME_SERVICES_DRIVER",
    0x80000006: "EV_EFI_GPT_EVENT", 0x80000007: "EV_EFI_ACTION",
    0x80000008: "EV_EFI_PLATFORM_FIRMWARE_BLOB", 0x80000009: "EV_EFI_HANDOFF_TABLES",
    0x8000000A: "EV_EFI_PLATFORM_FIRMWARE_BLOB2", 0x8000000B: "EV_EFI_HANDOFF_TABLES2",
    0x800000E0: "EV_EFI_VARIABLE_AUTHORITY", 0x80000010: "EV_EFI_HCRTM_EVENT",
    0x800000E1: "EV_EFI_SPDM_FIRMWARE_BLOB",
}


@dataclass
class LogEvent:
    pcr: int
    type: int
    digests: dict[int, bytes]
    data: bytes

    @property
    def type_name(self) -> str:
        return EVENT_TYPES.get(self.type, f"0x{self.type:08x}")


def parse_frames(blob: bytes) -> dict[str, bytes]:
    out, o = {}, 0
    while o + 4 <= len(blob):
        tag = blob[o:o + 4].decode("ascii", "replace")
        o += 4
        if tag == "QEND":
            break
        (n,) = struct.unpack_from("<I", blob, o)
        o += 4
        out[tag] = blob[o:o + n]
        o += n
    return out


def parse_log(log: bytes) -> list[LogEvent]:
    # First event: TCG_PCR_EVENT (SHA1 layout) with the Spec ID structure.
    pcr, etype = struct.unpack_from("<II", log, 0)
    (size,) = struct.unpack_from("<I", log, 28)
    spec = log[32:32 + size]
    if not spec.startswith(b"Spec ID Event03"):
        raise ValueError("not a crypto-agile TCG2 event log")
    (nalg,) = struct.unpack_from("<I", spec, 24)
    sizes = {}
    for i in range(nalg):
        alg, dsz = struct.unpack_from("<HH", spec, 28 + 4 * i)
        sizes[alg] = dsz
    events = [LogEvent(pcr, etype, {0x0004: log[8:28]}, spec)]
    o = 32 + size
    while o + 12 <= len(log):
        pcr, etype, count = struct.unpack_from("<III", log, o)
        o += 12
        digests = {}
        for _ in range(count):
            (alg,) = struct.unpack_from("<H", log, o)
            o += 2
            digests[alg] = log[o:o + sizes[alg]]
            o += sizes[alg]
        (dlen,) = struct.unpack_from("<I", log, o)
        o += 4
        events.append(LogEvent(pcr, etype, digests, log[o:o + dlen]))
        o += dlen
    return events


def replay(events: list[LogEvent], alg: int = 0x000B, pcrs=range(24)) -> dict[int, bytes]:
    h = {0x0004: hashlib.sha1, 0x000B: hashlib.sha256, 0x000C: hashlib.sha384}[alg]
    state = {p: bytes(h().digest_size) for p in pcrs}
    for e in events:
        if e.type == 0x00000003 or e.pcr not in state:  # EV_NO_ACTION is not extended
            continue
        state[e.pcr] = h(state[e.pcr] + e.digests[alg]).digest()
    return state


def parse_pcr_read(rsp: bytes) -> dict[int, bytes]:
    """TPM2_PCR_Read response for one sha256 selection."""
    rc = struct.unpack_from(">I", rsp, 6)[0]
    if rc:
        raise ValueError(f"PCR_Read failed rc=0x{rc:x}")
    o = 14
    (nsel,) = struct.unpack_from(">I", rsp, o)
    o += 4
    selected = []
    for _ in range(nsel):
        alg, sz = struct.unpack_from(">HB", rsp, o)
        o += 3
        bitmap = rsp[o:o + sz]
        o += sz
        selected += [i * 8 + b for i, byte in enumerate(bitmap) for b in range(8) if byte >> b & 1]
    (ndig,) = struct.unpack_from(">I", rsp, o)
    o += 4
    values = {}
    for p in selected[:ndig]:
        (dsz,) = struct.unpack_from(">H", rsp, o)
        o += 2
        values[p] = rsp[o:o + dsz]
        o += dsz
    return values
