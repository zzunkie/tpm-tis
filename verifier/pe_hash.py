"""PE/COFF Authenticode digest, as UEFI firmware measures an EFI application
into PCR4 (EV_EFI_BOOT_SERVICES_APPLICATION). Lets the verifier predict the
measurement of a boot image from the build output alone."""
from __future__ import annotations

import hashlib
import struct


def authenticode(data: bytes, h=hashlib.sha256) -> bytes:
    (pe,) = struct.unpack_from("<I", data, 0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE image")
    coff = pe + 4
    nsect, = struct.unpack_from("<H", data, coff + 2)
    opt_size, = struct.unpack_from("<H", data, coff + 16)
    opt = coff + 20
    magic, = struct.unpack_from("<H", data, opt)
    if magic == 0x20B:      # PE32+
        ndir_off, dir_off = opt + 108, opt + 112
    elif magic == 0x10B:    # PE32
        ndir_off, dir_off = opt + 92, opt + 96
    else:
        raise ValueError("unknown optional header")
    checksum_off = opt + 64
    size_of_headers, = struct.unpack_from("<I", data, opt + 60)
    ndir, = struct.unpack_from("<I", data, ndir_off)
    cert_off = dir_off + 4 * 8
    cert_rva, cert_size = (0, 0)
    if ndir > 4:
        cert_rva, cert_size = struct.unpack_from("<II", data, cert_off)

    m = h()
    m.update(data[:checksum_off])
    if ndir > 4:
        m.update(data[checksum_off + 4:cert_off])
        m.update(data[cert_off + 8:size_of_headers])
    else:
        m.update(data[checksum_off + 4:size_of_headers])

    sect = opt + opt_size
    sections = []
    for i in range(nsect):
        raw_size, raw_ptr = struct.unpack_from("<II", data, sect + 40 * i + 16)
        if raw_size:
            sections.append((raw_ptr, raw_size))
    hashed = size_of_headers
    for ptr, size in sorted(sections):
        m.update(data[ptr:ptr + size])
        hashed += size
    end = len(data) - cert_size
    if end > hashed:
        m.update(data[hashed:end])
    return m.digest()
