"""Golden values computed from the build output alone.

PCR4 under UEFI holds, in order: the EV_EFI_ACTION "Calling EFI Application
from Boot Option", the EV_SEPARATOR, and one EV_EFI_BOOT_SERVICES_APPLICATION
per EFI image the firmware loaded (our loader, then the QNX boot image).
Each image event digest is the image's Authenticode hash, so the verifier can
predict PCR4 from the files it built and shipped.
"""
from __future__ import annotations

import hashlib

import pe_hash

BOOT_ACTION = b"Calling EFI Application from Boot Option"
SEPARATOR = b"\x00\x00\x00\x00"


def pcr4_events(images: list[bytes]) -> list[tuple[str, bytes]]:
    ev = [("EV_EFI_ACTION", hashlib.sha256(BOOT_ACTION).digest()),
          ("EV_SEPARATOR", hashlib.sha256(SEPARATOR).digest())]
    ev += [("EV_EFI_BOOT_SERVICES_APPLICATION", pe_hash.authenticode(img)) for img in images]
    return ev


def predict_pcr4(images: list[bytes]) -> bytes:
    pcr = bytes(32)
    for _, d in pcr4_events(images):
        pcr = hashlib.sha256(pcr + d).digest()
    return pcr
