"""release: the vendor's side of the device credential's release policy.

The device seals its credential once, to TPM2_PolicyAuthorize with the release
signing key. Each release then ships a policy signed with that key:

    PolicyPCR(PCR4 and PCR9 = the release's golden values)
    PolicyNV(the QTD rollback floor counter <= the release's version)

The TPM releases the credential only when the booted loader and IFS are that
release's (PCR4, PCR9) and the floor in the TPM has not moved past the
release's version, so an update needs no re-sealing and an older release, even
one that was signed, no longer gets the credential once the floor is above it.
The floor is the same NV counter QTD's mount reads.

  python3 release.py key  <private.pem> <public.tpm>
      make the signing key (kept off the device) if it does not exist, and
      write its public part as a TPM2B_PUBLIC for the IFS (/proc/boot/at-release.pub)
  python3 release.py sign --key <private.pem> --version N -o <release file>
                          (--golden golden.json | --pcrs 4,9 --pcr-digest HEX)
                          [--nv 0x01800100] [--ref at-release]
      write the signed policy of release N, for /system/etc/at-release

The release file is text: version, pcrs, nv, ref, the approved policy digest
and the ECDSA P-256 signature over SHA-256(policy || ref). attestd recomputes
the policy in a TPM session, so a file that lies about its fields only fails.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ALG_SHA256, ALG_ECC, ALG_ECDSA, ALG_NULL, ECC_NIST_P256 = 0x000B, 0x0023, 0x0018, 0x0010, 0x0003
CC_POLICY_PCR, CC_POLICY_NV, CC_POLICY_AUTHORIZE = 0x0000017F, 0x00000149, 0x0000016A
EO_UNSIGNED_LE = 0x0009
OBJ_USERWITHAUTH, OBJ_SIGN = 0x00000040, 0x00040000
# Attributes of the floor counter attestd counter-define makes, once written:
# NT_COUNTER, AUTHWRITE, OWNERREAD, AUTHREAD, NO_DA, WRITTEN.
NV_FLOOR_ATTRS = (1 << 4) | 0x00000004 | 0x00020000 | 0x00040000 | 0x02000000 | 0x20000000


def sha256(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def tpm2b(b: bytes) -> bytes:
    return struct.pack(">H", len(b)) + b


def public_area(key: ec.EllipticCurvePublicKey) -> bytes:
    """TPMT_PUBLIC of an ECDSA-SHA256 P-256 verification key."""
    nums = key.public_numbers()
    return (struct.pack(">HHI", ALG_ECC, ALG_SHA256, OBJ_SIGN | OBJ_USERWITHAUTH) + tpm2b(b"")
            + struct.pack(">HHHHH", ALG_NULL, ALG_ECDSA, ALG_SHA256, ECC_NIST_P256, ALG_NULL)
            + tpm2b(nums.x.to_bytes(32, "big")) + tpm2b(nums.y.to_bytes(32, "big")))


def key_name(key: ec.EllipticCurvePublicKey) -> bytes:
    return struct.pack(">H", ALG_SHA256) + sha256(public_area(key))


def nv_name(index: int, size: int = 8, attrs: int = NV_FLOOR_ATTRS) -> bytes:
    nv_public = struct.pack(">IHI", index, ALG_SHA256, attrs) + tpm2b(b"") + struct.pack(">H", size)
    return struct.pack(">H", ALG_SHA256) + sha256(nv_public)


def pcr_selection(pcrs: list[int]) -> bytes:
    sel = bytearray(3)
    for p in pcrs:
        sel[p // 8] |= 1 << (p % 8)
    return struct.pack(">IHB", 1, ALG_SHA256, 3) + bytes(sel)


def policy_pcr(digest: bytes, pcrs: list[int], pcr_digest: bytes) -> bytes:
    return sha256(digest, struct.pack(">I", CC_POLICY_PCR), pcr_selection(pcrs), pcr_digest)


def policy_nv_le(digest: bytes, index: int, value: int) -> bytes:
    args = sha256(value.to_bytes(8, "big"), struct.pack(">HH", 0, EO_UNSIGNED_LE))
    return sha256(digest, struct.pack(">I", CC_POLICY_NV), args, nv_name(index))


def release_policy(pcrs: list[int], pcr_digest: bytes, nv: int, version: int) -> bytes:
    return policy_nv_le(policy_pcr(bytes(32), pcrs, pcr_digest), nv, version)


def sealing_policy(key: ec.EllipticCurvePublicKey, ref: bytes) -> bytes:
    """The authPolicy the device seals its credential to (PolicyAuthorize)."""
    return sha256(sha256(bytes(32), struct.pack(">I", CC_POLICY_AUTHORIZE), key_name(key)), ref)


def cmd_key(priv_path: str, pub_path: str) -> None:
    if not os.path.exists(priv_path):
        key = ec.generate_private_key(ec.SECP256R1())
        fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    key = load_key(priv_path)
    with open(pub_path, "wb") as f:
        f.write(tpm2b(public_area(key.public_key())))
    print(f"release key {priv_path}; public part for the IFS: {pub_path}")


def load_key(path: str) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(open(path, "rb").read(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey) and key.curve.name == "secp256r1"
    return key


def cmd_sign(a) -> None:
    if a.golden:
        g = json.load(open(a.golden))
        pcrs, pcr_digest = g["seal_pcrs"], bytes.fromhex(g["seal_digest"])
    else:
        pcrs, pcr_digest = a.pcrs, bytes.fromhex(a.pcr_digest)
    plist = [int(p) for p in pcrs.split(",")]
    ref = a.ref.encode()
    approved = release_policy(plist, pcr_digest, a.nv, a.version)
    key = load_key(a.key)
    r, s = decode_dss_signature(key.sign(approved + ref, ec.ECDSA(hashes.SHA256())))
    with open(a.out, "w") as f:
        f.write(f"version {a.version}\npcrs {pcrs}\nnv 0x{a.nv:08x}\nref {a.ref}\n"
                f"policy {approved.hex()}\nsig {r:064x} {s:064x}\n")
    print(f"release {a.version}: PCR{pcrs} digest {pcr_digest.hex()[:16]}..., floor <= {a.version}, "
          f"policy {approved.hex()[:16]}... signed -> {a.out}")


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="release.py", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("key")
    k.add_argument("private")
    k.add_argument("public")
    s = sub.add_parser("sign")
    s.add_argument("--key", required=True)
    s.add_argument("--version", type=int, required=True)
    s.add_argument("--golden")
    s.add_argument("--pcrs")
    s.add_argument("--pcr-digest")
    s.add_argument("--nv", type=lambda x: int(x, 0), default=0x01800100)
    s.add_argument("--ref", default="at-release")
    s.add_argument("-o", "--out", required=True)
    a = p.parse_args(argv)
    if a.cmd == "key":
        cmd_key(a.private, a.public)
    else:
        if not a.golden and not (a.pcrs and a.pcr_digest):
            p.error("sign needs --golden or --pcrs with --pcr-digest")
        cmd_sign(a)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
