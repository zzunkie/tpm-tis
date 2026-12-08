"""List the files inside a QNX image filesystem (IFS) and hash each one.

Layout (QNX image filesystem, little-endian, uncompressed):
  header  "imagefs" + flags u8, image_size u32, hdr_dir_size u32, dir_offset u32,
          boot_ino u32[4], script_ino u32, chain_paddr u32, spare u32[10],
          mountflags u32, mountpoint (NUL-terminated)
  dirents from header + dir_offset: size u16, extattr_offset u16, ino u32,
          mode u32, gid u32, uid u32, mtime u32, then by file type:
          regular file: offset u32 (from header), size u32, path
          directory:    path
          symlink:      sym_offset u16, sym_size u16, path (+ target)
          device:       dev u32, rdev u32, path
A dirent with size 0 ends the list.

The UEFI loader measures every regular file this way before it starts the
IFS, so the verifier can name the file that changed and, with the buildfile,
the line that put it there.
"""
from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass

SIGNATURE = b"imagefs"
S_IFMT, S_IFREG, S_IFDIR, S_IFLNK = 0o170000, 0o100000, 0o040000, 0o120000


@dataclass
class IfsFile:
    path: str
    ino: int
    offset: int
    size: int
    sha256: bytes


def find_header(blob: bytes) -> int:
    """The signature string also appears inside startup code, so take the first
    occurrence whose header fields are consistent."""
    pos = blob.find(SIGNATURE)
    while pos >= 0:
        flags = blob[pos + 7]
        image_size, hdr_dir_size, dir_offset = struct.unpack_from("<III", blob, pos + 8)
        if (not flags & 0x01 and 0 < dir_offset < hdr_dir_size <= image_size
                and pos + image_size <= len(blob)):
            return pos
        pos = blob.find(SIGNATURE, pos + 1)
    raise ValueError("no imagefs header (compressed, big-endian or not an IFS)")


def files(blob: bytes) -> list[IfsFile]:
    h = find_header(blob)
    image_size, hdr_dir_size, dir_offset = struct.unpack_from("<III", blob, h + 8)
    script_ino, = struct.unpack_from("<I", blob, h + 8 + 12 + 16)
    out: list[IfsFile] = []
    p = h + dir_offset
    end = h + hdr_dir_size
    while p < end:
        size, _ext, ino, mode = struct.unpack_from("<HHII", blob, p)
        if size == 0:
            break
        if ino and (mode & S_IFMT) == S_IFREG:
            off, fsize = struct.unpack_from("<II", blob, p + 24)
            path = blob[p + 32:p + size].split(b"\0", 1)[0].decode()
            data = blob[h + off:h + off + fsize]
            out.append(IfsFile(path, ino, off, fsize, hashlib.sha256(data).digest()))
        p += size
    # the boot script is a regular dirent too; name it for humans
    for f in out:
        if f.ino == script_ino and not f.path:
            f.path = "(boot script)"
    return out


def buildfile_lines(build_text: str) -> dict[str, int]:
    """Map target path (no leading slash) -> line in the buildfile that adds it.

    Handles 'target=source', '[attrs] target=source', bare 'path' lines and
    '[+script] name = {' blocks. Inline files ('name = { ... }') map to the
    line that opens them.
    """
    where: dict[str, int] = {}
    for n, raw in enumerate(build_text.splitlines(), 1):
        line = re.sub(r"^\s*(\[[^\]]*\]\s*)+", "", raw).strip()
        if not line or line.startswith("#") or line.startswith("}"):
            continue
        m = re.match(r"([^=\s{]+)\s*=", line)
        target = m.group(1) if m else line.split()[0]
        if target.startswith(("[", "{")):
            continue
        target = target.lstrip("/")
        where.setdefault(target, n)
        base = target.rsplit("/", 1)[-1]
        where.setdefault(base, n)
    return where


def line_of(where: dict[str, int], path: str) -> int | None:
    """Buildfile line for an IFS path; buildfiles name files relative to the
    IFS prefix (proc/boot), so try the full path, then without it, then the
    file name."""
    for key in (path, path.removeprefix("proc/boot/"), path.rsplit("/", 1)[-1]):
        if key in where:
            return where[key]
    return None


def diff(golden: list[IfsFile], booted: dict[str, bytes]) -> list[tuple[str, str]]:
    """Compare golden files with booted path -> digest; returns (kind, path)."""
    want = {f.path: f.sha256 for f in golden}
    out = []
    for path, d in booted.items():
        if path not in want:
            out.append(("added", path))
        elif want[path] != d:
            out.append(("changed", path))
    for path in want:
        if path not in booted:
            out.append(("missing", path))
    return out


if __name__ == "__main__":
    import sys
    blob = open(sys.argv[1], "rb").read()
    for f in files(blob):
        print(f"{f.sha256.hex()[:16]}  {f.size:9d}  {f.path}")
