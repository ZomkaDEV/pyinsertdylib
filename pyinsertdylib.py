"""python port of insert_dylib by Asger Hautop Drewsen (Tyilo), MIT License."""

import os
import shutil
import struct
import tempfile
import warnings
from pathlib import Path

__version__ = "0.1.0"

__all__ = [
    "insert_dylib",
    "patch_bytes",
    "InsertDylibError",
    "DylibAlreadyLoadedError",
    "NotEnoughSpaceError",
    "InsertDylibWarning",
]

_MH_MAGIC, _MH_MAGIC_64 = 0xFEEDFACE, 0xFEEDFACF
_FAT_MAGIC, _FAT_MAGIC_64 = 0xCAFEBABE, 0xCAFEBABF

_LC_SEGMENT = 0x1
_LC_SYMTAB = 0x2
_LC_LOAD_DYLIB = 0xC
_LC_SEGMENT_64 = 0x19
_LC_CODE_SIGNATURE = 0x1D
_LC_LOAD_WEAK_DYLIB = 0x80000018


class InsertDylibError(Exception):
    pass


class DylibAlreadyLoadedError(InsertDylibError):
    pass


class NotEnoughSpaceError(InsertDylibError):
    pass


class InsertDylibWarning(UserWarning):
    """patched, but codesign may reject it"""


def _warn(message):
    warnings.warn(message, InsertDylibWarning, stacklevel=2)


def _unpack(fmt, buf, offset):
    try:
        return struct.unpack_from(fmt, buf, offset)
    except struct.error:
        raise InsertDylibError("truncated or malformed Mach-O") from None


def _zero(buf, start, length):
    if start + length > len(buf):
        raise InsertDylibError("data extends past the end of the Mach-O")
    buf[start:start + length] = bytes(length)


def _strip_signature(buf, endian, lc_offset, cmdsize, linkedit, symtab):
    dataoff, datasize = _unpack(endian + "II", buf, lc_offset + 8)
    _zero(buf, lc_offset, cmdsize)

    if linkedit is None:
        _warn("__LINKEDIT segment not found")
    else:
        seg_offset, is_64 = linkedit
        vmsize_at, fileoff_at, word = (32, 40, "Q") if is_64 else (28, 32, "I")
        fileoff, filesize = _unpack(endian + word * 2, buf, seg_offset + fileoff_at)

        if fileoff + filesize != len(buf):
            _warn("__LINKEDIT segment is not at the end of the file; codesign will not work")
        elif dataoff < fileoff or dataoff + datasize != len(buf):
            _warn("code signature is not at the end of __LINKEDIT; codesign will not work")
        else:
            del buf[dataoff:]

            if symtab is None:
                _warn("LC_SYMTAB not found; codesign might not work")
            else:
                stroff, strsize = _unpack(endian + "II", buf, symtab + 16)
                # grow the string table over the padding
                diff = stroff + strsize - len(buf)
                if -0x10 <= diff <= 0:
                    struct.pack_into(endian + "I", buf, symtab + 20, strsize - diff)
                else:
                    _warn("string table is not right before the code signature; "
                          "codesign might not work")

            filesize -= datasize
            vmsize = (filesize + 0xFFF) & ~0xFFF
            struct.pack_into(endian + word, buf, seg_offset + vmsize_at, vmsize)
            struct.pack_into(endian + word, buf, seg_offset + fileoff_at + struct.calcsize(word),
                             filesize)
            return

    # could not truncate, so just blank it
    _zero(buf, dataoff, datasize)


def _first_section_offset(buf, endian, lc_offset, cmdsize, is_64):
    header, size, nsects_at, offset_at = (72, 80, 64, 48) if is_64 else (56, 68, 48, 40)
    if cmdsize < header:
        raise InsertDylibError("segment command is too small")

    nsects = _unpack(endian + "I", buf, lc_offset + nsects_at)[0]
    if nsects > (cmdsize - header) // size:
        raise InsertDylibError("segment has more sections than fit in its command")

    offsets = (_unpack(endian + "I", buf, lc_offset + header + size * i + offset_at)[0]
               for i in range(nsects))
    # zerofill sections have offset 0
    return min((o for o in offsets if o), default=None)


def _patch_thin(buf, dylib, *, weak, strip_codesig, allow_duplicate, force):
    for endian in "<>":
        magic = _unpack(endian + "I", buf, 0)[0]
        if magic in (_MH_MAGIC, _MH_MAGIC_64):
            break
    else:
        raise InsertDylibError(f"unknown magic: {bytes(buf[:4]).hex()}")

    commands_offset = 32 if magic == _MH_MAGIC_64 else 28
    ncmds, sizeofcmds = _unpack(endian + "II", buf, 16)

    offset = commands_offset
    linkedit = symtab = None
    data_start = len(buf)
    for i in range(ncmds):
        cmd, cmdsize = _unpack(endian + "II", buf, offset)
        end = min(commands_offset + sizeofcmds, len(buf))
        if cmdsize < 8 or offset + cmdsize > end:
            raise InsertDylibError(f"load command {i} has invalid size {cmdsize}")

        if cmd in (_LC_LOAD_DYLIB, _LC_LOAD_WEAK_DYLIB):
            name_offset = _unpack(endian + "I", buf, offset + 8)[0]
            name = bytes(buf[offset + name_offset:offset + cmdsize]).split(b"\0", 1)[0]
            if name == dylib and not allow_duplicate:
                raise DylibAlreadyLoadedError(f"already loads {os.fsdecode(dylib)}")
        elif cmd in (_LC_SEGMENT, _LC_SEGMENT_64):
            first = _first_section_offset(buf, endian, offset, cmdsize,
                                          cmd == _LC_SEGMENT_64)
            if first is not None:
                data_start = min(data_start, first)
            if bytes(buf[offset + 8:offset + 24]).rstrip(b"\0") == b"__LINKEDIT":
                linkedit = offset, cmd == _LC_SEGMENT_64
        elif cmd == _LC_SYMTAB:
            symtab = offset
        elif cmd == _LC_CODE_SIGNATURE and strip_codesig:
            if i == ncmds - 1:
                _strip_signature(buf, endian, offset, cmdsize, linkedit, symtab)
                ncmds -= 1
                sizeofcmds -= cmdsize
            else:
                _warn("LC_CODE_SIGNATURE is not the last load command; not removed")

        offset += cmdsize

    # 8-byte aligned, codesign wants it
    path_size = (len(dylib) & ~7) + 8
    cmdsize = 24 + path_size
    start = commands_offset + sizeofcmds
    end = start + cmdsize
    if end > len(buf):
        raise NotEnoughSpaceError("no room for the load command")
    # zeros can be real data too, so also stop at the first section
    if end > data_start and not force:
        raise NotEnoughSpaceError(f"header is too big: load commands would end at {end:#x}, "
                                  f"but the first section starts at {data_start:#x}")
    if any(buf[start:end]) and not force:
        raise NotEnoughSpaceError("the space after the load commands is not empty "
                                  "(pass force=True to overwrite it)")

    command = _LC_LOAD_WEAK_DYLIB if weak else _LC_LOAD_DYLIB
    buf[start:end] = struct.pack(endian + "6I", command, cmdsize, 24, 0, 0, 0) \
        + dylib.ljust(path_size, b"\0")
    struct.pack_into(endian + "II", buf, 16, ncmds + 1, sizeofcmds + cmdsize)


def _patch_fat(data, dylib, **options):
    nfat_arch = _unpack(">I", data, 4)[0]
    # real binaries have a handful; this bounds the alignment padding
    if nfat_arch > 64:
        raise InsertDylibError(f"implausible number of architectures: {nfat_arch}")
    header_size = 8 + 20 * nfat_arch
    archs = [list(_unpack(">5I", data, 8 + 20 * i)) for i in range(nfat_arch)]
    if not archs:
        raise InsertDylibError("fat binary has no architectures")

    # file order can differ from header order
    order = sorted(range(nfat_arch), key=lambda i: archs[i][2])
    first = archs[order[0]][2]
    if first < header_size:
        raise InsertDylibError("fat slice overlaps the fat header")

    out = bytearray(data[:first])
    previous_end = first
    for i in order:
        _, _, offset, size, align = archs[i]
        if offset + size > len(data):
            raise InsertDylibError(f"arch #{i + 1} extends past the end of the file")
        # overlapping slices would be copied again and again
        if offset < previous_end:
            raise InsertDylibError(f"arch #{i + 1} overlaps another slice")
        # cctools' maximum; a bigger one would pad the output by gigabytes
        if align > 15:
            raise InsertDylibError(f"arch #{i + 1} has invalid alignment 2**{align}")
        previous_end = offset + size

        piece = bytearray(data[offset:offset + size])
        try:
            _patch_thin(piece, dylib, **options)
        except InsertDylibError as e:
            raise type(e)(f"arch #{i + 1}: {e}") from None

        new_offset = first if i == order[0] else -(-len(out) >> align) << align
        out += bytes(new_offset - len(out))
        out += piece
        archs[i][2:4] = new_offset, len(piece)

    for i, arch in enumerate(archs):
        struct.pack_into(">5I", out, 8 + 20 * i, *arch)
    return out


def patch_bytes(data, dylib_path, *, weak=False, strip_codesig=True,
                allow_duplicate=False, force=False):
    """return a copy of `data` (thin or fat) that also loads `dylib_path`

    weak            -- use LC_LOAD_WEAK_DYLIB
    strip_codesig   -- remove the code signature
    allow_duplicate -- add even if already loaded
    force           -- write the load command even over sections or non-zero bytes
    """
    dylib = os.fsencode(dylib_path)
    if not dylib or b"\0" in dylib:
        raise ValueError("dylib_path must be non-empty and contain no NUL bytes")

    options = dict(weak=weak, strip_codesig=strip_codesig,
                   allow_duplicate=allow_duplicate, force=force)

    magic = _unpack(">I", data, 0)[0]
    if magic == _FAT_MAGIC:
        return bytes(_patch_fat(data, dylib, **options))
    if magic == _FAT_MAGIC_64:
        raise InsertDylibError("64-bit fat headers are not supported")

    buf = bytearray(data)
    _patch_thin(buf, dylib, **options)
    return bytes(buf)


def insert_dylib(binary_path, dylib_path, output_path=None, *, inplace=False,
                 overwrite=False, **options):
    """patch `binary_path` and return the output path (default: <binary_path>_patched)

    extra keyword arguments go to patch_bytes()
    """
    source = Path(binary_path)
    if inplace:
        if output_path is not None:
            raise ValueError("output_path cannot be combined with inplace=True")
        target = Path(os.path.realpath(source))  # keep symlinks
    else:
        target = Path(output_path if output_path is not None else f"{source}_patched")
        if not overwrite and os.path.lexists(target):
            raise FileExistsError(f"{target} already exists")

    patched = patch_bytes(source.read_bytes(), dylib_path, **options)

    # temp + rename: no half-written files, and a new inode dodges the codesign cache
    fd, temp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(patched)
        shutil.copymode(source, temp)
        os.replace(temp, target)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise
    return target
