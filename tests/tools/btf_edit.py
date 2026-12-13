#!/usr/bin/env python3
"""Change one member of a struct in a raw BTF file, for the CO-RE checks: the
kernel's own types with one field moved, renamed or retyped.

    btf_edit.py IN OUT swap STRUCT A B      A and B trade places (offsets)
    btf_edit.py IN OUT rename STRUCT A NEW  A is called NEW
    btf_edit.py IN OUT chararray STRUCT A   A becomes char[size of A]

Every other type stays as it is, at the same id.
"""
import struct
import sys

# Kinds and the bytes that follow their 12-byte common part.
INT, PTR, ARRAY, STRUCT, UNION, ENUM, FWD, TYPEDEF = 1, 2, 3, 4, 5, 6, 7, 8
FUNC_PROTO, VAR, DATASEC, DECL_TAG, ENUM64 = 13, 14, 15, 17, 19


def extra(kind, vlen):
    return {INT: 4, ARRAY: 12, STRUCT: 12 * vlen, UNION: 12 * vlen, ENUM: 8 * vlen,
            FUNC_PROTO: 8 * vlen, VAR: 4, DATASEC: 12 * vlen, DECL_TAG: 4,
            ENUM64: 12 * vlen}.get(kind, 0)


def main():
    src, dst, op, sname, *args = sys.argv[1:]
    data = bytearray(open(src, "rb").read())
    magic, _ver, _flags, hdr_len, type_off, type_len, str_off, str_len = \
        struct.unpack_from("<HBBIIIII", data, 0)
    assert magic == 0xEB9F, "not a little-endian raw BTF file"
    types = bytearray(data[hdr_len + type_off:hdr_len + type_off + type_len])
    strs = bytearray(data[hdr_len + str_off:hdr_len + str_off + str_len])

    def name(off):
        return strs[off:strs.index(0, off)].decode()

    def add_str(s):
        off = len(strs)
        strs.extend(s.encode() + b"\0")
        return off

    # Walk the types: id -> (offset in `types`, kind, vlen, size_or_type).
    at, tid, index = 0, 1, {}
    while at < len(types):
        name_off, info, size = struct.unpack_from("<III", types, at)
        kind, vlen = (info >> 24) & 0x1F, info & 0xFFFF
        index[tid] = (at, kind, vlen, size, name_off)
        at += 12 + extra(kind, vlen)
        tid += 1
    target = [t for t, (_, k, _, _, n) in index.items() if k == STRUCT and name(n) == sname]
    assert len(target) == 1, f"struct {sname}: {len(target)} found"
    at, _, vlen, _, _ = index[target[0]]
    members = {}
    for i in range(vlen):
        m = at + 12 + 12 * i
        members[name(struct.unpack_from("<I", types, m)[0])] = m

    if op == "swap":
        a, b = members[args[0]], members[args[1]]
        oa, ob = struct.unpack_from("<I", types, a + 8)[0], struct.unpack_from("<I", types, b + 8)[0]
        struct.pack_into("<I", types, a + 8, ob)
        struct.pack_into("<I", types, b + 8, oa)
    elif op == "rename":
        struct.pack_into("<I", types, members[args[0]], add_str(args[1]))
    elif op == "chararray":
        m = members[args[0]]
        mtype = struct.unpack_from("<I", types, m + 4)[0]
        while index[mtype][1] == TYPEDEF:
            mtype = index[mtype][3]
        nbytes = index[mtype][3]
        char = [t for t, (o, k, _, _, n) in index.items() if k == INT and name(n) == "char"]
        assert char, "no char type"
        u32 = [t for t, (o, k, _, s, n) in index.items() if k == INT and s == 4]
        # A new ARRAY type, appended: id len(index)+1.
        types.extend(struct.pack("<III", 0, ARRAY << 24, 0))
        types.extend(struct.pack("<III", char[0], u32[0], nbytes))
        struct.pack_into("<I", types, m + 4, len(index) + 1)
    else:
        sys.exit(f"unknown operation {op}")

    hdr = bytearray(data[:hdr_len])
    struct.pack_into("<IIII", hdr, 8, 0, len(types), len(types), len(strs))
    open(dst, "wb").write(bytes(hdr) + bytes(types) + bytes(strs))


if __name__ == "__main__":
    main()
