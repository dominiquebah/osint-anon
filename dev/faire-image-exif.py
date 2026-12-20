#!/usr/bin/env python3
"""Generateur d'images de test pour le module exif du pack osint-anon.

Ecrit un JPEG (segment APP1 Exif complet mais pixels absents) et un PNG 1x1
avec des chunks tEXt. Sert uniquement aux tests : verification du parseur EXIF.

Usage : python3 faire-image-exif.py <dossier_de_sortie>
"""
import os
import struct
import sys
import zlib


class Writer:
    def __init__(self):
        self.buf = bytearray(b"II" + struct.pack("<HI", 42, 8))


def _enc(vals, typ):
    if typ == 2:                      # ASCII
        b = vals.encode() + b"\x00"
        return len(b), b
    if typ == 3:                      # SHORT
        return len(vals), b"".join(struct.pack("<H", v) for v in vals)
    if typ == 4:                      # LONG
        return len(vals), b"".join(struct.pack("<I", v) for v in vals)
    if typ == 5:                      # RATIONAL
        return len(vals), b"".join(struct.pack("<II", n, d) for n, d in vals)
    if typ == 1:                      # BYTE
        return len(vals), bytes(vals)
    raise ValueError(typ)


def encode_ifd(w, entries):
    """Ecrit un IFD a la fin de w.buf et renvoie son offset."""
    if len(w.buf) % 2:
        w.buf += b"\x00"
    off = len(w.buf)
    size = 2 + 12 * len(entries) + 4
    w.buf += bytearray(size)
    struct.pack_into("<H", w.buf, off, len(entries))
    for i, (tag, typ, vals) in enumerate(entries):
        count, raw = _enc(vals, typ)
        eoff = off + 2 + 12 * i
        struct.pack_into("<HHI", w.buf, eoff, tag, typ, count)
        if len(raw) <= 4:
            w.buf[eoff + 8:eoff + 8 + len(raw)] = raw
        else:
            boff = len(w.buf)
            w.buf += raw
            if len(w.buf) % 2:
                w.buf += b"\x00"
            struct.pack_into("<I", w.buf, eoff + 8, boff)
    return off


def patch_ifd0(w, off0, entries, exif_off, gps_off):
    full = entries + [(0x8769, 4, [exif_off]), (0x8825, 4, [gps_off])]
    struct.pack_into("<H", w.buf, off0, len(full))
    for i, (tag, typ, vals) in enumerate(full):
        count, raw = _enc(vals, typ)
        eoff = off0 + 2 + 12 * i
        struct.pack_into("<HHI", w.buf, eoff, tag, typ, count)
        if len(raw) <= 4:
            w.buf[eoff + 8:eoff + 8 + len(raw)] = raw
        else:
            boff = len(w.buf)
            w.buf += raw
            if len(w.buf) % 2:
                w.buf += b"\x00"
            struct.pack_into("<I", w.buf, eoff + 8, boff)


def jpeg_exif():
    w = Writer()
    ifd0 = [
        (0x010F, 2, "Canon"),
        (0x0110, 2, "EOS R6"),
        (0x0131, 2, "osint-anon test"),
        (0x013B, 2, "Photographe Test"),
    ]
    off0 = 8
    w.buf += bytearray(2 + 12 * (len(ifd0) + 2) + 4)
    exif = [
        (0x9003, 2, "2026:12:20 10:11:12"),
        (0x829A, 5, [(1, 125)]),
        (0x829D, 5, [(28, 10)]),
        (0x8827, 3, [400]),
        (0xA434, 2, "RF24-70mm F2.8"),
        (0xA431, 2, "SN-00012345"),
    ]
    gps = [
        (0, 1, [2, 3, 0, 0]),
        (1, 2, "N"),
        (2, 5, [(46, 1), (14, 1), (0, 1)]),
        (3, 2, "E"),
        (4, 5, [(6, 1), (8, 1), (0, 1)]),
    ]
    exif_off = encode_ifd(w, exif)
    gps_off = encode_ifd(w, gps)
    patch_ifd0(w, off0, ifd0, exif_off, gps_off)
    tiff = bytes(w.buf)
    app1 = b"Exif\x00\x00" + tiff
    return b"\xff\xd8" + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + b"\xff\xd9"


def png_text():
    def chunk(ctype, data):
        return (struct.pack(">I", len(data)) + ctype + data
                + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF))
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00")
    return (sig + chunk(b"IHDR", ihdr)
            + chunk(b"tEXt", b"Software\x00osint-anon dev")
            + chunk(b"tEXt", b"Author\x00Testeur")
            + chunk(b"IDAT", idat) + chunk(b"IEND", b""))


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out, exist_ok=True)
    p1 = os.path.join(out, "exif-synthetique.jpg")
    with open(p1, "wb") as fh:
        fh.write(jpeg_exif())
    p2 = os.path.join(out, "test-texte.png")
    with open(p2, "wb") as fh:
        fh.write(png_text())
    print(p1)
    print(p2)


if __name__ == "__main__":
    main()
