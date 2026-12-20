"""exif — lecture locale des metadonnees d'image (JPEG EXIF, PNG tEXt/eXIf).

Aucun acces reseau. Utile pour un fichier image recupere publiquement :
fabricant/modele d'appareil, logiciel, dates, numero de serie, coordonnees GPS.
"""
from __future__ import annotations

import struct

IFD0 = {
    0x010E: "Description", 0x010F: "Fabricant", 0x0110: "Modele",
    0x0112: "Orientation", 0x011A: "Resolution X", 0x011B: "Resolution Y",
    0x0128: "Unite de resolution", 0x0131: "Logiciel",
    0x0132: "Date de modification", 0x013B: "Artiste", 0x8298: "Copyright",
    0x8769: "IFD Exif", 0x8825: "IFD GPS",
}
EXIF_IFD = {
    0x829A: "Temps d'exposition", 0x829D: "Ouverture", 0x8827: "ISO",
    0x9003: "Date de prise de vue", 0x9004: "Date de numerisation",
    0x9010: "Offset date", 0x920A: "Focale", 0xA430: "Proprietaire appareil",
    0xA431: "Numero de serie boitier", 0xA434: "Objectif",
    0xA435: "Numero de serie objectif",
}
GPS_IFD = {
    0: "Version GPS", 1: "Ref latitude", 2: "Latitude", 3: "Ref longitude",
    4: "Longitude", 5: "Ref altitude", 6: "Altitude", 7: "Heure GPS",
    29: "Date GPS",
}
_TYPES = {1: ("B", 1), 3: ("H", 2), 4: ("I", 4), 5: ("II", 8),
          7: ("B", 1), 9: ("i", 4), 10: ("ii", 8), 12: ("d", 8)}


class _Tiff:
    def __init__(self, data: bytes):
        self.d = data
        if data[:2] == b"II":
            self.e = "<"
        elif data[:2] == b"MM":
            self.e = ">"
        else:
            raise ValueError("en-tete TIFF inconnu")
        magic = struct.unpack(self.e + "H", data[2:4])[0]
        if magic != 42:
            raise ValueError("magic TIFF invalide")
        self.ifd0 = struct.unpack(self.e + "I", data[4:8])[0]

    def _val(self, typ, count, raw):
        if typ == 2:                                    # ASCII
            return raw[:count].split(b"\x00", 1)[0].decode("utf-8", "replace")
        fmt, size = _TYPES.get(typ, (None, None))
        if fmt is None or size is None:
            return None
        total = size * count
        if len(raw) < total:
            return None
        if fmt in ("II", "ii"):
            code = "II" if fmt == "II" else "ii"
            pairs = [struct.unpack(self.e + code, raw[i * 8:i * 8 + 8]) for i in range(count)]
            return ["%d/%d" % p if p[1] else str(p[0]) for p in pairs]
        vals = struct.unpack(self.e + fmt * count, raw[:total])
        if count == 1:
            return vals[0]
        return list(vals)

    def ifd(self, offset):
        try:
            n = struct.unpack(self.e + "H", self.d[offset:offset + 2])[0]
        except struct.error:
            return {}
        out = {}
        for i in range(n):
            base = offset + 2 + i * 12
            if base + 12 > len(self.d):
                break
            tag, typ, count = struct.unpack(self.e + "HHI", self.d[base:base + 8])
            raw = self.d[base + 8:base + 12]
            size = _TYPES.get(typ, (None, 1))[1] * count
            if size > 4:
                off = struct.unpack(self.e + "I", raw)[0]
                raw = self.d[off:off + size]
            out[tag] = self._val(typ, count, raw)
        return out

    def ifd_offset(self, value):
        return int(value) if isinstance(value, int) else 0


def _dms(deg, minute, sec):
    def num(v):
        if isinstance(v, str) and "/" in v:
            a, b = v.split("/", 1)
            return float(a) / float(b) if float(b) else 0.0
        try:
            return float(v)
        except (TypeError, ValueError):
            return 0.0
    return num(deg) + num(minute) / 60.0 + num(sec) / 3600.0


def _tiff_fields(data: bytes):
    t = _Tiff(data)
    fields: dict[str, object] = {}
    gps: dict[str, object] = {}
    d0 = t.ifd(t.ifd0)
    for tag, val in d0.items():
        if tag in (0x8769, 0x8825):
            continue
        if tag in IFD0 and val not in (None, ""):
            fields[IFD0[tag]] = val
    if 0x8769 in d0:
        ex = t.ifd(t.ifd_offset(d0[0x8769]))
        for tag, val in ex.items():
            if tag in EXIF_IFD and val not in (None, ""):
                fields[EXIF_IFD[tag]] = val
    if 0x8825 in d0:
        g = t.ifd(t.ifd_offset(d0[0x8825]))
        for tag, val in g.items():
            if tag in GPS_IFD and val not in (None, ""):
                gps[GPS_IFD[tag]] = val
        lat = g.get(2)
        lon = g.get(4)
        if isinstance(lat, list) and isinstance(lon, list) and len(lat) >= 3 and len(lon) >= 3:
            try:
                la = _dms(*lat[:3])
                lo = _dms(*lon[:3])
                if str(g.get(1, "N")).upper().startswith("S"):
                    la = -la
                if str(g.get(3, "E")).upper().startswith("W"):
                    lo = -lo
                gps["Decimal"] = "%.6f, %.6f" % (la, lo)
            except (TypeError, ValueError):
                pass
    return fields, gps


def _jpeg_tiff(data: bytes):
    i = 2
    while i + 4 <= len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        if i + 4 > len(data):
            break
        seglen = struct.unpack(">H", data[i + 2:i + 4])[0]
        seg = data[i + 4:i + 2 + seglen]
        if marker == 0xE1 and seg[:6] == b"Exif\x00\x00":
            return seg[6:]
        if marker == 0xDA:      # debut des donnees compressees
            break
        i += 2 + seglen
    return None


def _png_texts(data: bytes):
    fields: dict[str, object] = {}
    gps: dict[str, object] = {}
    i = 8
    while i + 8 <= len(data):
        ln = struct.unpack(">I", data[i:i + 4])[0]
        ctype = data[i + 4:i + 8]
        chunk = data[i + 8:i + 8 + ln]
        if ctype == b"tEXt":
            k, _, v = chunk.partition(b"\x00")
            fields[k.decode("latin-1", "replace")] = v.decode("latin-1", "replace")[:300]
        elif ctype == b"iTXt":
            parts = chunk.split(b"\x00", 5)
            if len(parts) == 6:
                fields[parts[0].decode("latin-1", "replace")] = parts[5].decode("utf-8", "replace")[:300]
        elif ctype == b"eXIf":
            try:
                f2, gps = _tiff_fields(chunk)
                fields.update(f2)
            except (ValueError, struct.error):
                pass
        elif ctype == b"IEND":
            break
        i += 12 + ln
    return fields, gps


def analyze(path: str) -> dict:
    with open(path, "rb") as fh:
        data = fh.read()
    fmt = "inconnu"
    fields: dict[str, object] = {}
    gps: dict[str, object] = {}
    note = None
    try:
        if data[:2] == b"\xff\xd8":
            fmt = "JPEG"
            tiff = _jpeg_tiff(data)
            if tiff:
                fields, gps = _tiff_fields(tiff)
            else:
                note = "aucun segment EXIF dans ce JPEG"
        elif data[:8] == b"\x89PNG\r\n\x1a\n":
            fmt = "PNG"
            fields, gps = _png_texts(data)
        else:
            note = "format non gere (JPEG et PNG seulement)"
    except (ValueError, struct.error, TypeError) as e:
        note = "lecture metadonnees impossible: %s" % e
    if not fields and not gps and note is None:
        note = "aucune metadonnee exploitable"
    return {"format": fmt, "taille_octets": len(data), "champs": fields,
            "gps": gps, "note": note,
            "alerte_gps": bool(gps.get("Decimal"))}
