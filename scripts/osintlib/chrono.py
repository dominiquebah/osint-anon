"""chrono — chronologie des evenements dates extraits des sources.

Les modules ramenent des dates : creation d'un compte, mise a jour d'un profil,
premier certificat, enregistrement et expiration d'un domaine, instantane
d'archive. Ce module les normalise, les trie, et signale les incoherences
temporelles (date future, expiration avant creation, date anterieure a l'usage
du service). Une chronologie ne conclut rien : elle date ce qui a ete observe.

Chaque evenement : date ISO, precision (jour/mois/annee), type, titre, source.
"""
from __future__ import annotations

import datetime as _dt

_TYPES = (
    ("created_at", "creation"), ("created", "creation"), ("date_created", "creation"),
    ("date_joined", "creation"), ("ctime", "creation"), ("creation_date", "creation"),
    ("createdAt", "creation"), ("registration", "enregistrement"),
    ("registered", "enregistrement"),
    ("updated_at", "mise_a_jour"), ("date_last_updated", "mise_a_jour"),
    ("indexedAt", "mise_a_jour"), ("modified", "mise_a_jour"),
    ("not_before", "certificat"), ("plus_ancien", "certificat"),
    ("plus_recent", "certificat"),
    ("expiration", "expiration"), ("expiry", "expiration"),
)

_LIBELLES = {
    "creation": "Création", "mise_a_jour": "Mise à jour", "certificat": "Certificat",
    "enregistrement": "Enregistrement", "expiration": "Expiration",
    "registre": "Événement de registre", "archive": "Instantané d'archive",
}


def _parse(valeur) -> tuple[_dt.datetime | None, str]:
    """Parse une date (ISO, AAAA-MM-JJ, epoch, timestamp Wayback) -> (dt, precision)."""
    if valeur is None:
        return None, ""
    if isinstance(valeur, (int, float)):
        try:
            n = int(valeur)
            if n > 10 ** 12:           # millisecondes
                n //= 1000
            return _dt.datetime.fromtimestamp(n, _dt.timezone.utc), "seconde"
        except (ValueError, OSError, OverflowError):
            return None, ""
    s = str(valeur).strip()
    if not s:
        return None, ""
    if s.isdigit() and len(s) in (4, 8, 14):          # Wayback : AAAA, AAAAMMJJ, AAAAMMJJhhmmss
        try:
            if len(s) == 4:
                return _dt.datetime(int(s), 1, 1, tzinfo=_dt.timezone.utc), "annee"
            if len(s) == 8:
                return _dt.datetime.strptime(s, "%Y%m%d").replace(tzinfo=_dt.timezone.utc), "jour"
            return _dt.datetime.strptime(s, "%Y%m%d%H%M%S").replace(tzinfo=_dt.timezone.utc), "seconde"
        except ValueError:
            return None, ""
    norm = s.replace("Z", "+00:00")
    for fmt, prec in (("%Y-%m-%dT%H:%M:%S%z", "seconde"), ("%Y-%m-%dT%H:%M:%S", "seconde"),
                      ("%Y-%m-%d %H:%M:%S", "seconde"), ("%Y-%m-%d", "jour")):
        try:
            d = _dt.datetime.strptime(norm[:25], fmt)
            if d.tzinfo is None:
                d = d.replace(tzinfo=_dt.timezone.utc)
            return d, prec
        except ValueError:
            continue
    digits = s.replace("-", "").replace(":", "").replace("T", "").replace("Z", "")
    if len(digits) >= 4 and digits[:4].isdigit():
        try:
            return _dt.datetime(int(digits[:4]), 1, 1, tzinfo=_dt.timezone.utc), "annee"
        except ValueError:
            return None, ""
    return None, ""


def evenements(resultats: list[dict]) -> list[dict]:
    """Extrait tous les evenements dates des champs d'un rapport."""
    out: list[dict] = []
    for f in resultats or []:
        champs = f.get("champs") or {}
        if not isinstance(champs, dict):
            continue
        sid = f.get("source_id") or ""
        src = f.get("provenance") or f.get("source") or ""
        # evenements RDAP : {"registration": "...", "expiration": "...", "last changed": "..."}
        ev = champs.get("evenements")
        if isinstance(ev, dict):
            for action, date in ev.items():
                d, prec = _parse(date)
                if d is None:
                    continue
                act = (action or "").lower()
                if act.startswith("registration") or act.startswith("registered"):
                    typ = "enregistrement"
                elif "expiration" in act or "expiry" in act:
                    typ = "expiration"
                else:
                    typ = "registre"
                out.append({"date": d.strftime("%Y-%m-%d"), "precision": prec, "type": typ,
                            "titre": "%s — %s" % (_LIBELLES.get(typ, _LIBELLES["registre"]), action),
                            "source_id": sid, "source": src, "valeur_brute": date,
                            "incertitude": "faible"})
        for cle, typ in _TYPES:
            if cle not in champs:
                continue
            val = champs.get(cle)
            if isinstance(val, (list, dict)):
                continue
            d, prec = _parse(val)
            if d is None:
                continue
            out.append({"date": d.strftime("%Y-%m-%d"), "precision": prec, "type": typ,
                        "titre": _LIBELLES.get(typ, typ), "source_id": sid, "source": src,
                        "valeur_brute": val, "incertitude": "faible" if prec != "annee" else "moyenne"})
        wb = champs.get("dernier_instantane")
        if isinstance(wb, dict) and wb.get("timestamp"):
            d, prec = _parse(str(wb["timestamp"]))
            if d is not None:
                out.append({"date": d.strftime("%Y-%m-%d"), "precision": prec, "type": "archive",
                            "titre": "%s — %s" % (_LIBELLES["archive"], wb.get("url", "")),
                            "source_id": sid or "wayback", "source": src,
                            "valeur_brute": wb.get("timestamp"), "incertitude": "faible"})
    return trier(out)


def trier(evs: list[dict]) -> list[dict]:
    return sorted(evs, key=lambda e: (e.get("date") or "", e.get("type") or ""))


def incoherences(evs: list[dict], maintenant: _dt.datetime | None = None) -> list[str]:
    """Checks temporels simples, exposes comme constats et non comme verdicts."""
    now = maintenant or _dt.datetime.now(_dt.timezone.utc)
    out = []
    for e in evs:
        d, _ = _parse(e.get("date"))
        if d is None:
            continue
        if d > now + _dt.timedelta(days=1) and e.get("type") != "expiration":
            out.append("%s : date dans le futur (%s)" % (e.get("titre"), e.get("date")))
        if d.year < 1990:
            out.append("%s : date antérieure à 1990 (%s), à vérifier" % (e.get("titre"), e.get("date")))
    par_src: dict[str, list[dict]] = {}
    for e in evs:
        par_src.setdefault(e.get("source_id") or "?", []).append(e)
    for sid, lst in par_src.items():
        crea = [e["date"] for e in lst if e.get("type") in ("creation", "enregistrement")]
        expi = [e["date"] for e in lst if e.get("type") == "expiration"]
        if crea and expi and min(expi) < min(crea):
            out.append("%s : expiration (%s) antérieure à la création (%s)"
                       % (sid, min(expi), min(crea)))
    return out


def periode(evs: list[dict]) -> tuple[str | None, str | None]:
    dates = [e["date"] for e in evs if e.get("date")]
    return (min(dates), max(dates)) if dates else (None, None)


def markdown(evs: list[dict], max_lignes: int = 40) -> list[str]:
    out = ["| Date | Type | Événement | Source | Incertitude |", "|---|---|---|---|---|"]
    for e in evs[:max_lignes]:
        out.append("| %s | %s | %s | %s | %s |" % (
            e.get("date"), e.get("type"),
            (e.get("titre") or "").replace("|", "\\|")[:80],
            e.get("source_id") or "", e.get("incertitude") or ""))
    if len(evs) > max_lignes:
        out.append("")
        out.append("_… %d événement(s) plus ancien(s) dans donnees.json_" % (len(evs) - max_lignes))
    return out


def csv_lignes(evs: list[dict]) -> list[list[str]]:
    return [[e.get("date", ""), e.get("precision", ""), e.get("type", ""),
             (e.get("titre") or "").replace("\n", " "), e.get("source_id", ""),
             e.get("source", ""), e.get("incertitude", "")] for e in evs]

