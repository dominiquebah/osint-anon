"""metriques — mesure des performances du skill sur un jeu de reference.

Indicateurs calcules :
  precision        TP / (TP + FP)            part des positifs annonces qui sont attendus
  rappel           TP / (TP + FN)            part des attendus positifs retrouves
  faux positifs    attendu absent, annonce trouve
  faux negatifs    attendu trouve, annonce aucun_resultat
  non evalues      attendu ni trouve ni absent (source non concluante ou non interrogee)
  couverture       (TP+FP+FN+TN) / total attendus
  disponibilite    lignes non en echec / lignes tentees (via bilan Tor)
  incertitude      part des lignes dont l'etat est un echec ou un indice
  duree            duree cumulee des requetes (journal)
  tracabilite      part des lignes avec source_id + groupe + horodatage + provenance
  reproductibilite accord entre deux executions du meme cas (etats par source)
"""
from __future__ import annotations

from . import etats, fiabilite

_TROUVE = ("confirme", "corrobore", "probable", "possible")


def verdict_court(etat: str) -> str:
    if etat in _TROUVE:
        return "trouve"
    if etat == "aucun_resultat":
        return "absent"
    return "non_concluant"


def _normalise_ligne(f: dict) -> dict:
    """Accepte aussi un rapport v1 (sans `etat` ni `source_id`)."""
    if f.get("etat") and f.get("source_id"):
        return f
    g = dict(f)
    if not g.get("etat"):
        g["etat"] = etats.depuis_verdict(g.get("verdict", "indetermine"),
                                         g.get("confiance", "moyenne"), g.get("http"))
    if not g.get("source_id"):
        g["source_id"] = fiabilite.source_id_depuis(g.get("source", ""))
    return g


def score_cas(doc: dict, attendus: dict) -> dict:
    """Compare la sortie d'un module aux attendus {source_id: 'trouve'|'absent'}."""
    par_sid: dict[str, list[dict]] = {}
    for f in doc.get("resultats") or []:
        f = _normalise_ligne(f)
        par_sid.setdefault(f.get("source_id") or "", []).append(f)
    tp = fp = fn = tn = nc = 0
    details = []
    for sid, att in attendus.items():
        lines = par_sid.get(sid) or []
        if not lines:
            nc += 1
            details.append({"source_id": sid, "attendu": att, "observe": "non_interrogee"})
            continue
        obs = "non_concluant"
        for st in ("confirme", "corrobore", "probable", "possible", "aucun_resultat"):
            if any(f.get("etat") == st for f in lines):
                obs = verdict_court(st)
                break
        if obs == "non_concluant":
            nc += 1
        elif att == "trouve" and obs == "trouve":
            tp += 1
        elif att == "trouve" and obs == "absent":
            fn += 1
        elif att == "absent" and obs == "trouve":
            fp += 1
        elif att == "absent" and obs == "absent":
            tn += 1
        else:
            nc += 1
        details.append({"source_id": sid, "attendu": att, "observe": obs})
    total = len(attendus) or 1
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "non_evalues": nc,
            "total": len(attendus), "couverture": round((tp + fp + fn + tn) / total, 3),
            "details": details}


def agreger(scores: list[dict]) -> dict:
    tp = sum(s["tp"] for s in scores)
    fp = sum(s["fp"] for s in scores)
    fn = sum(s["fn"] for s in scores)
    tn = sum(s["tn"] for s in scores)
    nc = sum(s["non_evalues"] for s in scores)
    total = sum(s["total"] for s in scores) or 1
    precision = round(tp / (tp + fp), 3) if (tp + fp) else None
    rappel = round(tp / (tp + fn), 3) if (tp + fn) else None
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "non_evalues": nc,
            "total": total, "precision": precision, "rappel": rappel,
            "couverture": round((tp + fp + fn + tn) / total, 3)}


def reproductibilite(doc_a: dict, doc_b: dict) -> dict:
    """Accord entre deux executions : etats par source."""
    def table(doc):
        out = {}
        for f in doc.get("resultats") or []:
            key = "%s|%s" % (f.get("source_id") or f.get("source"), f.get("source"))
            out[key] = f.get("etat")
        return out
    a, b = table(doc_a), table(doc_b)
    cles = sorted(set(a) | set(b))
    accord = sum(1 for k in cles if a.get(k) == b.get(k))
    diff = [{"cle": k, "a": a.get(k), "b": b.get(k)} for k in cles if a.get(k) != b.get(k)]
    return {"lignes": len(cles), "accord": accord,
            "taux": round(accord / len(cles), 3) if cles else None, "differences": diff}


def tracabilite(doc: dict) -> float:
    """Part des lignes portant source_id, groupe, horodatage et provenance."""
    res = doc.get("resultats") or []
    if not res:
        return 0.0
    ok = sum(1 for f in res if f.get("source_id") and f.get("groupe_independance")
             and f.get("horodatage") and f.get("provenance"))
    return round(ok / len(res), 3)


def indicateurs(doc: dict) -> dict:
    """Indicateurs d'une execution (hors jeu de reference)."""
    ev = doc.get("etats") or {}
    bt = doc.get("bilan_tor") or {}
    return {
        "lignes": len(doc.get("resultats") or []),
        "etablis": ev.get("etablis", 0),
        "negatifs": ev.get("negatifs", 0),
        "echecs": ev.get("echecs", 0),
        "part_incertaine": ev.get("part_incertaine", 0.0),
        "disponibilite": (round(1 - bt["taux_echec"], 3) if bt.get("requetes") else None),
        "duree_ms": bt.get("duree_ms_totale"),
        "requetes": bt.get("requetes"),
        "tracabilite": tracabilite(doc),
    }


def markdown(agg: dict, cas: list[dict] | None = None) -> str:
    L = ["# Évaluation sur jeu de référence", ""]
    L.append("| Indicateur | Valeur |")
    L.append("|---|---|")
    L.append("| Attendus | %d |" % agg["total"])
    L.append("| Vrais positifs | %d |" % agg["tp"])
    L.append("| Faux positifs | %d |" % agg["fp"])
    L.append("| Faux négatifs | %d |" % agg["fn"])
    L.append("| Vrais négatifs | %d |" % agg["tn"])
    L.append("| Non évalués | %d |" % agg["non_evalues"])
    L.append("| Précision | %s |" % ("n/a" if agg["precision"] is None
                                     else "%.1f %%" % (100 * agg["precision"])))
    L.append("| Rappel | %s |" % ("n/a" if agg["rappel"] is None
                                  else "%.1f %%" % (100 * agg["rappel"])))
    L.append("| Couverture | %.1f %% |" % (100 * agg["couverture"]))
    L.append("")
    for c in cas or []:
        L.append("## %s" % c.get("id"))
        L.append("")
        L.append("- module %s, cible `%s` : TP=%d FP=%d FN=%d TN=%d non évalués=%d"
                 % (c.get("module"), c.get("cible"), c["tp"], c["fp"], c["fn"], c["tn"],
                    c["non_evalues"]))
        for d in c.get("details") or []:
            if d["attendu"] != d["observe"]:
                L.append("- écart : %s — attendu %s, observé %s"
                         % (d["source_id"], d["attendu"], d["observe"]))
        L.append("")
    return "\n".join(L)

