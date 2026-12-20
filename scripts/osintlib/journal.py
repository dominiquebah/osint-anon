"""journal — journal d'execution reseau et bilan qualitatif de la recherche.

`anonsocks` consigne chaque tentative (hote, statut HTTP, duree, octets,
erreur) dans `anonsocks.TRACE`. Ce module l'agrege pour repondre a la question
d'un lecteur professionnel : « dans quelle mesure les difficultes de Tor ou des
sources ont-elles influence les conclusions ? »

Le journal est une trace APPLICATIVE. Il ne remplace pas une mesure pare-feu
(compteurs pare-feu iptables releves avant/apres par l'operateur) ; il la
complete pour chaque passe.

Classes de resultat d'une requete :
  ok             2xx (3xx suivi de redirection)
  aucun_resultat 400/404/405/410 (negatif explicite de la source)
  acces_refuse   401/403/451
  limite_debit   429
  serveur        5xx
  http_autre     autre code
  timeout        delai depasse
  proxy          SOCKS/Tor absent, ferme ou refusant la destination
  tls            echec TLS
  resolution     echec de resolution (ne devrait pas arriver : ATYP=3)
  reseau         autre erreur reseau
  vide           2xx avec corps vide
"""
from __future__ import annotations

CLASSES = {
    "ok": "réponse exploitable (2xx)",
    "redirection": "redirection (3xx)",
    "aucun_resultat": "réponse négative de la source (400/404/405/410)",
    "acces_refuse": "accès refusé (401/403/451)",
    "limite_debit": "limite de débit (429)",
    "serveur": "erreur serveur (5xx)",
    "http_autre": "autre code HTTP",
    "timeout": "délai dépassé",
    "proxy": "proxy SOCKS/Tor en échec",
    "tls": "échec TLS",
    "resolution": "échec de résolution (ne devrait pas arriver : ATYP=3)",
    "reseau": "autre erreur réseau",
    "vide": "réponse 2xx sans corps",
}

# Classes imputables au dispositif Tor / reseau, par opposition aux reponses
# de la source elle-meme.
CLASSES_TOR = ("timeout", "proxy", "tls", "resolution", "reseau")
# Classes ou la SOURCE a repondu mais a refuse ou limite.
CLASSES_SOURCE = ("acces_refuse", "limite_debit", "serveur")


def classe(entree: dict) -> str:
    if entree.get("classe"):
        return entree["classe"]
    st = entree.get("statut")
    if entree.get("erreur") and not st:
        return entree.get("cause") or "reseau"
    if st is None:
        return "reseau"
    st = int(st)
    if 200 <= st <= 299:
        return "vide" if not entree.get("octets") else "ok"
    if 300 <= st <= 399:
        return "redirection"
    if st in (400, 404, 405, 410):
        return "aucun_resultat"
    if st in (401, 403, 406, 451):
        return "acces_refuse"
    if st == 429:
        return "limite_debit"
    if 500 <= st <= 599:
        return "serveur"
    return "http_autre"


def resume(trace: list[dict]) -> dict:
    """Agrege la trace : par classe, par hote, duree, octets."""
    par_classe: dict[str, int] = {}
    par_hote: dict[str, dict] = {}
    duree_totale = 0
    for e in trace or []:
        c = classe(e)
        par_classe[c] = par_classe.get(c, 0) + 1
        h = e.get("hote") or "?"
        slot = par_hote.setdefault(h, {"n": 0, "echecs": 0, "classes": {}})
        slot["n"] += 1
        slot["classes"][c] = slot["classes"].get(c, 0) + 1
        if c not in ("ok", "redirection", "aucun_resultat"):
            slot["echecs"] += 1
        duree_totale += int(e.get("duree_ms") or 0)
    requetes = sum(par_classe.values())
    echecs = sum(v for k, v in par_classe.items()
                 if k not in ("ok", "redirection", "aucun_resultat"))
    return {
        "requetes": requetes,
        "echecs": echecs,
        "taux_echec": round(echecs / requetes, 3) if requetes else 0.0,
        "duree_ms_totale": duree_totale,
        "par_classe": dict(sorted(par_classe.items(), key=lambda kv: (-kv[1], kv[0]))),
        "par_hote": dict(sorted(par_hote.items(), key=lambda kv: (-kv[1]["echecs"], kv[0]))),
    }


def bilan(trace: list[dict], resultats: list[dict] | None = None) -> dict:
    """Bilan qualitatif : ce qui a echoue, pourquoi, et ce que cela a coute.

    `impact` compte les lignes du rapport dont l'etat est un echec (non concluant)
    et rapporte leur part a l'ensemble. C'est la mesure de ce que l'on ignore.
    """
    r = resume(trace)
    par_classe = r["par_classe"]
    tor = sum(par_classe.get(c, 0) for c in CLASSES_TOR)
    source = sum(par_classe.get(c, 0) for c in CLASSES_SOURCE)
    impact = {"lignes_non_concluantes": 0, "part": 0.0, "par_etat": {}}
    if resultats is not None:
        etat_bloque = ("inaccessible", "acces_refuse", "limite_debit", "vide",
                       "erreur_technique", "indetermine")
        par_etat = {}
        for f in resultats:
            e = f.get("etat", "indetermine")
            if e in etat_bloque:
                par_etat[e] = par_etat.get(e, 0) + 1
        n = sum(par_etat.values())
        total = len(resultats) or 1
        impact = {"lignes_non_concluantes": n, "part": round(n / total, 3),
                  "par_etat": dict(sorted(par_etat.items(), key=lambda kv: -kv[1]))}
    if not r["requetes"]:
        verdict = "aucune requête enregistrée"
    elif r["taux_echec"] >= 0.20:
        verdict = "dispositif Tor/sources fortement limitant (≥20 % des requêtes en échec)"
    elif r["taux_echec"] >= 0.10:
        verdict = "limitations modérées (10–20 % des requêtes en échec)"
    elif r["echecs"]:
        verdict = "limitations faibles (<10 % des requêtes en échec)"
    else:
        verdict = "aucun échec réseau ni refus de source"
    return {
        "requetes": r["requetes"],
        "echecs": r["echecs"],
        "taux_echec": r["taux_echec"],
        "duree_ms_totale": r["duree_ms_totale"],
        "echecs_dispositif_tor": tor,
        "echecs_source": source,
        "par_classe": par_classe,
        "hotes_en_echec": {k: v for k, v in r["par_hote"].items() if v["echecs"]},
        "impact_sur_conclusions": impact,
        "verdict": verdict,
    }


def markdown(b: dict) -> list[str]:
    """Rendu court (lignes Markdown) du bilan."""
    out = []
    out.append("- Requêtes réseau : %d ; échecs : %d (%.1f %%) ; durée cumulée %.1f s."
               % (b["requetes"], b["echecs"], 100 * b["taux_echec"],
                  b["duree_ms_totale"] / 1000.0))
    out.append("- Échecs imputables au dispositif Tor/réseau : %d ; refus ou limites de la source : %d."
               % (b["echecs_dispositif_tor"], b["echecs_source"]))
    if b["par_classe"]:
        out.append("- Par classe : " + ", ".join("%s=%d" % (k, v) for k, v in b["par_classe"].items()) + ".")
    imp = b.get("impact_sur_conclusions") or {}
    if imp.get("lignes_non_concluantes"):
        out.append("- Lignes non concluantes du rapport : %d (%.1f %%) — %s."
                   % (imp["lignes_non_concluantes"], 100 * imp.get("part", 0),
                      ", ".join("%s=%d" % (k, v) for k, v in imp.get("par_etat", {}).items())))
    out.append("- Verdict : %s." % b["verdict"])
    if b.get("hotes_en_echec"):
        out.append("- Hôtes en échec : " + ", ".join(
            "%s (%d/%d)" % (h, v["echecs"], v["n"]) for h, v in list(b["hotes_en_echec"].items())[:10]) + ".")
    return out

