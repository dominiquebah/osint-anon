"""etats — taxonomie normalisee des etats d'un resultat OSINT (v2).

Chaque ligne d'un rapport porte un `etat` (code stable, ASCII) et son libelle
francais. La taxonomie separe ce que l'on sait (confirme, corrobore, probable,
possible), ce que l'on ne sait pas (aucun_resultat, non_consulte), ce qui a
echoue (inaccessible, acces_refuse, limite_debit, vide, erreur_technique) et
ce qui a vieilli (obsolete).

REGLE CARDINALE : `aucun_resultat` n'est JAMAIS l'inexistence. C'est le constat
date qu'une source, interrogee, ne renvoie rien pour cette requete a cette
date. Un `inaccessible` n'est pas un `aucun_resultat`.

Le champ `etat` est ajoute a cote de l'ancien `verdict` (trouve/absent/
indetermine/information) pour ne pas casser les rapports deja produits.
"""
from __future__ import annotations

# code -> (libelle, famille, definition)
ETATS = {
    "confirme": ("Confirmé", "etabli",
                 "élément constaté directement à une source primaire identifiée, preuve reproductible"),
    "corrobore": ("Corroboré", "etabli",
                  "élément confirmé par au moins deux sources indépendantes (groupes distincts)"),
    "probable": ("Probable", "indice",
                 "plusieurs éléments concordants ou un indice fort, sans preuve primaire directe"),
    "possible": ("Possible", "indice",
                 "indice unique ou indirect, insuffisant pour conclure"),
    "contradictoire": ("Contradictoire", "contradiction",
                       "des sources indépendantes se contredisent sur le même point"),
    "non_attribuable": ("Non attribuable", "indice",
                        "l'élément existe mais son rattachement à la cible n'est pas démontré (homonyme)"),
    "aucun_resultat": ("Aucun résultat", "negatif",
                       "source interrogée, réponse négative datée — n'implique pas l'inexistence"),
    "non_consulte": ("Non consulté", "non_fait",
                     "source hors périmètre ou non tentée (jamais comptée comme absence)"),
    "inaccessible": ("Inaccessible", "bloque",
                     "source non joignable : proxy, délai dépassé, réseau, TLS, 5xx"),
    "acces_refuse": ("Accès refusé", "bloque",
                     "requête explicitement rejetée (401, 403, 451)"),
    "limite_debit": ("Limite de débit", "bloque",
                     "quota ou cadence imposés par la source (429), réessayer plus tard"),
    "vide": ("Réponse vide", "bloque",
             "réponse techniquement valide (HTTP 200) mais sans contenu exploitable"),
    "erreur_technique": ("Erreur technique", "technique",
                         "réponse illisible, tronquée ou non parsable (traitement défaillant)"),
    "obsolete": ("Obsolète", "perime",
                 "information datée, probablement dépassée depuis"),
    "indetermine": ("Indéterminé", "indetermine",
                    "conclusion impossible en l'état, cause non classable"),
}

FAMILLES = {
    "etabli": "Établi",
    "indice": "Indice",
    "contradiction": "Contradiction",
    "negatif": "Sans résultat",
    "non_fait": "Non recherché",
    "bloque": "Bloqué (Tor ou source)",
    "technique": "Échec technique",
    "perime": "Obsolète",
    "indetermine": "Indéterminé",
}

# Familles qui signalent un echec de RECHERCHE (et non une absence d'element).
FAMILLES_ECHEC = ("bloque", "technique", "indetermine")
# Familles qui etablissent un element.
FAMILLES_ETABLI = ("etabli",)


def libelle(code: str) -> str:
    return ETATS.get(code, ETATS["indetermine"])[0]


def famille(code: str) -> str:
    return ETATS.get(code, ETATS["indetermine"])[1]


def definition(code: str) -> str:
    return ETATS.get(code, ETATS["indetermine"])[2]


def est_etabli(code: str) -> bool:
    return famille(code) in FAMILLES_ETABLI


def est_echec(code: str) -> bool:
    return famille(code) in FAMILLES_ECHEC


def est_negatif(code: str) -> bool:
    return code == "aucun_resultat"


def depuis_http(status) -> str | None:
    """Etat normalise suggere par un code HTTP seul (None = a decider par l'appelant)."""
    if status is None:
        return None
    try:
        s = int(status)
    except (TypeError, ValueError):
        return "indetermine"
    if s in (401, 403, 406, 451):
        return "acces_refuse"
    if s == 429:
        return "limite_debit"
    if 500 <= s <= 599:
        return "inaccessible"
    return None


def depuis_verdict(verdict: str, confiance: str = "moyenne", http=None,
                   cause: str | None = None) -> str:
    """Traduit un verdict v1 (+ confiance, HTTP, cause d'exception) en etat v2.

    cause : 'proxy' | 'timeout' | 'reseau' | 'resolution' | 'tls' | 'technique'
    """
    if verdict == "trouve":
        if confiance == "haute":
            return "confirme"
        if confiance == "moyenne":
            return "probable"
        return "possible"
    if verdict == "information":
        return "confirme"
    if verdict == "absent":
        e = depuis_http(http)
        if e in ("acces_refuse", "limite_debit", "inaccessible"):
            return e
        return "aucun_resultat"
    if verdict == "indetermine":
        if cause in ("proxy", "timeout", "reseau", "resolution", "tls"):
            return "inaccessible"
        e = depuis_http(http)
        if e:
            return e
        if http is not None and str(http) == "200":
            return "vide"
        if cause == "technique":
            return "erreur_technique"
        return "indetermine"
    if verdict in ETATS:
        return verdict
    return "indetermine"


def cause_depuis_exception(exc: BaseException) -> str:
    """Classe une exception de collecte en cause de journal."""
    name = type(exc).__name__
    txt = str(exc).lower()
    if name == "ProxyError" or "proxy" in txt or "socks" in txt:
        return "proxy"
    if name in ("TimeoutError", "timeout") or "timed out" in txt or "timeout" in txt:
        return "timeout"
    if "SSL" in name or "ssl" in txt or "certificate" in txt:
        return "tls"
    if name == "gaierror" or "name or service not known" in txt or "nodename" in txt:
        return "resolution"
    if isinstance(exc, OSError):
        return "reseau"
    return "technique"


def resumer(resultats: list[dict]) -> dict:
    """Compteurs par etat et par famille, plus les etats non concluants."""
    par_etat: dict[str, int] = {}
    par_famille: dict[str, int] = {}
    for f in resultats or []:
        code = f.get("etat") or depuis_verdict(
            f.get("verdict", "indetermine"), f.get("confiance", "moyenne"), f.get("http"))
        par_etat[code] = par_etat.get(code, 0) + 1
        fam = famille(code)
        par_famille[fam] = par_famille.get(fam, 0) + 1
    total = sum(par_etat.values())
    echecs = sum(v for k, v in par_etat.items() if est_echec(k))
    etablis = sum(v for k, v in par_etat.items() if est_etabli(k))
    return {
        "total": total,
        "par_etat": dict(sorted(par_etat.items(), key=lambda kv: (-kv[1], kv[0]))),
        "par_famille": dict(sorted(par_famille.items(), key=lambda kv: (-kv[1], kv[0]))),
        "etablis": etablis,
        "echecs": echecs,
        "negatifs": par_etat.get("aucun_resultat", 0),
        "part_echecs": round(echecs / total, 3) if total else 0.0,
        "part_incertaine": round((echecs + par_etat.get("possible", 0)
                                  + par_etat.get("probable", 0)
                                  + par_etat.get("non_attribuable", 0)) / total, 3) if total else 0.0,
    }
