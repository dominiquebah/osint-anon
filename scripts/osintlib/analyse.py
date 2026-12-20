"""analyse — niveaux epistemiques, constats, test de refutation, enrichissement.

Separe ce qui est etabli de ce qui est rapporte, suppose ou reste a verifier :

  fait           element constate a une source officielle/primitive
  observation    element concordant mais non etabli (indice)
  declaration    propos tenu par le titulaire ou un tiers (Gravatar, encyclopedie)
  hypothese      piste non testee (jamais presentee comme un resultat)
  interpretation lecture proposee par l'analyste (a part des faits)
  deduction      consequence logique explicite de faits
  contradiction  sources incompatibles
  a_verifier     element non conclu, a recontroler

Chaque constat porte son etat, ses sources, ses groupes d'independance et une
`refutation` : ce qui, s'il etait observe, l'invaliderait. C'est le garde-fou
contre le biais de confirmation.
"""
from __future__ import annotations

from . import chrono, etats, fiabilite, journal

NIVEAUX = {
    "fait": "Fait établi (constaté directement à une source primaire)",
    "observation": "Observation (élément concordant, non établi)",
    "declaration": "Déclaration (propos du titulaire ou d'un tiers)",
    "hypothese": "Hypothèse (piste non testée)",
    "interpretation": "Interprétation (lecture de l'analyste)",
    "deduction": "Déduction (conséquence logique de faits)",
    "contradiction": "Contradiction (sources incompatibles)",
    "a_verifier": "À vérifier (élément non conclu)",
}

_LIBELLES_CAT = {
    "pseudo": "Pseudo", "email": "Adresse e-mail", "dns": "DNS", "domaine": "Domaine",
    "ip": "Adresse IP", "nom": "Nom", "general": "Constat",
}

# Sources dont le contenu est une DECLARATION du titulaire (non un fait verifiable aupres d'un tiers).
_SIDS_DECLARATIFS = {"gravatar", "wikidata", "wikipedia", "site_http", "security_txt",
                     "telegram", "youtube"}

# Refutations types, par categorie : ce qui invaliderait le constat.
_REFUTATIONS = {
    "pseudo": "l'interface officielle de la plateforme ne montrerait pas ce compte sous ce pseudo, "
              "ou le pseudo appartiendrait a une autre personne (homonymie non ecartee)",
    "email": "aucun profil public ne serait associe a cette adresse, ou le profil appartiendrait "
             "a un autre titulaire (Gravatar est une declaration volontaire)",
    "dns": "une requete DNS faisant foi (registre/zone) repondrait autrement que le resolveur DoH",
    "domaine": "le registre repondrait qu'aucun enregistrement n'existe a ce nom, ou les dates "
               "RDAP contrediraient les certificats",
    "ip": "le registre regional (RDAP/RIPE) attribuerait ce bloc a un autre titulaire ou pays",
    "nom": "la page encyclopedique decrirait une autre personne que celle visee",
    "general": "une source primaire contradictoire apparaitrait a la verification",
}


def _faits(lst):
    return [f for f in (lst or []) if f.get("etat") in ("confirme", "corrobore")]


def constats(resultats: list[dict]) -> list[dict]:
    """Regroupe les lignes par categorie et en tire des constats levels,
    avec etat agrege (corroboration par groupes independants) et refutation."""
    par_cat: dict[str, list[dict]] = {}
    for f in resultats or []:
        par_cat.setdefault(f.get("categorie") or "general", []).append(f)
    out = []
    for i, (cat, lst) in enumerate(sorted(par_cat.items()), 1):
        etablis = _faits(lst)
        indices = [f for f in lst if f.get("etat") in ("probable", "possible", "non_attribuable")]
        negatifs = [f for f in lst if f.get("etat") == "aucun_resultat"]
        echecs = [f for f in lst if etats.est_echec(f.get("etat", ""))]
        gs = fiabilite.groupes(etablis) if etablis else []
        if len(gs) >= 2:
            etat = "corrobore"
        elif etablis:
            etat = "confirme"
        elif indices:
            etat = "probable"
        elif negatifs:
            etat = "aucun_resultat"
        elif echecs:
            etat = "indetermine"
        else:
            etat = "indetermine"
        sids = sorted({f.get("source_id") or "?" for f in etablis + indices})
        if etat in ("corrobore", "confirme"):
            niveau = "declaration" if sids and set(sids) <= _SIDS_DECLARATIFS else "fait"
            confiance = "haute" if niveau == "fait" else "moyenne"
        elif etat == "probable":
            niveau, confiance = "observation", "moyenne"
        elif etat == "aucun_resultat":
            niveau, confiance = "fait", "moyenne"
        else:
            niveau, confiance = "a_verifier", "faible"
        lib = _LIBELLES_CAT.get(cat, cat)
        morceaux = []
        if etablis or indices:
            morceaux.append("%d élément(s) établi(s) : %s" % (len(etablis) + len(indices),
                                                              ", ".join(sids[:8])))
        if negatifs:
            morceaux.append("%d source(s) sans résultat" % len(negatifs))
        if echecs:
            morceaux.append("%d source(s) non concluante(s)" % len(echecs))
        enonce = "%s — %s." % (lib, " ; ".join(morceaux) if morceaux else "aucune source")
        out.append({
            "id": "C%d" % i, "categorie": cat, "enonce": enonce, "niveau": niveau,
            "etat": etat, "confiance": confiance,
            "sources": sids, "groupes": gs,
            "justification": ("%d groupe(s) d'indépendance distinct(s) : %s"
                              % (len(gs), ", ".join(gs)) if gs else
                              "aucun élément établi ; état non concluant ou négatif"),
            "refutation": _REFUTATIONS.get(cat, _REFUTATIONS["general"]),
        })
    return out


def elements_contraires(resultats: list[dict]) -> list[dict]:
    """Lignes negatives d'une categorie qui comporte par ailleurs un element etabli.

    Garde-fou de confirmation : on expose ce qui va CONTRE le constat.
    """
    par_cat: dict[str, list[dict]] = {}
    for f in resultats or []:
        par_cat.setdefault(f.get("categorie") or "general", []).append(f)
    out = []
    for cat, lst in par_cat.items():
        if _faits(lst):
            for f in lst:
                if f.get("etat") == "aucun_resultat":
                    out.append({"categorie": cat, "source": f.get("source"),
                                "source_id": f.get("source_id"), "etat": f.get("etat"),
                                "note": f.get("resume") or f.get("note") or ""})
    return out


def a_verifier(resultats: list[dict]) -> list[dict]:
    """Lignes non concluantes (echecs de recherche) a recontroler ou a annoncer."""
    out = []
    for f in resultats or []:
        e = f.get("etat", "")
        if etats.est_echec(e):
            out.append({"source": f.get("source"), "source_id": f.get("source_id"),
                        "etat": e, "libelle": etats.libelle(e), "http": f.get("http"),
                        "note": f.get("note") or f.get("resume") or ""})
    return out


def biais_confirmation(constats_: list[dict], resultats: list[dict]) -> list[str]:
    """Signale les constats qui ne sont appuyes que sur un seul groupe ou une seule source."""
    out = []
    for c in constats_ or []:
        if c.get("etat") in ("confirme", "corrobore") and len(c.get("groupes") or []) < 2:
            out.append("%s : établi par un seul groupe d'indépendance (%s) — corroboration non atteinte"
                       % (c["id"], ", ".join(c.get("groupes") or ["?"])))
    return out


def enrichir(doc: dict, trace: list[dict] | None = None) -> dict:
    """Ajoute au document d'un module : etats, constats, evaluation des sources,
    chronologie, bilan Tor et lignes a verifier. Sans aucune requete reseau."""
    res = doc.get("resultats") or []
    for f in res:
        if not f.get("source_id"):
            f["source_id"] = fiabilite.source_id_depuis(f.get("source", ""))
        f["groupe_independance"] = fiabilite.groupe(f["source_id"])
    horodatage = (doc.get("meta") or {}).get("horodatage", "")
    doc["etats"] = etats.resumer(res)
    doc["constats"] = constats(res)
    doc["evaluation_sources"] = fiabilite.evaluation(res, horodatage)
    evs = chrono.evenements(res)
    doc["chronologie"] = evs
    doc["chronologie_incoherences"] = chrono.incoherences(evs)
    doc["elements_contraires"] = elements_contraires(res)
    doc["a_verifier"] = a_verifier(res)
    lim = []
    for a in doc["a_verifier"]:
        lim.append("%s — %s%s" % (a["source"], a["libelle"],
                                  " (%s)" % a["note"] if a.get("note") else ""))
    if trace is not None:
        doc["journal_reseau"] = trace
        doc["bilan_tor"] = journal.bilan(trace, res)
        lim.append(doc["bilan_tor"]["verdict"])
    doc["limites"] = lim
    doc["biais_confirmation"] = biais_confirmation(doc["constats"], res)
    return doc

