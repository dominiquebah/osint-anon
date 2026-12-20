#!/usr/bin/env python3
"""test-v2-offline — verifie les briques v2 (etats, journal, analyse, chrono,
rendus, metriques) sans aucune requete reseau. Code retour 0 = conforme."""
from __future__ import annotations

import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))

from osintlib import (analyse, chrono, etats, fiabilite, journal,  # noqa: E402
                      metriques, modules, rapports)


def _doc():
    f = modules.finding
    res = [
        f("https://api.github.com/users/exemple", "pseudo", "trouve", "haute",
          resume="compte existant (HTTP 200)", http=200,
          champs={"login": "exemple", "created_at": "2016-05-12T10:00:00Z", "name": "Exemple"},
          provenance="https://github.com/exemple"),
        f("https://mastodon.social/api/v1/accounts/lookup?acct=exemple", "pseudo",
          "trouve", "haute", resume="compte existant", http=200,
          champs={"created_at": "2018-02-01T00:00:00Z"}),
        f("https://t.me/exemple", "pseudo", "trouve", "moyenne",
          resume="marqueur de profil present", http=200),
        f("https://gitlab.com/api/v4/users?username=exemple", "pseudo", "absent", "haute",
          resume="aucune correspondance exacte", http=200),
        f("https://keybase.io/_/api/1.0/user/lookup.json?usernames=exemple", "pseudo",
          "indetermine", "faible", http=403, note="HTTP 403 (blocage ou limite probable)"),
        f("https://rdap.org/domain/exemple.fr", "domaine", "trouve", "haute",
          resume="enregistrement", http=200,
          champs={"evenements": {"registration": "2019-01-10T00:00:00Z",
                                 "expiration": "2027-01-10T00:00:00Z",
                                 "last changed": "2025-01-10T00:00:00Z"},
                  "serveurs_noms": ["ns0.example.net"]}),
        f("DoH A exemple.fr", "dns", "trouve", "haute", resume="1 enregistrement",
          champs={"A": ["192.0.2.10"]}),
        f("https://api.certspotter.com/v1/issuances?domain=exemple.fr", "domaine",
          "indetermine", "faible", http=429, note="HTTP 429"),
        f("https://archive.org/wayback/available?url=exemple.fr", "domaine", "trouve",
          "haute", resume="instantane", champs={"dernier_instantane": {
              "timestamp": "20240102030405", "url": "http://exemple.fr/"}}),
    ]
    trace = [
        {"hote": "api.github.com", "statut": 200, "duree_ms": 320, "octets": 1358},
        {"hote": "mastodon.social", "statut": 200, "duree_ms": 210, "octets": 900},
        {"hote": "t.me", "statut": 200, "duree_ms": 190, "octets": 5000},
        {"hote": "gitlab.com", "statut": 200, "duree_ms": 260, "octets": 2},
        {"hote": "keybase.io", "statut": 403, "duree_ms": 400, "octets": 200},
        {"hote": "rdap.org", "statut": 200, "duree_ms": 500, "octets": 2400},
        {"hote": "cloudflare-dns.com", "statut": 200, "duree_ms": 150, "octets": 200},
        {"hote": "api.certspotter.com", "statut": 429, "duree_ms": 300, "octets": 100},
        {"hote": "archive.org", "statut": None, "duree_ms": 20000, "octets": 0,
         "erreur": "timed out", "cause": "timeout"},
    ]
    doc = {"module": "demonstration", "cible": "exemple.fr",
           "synthese": "Demonstration hors reseau des briques v2.",
           "resultats": res,
           "meta": {"outil": "osint-anon", "version": modules.VERSION,
                    "horodatage": "2026-12-20T15:00:00Z", "finalite": "test",
                    "anonymat": {"is_tor": True, "ip_sortie": "192.42.116.1",
                                 "proxy_host": "127.0.0.1", "proxy_port": 9052}}}
    return analyse.enrichir(doc, trace)


def main():
    ko = 0

    def check(nom, cond, detail=""):
        nonlocal ko
        print("[%s] %s %s" % ("OK" if cond else "KO", nom, detail))
        if not cond:
            ko += 1

    doc = _doc()
    check("etat confirme (github haute)", doc["resultats"][0]["etat"] == "confirme")
    check("etat probable (telegram moyenne)", doc["resultats"][2]["etat"] == "probable")
    check("etat aucun_resultat (gitlab absent)", doc["resultats"][3]["etat"] == "aucun_resultat")
    check("etat acces_refuse (keybase 403)", doc["resultats"][4]["etat"] == "acces_refuse")
    check("etat limite_debit (certspotter 429)", doc["resultats"][7]["etat"] == "limite_debit")
    check("source_id + groupe renseignes",
          doc["resultats"][0]["source_id"] == "github"
          and doc["resultats"][0]["groupe_independance"] == "github")
    ev = doc["etats"]
    check("compteurs etats", ev["total"] == 9 and ev["etablis"] == 5,
          json.dumps(ev["par_etat"]))
    bt = doc["bilan_tor"]
    check("bilan Tor: 9 requetes, 3 echecs",
          bt["requetes"] == 9 and bt["echecs"] == 3, json.dumps(bt["par_classe"]))
    check("bilan Tor: 1 echec dispositif (timeout)", bt["echecs_dispositif_tor"] == 1)
    check("impact conclusions: 2 lignes non concluantes",
          bt["impact_sur_conclusions"]["lignes_non_concluantes"] == 2,
          str(bt["impact_sur_conclusions"]["lignes_non_concluantes"]))
    cons = {c["categorie"]: c for c in doc["constats"]}
    check("constat pseudo corrobore (3 groupes)",
          cons.get("pseudo", {}).get("etat") == "corrobore")
    check("constat domaine corrobore (rdap + wayback)",
          cons.get("domaine", {}).get("etat") == "corrobore",
          str(cons.get("domaine", {}).get("etat")))
    check("constat dns confirme", cons.get("dns", {}).get("etat") == "confirme")
    check("refutation presente", bool(cons["pseudo"]["refutation"]))
    evs = doc["chronologie"]
    check("chronologie: 6 evenements dates", len(evs) == 6, str(len(evs)))
    check("chronologie triee", [e["date"] for e in evs] == sorted(e["date"] for e in evs))
    check("aucune incoherence temporelle", doc["chronologie_incoherences"] == [])
    check("evaluation des sources: 9 sources",
          len(doc["evaluation_sources"]) == 9, str(sorted(doc["evaluation_sources"])))
    check("a_verifier: 2 lignes", len(doc["a_verifier"]) == 2)
    md = rapports.markdown(doc)
    check("markdown: sections v2",
          "## Constats" in md and "## Bilan réseau et Tor" in md
          and "## Chronologie" in md and "## Évaluation des sources" in md)
    check("markdown: libelles d'etats", "| Confirmé |" in md)
    h = rapports.html(doc)
    check("html: sommaire + table", '<nav id="sommaire">' in h and "<table>" in h
          and h.startswith("<!DOCTYPE html>"))
    csv_txt = rapports.csv_resultats(doc)
    check("csv: en-tete + 9 lignes", csv_txt.count("\n") == 10 and "libelle_etat" in csv_txt)
    check("csv chronologie: 6 lignes", rapports.csv_chronologie(evs).count("\n") == 7)
    comp = rapports.compact(doc)
    check("compact: court", len(comp) < 1600, "%d caracteres" % len(comp))
    pub = rapports.synthese_publique(doc)
    check("synthese publique: prudence", "n'existe pas" in pub)
    attendus = {"github": "trouve", "mastodon": "trouve", "telegram": "absent",
                "keybase": "trouve", "gitlab": "absent"}
    s = metriques.score_cas(doc, attendus)
    check("score_cas: TP/FP/FN/TN/NC = 2/1/0/1/1",
          (s["tp"], s["fp"], s["fn"], s["tn"], s["non_evalues"]) == (2, 1, 0, 1, 1),
          json.dumps({k: s[k] for k in ("tp", "fp", "fn", "tn", "non_evalues")}))
    v1 = {"resultats": [{"source": "https://api.github.com/users/x", "categorie": "pseudo",
                         "verdict": "trouve", "confiance": "haute", "http": 200,
                         "champs": {}, "provenance": "x", "resume": "r", "note": None,
                         "horodatage": "2026-12-20T12:00:00Z"}]}
    check("score_cas accepte un rapport v1", metriques.score_cas(v1, {"github": "trouve"})["tp"] == 1)
    with tempfile.TemporaryDirectory() as d:
        faits = rapports.ecrire(doc, d, ("md", "html", "csv"))
        check("ecrire(): 5 fichiers", len(faits) == 5 and
              all(os.path.isfile(os.path.join(d, f)) for f in faits), ",".join(faits))
    print("")
    print("Resultat : %s" % ("CONFORME" if ko == 0 else "NON CONFORME (%d KO)" % ko))
    return 0 if ko == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

