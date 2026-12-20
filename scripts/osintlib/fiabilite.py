"""fiabilite — fiche de source, groupes d'independance, corroboration.

Chaque ligne d'un rapport est rattachee a une SOURCE declaree ici : son
origine, sa nature, son caractere (officiel / declaratif / tiers), son GROUPE
D'INDEPENDANCE et son risque d'obsolescence. Deux sources du meme groupe ne
comptent pas comme deux confirmations : dix reprises d'une meme information ne
valent pas dix sources.

Regle de corroboration : un element n'est `corrobore` que s'il est etabli par
au moins deux GROUPES distincts. Sinon il reste `confirme` (une source
primaire) ou `probable` / `possible` (indice).
"""
from __future__ import annotations

# id -> fiche statique. Les dates (publication, consultation, actualisation)
# sont ajoutees par `fiche()` a partir de l'execution et des champs renvoyes.
SOURCES = {
    "github": {"origine": "GitHub, Inc. — API REST publique", "nature": "API structurée de la plateforme",
               "caractere": "officiel", "groupe": "github", "obsolete": "moyen"},
    "gitlab": {"origine": "GitLab Inc. — API v4 publique", "nature": "API structurée de la plateforme",
               "caractere": "officiel", "groupe": "gitlab", "obsolete": "moyen"},
    "codeberg": {"origine": "Codeberg e.V. — API Gitea publique", "nature": "API structurée de la plateforme",
                 "caractere": "officiel", "groupe": "codeberg", "obsolete": "moyen"},
    "keybase": {"origine": "Keybase (Zoom) — API publique de lookup", "nature": "API structurée de la plateforme",
                "caractere": "officiel", "groupe": "keybase", "obsolete": "moyen"},
    "launchpad": {"origine": "Canonical — API Launchpad publique", "nature": "API structurée de la plateforme",
                  "caractere": "officiel", "groupe": "launchpad", "obsolete": "moyen"},
    "mastodon": {"origine": "mastodon.social — API publique", "nature": "API structurée de l'instance",
                 "caractere": "officiel", "groupe": "mastodon", "obsolete": "moyen"},
    "dockerhub": {"origine": "Docker, Inc. — API publique", "nature": "API structuree de la plateforme",
                  "caractere": "officiel", "groupe": "dockerhub", "obsolete": "moyen"},
    "huggingface": {"origine": "Hugging Face — API publique", "nature": "API structurée de la plateforme",
                    "caractere": "officiel", "groupe": "huggingface", "obsolete": "moyen"},
    "crates": {"origine": "crates.io (Rust Foundation) — API publique", "nature": "API structurée de la plateforme",
               "caractere": "officiel", "groupe": "crates", "obsolete": "moyen"},
    "bluesky": {"origine": "Bluesky (AT Protocol) — API publique", "nature": "API structurée de la plateforme",
                "caractere": "officiel", "groupe": "bluesky", "obsolete": "moyen"},
    "stackexchange": {"origine": "Stack Exchange — API publique", "nature": "API structurée de la plateforme",
                      "caractere": "officiel", "groupe": "stackexchange", "obsolete": "moyen"},
    "telegram": {"origine": "Telegram (page publique t.me)", "nature": "page HTML publique, marqueur de profil",
                 "caractere": "declaratif", "groupe": "telegram", "obsolete": "moyen"},
    "steam": {"origine": "Valve — profil public XML", "nature": "XML public de la plateforme",
              "caractere": "officiel", "groupe": "steam", "obsolete": "moyen"},
    "youtube": {"origine": "Google — page publique de chaîne", "nature": "page HTML publique",
                "caractere": "declaratif", "groupe": "youtube", "obsolete": "moyen"},
    "doh": {"origine": "résolveurs DoH (Cloudflare, Google) — zone DNS faisant foi",
            "nature": "DNS sur HTTPS (transport)", "caractere": "officiel", "groupe": "dns",
            "obsolete": "faible"},
    "rdap": {"origine": "registre de l'extension via rdap.org (RDAP)", "nature": "registre public structuré",
             "caractere": "officiel", "groupe": "registre", "obsolete": "faible"},
    "ct": {"origine": "journaux de Certificate Transparency (certspotter)", "nature": "journal public structuré",
           "caractere": "officiel", "groupe": "ct", "obsolete": "faible"},
    "wayback": {"origine": "Internet Archive — Wayback Machine", "nature": "archive publique",
                "caractere": "archival", "groupe": "wayback", "obsolete": "faible"},
    "ripe": {"origine": "RIPE NCC — RIPE Stat", "nature": "registre public structuré",
             "caractere": "officiel", "groupe": "ripe", "obsolete": "faible"},
    "ipinfo": {"origine": "ipinfo.io", "nature": "base géographique commerciale (données ouvertes)",
               "caractere": "tiers", "groupe": "ipinfo", "obsolete": "moyen"},
    "iplocation": {"origine": "iplocation.net", "nature": "base géographique (données ouvertes)",
                   "caractere": "tiers", "groupe": "iplocation", "obsolete": "moyen"},
    "gravatar": {"origine": "Automattic — Gravatar", "nature": "profil déclaré par le titulaire",
                 "caractere": "declaratif", "groupe": "gravatar", "obsolete": "moyen"},
    "wikidata": {"origine": "Wikidata (Wikimedia)", "nature": "base encyclopédique collaborative",
                 "caractere": "declaratif", "groupe": "wikidata", "obsolete": "moyen"},
    "wikipedia": {"origine": "Wikipédia (Wikimedia)", "nature": "encyclopédie collaborative",
                  "caractere": "declaratif", "groupe": "wikipedia", "obsolete": "moyen"},
    "site_http": {"origine": "site du domaine lui-même (page d'accueil)",
                  "nature": "page HTML publiée par le titulaire", "caractere": "declaratif",
                  "groupe": "site", "obsolete": "moyen"},
    "security_txt": {"origine": "site du domaine (.well-known/security.txt)",
                     "nature": "document normalisé publié par le titulaire", "caractere": "declaratif",
                     "groupe": "site", "obsolete": "moyen"},
    "analyse_mx": {"origine": "calcul local sur les enregistrements MX (aucune requête)",
                   "nature": "déduction technique locale", "caractere": "tiers",
                   "groupe": "local", "obsolete": "faible"},
    "tor_check": {"origine": "check.torproject.org", "nature": "API de vérification de sortie Tor",
                  "caractere": "tiers", "groupe": "tor", "obsolete": "faible"},
}

_MOTIFS = (
    ("api.github.com", "github"), ("gitlab.com", "gitlab"), ("codeberg.org", "codeberg"),
    ("keybase.io", "keybase"), ("launchpad.net", "launchpad"), ("mastodon.social", "mastodon"),
    ("hub.docker.com", "dockerhub"), ("huggingface.co", "huggingface"), ("crates.io", "crates"),
    ("bsky.app", "bluesky"), ("api.stackexchange.com", "stackexchange"),
    ("t.me", "telegram"), ("steamcommunity.com", "steam"), ("youtube.com", "youtube"),
    ("cloudflare-dns.com", "doh"), ("dns.google", "doh"), ("DoH ", "doh"),
    ("rdap.org", "rdap"), ("api.certspotter.com", "ct"), ("archive.org", "wayback"),
    ("stat.ripe.net", "ripe"), ("ipinfo.io", "ipinfo"), ("iplocation.net", "iplocation"),
    ("gravatar.com", "gravatar"), ("wikidata.org", "wikidata"), ("wikipedia.org", "wikipedia"),
    ("security.txt", "security_txt"), ("check.torproject.org", "tor_check"),
    ("analyse MX", "analyse_mx"),
)


def source_id_depuis(source: str) -> str:
    """Retrouve l'identifiant de source a partir du libelle ou de l'URL."""
    s = source or ""
    for motif, sid in _MOTIFS:
        if motif in s:
            return sid
    if s.startswith("https://") or s.startswith("http://"):
        return "site_http"
    return "inconnu"


def groupe(sid: str) -> str:
    return (SOURCES.get(sid) or {}).get("groupe", sid or "inconnu")


def fiche(sid: str, date_consultation: str = "", date_publication=None,
          date_actualisation=None, confiance: str = "", justification: str = "",
          reference: str = "", contradictions=None) -> dict:
    """Fiche complete d'une source pour une consultation donnee."""
    base = SOURCES.get(sid) or {"origine": "source non déclarée", "nature": "inconnue",
                                "caractere": "tiers", "groupe": sid or "inconnu",
                                "obsolete": "moyen"}
    return {
        "source_id": sid,
        "origine": base["origine"],
        "nature": base["nature"],
        "caractere": base["caractere"],
        "date_publication": date_publication,
        "date_consultation": date_consultation,
        "date_actualisation": date_actualisation,
        "niveau_confiance": confiance,
        "justification_confiance": justification,
        "groupe_independance": base["groupe"],
        "risque_obsolete": base["obsolete"],
        "contradictions": list(contradictions or []),
        "reference": reference,
    }


_KEYS_PUBLICATION = ("created_at", "created", "date_created", "date_joined", "ctime",
                     "creation_date", "createdAt", "not_before", "plus_ancien",
                     "registration", "registered")
_KEYS_ACTUALISATION = ("updated_at", "date_last_updated", "indexedAt", "last_seen",
                       "last_changed", "plus_recent", "modified")
_KEYS_EXPIRATION = ("expiration", "expiry", "expires")


def dates_depuis_champs(champs: dict) -> dict:
    """Extrait les dates utiles (publication, actualisation, expiration) des champs."""
    out = {"publication": None, "actualisation": None, "expiration": None}
    if not isinstance(champs, dict):
        return out
    ev = champs.get("evenements")
    if isinstance(ev, dict):
        for k in ("registration", "registered"):
            if ev.get(k):
                out["publication"] = ev[k]
        for k in ("last changed", "last_changed", "last update of RDAP database"):
            if ev.get(k):
                out["actualisation"] = ev[k]
        for k in ("expiration", "expiry"):
            if ev.get(k):
                out["expiration"] = ev[k]
    for k in _KEYS_PUBLICATION:
        if out["publication"] is None and champs.get(k):
            out["publication"] = champs[k]
    for k in _KEYS_ACTUALISATION:
        if out["actualisation"] is None and champs.get(k):
            out["actualisation"] = champs[k]
    for k in _KEYS_EXPIRATION:
        if out["expiration"] is None and champs.get(k):
            out["expiration"] = champs[k]
    return out


def evaluation(resultats: list[dict], horodatage: str = "") -> dict:
    """Table d'evaluation des sources : une ligne par source effectivement interrogee.

    Agrege : fiche statique + dates utiles + confiance + nombre de lignes +
    etats obtenus + reference. Sert aussi de base a la tracabilite.
    """
    par_sid: dict[str, dict] = {}
    for f in resultats or []:
        sid = f.get("source_id") or source_id_depuis(f.get("source", ""))
        slot = par_sid.setdefault(sid, {
            "source_id": sid, "requetes": 0, "etats": {}, "confiance": "",
            "date_publication": None, "date_actualisation": None,
            "reference": f.get("provenance") or f.get("source"),
            "contradictions": [],
        })
        slot["requetes"] += 1
        et = f.get("etat", "indetermine")
        slot["etats"][et] = slot["etats"].get(et, 0) + 1
        conf = f.get("confiance") or ""
        if conf and not slot["confiance"]:
            slot["confiance"] = conf
        d = dates_depuis_champs(f.get("champs") or {})
        for k in ("publication", "actualisation"):
            if d.get(k) and not slot["date_%s" % k]:
                slot["date_%s" % k] = d[k]
        for c in (f.get("contradictions") or []):
            slot["contradictions"].append(c)
    out = {}
    for sid, slot in par_sid.items():
        f2 = fiche(sid, date_consultation=horodatage,
                   date_publication=slot["date_publication"],
                   date_actualisation=slot["date_actualisation"],
                   confiance=slot["confiance"],
                   reference=slot["reference"],
                   contradictions=slot["contradictions"])
        f2.update({"requetes": slot["requetes"], "etats": slot["etats"]})
        out[sid] = f2
    return out


def groupes(findings: list[dict]) -> list[str]:
    """Groupes d'independance distincts parmi les elements etablis."""
    gs = set()
    for f in findings or []:
        if f.get("etat") in ("confirme", "corrobore", "probable"):
            sid = f.get("source_id") or source_id_depuis(f.get("source", ""))
            gs.add(groupe(sid))
    return sorted(gs)


def corroborer(findings: list[dict]) -> tuple[str, list[str]]:
    """Etat agrege d'un element a partir de ses lignes et de leurs groupes.

    >= 2 groupes distincts etablis  -> 'corrobore'
    1 groupe etabli                 -> 'confirme' (ou l'etat de la ligne la plus forte)
    0 groupe etabli                 -> '' (l'appelant garde son etat)
    """
    gs = groupes(findings)
    if len(gs) >= 2:
        return "corrobore", gs
    if len(gs) == 1:
        for f in findings:
            if f.get("etat") == "confirme":
                return "confirme", gs
        return "probable", gs
    return "", gs


