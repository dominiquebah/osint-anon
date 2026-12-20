# osint-anon — OSINT anonyme sous Tor

Boîte à outils OSINT **passive** en Python 3 (bibliothèque standard uniquement,
zéro dépendance, aucun paquet à installer), pensée pour tourner derrière un proxy
SOCKS5 local (Tor) et pour produire des rapports **honnêtes** : chaque résultat
porte un état normalisé, chaque constat sa réfutation, chaque échec technique est
distingué d'une absence de résultat.

Version 2.0.0 — décembre 2026. Licence MIT.

## Ce que ça fait

| Module | Sources interrogées | Remarques |
|---|---|---|
| `username` | 14 sites vérifiés sous Tor : GitHub, GitLab, Codeberg, Keybase, Launchpad, Mastodon, Docker Hub, Hugging Face, crates.io, Bluesky, Stack Overflow, Telegram, Steam, YouTube | un nom absent est testé pour distinguer `aucun_resultat` d'un blocage |
| `email` | Gravatar (JSON + avatar), DNS du domaine (A/AAAA/MX/NS/TXT/CAA), SPF, DMARC, fournisseur MX | l'existence d'un profil ne prouve pas l'appartenance de l'adresse |
| `domaine` | DNS complet par DoH, RDAP (registraire, événements), Certificate Transparency (certspotter), Wayback ; `--http` active en plus la page d'accueil et `security.txt` | passif par défaut |
| `ip` | RDAP, PTR, préfixe/ASN (RIPE Stat), géolocalisation `ipinfo.io` puis repli `api.iplocation.net` | |
| `nom` | Wikidata (wbsearchentities), Wikipédia FR (opensearch) | en-tête `User-Agent` identifiable (Wikidata répond 429 à un UA de navigateur) |
| `exif` | local, aucun réseau | JPEG APP1 Exif (IFD0, Exif, GPS) + PNG tEXt/iTXt/eXIf |

Chaque module écrit dans un dossier `--out` : `donnees.json`, `rapport.md`,
`rapport.html` (imprimable, avec sommaire), `resultats.csv`, `chronologie.csv`
s'il y a des dates, plus un bloc « en clair, pour tout public ».

## Ce qui distingue ce pack

- **Garde d'anonymat fail-closed** : toutes les requêtes sortent par le proxy
  SOCKS5 local, avec résolution distante (SOCKS5h, ATYP=3) et DNS par DoH
  derrière le même proxy. `enable_guard()` fait lever `BlockedByPolicy` à tout
  `connect()` hors proxy. Sans Tor vérifié (`check.torproject.org` →
  `IsTor=true`), **aucun module réseau ne s'exécute** (code retour 2).
- **15 états normalisés** : `confirme`, `corrobore`, `probable`, `possible`,
  `contradictoire`, `non_attribuable`, `aucun_resultat`, `non_consulte`,
  `inaccessible`, `acces_refuse`, `limite_debit`, `vide`, `erreur_technique`,
  `obsolete`, `indetermine`. Un échec n'est **jamais** un `aucun_resultat`.
- **Fiabilité des sources** : fiche par source (origine, nature, caractère
  officiel ou déclaratif, dates publiées/consultées, risque d'obsolescence) et
  **groupes d'indépendance** — deux résolveurs DoH ne font pas deux
  confirmations.
- **Constats avec réfutation** : niveau épistémique (fait, observation,
  déclaration, hypothèse, interprétation, déduction, contradiction, à vérifier),
  justification, éléments contraires, biais de confirmation.
- **Chronologie** : événements datés extraits des champs (création, mise à jour,
  registre, certificat, archive) et incohérences temporelles signalées.
- **Bilan Tor chiffré** : chaque requête est journalisée (hôte, HTTP, durée,
  octets, cause d'échec) et agrégée en part de lignes non concluantes.
- **Métriques** (`osint.py evaluer`) : précision, rappel, couverture, faux
  positifs/négatifs, reproductibilité, traçabilité, disponibilité, incertitude,
  durée, sur un jeu de référence public (`reference/jeu-reference.json`).

## Installation

Prérequis : Python ≥ 3.10 (développé et testé sur 3.14) et un proxy SOCKS5
joignable — une instance Tor locale par défaut sur `127.0.0.1:9052`,
configurable par la variable d'environnement `OSINT_SOCKS` au format `hôte:port`
(par exemple `OSINT_SOCKS=127.0.0.1:9050` pour un Tor standard).

```bash
git clone https://github.com/dominiquebah/osint-anon.git
cd osint-anon
python3 scripts/osint.py verifier
```

`verifier` est l'auto-test complet (bibliothèque standard seule, garde loopback
anti-fuite, sortie Tor, DoH, aucune résolution locale, fail-closed sans proxy,
briques v2 hors réseau). Code retour 0 = conforme.

## Commandes

```bash
python3 scripts/osint.py verifier
python3 scripts/osint.py sources
python3 scripts/osint.py etats
python3 scripts/osint.py username <pseudo> --finalite "..." [--out DIR] [--compact] [--format md,html,csv]
python3 scripts/osint.py email <adresse> --finalite "..."
python3 scripts/osint.py domaine <domaine> --finalite "..." [--http]
python3 scripts/osint.py ip <adresse> --finalite "..."
python3 scripts/osint.py nom "<nom>" --finalite "..."
python3 scripts/osint.py exif <fichier.jpg|png> [--json]
python3 scripts/osint.py bilan <dossier>
python3 scripts/osint.py evaluer [--cas ID] [--repetition 2] [--out DIR]
python3 scripts/osint.py comparer <dossierA> <dossierB>
```

- `sources` : liste auditable des URL interrogées et des sources écartées.
- `etats` : taxonomie des 15 états normalisés (à lire avant d'interpréter).
- `bilan <dossier>` : relit un `donnees.json` sans aucune requête.
- `--compact` : sortie courte (≤ ~15 lignes : états, constats, bilan Tor) ;
  `--format` choisit les rendus écrits ; `--mandat "..."` note une autorisation.

Exemples :

```bash
python3 scripts/osint.py username torvalds --finalite "audit de presence publique" --compact
python3 scripts/osint.py domaine example.com --finalite "cartographie passive" --mandat "client" --compact
python3 scripts/osint.py ip 1.1.1.1 --finalite "qualification d'un indicateur public" --compact
python3 scripts/osint.py exif image-publique.jpg
```

## Lecture des résultats

| État | Sens |
|---|---|
| `confirme` | élément constaté à une source primaire officielle |
| `corrobore` | ≥ 2 groupes d'indépendance distincts le confirment |
| `probable` / `possible` | indice concordant / indice unique |
| `aucun_resultat` | source interrogée, rien renvoyé — **jamais l'inexistence** |
| `non_consulte` | hors périmètre ou non tenté (jamais compté comme absence) |
| `inaccessible` | proxy/Tor, délai, réseau, TLS, 5xx |
| `acces_refuse` | 401 / 403 / 451 |
| `limite_debit` | 429 / quota |
| `vide` | HTTP 200 sans contenu exploitable |
| `erreur_technique` | réponse illisible ou tronquée |
| `contradictoire` / `non_attribuable` / `obsolete` / `indetermine` | cas déclarés |

Ne jamais écrire « n'existe pas » : écrire « aucun résultat à la date X ».

## Cadre d'usage

- **Uniquement des données publiques** : profils publics, DNS, RDAP, journaux
  de certificats, Wikipédia/Wikidata, métadonnées d'images publiées.
- **Finalité obligatoire** : chaque exécution réseau exige `--finalite "..."`,
  enregistrée dans le rapport et dans `donnees.json`.
- **Hors périmètre** : données de personnes privées sans mandat, données de
  mineurs, espaces privés, contournement d'authentification, scan actif ou de
  vulnérabilité.
- Le pack est **passif** par défaut ; `domaine --http` est la seule option
  active (une requête vers la page d'accueil du domaine).
- L'utilisateur reste responsable de l'usage qu'il fait des résultats et du
  respect du droit applicable (RGPD et équivalents).

## Utilisation comme skill d'agent

Le fichier `SKILL.md` suit la convention **Agent Skills** (frontmatter YAML
`name` + `description`, consignes en Markdown) : le dossier peut être déposé tel
quel dans le répertoire de skills d'un runtime d'agent qui lit ce format — par
exemple **ARTEX**, qui charge chaque skill depuis `<skills>/<nom>/SKILL.md` et
expose ses scripts à l'agent.

Ce qu'un runtime doit fournir :

| Exigence | Détail |
|---|---|
| Python 3 | ≥ 3.10, bibliothèque standard seule (aucun `pip install`) |
| Réseau | un proxy SOCKS5 local joignable (Tor) ; `OSINT_SOCKS=hôte:port` pour changer de port |
| Droits | aucun : ni root, ni port privilégié, ni écriture hors du dossier `--out` |
| Écriture | un dossier inscriptible pour `--out` (par défaut : dossier courant) |

Dans `SKILL.md`, `${SKILL_DIR}` désigne la racine du dossier du pack (celui qui
contient `SKILL.md`, `scripts/`, `reference/`). L'agent appelle simplement :

```bash
python3 ${SKILL_DIR}/scripts/osint.py verifier
```

puis suit les consignes du fichier : `--finalite` obligatoire, `--compact` pour
la sortie lue par le modèle, états normalisés à lire avant d'interpréter, aucun
`curl`/`nmap` en remplacement (cela sortirait du tunnel Tor).

Limite à connaître : un runtime **hébergé** qui n'offre pas de proxy SOCKS5 local
joignable ne peut pas exécuter les modules réseau — le pack échoue alors
proprement (fail-closed, code retour 2) au lieu de fuiter en direct.

## Structure du dépôt

```
SKILL.md                          consignes d'utilisation (cadre, états, économie de jetons)
reference/jeu-reference.json      attendus publics pour `osint.py evaluer`
scripts/osint.py                  CLI v2 (verifier, sources, etats, modules, bilan, evaluer, comparer)
scripts/selftest.py               8 contrôles (anonymat, dépendances, briques v2)
scripts/osintlib/anonsocks.py     SOCKS5h, TLS, HTTP/1.1, redirections, DoH, garde, TRACE
scripts/osintlib/sources.py       sources déclarées + analyseurs (USER_SITES, ENDPOINTS, ECARTEES)
scripts/osintlib/modules.py       collecteurs : username, email, domaine, ip, nom
scripts/osintlib/exif.py          métadonnées JPEG/PNG (EXIF, GPS, tEXt)
scripts/osintlib/etats.py         taxonomie des états + conversion des verdicts v1
scripts/osintlib/journal.py       journal d'exécution, classes d'échec, bilan Tor
scripts/osintlib/fiabilite.py     fiches de source, groupes d'indépendance, corroboration
scripts/osintlib/analyse.py       constats, niveaux épistémiques, réfutation
scripts/osintlib/chrono.py        chronologie, incohérences temporelles
scripts/osintlib/rapports.py      rendus md/html/csv/compact/synthèse publique
scripts/osintlib/metriques.py     précision, rappel, couverture, reproductibilité
dev/faire-image-exif.py           générateur d'images de test (JPEG EXIF + PNG tEXt)
dev/test-v2-offline.py            29 contrôles hors réseau des briques v2
```

## Tests

```bash
python3 dev/test-v2-offline.py        # 29 contrôles hors réseau
python3 scripts/selftest.py           # 8 contrôles (réseau Tor requis)
```

Attendu : `29/29` puis `8/8 CONFORME`.

## Ajouter une source

1. Mesurer sous Tor : un nom **existant** et un nom **absent** doivent être
   distingués (200/404, JSON, marqueur) — sinon la source est bloquée.
2. Si exploitable : ligne dans `USER_SITES` (et analyseur `extract_*` si
   besoin) dans `scripts/osintlib/sources.py`, fiche dans
   `scripts/osintlib/fiabilite.py` (`SOURCES`, groupe d'indépendance).
3. Si bloquée (403/429/timeout) ou fausse positive : entrée dans `ECARTEES`
   avec la mesure.
4. Rejouer `selftest.py`, `dev/test-v2-offline.py` et une recette `username`.

## Limites connues

- Sans clé d'API : pas de HIBP ; réseaux sociaux bloqués sous Tor (X,
  Instagram, Facebook, TikTok, Reddit, Medium, npm, Habr) ; pas de scraping
  dynamique.
- Sources écartées après mesure sous Tor : `about.me`, `bitbucket.org`,
  `crt.sh`, `habr.com`, `hacker-news.firebaseio.com`, `hn.algolia.com`,
  `ipwho.is`, `keyoxide.org`, `medium`, `npmjs`, `pypi.org/user`, `reddit`,
  `rubygems.org`.
- Une seule source ne conclut pas une identité : corroborer par groupes
  distincts.
- Le journal réseau est une trace applicative ; la preuve d'absence de fuite
  directe reste côté système (connexions sortantes observées hors du tunnel).

## Licence

MIT — voir `LICENSE`.

---

## À propos de l'auteur

**Dominique BAH** — technicien polyvalent informatique & électricité, Bourg-en-Bresse (Ain, France).
Systèmes, réseaux, maintenance, cybersécurité et installations électriques : comprendre le besoin, chercher la cause réelle, livrer une solution durable et vérifiable.

- Site : <https://dominiquebah.fr>
- Courriel : dominiquebah@orange.fr
- Profil et autres dépôts : [github.com/dominiquebah](https://github.com/dominiquebah) — [instagram-pro](https://github.com/dominiquebah/instagram-pro) · [facebook-pro](https://github.com/dominiquebah/facebook-pro) · [scraping-pro](https://github.com/dominiquebah/scraping-pro)
