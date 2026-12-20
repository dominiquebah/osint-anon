---
name: osint-anon
description: "OSINT licite et anonyme sur donnees publiques (v2) : enumeration de pseudo, e-mail (Gravatar + DNS), domaine (DNS/RDAP/certificats/archive), adresse IP (RDAP/ASN/geo), nom (Wikidata/Wikipedia), metadonnees d'image. Etats normalises (confirme, corrobore, aucun_resultat, inaccessible, acces_refuse, limite_debit...), fiche par source, corroboration par groupes independants, constats avec refutation, chronologie, bilan Tor chiffre, rapports md/html/csv/json. Toutes les requetes sortent par Tor via le SOCKS5 local, outils autonomes sans dependance externe. A invoquer pour toute recherche OSINT ouverte."
---

# OSINT anonyme (pack local `osint-anon`, v2)

Outils **auto-construits** (Python 3, bibliotheque standard uniquement, aucune
application tierce), executables par un agent. Toutes les requetes
sortent par le proxy SOCKS5 local **127.0.0.1:9052** (Tor local) ; aucun nom
n'est resolu localement (socks5h) ; le DNS passe par DoH derriere le meme
proxy. **Fail-closed** : sans proxy joignable ou sans sortie Tor verifiee
(`check.torproject.org` -> `IsTor=true`), aucun module reseau ne s'execute.

## Cadre d'usage (obligatoire)

- **Uniquement des donnees publiques** : profils publics, DNS, RDAP, journaux
  de certificats, Wikipedia/Wikidata, metadonnees d'images publiees.
- **Finalite obligatoire** : chaque execution reseau exige `--finalite "..."`,
  enregistree dans le rapport et dans `donnees.json`. `--mandat "..."` quand une
  autorisation existe (client, ayant droit).
- **Interdit** (l'agent refuse) : doxing, harcelement, donnees de personnes
  privees sans mandat, donnees de mineurs, acces a un compte ou espace prive,
  contournement d'authentification, scan actif/vulnerabilite.
- Le pack est **passif** par defaut. `domaine --http` est la seule option
  active (une requete vers la page d'accueil du domaine).
- L'agent **ne substitue pas** au pack un `curl`, un `nmap` ou un autre outil :
  cela sortirait du tunnel Tor et sortirait du cadre.

## Economie de jetons — regles de l'agent

1. **Script pour la collecte, agent pour decider.** Une commande = un objectif.
   Ne pas enchainer `analyser`/`bilan` sur un dossier deja ecrit : le rapport
   contient deja tout.
2. **Utiliser `--compact`** pour la sortie lue par le modele (jusqu'a ~15 lignes :
   etats, constats, bilan Tor). Les fichiers `rapport.md`, `rapport.html`,
   `resultats.csv`, `donnees.json` sont ecrits dans `--out` pour l'humain.
3. Ne pas demander `--json` (sortie volumineuse) sauf besoin machine precis.
4. Ne pas repeter une commande deja reussie ; rejouer seulement ce qui est
   marque non concluant (`a_verifier`).

## Commandes

```
python3 ${SKILL_DIR}/scripts/osint.py verifier
python3 ${SKILL_DIR}/scripts/osint.py sources
python3 ${SKILL_DIR}/scripts/osint.py etats
python3 ${SKILL_DIR}/scripts/osint.py username <pseudo> --finalite "..." [--out DIR] [--compact] [--format md,html,csv]
python3 ${SKILL_DIR}/scripts/osint.py email <adresse> --finalite "..."
python3 ${SKILL_DIR}/scripts/osint.py domaine <domaine> --finalite "..." [--http]
python3 ${SKILL_DIR}/scripts/osint.py ip <adresse> --finalite "..."
python3 ${SKILL_DIR}/scripts/osint.py nom "<nom>" --finalite "..."
python3 ${SKILL_DIR}/scripts/osint.py exif <fichier.jpg|png> [--json]
python3 ${SKILL_DIR}/scripts/osint.py bilan <dossier>
python3 ${SKILL_DIR}/scripts/osint.py evaluer [--cas ID] [--repetition 2] [--out DIR]
python3 ${SKILL_DIR}/scripts/osint.py comparer <dossierA> <dossierB>
```

- `verifier` : auto-test (stdlib seule, garde loopback anti-fuite, sortie Tor,
  DoH, aucune resolution locale, fail-closed sans proxy, briques v2 hors reseau).
  Code retour 0 = conforme.
- `sources` : liste auditable des URL interrogees et des sources ecartees
  (bloquees sous Tor : reddit, medium, npm, crt.sh, hacker-news...).
- `etats` : taxonomie des 15 etats normalises (a lire avant d'interpreter).
- `bilan <dossier>` : relit un `donnees.json` (etats, bilan Tor, constats,
  indicateurs) sans aucune requete.
- `evaluer` : jeu de reference `reference/jeu-reference.json` -> precision,
  rappel, couverture, faux positifs/negatifs. `--repetition 2` ajoute la
  reproductibilite.
- Chaque module reseau ecrit dans `--out` (par defaut
  `osint-<module>-<cible>-<horodatage>` dans le dossier courant) :
  `donnees.json`, `rapport.md`, `rapport.html`, `resultats.csv`, et
  `chronologie.csv` s'il y a des dates, puis affiche le rapport (ou `--compact`).

## Lecture des resultats

Chaque ligne porte un **etat** (code stable + libelle francais) :

| Etat | Sens |
|---|---|
| `confirme` | element constate a une source primaire officielle |
| `corrobore` | ≥ 2 groupes d'independance distincts le confirment |
| `probable` / `possible` | indice concordant / indice unique |
| `aucun_resultat` | source interrogee, rien renvoye — **jamais l'inexistence** |
| `non_consulte` | hors perimetre ou non tente (jamais compte comme absence) |
| `inaccessible` | proxy/Tor, delai, reseau, TLS, 5xx |
| `acces_refuse` | 401 / 403 / 451 |
| `limite_debit` | 429 / quota |
| `vide` | HTTP 200 sans contenu exploitable |
| `erreur_technique` | reponse illisible ou tronquee |
| `contradictoire` / `non_attribuable` / `obsolete` / `indetermine` | cas declares |

- **Dix reprises d'une meme source ne valent pas dix confirmations** : la
  corroboration compte des **groupes** (`evaluation_sources[*].groupe_independance`).
- Ne jamais ecrire « n'existe pas » : ecrire « aucun resultat a la date X ».
- Les `indetermine`/echecs ne concluent pas : les citer dans « a verifier ».
- Chaque constat porte une `refutation` : ce qui l'invaliderait (a reprendre si
  un element contraire apparait).
- Le `bilan_tor` donne les echecs par cause et la part de lignes non concluantes.

## Exemples

```
python3 ${SKILL_DIR}/scripts/osint.py username torvalds --finalite "audit de presence publique" --compact
python3 ${SKILL_DIR}/scripts/osint.py email contact@example.org --finalite "verification de fuite publique" --compact
python3 ${SKILL_DIR}/scripts/osint.py domaine example.com --finalite "cartographie passive" --mandat "client" --compact
python3 ${SKILL_DIR}/scripts/osint.py ip 1.1.1.1 --finalite "qualification d'un indicateur public" --compact
python3 ${SKILL_DIR}/scripts/osint.py exif image-publique.jpg
python3 ${SKILL_DIR}/scripts/osint.py bilan osint-username-torvalds-20261220T150000Z
```

## Structure du document produit (`donnees.json`)

- `meta` : outil, version, module, cible, horodatage, finalite, mandat, anonymat.
- `resultats[]` : une ligne par requete — `source`, `source_id`, `categorie`,
  `verdict` (v1), `etat` (v2), `confiance`, `http`, `champs`, `provenance`,
  `horodatage`, `groupe_independance`.
- `etats` : compteurs par etat et par famille, part d'echecs, part incertaine.
- `constats[]` : niveau epistemique (fait, observation, declaration), etat
  agrege, sources, groupes, justification, refutation.
- `evaluation_sources` : fiche par source (origine, nature, caractere
  officiel/declaratif, dates, groupe, risque d'obsolescence).
- `chronologie[]` + `chronologie_incoherences` : evenements dates et controles.
- `bilan_tor` : requetes, echecs par classe et par hote, impact sur les conclusions.
- `a_verifier[]`, `elements_contraires[]`, `limites[]`, `biais_confirmation[]`.

## Maintenance

- Sources : `${SKILL_DIR}/scripts/osintlib/sources.py` (`USER_SITES`,
  `extract_*`, `ENDPOINTS`, `ECARTEES`).
- Fiabilite : `${SKILL_DIR}/scripts/osintlib/fiabilite.py` (fiches, groupes).
- Etats : `osintlib/etats.py` ; journal et bilan Tor : `osintlib/journal.py`.
- Analyse : `osintlib/analyse.py` (constats, refutation, enrichissement) ;
  chronologie : `osintlib/chrono.py` ; rendus : `osintlib/rapports.py` ;
  metriques : `osintlib/metriques.py`.
- Moteur : `osintlib/anonsocks.py` (SOCKS5h, HTTP, DoH, garde, journal `TRACE`),
  `osintlib/modules.py` (collecteurs), `osintlib/exif.py`, `scripts/osint.py`.
- Apres modification : `python3 ${SKILL_DIR}/scripts/selftest.py` puis
  `python3 ${SKILL_DIR}/scripts/osint.py evaluer`.
- Jeu de reference : `${SKILL_DIR}/reference/jeu-reference.json`.
- Pieges connus : les sources bloquees sous Tor doivent finir dans `ECARTEES`,
  pas dans `USER_SITES` ; un `finding` v1 sans `etat` est converti par
  `etats.depuis_verdict` (compatibilite des anciens rapports).

