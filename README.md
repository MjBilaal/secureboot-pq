# SecureBoot-PQ

[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-71%20passed-brightgreen.svg)](#tests)
[![Crypto](https://img.shields.io/badge/crypto-Ed25519%20%7C%20ML--DSA-informational.svg)](#algorithmes-supportés)

Chaîne de mise à jour de firmware signée, compatible post-quantique.

Le constructeur signe ses images avec Ed25519, ML-DSA (FIPS 204) ou les deux. L'objet, simulé en Python, vérifie la signature, applique une politique anti-retour et n'accepte que les clés certifiées par une clé racine hors ligne.

Projet 3 du module Cryptographie avancée, M2 CDSI, INSA Hauts-de-France.

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Installation](#installation)
- [Utilisation](#utilisation)
- [Format d'image](#format-dimage)
- [Algorithmes supportés](#algorithmes-supportés)
- [Vérification côté objet](#vérification-côté-objet)
- [Sécurité](#sécurité)
- [Benchmarks](#benchmarks)
- [Tests](#tests)
- [Structure du projet](#structure-du-projet)
- [Limites](#limites)
- [Auteurs](#auteurs)

## Fonctionnalités

- Signature Ed25519, ML-DSA-44, ML-DSA-65
- Double signature hybride Ed25519 + ML-DSA (les deux signatures sont exigées)
- Compteur anti-retour (refus des versions antérieures)
- En-tête couvert par la signature
- Clé racine hors ligne, certificats et révocation des clés de signature
- Mesure des tailles et des temps de vérification pour une cible 64 Ko RAM / 256 Ko flash

## Installation

Prérequis : Python 3.10 ou plus récent.

```bash
git clone https://github.com/MjBilaal/secureboot-pq.git
cd secureboot-pq
python -m venv .venv
source .venv/bin/activate        # Windows : .venv\Scripts\Activate.ps1
pip install cryptography dilithium-py pytest
```

## Utilisation

| Commande | Description |
|---|---|
| `python -m pytest -v` | Lance la suite de tests |
| `python budget.py` | Mesure tailles et temps de vérification, écrit `budget.csv` |
| `python attaque.py` | Attaque par retour de version, sur la version naïve puis corrigée |
| `python fuite.py` | Scénario de fuite d'une clé de signature et révocation |
| `python demo.py` | Exécute toutes les démonstrations à la suite |

Exemple minimal :

```python
from signature import generer_cles
from constructeur import signer_image
from chargeur import Chargeur

pk, sk = generer_cles(4)                     # Ed25519 + ML-DSA-44
image = signer_image(1, b"firmware v1", 4, sk)

objet = Chargeur(4, pk)
objet.installer(image)                       # True
objet.installer(image[:-1])                  # False
print(objet.raison)                          # "signature invalide"
```

## Format d'image

```
+---------+---------+------------------+------+-----------+-----------+
| version | taille  | SHA-256(contenu) | algo |  contenu  | signature |
| 4 o     | 4 o     | 32 o             | 1 o  | variable  | variable  |
+---------+---------+------------------+------+-----------+-----------+
|<--------------- en-tête (41 o) ------------>|
|<------------------- signé ------------------------------>|
```

Encodage big-endian (`>II32sB`). La signature porte sur l'en-tête et le contenu.

## Algorithmes supportés

| ID | Algorithme | Clé publique | Clé privée | Signature |
|:-:|---|--:|--:|--:|
| 1 | Ed25519 | 32 | 32 | 64 |
| 2 | ML-DSA-44 | 1312 | 2560 | 2420 |
| 3 | ML-DSA-65 | 1952 | 4032 | 3309 |
| 4 | Ed25519 + ML-DSA-44 | 1344 | 2592 | 2484 |
| 5 | Ed25519 + ML-DSA-65 | 1984 | 4064 | 3373 |

Tailles en octets. Pour les ID 4 et 5, les deux signatures sont concaténées et doivent être valides toutes les deux.

## Vérification côté objet

`Chargeur.installer()` applique les contrôles suivants, dans l'ordre. Le premier échec arrête la vérification et le compteur n'est pas modifié.

```mermaid
flowchart LR
    A[Image] --> B{Algo attendu}
    B -->|oui| C{version >= compteur}
    C -->|oui| D{taille et SHA-256}
    D -->|oui| E{signature}
    E -->|oui| F[Installation]
    B -->|non| R[Refus]
    C -->|non| R
    D -->|non| R
    E -->|non| R
```

En cas de refus, `Chargeur.raison` indique le contrôle en échec.

## Sécurité

### Retour de version

Dans la première version, seule la partie contenu était signée. Un attaquant pouvait modifier le champ `version` d'une ancienne image (v1 → v3) sans invalider la signature et contourner le compteur anti-retour.

Correctif : la signature couvre l'en-tête. Le comportement d'origine reste disponible avec `naif=True` pour reproduire l'attaque (`attaque.py`, `tests/test_attaque.py`).

### Compromission d'une clé de signature

`racine.py` met en place une hiérarchie à deux niveaux :

- une **clé racine** (Ed25519 + ML-DSA-44), conservée hors ligne, dont seule la clé publique est provisionnée dans l'objet ;
- des **clés de signature**, certifiées par la racine, utilisées pour signer les firmwares.

| Message | Format |
|---|---|
| Certificat | `CERT` &#124; id (4 o) &#124; len(pk) (2 o) &#124; pk &#124; sig_racine |
| Révocation | `REVOQUE` &#124; id (4 o) &#124; sig_racine |

| Scénario | Résultat |
|---|---|
| Image signée par une clé révoquée | Refusée |
| Certificat signé par une autre racine | Refusé |
| Clé publique remplacée dans un certificat valide | Refusé |
| Révocation non signée par la racine | Ignorée |
| Ancienne version signée par une nouvelle clé | Refusée (compteur conservé) |

## Benchmarks

Firmware de 100 Ko, moyenne sur 20 vérifications. Résultats bruts dans `budget.csv`.

| Algorithme | Vérification | Surcoût flash | % flash (256 Ko) |
|---|--:|--:|--:|
| Ed25519 | 0.23 ms | 137 o | 0.05 % |
| ML-DSA-44 | 5.95 ms | 3 773 o | 1.44 % |
| ML-DSA-65 | 9.06 ms | 5 302 o | 2.02 % |
| Ed25519 + ML-DSA-44 | 6.18 ms | 3 869 o | 1.48 % |
| Ed25519 + ML-DSA-65 | 9.49 ms | 5 398 o | 2.06 % |

Surcoût flash = clé publique + en-tête + signature.

<p align="center">
  <img src="graphique_signature.png" width="45%">
  <img src="graphique_temps.png" width="45%">
</p>

> Mesures réalisées sur PC. Les temps absolus ne sont pas représentatifs d'un microcontrôleur ; seuls les rapports entre algorithmes sont exploitables.

## Tests

```bash
python -m pytest -v
```

| Fichier | Périmètre | Tests |
|---|---|:-:|
| `test_format.py` | Format d'image | 4 |
| `test_signature.py` | Ed25519, ML-DSA-44, ML-DSA-65 | 10 |
| `test_double_signature.py` | Signature hybride | 11 |
| `test_anti_retour.py` | Compteur anti-retour | 16 |
| `test_budget.py` | Tailles et budget flash | 10 |
| `test_attaque.py` | Attaque et correctif | 10 |
| `test_racine.py` | Certificats et révocation | 10 |
| **Total** | | **71** |

## Structure du projet

```
secureboot-pq/
├── image.py            # format d'image
├── signature.py        # génération de clés, signature, vérification
├── constructeur.py     # outil de signature
├── chargeur.py         # chargeur côté objet, anti-retour
├── racine.py           # clé racine, certificats, révocation
├── budget.py           # benchmarks
├── attaque.py          # démonstration de l'attaque
├── fuite.py            # démonstration de la fuite de clé
├── demo.py             # démonstration complète
├── conftest.py
└── tests/
```

## Limites

- Simulation Python : pas d'implémentation embarquée.
- Le compteur anti-retour est en mémoire volatile. Une implémentation réelle doit le stocker en mémoire monotone (OTP, eFuse).
- La liste des clés révoquées n'est pas bornée.
- Le firmware n'est pas chiffré : l'intégrité et l'authenticité sont garanties, pas la confidentialité.

## Auteurs

| Auteur | Contributions |
|---|---|
| **Bilal Medj** | Implémentation initiale du projet : format d'image, signatures Ed25519 / ML-DSA, anti-retour, double signature, benchmarks et graphiques, attaque par retour de version et correctif, clé racine et révocation, script de démonstration |
| **Mahdi Fahs** | Refonte du constructeur, du chargeur et de la clé racine (`constructeur.py`, `chargeur.py`, `racine.py`) : motif de refus exposé (`Chargeur.raison`), rejet des images, certificats et révocations malformés sans exception, code restructuré. Extension des tests anti-retour et racine (13 → 26 tests). Rédaction du README |
| **Maxence Français** | Gestion de projet : planification, découpage des tâches entre les membres, suivi du calendrier et respect des échéances. Validation : campagnes de tests, vérification des scénarios d'attaque et de révocation, contrôle de la cohérence entre le code et les résultats. Démonstration : préparation et réalisation de la vidéo et de la présentation orale. Rédaction du rapport complet (conception, analyse de sécurité, benchmarks, limites) et des diapositives |

Encadrant : Moad Dehbi
