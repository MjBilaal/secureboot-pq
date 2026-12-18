# SecureBoot-PQ

Projet 3 du module Cryptographie avancée, M2 CDSI, INSA Hauts-de-France.

Enseignant : Moad Dehbi

Groupe : MEDJ Bilal, FAHS Mahdi, FRANCAIS Maxence

Une chaîne de mise à jour de firmware signée, prête pour le post-quantique. Le constructeur signe ses images de firmware avec Ed25519, ML-DSA ou les deux. L'objet, simulé en Python, accepte ou refuse chaque image : il vérifie la signature, refuse les anciennes versions et vérifie que la clé qui a signé est bien certifiée par la clé racine du constructeur.

## Installation

```
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install cryptography dilithium-py pytest
```

Sous Linux ou Mac, la deuxième ligne devient `source .venv/bin/activate`.

## Utilisation

| Commande | Ce que ça fait |
|---|---|
| `python -m pytest -v` | Lance les 58 tests |
| `python budget.py` | Mesure les tailles de clé et de signature et le temps de vérification, puis écrit `budget.csv` |
| `python attaque.py` | Attaque par retour vers une version vulnérable, sur la version naïve puis sur la version corrigée |
| `python fuite.py` | Fuite d'une clé de signature, révocation par la clé racine |
| `python demo.py` | Lance tout à la suite avec une pause entre chaque partie |

## Organisation du code

| Fichier | Rôle |
|---|---|
| `image.py` | Format d'une image : création de l'en-tête, découpage, contrôle du haché |
| `signature.py` | Génération de clés, signature et vérification pour les 5 algos |
| `constructeur.py` | Outil de signature côté constructeur |
| `chargeur.py` | Chargeur côté objet avec le compteur anti-retour |
| `budget.py` | Mesures pour le microcontrôleur visé |
| `attaque.py` | Démonstration de l'attaque sur l'en-tête non signé |
| `racine.py` | Clé racine hors ligne, certificats et révocation des clés de signature |
| `fuite.py` | Démonstration de la fuite de clé |
| `demo.py` | Script de démo |
| `tests/` | Tests pytest |

## Format d'une image

| Partie | Taille |
|---|---|
| Version | 4 octets |
| Taille du contenu | 4 octets |
| Haché SHA-256 du contenu | 32 octets |
| Algo | 1 octet |
| Contenu | Variable |
| Signature | Dépend de l'algo |

L'en-tête fait 41 octets. La signature couvre l'en-tête et le contenu. Dans la version naïve, elle ne couvrait que le contenu, c'est ce qui permettait l'attaque.

## Algos

| Numéro | Algo | Clé publique | Signature |
|---|---|---|---|
| 1 | Ed25519 | 32 octets | 64 octets |
| 2 | ML-DSA-44 | 1312 octets | 2420 octets |
| 3 | ML-DSA-65 | 1952 octets | 3309 octets |
| 4 | Ed25519 + ML-DSA-44 | 1344 octets | 2484 octets |
| 5 | Ed25519 + ML-DSA-65 | 1984 octets | 3373 octets |

Pour les algos 4 et 5, les deux signatures sont exigées : si une seule est fausse, l'image est refusée.

## Tests par étape

| Étape | Fichier de test |
|---|---|
| 1. Format d'image | `tests/test_format.py` |
| 2. Signature Ed25519, ML-DSA-44, ML-DSA-65 | `tests/test_signature.py` |
| 3. Anti-retour | `tests/test_anti_retour.py` |
| 4. Double signature | `tests/test_double_signature.py` |
| 5. Budget | `tests/test_budget.py` |
| Attaque et correction | `tests/test_attaque.py` |
| Clé racine et révocation | `tests/test_racine.py` |
