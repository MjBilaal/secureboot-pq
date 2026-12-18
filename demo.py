import subprocess
import sys

# lance toutes les parties du projet a la suite, avec une pause entre chaque, pour la video
ETAPES = [
    ("Tests automatiques de chaque etape du socle", ["-m", "pytest", "-q"]),
    ("Etape 5 : budget, tailles et temps de verification", ["budget.py"]),
    ("Attaque : retour vers une version vulnerable, puis correction", ["attaque.py"]),
    ("Fuite de la cle de signature : cle racine hors ligne et revocation", ["fuite.py"]),
]

for numero, (titre, commande) in enumerate(ETAPES, start=1):
    print()
    print("#" * 75)
    print(f"# {numero}/{len(ETAPES)} - {titre}")
    print("#" * 75)
    print()
    subprocess.run([sys.executable] + commande)
    input("\nAppuie sur Entree pour continuer...")

print("Fin de la demo")
