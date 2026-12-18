# slt bilal & maxen : ce fichier dit juste a pytest de chercher les .py ici
# => code MAH marche tt seul, pas besoin du dossier secureboot-pq a coté
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
