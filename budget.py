import csv
import time

from chargeur import Chargeur
from constructeur import signer_image
from image import ALGOS, TAILLE_ENTETE
from signature import generer_cles

# microcontroleur vise par le sujet
FLASH = 256 * 1024
RAM = 64 * 1024

FIRMWARE = bytes(100 * 1024)  # firmware de test de 100 Ko
NB_ESSAIS = 20


def mesurer(algo, nb_essais=NB_ESSAIS):
    pk, sk = generer_cles(algo)
    image = signer_image(1, FIRMWARE, algo, sk)
    objet = Chargeur(algo, pk)

    debut = time.perf_counter()
    for _ in range(nb_essais):
        objet.accepter(image)
    temps = (time.perf_counter() - debut) / nb_essais

    taille_sig = len(image) - TAILLE_ENTETE - len(FIRMWARE)
    # en plus du firmware, l'objet doit garder en flash la cle publique, l'en-tete et la signature
    flash_en_plus = len(pk) + TAILLE_ENTETE + taille_sig
    return {
        "algo": ALGOS[algo],
        "cle_publique": len(pk),
        "cle_privee": len(sk),
        "signature": taille_sig,
        "verif_ms": round(temps * 1000, 3),
        "flash_en_plus": flash_en_plus,
        "pourcent_flash": round(flash_en_plus / FLASH * 100, 2),
    }


if __name__ == "__main__":
    print(f"Firmware de test : {len(FIRMWARE) // 1024} Ko, {NB_ESSAIS} verifications par algo")
    print(f"Cible : {RAM // 1024} Ko de RAM et {FLASH // 1024} Ko de flash")
    print()
    lignes = [mesurer(algo) for algo in ALGOS]
    print(f"{'algo':<20}{'cle pub':>9}{'cle priv':>10}{'signature':>11}{'verif ms':>10}{'flash en +':>12}{'% flash':>9}")
    for l in lignes:
        print(f"{l['algo']:<20}{l['cle_publique']:>9}{l['cle_privee']:>10}{l['signature']:>11}"
              f"{l['verif_ms']:>10}{l['flash_en_plus']:>12}{l['pourcent_flash']:>9}")

    with open("budget.csv", "w", newline="") as f:
        ecrivain = csv.DictWriter(f, fieldnames=lignes[0].keys(), delimiter=";")
        ecrivain.writeheader()
        ecrivain.writerows(lignes)
    print()
    print("Resultats enregistres dans budget.csv")
