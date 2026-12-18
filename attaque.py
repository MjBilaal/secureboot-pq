import struct

from chargeur import Chargeur
from constructeur import signer_image
from image import lire_image
from signature import generer_cles


def changer_version(image, nouvelle_version):
    # le pirate reecrit les 4 premiers octets de l'en-tete, c'est le champ version
    image = bytearray(image)
    struct.pack_into(">I", image, 0, nouvelle_version)
    return bytes(image)


def installer(objet, nom, image):
    ok = objet.installer(image)
    etat = "ACCEPTEE" if ok else "REFUSEE"
    print(f"   {nom:<20} {etat:<9} compteur = {objet.compteur}")
    return ok


def scenario(naif):
    algo = 4  # double signature Ed25519 + ML-DSA-44
    pk, sk = generer_cles(algo)
    objet = Chargeur(algo, pk, naif=naif)

    print("1. Le constructeur publie la v1 puis la v2")
    v1 = signer_image(1, b"firmware v1 avec une faille", algo, sk, naif=naif)
    v2 = signer_image(2, b"firmware v2 faille corrigee", algo, sk, naif=naif)

    print("2. L'objet installe les mises a jour normalement")
    installer(objet, "v1", v1)
    installer(objet, "v2", v2)

    print("3. Le pirate renvoie la v1 sans la modifier")
    installer(objet, "v1", v1)

    print("4. Le pirate change le champ version de la v1 : 1 -> 3")
    v1_modifiee = changer_version(v1, 3)
    print(f"   champ version avant : {v1[:4].hex()}   apres : {v1_modifiee[:4].hex()}")
    attaque_ok = installer(objet, "v1 version 3", v1_modifiee)
    if attaque_ok:
        print(f"   firmware installe : {lire_image(v1_modifiee)['contenu'].decode()}")

    print("5. Le constructeur renvoie la vraie v2")
    installer(objet, "v2", v2)

    print()
    if attaque_ok:
        print("Resultat : attaque reussie, l'objet est revenu a la v1 et refuse maintenant la vraie v2")
    else:
        print("Resultat : attaque bloquee, la v1 modifiee est refusee")


if __name__ == "__main__":
    print("===== Version naive : la signature couvre seulement le contenu =====")
    scenario(naif=True)
    print()
    print("===== Version corrigee : la signature couvre l'en-tete et le contenu =====")
    scenario(naif=False)
