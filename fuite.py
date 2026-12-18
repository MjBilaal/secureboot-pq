from constructeur import signer_image
from racine import ObjetAvecRacine, certifier, revoquer
from signature import generer_cles

ALGO = 4  # les cles de signature utilisent aussi Ed25519 + ML-DSA-44


def installer(objet, nom, image, certificat):
    ok = objet.installer(image, certificat)
    etat = "ACCEPTEE" if ok else "REFUSEE"
    print(f"   {nom:<24} {etat:<9} compteur = {objet.compteur}")
    return ok


if __name__ == "__main__":
    print("1. En usine : la cle racine est creee hors ligne, sa cle publique est gravee dans l'objet")
    pk_racine, sk_racine = generer_cles(ALGO)
    objet = ObjetAvecRacine(pk_racine, ALGO)
    pk1, sk1 = generer_cles(ALGO)
    cert1 = certifier(sk_racine, 1, pk1)
    print("   la racine certifie la cle de signature 1, puis retourne au coffre")

    print("2. Mise a jour normale signee avec la cle 1")
    installer(objet, "v1 (cle 1)", signer_image(1, b"firmware v1", ALGO, sk1), cert1)

    print("3. Fuite : le pirate vole la cle 1 et signe son propre firmware")
    installer(objet, "pirate v5 (cle 1)", signer_image(5, b"code pirate", ALGO, sk1), cert1)

    print("4. Le constructeur sort la racine du coffre : il revoque la cle 1 et certifie la cle 2")
    ok = objet.recevoir_revocation(revoquer(sk_racine, 1))
    print(f"   {'revocation cle 1':<24} {'ACCEPTEE' if ok else 'REFUSEE'}")
    pk2, sk2 = generer_cles(ALGO)
    cert2 = certifier(sk_racine, 2, pk2)

    print("5. Le pirate reessaie avec la cle 1 volee")
    installer(objet, "pirate v7 (cle 1)", signer_image(7, b"code pirate", ALGO, sk1), cert1)

    print("6. Le pirate fabrique son propre certificat")
    pk_p, sk_p = generer_cles(ALGO)
    faux_cert = certifier(sk_p, 3, pk_p)  # signe par une fausse racine
    installer(objet, "pirate v7 (faux cert)", signer_image(7, b"code pirate", ALGO, sk_p), faux_cert)

    print("7. Le pirate essaie de revoquer la cle 2 pour bloquer les mises a jour")
    ok = objet.recevoir_revocation(revoquer(sk_p, 2))
    print(f"   {'fausse revocation':<24} {'ACCEPTEE' if ok else 'REFUSEE'}")

    print("8. Le constructeur publie la v6 signee avec la nouvelle cle 2")
    installer(objet, "v6 (cle 2)", signer_image(6, b"firmware v6", ALGO, sk2), cert2)
