import struct

from chargeur import Chargeur
from signature import signer, verifier

# la cle racine utilise la double signature Ed25519 + ML-DSA-44
ALGO_RACINE = 4


def certifier(sk_racine, id_cle, pk_signature):
    # la racine signe le numero de la cle de signature et sa cle publique
    corps = b"CERT" + struct.pack(">IH", id_cle, len(pk_signature)) + pk_signature
    return corps + signer(ALGO_RACINE, sk_racine, corps)


def lire_certificat(certificat):
    id_cle, taille = struct.unpack(">IH", certificat[4:10])
    fin = 10 + taille
    return {
        "corps": certificat[:fin],
        "id": id_cle,
        "cle_publique": certificat[10:fin],
        "signature": certificat[fin:],
    }


def revoquer(sk_racine, id_cle):
    # message signe par la racine qui dit a l'objet de ne plus faire confiance a cette cle
    corps = b"REVOQUE" + struct.pack(">I", id_cle)
    return corps + signer(ALGO_RACINE, sk_racine, corps)


class ObjetAvecRacine:
    def __init__(self, pk_racine, algo):
        self.pk_racine = pk_racine  # gravee en usine, ne change jamais
        self.algo = algo  # algo des cles de signature
        self.compteur = 0
        self.revoquees = set()

    def recevoir_revocation(self, message):
        corps, sig = message[:11], message[11:]
        if corps[:7] != b"REVOQUE":
            return False
        if not verifier(ALGO_RACINE, self.pk_racine, corps, sig):
            return False
        self.revoquees.add(struct.unpack(">I", corps[7:11])[0])
        return True

    def installer(self, image, certificat):
        cert = lire_certificat(certificat)
        # 1. le certificat doit etre signe par la racine
        if cert["corps"][:4] != b"CERT":
            return False
        if not verifier(ALGO_RACINE, self.pk_racine, cert["corps"], cert["signature"]):
            return False
        # 2. la cle ne doit pas etre revoquee
        if cert["id"] in self.revoquees:
            return False
        # 3. verification normale de l'image avec la cle certifiee
        objet = Chargeur(self.algo, cert["cle_publique"], self.compteur)
        if not objet.installer(image):
            return False
        self.compteur = objet.compteur
        return True
