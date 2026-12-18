"""Cle racine hors ligne, certificats et revocation des cles de signature.

Idee : la cle racine reste au coffre. Elle ne signe jamais de firmware,
elle sert seulement a :
  - certifier une cle de signature  -> message "CERT"
  - revoquer une cle de signature   -> message "REVOQUE"

Seule la cle publique racine est gravee dans l'objet. Si une cle de
signature fuit, on la revoque et on en certifie une nouvelle, sans
toucher a l'objet.

Certificat :  "CERT" | id (4 octets) | taille pk (2 octets) | pk | signature racine
Revocation :  "REVOQUE" | id (4 octets) | signature racine
"""

# slt bilal & maxen : mm fonctions ke avt (certifier, revoquer, lire_certificat, ObjetAvecRacine)
# => fuite.py et les tests du groupe marchent sans rien toucher (g testé : 58/58 ok)
import struct

from chargeur import Chargeur
from signature import signer, verifier

# la racine utilise la double signature Ed25519 + ML-DSA-44
ALGO_RACINE = 4

# NOUVO : constantes au lieu des nombres magiques (10, 11, [:7]...) écrits en dur partt
# si on change le format, on modifie 1 seule ligne et pas 6 endroits
MAGIC_CERT = b"CERT"
MAGIC_REVOQUE = b"REVOQUE"
DEBUT_PK = len(MAGIC_CERT) + 6        # 4 + 4 + 2 = 10
TAILLE_REVOCATION = len(MAGIC_REVOQUE) + 4  # 7 + 4 = 11


# ---------- cote constructeur (avec la cle racine) ----------
# g rangé le fichier en 3 blocs (constructeur / lecture / objet) => on voit direct ki fait koi

def certifier(sk_racine, id_cle, pk_signature):
    """La racine signe le numero de la cle et sa cle publique."""
    corps = MAGIC_CERT + struct.pack(">IH", id_cle, len(pk_signature)) + pk_signature
    return corps + signer(ALGO_RACINE, sk_racine, corps)


def revoquer(sk_racine, id_cle):
    """Message signe par la racine : ne plus faire confiance a la cle id_cle."""
    corps = MAGIC_REVOQUE + struct.pack(">I", id_cle)
    return corps + signer(ALGO_RACINE, sk_racine, corps)


# ---------- lecture ----------

def lire_certificat(certificat):
    """Decoupe un certificat. Renvoie None s'il est mal forme."""
    # NOUVO : avt un certif vide ou coupé faisait CRASH (struct.error)
    # un pirate pouvait planter l'objet avc 3 octets => mtn on renvoie None et on refuse
    # + on check "CERT" ici direct au lieu de le faire plus loin
    if len(certificat) < DEBUT_PK or certificat[:4] != MAGIC_CERT:
        return None
    id_cle, taille = struct.unpack(">IH", certificat[4:DEBUT_PK])
    fin = DEBUT_PK + taille
    if len(certificat) < fin:
        return None
    return {
        "corps": certificat[:fin],
        "id": id_cle,
        "cle_publique": certificat[DEBUT_PK:fin],
        "signature": certificat[fin:],
    }


# ---------- cote objet ----------

class ObjetAvecRacine:
    def __init__(self, pk_racine, algo):
        self.pk_racine = pk_racine  # gravee en usine, ne change jamais
        self.algo = algo            # algo des cles de signature
        self.compteur = 0           # anti-retour, partage entre toutes les cles
        self.revoquees = set()      # id des cles revoquees

    def recevoir_revocation(self, message):
        corps, sig = message[:TAILLE_REVOCATION], message[TAILLE_REVOCATION:]
        # NOUVO : on check la taille => 1 msg trop court est refusé au lieu de faire crash
        if len(corps) != TAILLE_REVOCATION or not corps.startswith(MAGIC_REVOQUE):
            return False
        if not verifier(ALGO_RACINE, self.pk_racine, corps, sig):
            return False  # pas signe par la racine : on ignore
        (id_cle,) = struct.unpack(">I", corps[len(MAGIC_REVOQUE):])
        self.revoquees.add(id_cle)
        return True

    def cle_de_confiance(self, certificat):
        """Renvoie la cle publique certifiee si on peut lui faire confiance, sinon None."""
        # NOUVO : avt tt était mélangé ds installer()
        # mtn 1 fonction = 1 question : "est-ce ke je fais confiance a cette clé ?"
        # + court, + lisible, et on peut la tester toute seule
        cert = lire_certificat(certificat)
        if cert is None:
            return None
        if not verifier(ALGO_RACINE, self.pk_racine, cert["corps"], cert["signature"]):
            return None  # certificat pas signe par notre racine
        if cert["id"] in self.revoquees:
            return None  # cle revoquee
        return cert["cle_publique"]

    def installer(self, image, certificat):
        # du coup installer() fait juste 2 trucs : 1) clé ok ? 2) image ok ?
        pk = self.cle_de_confiance(certificat)
        if pk is None:
            return False
        # verification normale de l'image avec la cle certifiee
        # on réutilise Chargeur => pas de copier-coller des 4 controles
        chargeur = Chargeur(self.algo, pk, self.compteur)
        if not chargeur.installer(image):
            return False
        self.compteur = chargeur.compteur
        return True
