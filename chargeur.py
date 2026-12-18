"""Chargeur cote objet (bootloader) avec le compteur anti-retour.

Avant d'installer une image, l'objet fait 4 controles dans cet ordre :
  1. l'algo annonce dans l'en-tete est bien celui de l'objet
  2. la version n'est pas plus ancienne que le compteur (anti-retour)
  3. le format est coherent (taille et hache SHA-256 du contenu)
  4. la signature est valide avec la cle publique gravee dans l'objet

Si un seul controle echoue, l'image est refusee et le compteur ne bouge pas.
"""

# slt bilal & maxen : mm classe Chargeur, mm methodes => attaque.py, budget.py etc marchent tjr
import struct

from image import TAILLE_ENTETE, lire_image, message_a_signer, verifier_format
from signature import verifier


class Chargeur:
    def __init__(self, algo, cle_publique, compteur=0, naif=False):
        self.algo = algo
        self.cle_publique = cle_publique
        # plus petite version encore acceptee : ce compteur ne fait que monter
        self.compteur = compteur
        # naif=True : ancienne verification (en-tete non signe), pour la demo d'attaque
        self.naif = naif
        # NOUVO : on garde pk l'image a été refusée
        # avt on avait juste False, impossible de savoir si c la signature, la version ou le format
        # mtn on fait print(objet.raison) => top pr la démo et le debug
        self.raison = None

    def _refuser(self, raison):
        # ptite fonction pr pas répéter "self.raison = ... ; return False" 6 fois
        self.raison = raison
        return False

    def accepter(self, image):
        """Dit si l'image peut etre installee, sans rien modifier."""
        self.raison = None

        # NOUVO : avt une image trop courte (< 41 octets) faisait CRASH le chargeur (struct.error)
        # un bootloader ki plante sur 1 fichier pourri = gros pb de secu => mtn on refuse proprement
        if len(image) < TAILLE_ENTETE:
            return self._refuser("image trop courte")
        try:
            img = lire_image(image)
        except struct.error:
            return self._refuser("en-tete illisible")

        # les 4 controles, mm ordre ke avt, chacun avc sa raison
        if img["algo"] != self.algo:
            return self._refuser("mauvais algo")
        if img["version"] < self.compteur:
            return self._refuser("version trop ancienne")
        if not verifier_format(img):
            return self._refuser("format ou hache incorrect")

        message = message_a_signer(img["entete"], img["contenu"], self.naif)
        if not verifier(self.algo, self.cle_publique, message, img["signature"]):
            return self._refuser("signature invalide")
        return True

    def installer(self, image):
        """Installe l'image si elle est acceptee et fait monter le compteur."""
        if not self.accepter(image):
            return False
        # acceptee donc version >= compteur : le compteur ne peut pas descendre
        self.compteur = lire_image(image)["version"]
        return True
