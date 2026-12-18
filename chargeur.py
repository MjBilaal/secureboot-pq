from image import lire_image, message_a_signer, verifier_format
from signature import verifier


class Chargeur:
    def __init__(self, algo, cle_publique, compteur=0, naif=False):
        self.algo = algo
        self.cle_publique = cle_publique
        # compteur anti-retour : plus petite version acceptee, il ne peut que monter
        self.compteur = compteur
        # naif=True garde l'ancienne verification pour montrer l'attaque
        self.naif = naif

    def accepter(self, image):
        img = lire_image(image)
        if img["algo"] != self.algo:
            return False
        if img["version"] < self.compteur:
            return False
        if not verifier_format(img):
            return False
        message = message_a_signer(img["entete"], img["contenu"], self.naif)
        return verifier(self.algo, self.cle_publique, message, img["signature"])

    def installer(self, image):
        if not self.accepter(image):
            return False
        # l'image est acceptee donc sa version est >= au compteur
        self.compteur = lire_image(image)["version"]
        return True
