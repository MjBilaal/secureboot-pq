from image import lire_image, verifier_format
from signature import verifier


class Chargeur:
    def __init__(self, algo, cle_publique):
        self.algo = algo
        self.cle_publique = cle_publique

    def accepter(self, image):
        img = lire_image(image)
        if img["algo"] != self.algo:
            return False
        if not verifier_format(img):
            return False
        return verifier(self.algo, self.cle_publique, img["contenu"], img["signature"])