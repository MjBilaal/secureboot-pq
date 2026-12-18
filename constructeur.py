"""Outil de signature cote constructeur.

Le constructeur prend un firmware (le contenu), lui colle un en-tete
(version, taille, hache, algo), signe le tout et renvoie l'image finale :

    [ en-tete 41 octets | contenu | signature ]
"""

# slt bilal & maxen : mm fonction ke avant (mm nom, mm param) => rien a changer ailleurs ds le projet
from image import assembler, creer_entete, message_a_signer
from signature import signer


def signer_image(version, contenu, algo, cle_privee, naif=False):
    """Fabrique une image de firmware signee, prete a etre envoyee a l'objet.

    naif=True reproduit l'ancienne version ou seule la partie contenu
    est signee (sert uniquement a montrer l'attaque sur l'en-tete).
    """
    # g ajouté ce test : avt une version < 0 faisait planter struct.pack avc 1 erreur illisible
    # mtn on a 1 msg clair direct
    if version < 0:
        raise ValueError("la version doit etre positive")

    entete = creer_entete(version, contenu, algo)

    # g découpé en 3 étapes (entete / ce qu'on signe / signature) au lieu d'1 ligne qui fait tt
    # + facile a lire et a expliker a l'oral
    a_signer = message_a_signer(entete, contenu, naif)
    sig = signer(algo, cle_privee, a_signer)

    return assembler(entete, contenu, sig)
