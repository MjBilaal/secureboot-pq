from image import assembler, creer_entete
from signature import signer


def signer_image(version, contenu, algo, cle_privee):
    entete = creer_entete(version, contenu, algo)
    # version naive : on signe seulement le contenu, pas l'en-tete
    sig = signer(algo, cle_privee, contenu)
    return assembler(entete, contenu, sig)