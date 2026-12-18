from image import assembler, creer_entete, message_a_signer
from signature import signer


def signer_image(version, contenu, algo, cle_privee, naif=False):
    entete = creer_entete(version, contenu, algo)
    sig = signer(algo, cle_privee, message_a_signer(entete, contenu, naif))
    return assembler(entete, contenu, sig)
