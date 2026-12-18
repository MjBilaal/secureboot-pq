import hashlib
import struct

# en-tete : version (4 octets), taille (4 octets), hache SHA-256 du contenu (32 octets), algo (1 octet)
FORMAT_ENTETE = ">II32sB"
TAILLE_ENTETE = struct.calcsize(FORMAT_ENTETE)  # 41 octets

ALGOS = {1: "ed25519", 2: "ml-dsa-44", 3: "ml-dsa-65", 4: "ed25519+ml-dsa-44", 5: "ed25519+ml-dsa-65"}


def creer_entete(version, contenu, algo):
    hache = hashlib.sha256(contenu).digest()
    return struct.pack(FORMAT_ENTETE, version, len(contenu), hache, algo)


def assembler(entete, contenu, signature):
    return entete + contenu + signature


def lire_image(image):
    version, taille, hache, algo = struct.unpack(FORMAT_ENTETE, image[:TAILLE_ENTETE])
    contenu = image[TAILLE_ENTETE:TAILLE_ENTETE + taille]
    signature = image[TAILLE_ENTETE + taille:]
    return {
        "entete": image[:TAILLE_ENTETE],
        "version": version,
        "taille": taille,
        "hache": hache,
        "algo": algo,
        "contenu": contenu,
        "signature": signature,
    }


def verifier_format(img):
    if img["algo"] not in ALGOS:
        return False
    if len(img["contenu"]) != img["taille"]:
        return False
    return hashlib.sha256(img["contenu"]).digest() == img["hache"]


def message_a_signer(entete, contenu, naif=False):
    if naif:
        return contenu  # version naive : l'en-tete n'est pas protege
    return entete + contenu  # correction : la signature couvre aussi l'en-tete
