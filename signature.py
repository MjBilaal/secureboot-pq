from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65

ML_DSA = {2: ML_DSA_44, 3: ML_DSA_65}


# renvoie la cle publique et la cle privee en octets
def generer_cles(algo):
    if algo == 1:
        sk = Ed25519PrivateKey.generate()
        return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()
    return ML_DSA[algo].keygen()


def signer(algo, cle_privee, message):
    if algo == 1:
        return Ed25519PrivateKey.from_private_bytes(cle_privee).sign(message)
    return ML_DSA[algo].sign(cle_privee, message)


def verifier(algo, cle_publique, message, signature):
    try:
        if algo == 1:
            Ed25519PublicKey.from_public_bytes(cle_publique).verify(signature, message)
            return True
        return ML_DSA[algo].verify(cle_publique, message, signature)
    except (InvalidSignature, ValueError, KeyError):
        return False