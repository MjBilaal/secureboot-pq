from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65

ML_DSA = {2: ML_DSA_44, 3: ML_DSA_65}

# double signature : algo 4 = Ed25519 + ML-DSA-44, algo 5 = Ed25519 + ML-DSA-65
DOUBLES = {4: 2, 5: 3}


# renvoie la cle publique et la cle privee en octets
def generer_cles(algo):
    if algo in DOUBLES:
        pk_ed, sk_ed = generer_cles(1)
        pk_pq, sk_pq = generer_cles(DOUBLES[algo])
        return pk_ed + pk_pq, sk_ed + sk_pq
    if algo == 1:
        sk = Ed25519PrivateKey.generate()
        return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()
    return ML_DSA[algo].keygen()


def signer(algo, cle_privee, message):
    if algo in DOUBLES:
        # cle Ed25519 = 32 premiers octets, le reste = cle ML-DSA
        sig_ed = signer(1, cle_privee[:32], message)
        sig_pq = signer(DOUBLES[algo], cle_privee[32:], message)
        return sig_ed + sig_pq
    if algo == 1:
        return Ed25519PrivateKey.from_private_bytes(cle_privee).sign(message)
    return ML_DSA[algo].sign(cle_privee, message)


def verifier(algo, cle_publique, message, signature):
    if algo in DOUBLES:
        # politique : les deux signatures sont exigees, une seule fausse et on refuse
        ok_ed = verifier(1, cle_publique[:32], message, signature[:64])
        ok_pq = verifier(DOUBLES[algo], cle_publique[32:], message, signature[64:])
        return ok_ed and ok_pq
    try:
        if algo == 1:
            Ed25519PublicKey.from_public_bytes(cle_publique).verify(signature, message)
            return True
        return ML_DSA[algo].verify(cle_publique, message, signature)
    except (InvalidSignature, ValueError, KeyError):
        return False
