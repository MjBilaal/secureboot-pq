import pytest

from chargeur import Chargeur
from constructeur import signer_image
from image import TAILLE_ENTETE
from signature import generer_cles

FIRMWARE = b"firmware version 1"


@pytest.mark.parametrize("algo", [4, 5])
def test_double_signature_acceptee(algo):
    pk, sk = generer_cles(algo)
    assert Chargeur(algo, pk).accepter(signer_image(1, FIRMWARE, algo, sk))


@pytest.mark.parametrize("algo", [4, 5])
def test_ed25519_faux_refuse(algo):
    pk, sk = generer_cles(algo)
    image = bytearray(signer_image(1, FIRMWARE, algo, sk))
    image[TAILLE_ENTETE + len(FIRMWARE)] ^= 0x01  # premier octet de la signature Ed25519
    assert not Chargeur(algo, pk).accepter(bytes(image))


@pytest.mark.parametrize("algo", [4, 5])
def test_ml_dsa_faux_refuse(algo):
    pk, sk = generer_cles(algo)
    image = bytearray(signer_image(1, FIRMWARE, algo, sk))
    image[-1] ^= 0x01  # dernier octet de la signature ML-DSA
    assert not Chargeur(algo, pk).accepter(bytes(image))


@pytest.mark.parametrize("algo", [4, 5])
def test_ed25519_casse_ne_suffit_pas(algo):
    # le pirate a retrouve la cle Ed25519, par exemple avec un ordinateur quantique,
    # mais il n'a pas la cle ML-DSA du constructeur
    pk, sk = generer_cles(algo)
    pk_pirate, sk_pirate = generer_cles(algo)
    sk_mix = sk[:32] + sk_pirate[32:]
    assert not Chargeur(algo, pk).accepter(signer_image(1, b"code pirate", algo, sk_mix))


@pytest.mark.parametrize("algo", [4, 5])
def test_ml_dsa_casse_ne_suffit_pas(algo):
    # l'inverse : la cle ML-DSA est retrouvee mais pas la cle Ed25519
    pk, sk = generer_cles(algo)
    pk_pirate, sk_pirate = generer_cles(algo)
    sk_mix = sk_pirate[:32] + sk[32:]
    assert not Chargeur(algo, pk).accepter(signer_image(1, b"code pirate", algo, sk_mix))


def test_image_simple_refusee_par_objet_double():
    pk, sk = generer_cles(4)
    sk_ed = sk[:32]
    image = signer_image(1, FIRMWARE, 1, sk_ed)  # signee seulement en Ed25519
    assert not Chargeur(4, pk).accepter(image)
