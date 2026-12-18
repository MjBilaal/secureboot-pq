import pytest

from chargeur import Chargeur
from constructeur import signer_image
from signature import generer_cles

FIRMWARE = b"firmware version 1"


@pytest.mark.parametrize("algo", [1, 2, 3])
def test_image_signee_acceptee(algo):
    pk, sk = generer_cles(algo)
    image = signer_image(1, FIRMWARE, algo, sk)
    assert Chargeur(algo, pk).accepter(image)


@pytest.mark.parametrize("algo", [1, 2, 3])
def test_signature_modifiee_refusee(algo):
    pk, sk = generer_cles(algo)
    image = bytearray(signer_image(1, FIRMWARE, algo, sk))
    image[-1] ^= 0x01  # on change un bit de la signature
    assert not Chargeur(algo, pk).accepter(bytes(image))


@pytest.mark.parametrize("algo", [1, 2, 3])
def test_firmware_pirate_refuse(algo):
    pk, sk = generer_cles(algo)
    pk_pirate, sk_pirate = generer_cles(algo)
    image = signer_image(1, b"code pirate", algo, sk_pirate)
    assert not Chargeur(algo, pk).accepter(image)


def test_mauvais_algo_refuse():
    pk, sk = generer_cles(2)
    image = signer_image(1, FIRMWARE, 2, sk)
    assert not Chargeur(3, pk).accepter(image)