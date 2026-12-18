import pytest

from chargeur import Chargeur
from constructeur import signer_image
from signature import generer_cles


@pytest.mark.parametrize("algo", [1, 2, 3])
def test_nouvelle_version_acceptee(algo):
    pk, sk = generer_cles(algo)
    objet = Chargeur(algo, pk)
    assert objet.installer(signer_image(1, b"firmware v1", algo, sk))
    assert objet.installer(signer_image(2, b"firmware v2", algo, sk))
    assert objet.compteur == 2


@pytest.mark.parametrize("algo", [1, 2, 3])
def test_ancienne_version_refusee(algo):
    pk, sk = generer_cles(algo)
    v1 = signer_image(1, b"firmware v1", algo, sk)
    v2 = signer_image(2, b"firmware v2", algo, sk)
    objet = Chargeur(algo, pk)
    objet.installer(v1)
    objet.installer(v2)
    # v1 est bien signee par le constructeur mais elle est plus ancienne
    assert not objet.installer(v1)
    assert objet.compteur == 2


def test_compteur_inchange_si_refus():
    pk, sk = generer_cles(1)
    pk_pirate, sk_pirate = generer_cles(1)
    objet = Chargeur(1, pk, compteur=2)
    assert not objet.installer(signer_image(5, b"code pirate", 1, sk_pirate))
    assert objet.compteur == 2