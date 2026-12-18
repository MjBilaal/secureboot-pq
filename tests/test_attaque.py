import pytest

from attaque import changer_version
from chargeur import Chargeur
from constructeur import signer_image
from signature import generer_cles


@pytest.mark.parametrize("algo", [1, 2, 3, 4, 5])
def test_attaque_marche_sur_version_naive(algo):
    pk, sk = generer_cles(algo)
    v1 = signer_image(1, b"firmware v1 avec une faille", algo, sk)
    v2 = signer_image(2, b"firmware v2 faille corrigee", algo, sk)
    objet = Chargeur(algo, pk)
    objet.installer(v1)
    objet.installer(v2)
    assert not objet.installer(v1)  # l'anti-retour bloque la v1 normale
    # mais la v1 avec un faux numero de version passe, car l'en-tete n'est pas signe
    assert objet.installer(changer_version(v1, 3))
    assert objet.compteur == 3
