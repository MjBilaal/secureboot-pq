import pytest

from attaque import changer_version
from chargeur import Chargeur
from constructeur import signer_image
from signature import generer_cles


def preparer(algo, naif):
    pk, sk = generer_cles(algo)
    v1 = signer_image(1, b"firmware v1 avec une faille", algo, sk, naif=naif)
    v2 = signer_image(2, b"firmware v2 faille corrigee", algo, sk, naif=naif)
    objet = Chargeur(algo, pk, naif=naif)
    objet.installer(v1)
    objet.installer(v2)
    return objet, v1, v2


@pytest.mark.parametrize("algo", [1, 2, 3, 4, 5])
def test_attaque_marche_sur_version_naive(algo):
    objet, v1, v2 = preparer(algo, naif=True)
    assert not objet.installer(v1)  # l'anti-retour bloque la v1 normale
    # mais la v1 avec un faux numero de version passe, car l'en-tete n'est pas signe
    assert objet.installer(changer_version(v1, 3))
    assert objet.compteur == 3


@pytest.mark.parametrize("algo", [1, 2, 3, 4, 5])
def test_attaque_bloquee_apres_correction(algo):
    objet, v1, v2 = preparer(algo, naif=False)
    # l'en-tete est signe, changer la version casse la signature
    assert not objet.installer(changer_version(v1, 3))
    assert objet.compteur == 2
    # et l'objet accepte toujours les vraies mises a jour
    assert objet.installer(v2)
