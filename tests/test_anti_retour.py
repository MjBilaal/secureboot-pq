import pytest

from chargeur import Chargeur
from constructeur import signer_image
from signature import generer_cles

# slt bilal & maxen : avt 3 tests, mtn 8
# avt on testait ke algo 1,2,3 => mtn les 5 (double signature 4 et 5 aussi)
ALGOS = [1, 2, 3, 4, 5]


# fixture = génère les clés 1 fois par algo, pas de copier-coller ds chak test
@pytest.fixture(params=ALGOS)
def cles(request):
    algo = request.param
    pk, sk = generer_cles(algo)
    return algo, pk, sk


def test_versions_croissantes_acceptees(cles):
    algo, pk, sk = cles
    objet = Chargeur(algo, pk)
    for v in (1, 2, 3):
        assert objet.installer(signer_image(v, f"firmware v{v}".encode(), algo, sk))
    assert objet.compteur == 3


def test_retour_arriere_refuse(cles):
    algo, pk, sk = cles
    v1 = signer_image(1, b"firmware v1", algo, sk)
    v2 = signer_image(2, b"firmware v2", algo, sk)
    objet = Chargeur(algo, pk)
    assert objet.installer(v1) and objet.installer(v2)
    # v1 est bien signee par le constructeur, mais plus ancienne
    assert not objet.installer(v1)
    # on verifie AUSSI la raison => on est sur ke c l'anti-retour ki bloque, pas autre chose
    assert objet.raison == "version trop ancienne"
    assert objet.compteur == 2


# NOUVO : cas limite version == compteur, doit passer (réinstaller la mm version c ok)
def test_meme_version_reinstallable():
    pk, sk = generer_cles(1)
    v2 = signer_image(2, b"firmware v2", 1, sk)
    objet = Chargeur(1, pk)
    assert objet.installer(v2)
    assert objet.installer(v2)
    assert objet.compteur == 2


def test_compteur_inchange_si_mauvaise_signature():
    pk, _ = generer_cles(1)
    _, sk_pirate = generer_cles(1)
    objet = Chargeur(1, pk, compteur=2)
    assert not objet.installer(signer_image(5, b"code pirate", 1, sk_pirate))
    assert objet.raison == "signature invalide"
    assert objet.compteur == 2


# NOUVO : les tests ki suivent couvrent des cas ki étaient pas testés du tt avt
def test_mauvais_algo_refuse():
    pk, sk = generer_cles(2)
    objet = Chargeur(1, pk)
    assert not objet.installer(signer_image(1, b"firmware", 2, sk))
    assert objet.raison == "mauvais algo"


def test_contenu_modifie_refuse():
    pk, sk = generer_cles(1)
    image = bytearray(signer_image(1, b"firmware v1", 1, sk))
    image[45] ^= 0xFF  # un octet du contenu
    objet = Chargeur(1, pk)
    assert not objet.installer(bytes(image))
    assert objet.compteur == 0


# NOUVO : avt ce cas faisait crash le chargeur
def test_image_tronquee_refusee():
    pk, sk = generer_cles(1)
    objet = Chargeur(1, pk)
    assert not objet.installer(b"\x00" * 10)
    assert objet.raison == "image trop courte"


# accepter() = juste 1 vérif, ça doit JAMAIS toucher au compteur
def test_accepter_ne_change_pas_le_compteur():
    pk, sk = generer_cles(1)
    objet = Chargeur(1, pk)
    assert objet.accepter(signer_image(7, b"firmware v7", 1, sk))
    assert objet.compteur == 0
