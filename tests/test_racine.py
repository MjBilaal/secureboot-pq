import pytest

from constructeur import signer_image
from racine import ObjetAvecRacine, certifier, lire_certificat, revoquer
from signature import generer_cles

# slt bilal & maxen : avt 6 tests, mtn 10
ALGO = 4


# fixture au lieu de preparer() => pytest la crée tt seul pr chak test, + propre
@pytest.fixture
def usine():
    """Racine + objet + cle de signature n°1 certifiee."""
    pk_racine, sk_racine = generer_cles(ALGO)
    pk1, sk1 = generer_cles(ALGO)
    objet = ObjetAvecRacine(pk_racine, ALGO)
    return objet, sk_racine, sk1, certifier(sk_racine, 1, pk1)


# NOUVO : on verifie ke lire_certificat relit bien ce ke certifier a écrit
def test_lecture_certificat():
    pk_r, sk_r = generer_cles(ALGO)
    pk1, _ = generer_cles(ALGO)
    cert = lire_certificat(certifier(sk_r, 42, pk1))
    assert cert["id"] == 42
    assert cert["cle_publique"] == pk1


def test_cle_certifiee_acceptee(usine):
    objet, _, sk1, cert1 = usine
    assert objet.installer(signer_image(1, b"firmware v1", ALGO, sk1), cert1)
    assert objet.compteur == 1


def test_faux_certificat_refuse(usine):
    objet, _, _, _ = usine
    pk_p, sk_p = generer_cles(ALGO)
    faux = certifier(sk_p, 1, pk_p)  # signe par une fausse racine
    assert not objet.installer(signer_image(1, b"code pirate", ALGO, sk_p), faux)


def test_certificat_modifie_refuse(usine):
    objet, _, _, cert1 = usine
    pk_p, sk_p = generer_cles(ALGO)
    # le pirate remplace la cle publique du vrai certificat par la sienne
    cert = bytearray(cert1)
    cert[10:10 + len(pk_p)] = pk_p
    assert not objet.installer(signer_image(1, b"code pirate", ALGO, sk_p), bytes(cert))


# NOUVO : certif vide / coupé / faux magic => avt ça faisait crash, mtn refusé
def test_certificat_mal_forme_refuse(usine):
    objet, _, sk1, _ = usine
    image = signer_image(1, b"firmware v1", ALGO, sk1)
    assert not objet.installer(image, b"")
    assert not objet.installer(image, b"CERT\x00")
    assert not objet.installer(image, b"XXXX" + b"\x00" * 50)


def test_cle_revoquee_refusee(usine):
    objet, sk_racine, sk1, cert1 = usine
    assert objet.recevoir_revocation(revoquer(sk_racine, 1))
    assert not objet.installer(signer_image(2, b"code pirate", ALGO, sk1), cert1)


def test_nouvelle_cle_apres_revocation(usine):
    objet, sk_racine, _, _ = usine
    objet.recevoir_revocation(revoquer(sk_racine, 1))
    pk2, sk2 = generer_cles(ALGO)
    cert2 = certifier(sk_racine, 2, pk2)
    assert objet.installer(signer_image(2, b"firmware v2", ALGO, sk2), cert2)


def test_fausse_revocation_refusee(usine):
    objet, _, sk1, cert1 = usine
    _, sk_p = generer_cles(ALGO)
    assert not objet.recevoir_revocation(revoquer(sk_p, 1))
    assert objet.installer(signer_image(1, b"firmware v1", ALGO, sk1), cert1)


# NOUVO : mm idée pr la révocation
def test_revocation_tronquee_refusee(usine):
    objet, _, _, _ = usine
    assert not objet.recevoir_revocation(b"REVOQUE")
    assert not objet.recevoir_revocation(b"")


# NOUVO : important ! si on change de clé, le compteur doit PAS repartir a 0
# sinon le pirate pourrait renvoyer 1 vieille version signée avc la nouvelle clé
def test_anti_retour_entre_deux_cles(usine):
    """Le compteur est garde quand on change de cle de signature."""
    objet, sk_racine, sk1, cert1 = usine
    assert objet.installer(signer_image(5, b"firmware v5", ALGO, sk1), cert1)
    pk2, sk2 = generer_cles(ALGO)
    cert2 = certifier(sk_racine, 2, pk2)
    assert not objet.installer(signer_image(3, b"firmware v3", ALGO, sk2), cert2)
    assert objet.compteur == 5
