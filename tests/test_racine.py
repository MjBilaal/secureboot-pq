from constructeur import signer_image
from racine import ObjetAvecRacine, certifier, revoquer
from signature import generer_cles

ALGO = 4


def preparer():
    pk_racine, sk_racine = generer_cles(ALGO)
    pk1, sk1 = generer_cles(ALGO)
    objet = ObjetAvecRacine(pk_racine, ALGO)
    return objet, sk_racine, sk1, certifier(sk_racine, 1, pk1)


def test_cle_certifiee_acceptee():
    objet, sk_racine, sk1, cert1 = preparer()
    assert objet.installer(signer_image(1, b"firmware v1", ALGO, sk1), cert1)


def test_faux_certificat_refuse():
    objet, sk_racine, sk1, cert1 = preparer()
    pk_p, sk_p = generer_cles(ALGO)
    faux_cert = certifier(sk_p, 1, pk_p)  # signe par une fausse racine
    assert not objet.installer(signer_image(1, b"code pirate", ALGO, sk_p), faux_cert)


def test_certificat_modifie_refuse():
    objet, sk_racine, sk1, cert1 = preparer()
    pk_p, sk_p = generer_cles(ALGO)
    # le pirate remplace la cle publique dans le vrai certificat par la sienne
    cert = bytearray(cert1)
    cert[10:10 + len(pk_p)] = pk_p
    assert not objet.installer(signer_image(1, b"code pirate", ALGO, sk_p), bytes(cert))


def test_cle_revoquee_refusee():
    objet, sk_racine, sk1, cert1 = preparer()
    assert objet.recevoir_revocation(revoquer(sk_racine, 1))
    assert not objet.installer(signer_image(2, b"code pirate", ALGO, sk1), cert1)


def test_nouvelle_cle_apres_revocation():
    objet, sk_racine, sk1, cert1 = preparer()
    objet.recevoir_revocation(revoquer(sk_racine, 1))
    pk2, sk2 = generer_cles(ALGO)
    cert2 = certifier(sk_racine, 2, pk2)
    assert objet.installer(signer_image(2, b"firmware v2", ALGO, sk2), cert2)


def test_fausse_revocation_refusee():
    objet, sk_racine, sk1, cert1 = preparer()
    pk_p, sk_p = generer_cles(ALGO)
    assert not objet.recevoir_revocation(revoquer(sk_p, 1))
    assert objet.installer(signer_image(1, b"firmware v1", ALGO, sk1), cert1)
