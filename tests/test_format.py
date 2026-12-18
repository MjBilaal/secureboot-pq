from image import TAILLE_ENTETE, assembler, creer_entete, lire_image, verifier_format


def test_entete_fait_41_octets():
    assert TAILLE_ENTETE == 41


def test_aller_retour():
    contenu = b"firmware version 1"
    image = assembler(creer_entete(1, contenu, 1), contenu, b"\x00" * 64)
    img = lire_image(image)
    assert img["version"] == 1
    assert img["taille"] == len(contenu)
    assert img["algo"] == 1
    assert img["contenu"] == contenu
    assert img["signature"] == b"\x00" * 64
    assert verifier_format(img)


def test_contenu_modifie_refuse():
    contenu = b"firmware version 1"
    image = bytearray(assembler(creer_entete(1, contenu, 1), contenu, b""))
    image[TAILLE_ENTETE] ^= 0x01  # on change un bit du contenu
    assert not verifier_format(lire_image(bytes(image)))


def test_algo_inconnu_refuse():
    contenu = b"firmware version 1"
    image = assembler(creer_entete(1, contenu, 9), contenu, b"")
    assert not verifier_format(lire_image(image))