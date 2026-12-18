import pytest

from budget import FIRMWARE, FLASH, mesurer

# tailles attendues en octets : (cle publique, signature)
ATTENDU = {
    1: (32, 64),
    2: (1312, 2420),
    3: (1952, 3309),
    4: (32 + 1312, 64 + 2420),
    5: (32 + 1952, 64 + 3309),
}


@pytest.mark.parametrize("algo", [1, 2, 3, 4, 5])
def test_tailles(algo):
    r = mesurer(algo, nb_essais=1)
    assert (r["cle_publique"], r["signature"]) == ATTENDU[algo]


@pytest.mark.parametrize("algo", [1, 2, 3, 4, 5])
def test_tient_en_flash(algo):
    r = mesurer(algo, nb_essais=1)
    assert len(FIRMWARE) + r["flash_en_plus"] < FLASH
