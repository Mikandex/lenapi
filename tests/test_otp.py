import pytest

from lenapi import generate_otp


@pytest.mark.parametrize("length", range(4, 9))
def test_otp_length(length):
    for _ in range(20):
        code = generate_otp(length)
        assert isinstance(code, str)
        assert len(code) == length
        assert code.isascii() and code.isdigit()


def test_default_and_leading_zero(monkeypatch):
    monkeypatch.setattr("lenapi.security.secrets.randbelow", lambda upper: 7)
    assert generate_otp() == "000007"
    assert generate_otp(4) == "0007"


@pytest.mark.parametrize("length", [3, 9, 0, -1, True, 6.0, "6", None])
def test_invalid_length(length):
    with pytest.raises(ValueError):
        generate_otp(length)
