import pytest
from pydantic import ValidationError

from backend.schemas.auth import UserRegisterRequest


@pytest.mark.parametrize("password", ["a" * 73, "é" * 37])
def test_registration_rejects_passwords_exceeding_bcrypt_bytes(password):
    with pytest.raises(ValidationError, match="72 UTF-8 bytes"):
        UserRegisterRequest(username="synthetic-user", password=password)


@pytest.mark.parametrize("password", ["a" * 72, "é" * 36])
def test_registration_accepts_bcrypt_byte_boundary(password):
    assert UserRegisterRequest(username="synthetic-user", password=password).password == password
