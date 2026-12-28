"""
load_keys refuses to let a service start without a key it can read, as
initKeyStore does in the Node library (src/config/SecurityConfig.test.ts).
"""

import logging

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from variamos_security import (
    SecurityKeysError,
    get_previous_public_key,
    get_private_key,
    get_public_key,
    get_verification_keys,
    load_keys,
    validate_session,
)

from .conftest import session_claims


@pytest.fixture
def key_files(tmp_path, python_key_pair):
    not_a_key = tmp_path / "not-a-key.pem"
    not_a_key.write_text("-----BEGIN PUBLIC KEY-----\nabc\n")
    return {
        "private": str(python_key_pair / "private.pem"),
        "public": str(python_key_pair / "public.pem"),
        "notAKey": str(not_a_key),
        "missing": str(tmp_path / "missing.pem"),
        "none": "",
        **_other_formats(tmp_path),
    }


def _other_formats(directory):
    """
    The keys of openssl (PKCS#8 and SPKI, as the services have them), a
    second RSA pair for rotation, and keys that are not RSA.
    """
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    previous_rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ed_key = ed25519.Ed25519PrivateKey.generate()
    files = {
        "pkcs8": rsa_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ),
        "spki": rsa_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
        "previousPrivate": previous_rsa_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ),
        "previousPublic": previous_rsa_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
        "ec": ec_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
        ),
        "ecPublic": ec_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
        "ed25519": ed_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    }
    for name, content in files.items():
        (directory / f"{name}.pem").write_bytes(content)
    return {name: str(directory / f"{name}.pem") for name in files}


@pytest.fixture
def key_paths(monkeypatch, key_files):
    def use(private, public, previous="none"):
        monkeypatch.setenv("VARIAMOS_PRIVATE_KEY_PATH", key_files[private])
        monkeypatch.setenv("VARIAMOS_PUBLIC_KEY_PATH", key_files[public])
        monkeypatch.setenv("VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH", key_files[previous])

    return use


def test_loads_both_keys(key_paths):
    key_paths("private", "public")

    load_keys()

    assert get_private_key() is not None
    assert get_public_key() is not None


def test_is_enough_with_the_public_key_alone(key_paths):
    key_paths("none", "public")

    load_keys()

    assert get_public_key() is not None
    assert get_private_key() is None


def test_is_enough_with_the_private_key_alone(key_paths, monkeypatch):
    key_paths("private", "none")
    monkeypatch.setenv("VARIAMOS_PUBLIC_KEY_PATH", " ")

    load_keys()

    assert get_private_key() is not None


def test_refuses_to_start_without_any_key(key_paths, monkeypatch):
    key_paths("none", "none")
    monkeypatch.delenv("VARIAMOS_PUBLIC_KEY_PATH")

    with pytest.raises(SecurityKeysError, match="neither VARIAMOS_PUBLIC_KEY_PATH nor VARIAMOS_PRIVATE_KEY_PATH is set"):
        load_keys()


def test_refuses_a_path_that_leads_to_no_file_and_names_the_variable(key_paths):
    key_paths("none", "missing")

    with pytest.raises(SecurityKeysError, match=r"VARIAMOS_PUBLIC_KEY_PATH does not lead to a readable key \(FileNotFoundError\)"):
        load_keys()


def test_refuses_a_file_that_is_not_a_key_without_showing_it(key_paths):
    key_paths("none", "notAKey")

    with pytest.raises(SecurityKeysError, match="VARIAMOS_PUBLIC_KEY_PATH does not lead to a readable key") as failure:
        load_keys()

    assert "abc" not in str(failure.value)


def test_still_loads_the_public_key_when_the_private_one_cannot_be_read(key_paths):
    key_paths("missing", "public")

    with pytest.raises(SecurityKeysError, match="VARIAMOS_PRIVATE_KEY_PATH does not lead to a readable key"):
        load_keys()

    assert get_public_key() is not None


def test_names_every_key_it_cannot_read(key_paths):
    key_paths("notAKey", "missing")

    with pytest.raises(SecurityKeysError, match="VARIAMOS_PRIVATE_KEY_PATH .*; VARIAMOS_PUBLIC_KEY_PATH "):
        load_keys()


def test_reads_the_pkcs8_and_spki_keys_of_openssl(key_paths, key_files):
    key_paths("pkcs8", "spki")

    load_keys()

    token = jwt.encode(session_claims(["Developer"], [], 900), get_private_key(), algorithm="RS256")
    assert validate_session(token).errorCode is None


def test_refuses_a_key_that_is_not_rsa(key_paths):
    key_paths("none", "ec")

    with pytest.raises(SecurityKeysError, match=r"VARIAMOS_PUBLIC_KEY_PATH does not lead to a readable key \(ValueError\)"):
        load_keys()


def test_keeps_the_public_half_of_a_private_key_given_as_the_public_key(key_paths, key_files):
    key_paths("none", "private")

    load_keys()

    assert isinstance(get_public_key(), RSAPublicKey)
    assert get_private_key() is None


def test_verifies_with_a_public_key_given_as_the_private_key_alone(key_paths, key_files):
    key_paths("pkcs8", "none")
    load_keys()
    token = jwt.encode(session_claims(["Developer"], [], 900), get_private_key(), algorithm="RS256")
    key_paths("spki", "none")

    load_keys()

    assert validate_session(token).errorCode is None


def test_loads_optional_previous_public_key_for_rotation(key_paths):
    key_paths("none", "spki", "previousPublic")

    load_keys()

    assert isinstance(get_public_key(), RSAPublicKey)
    assert isinstance(get_previous_public_key(), RSAPublicKey)
    assert len(get_verification_keys()) == 2


def test_keeps_the_public_half_of_a_private_key_given_as_previous_public_key(key_paths):
    key_paths("none", "spki", "previousPrivate")

    load_keys()

    assert isinstance(get_previous_public_key(), RSAPublicKey)


def test_refuses_to_start_with_only_a_previous_public_key(key_paths):
    key_paths("none", "none", "previousPublic")

    with pytest.raises(SecurityKeysError, match="neither VARIAMOS_PUBLIC_KEY_PATH nor VARIAMOS_PRIVATE_KEY_PATH is set"):
        load_keys()


def test_refuses_unreadable_previous_public_key_and_names_only_the_variable(key_paths, key_files):
    key_paths("none", "spki", "missing")

    with pytest.raises(
        SecurityKeysError,
        match=r"VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH does not lead to a readable key \(FileNotFoundError\)",
    ) as failure:
        load_keys()

    assert key_files["missing"] not in str(failure.value)
    assert get_public_key() is not None


@pytest.mark.parametrize(
    ("variable", "args"),
    [
        ("VARIAMOS_PRIVATE_KEY_PATH", ("ec", "none", "none")),
        ("VARIAMOS_PUBLIC_KEY_PATH", ("none", "ecPublic", "none")),
        ("VARIAMOS_PUBLIC_KEY_PATH", ("none", "ed25519", "none")),
        ("VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH", ("none", "spki", "ecPublic")),
        ("VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH", ("none", "spki", "ed25519")),
    ],
)
def test_refuses_non_rsa_key_on_every_variable(key_paths, key_files, variable, args):
    key_paths(*args)

    with pytest.raises(
        SecurityKeysError,
        match=rf"{variable} does not lead to a readable key \(ValueError\)",
    ) as failure:
        load_keys()

    assert ".pem" not in str(failure.value)


def test_caches_derived_public_key_and_warns_once_during_load_keys(key_paths, caplog):
    key_paths("pkcs8", "none")

    with caplog.at_level(logging.WARNING):
        load_keys()

    warnings = [r for r in caplog.records if "the public half of the private key verifies the session" in r.message]
    assert len(warnings) == 1
    first = get_verification_keys()
    second = get_verification_keys()
    assert len(first) == 1
    assert isinstance(first[0], RSAPublicKey)
    assert second[0] is first[0]
