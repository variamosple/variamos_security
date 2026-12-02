"""
load_keys refuses to let a service start without a key it can read, as
initKeyStore does in the Node library (src/config/SecurityConfig.test.ts).
"""

import pytest

from variamos_security import SecurityKeysError, get_private_key, get_public_key, load_keys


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
    }


@pytest.fixture
def key_paths(monkeypatch, key_files):
    def use(private, public):
        monkeypatch.setenv("VARIAMOS_PRIVATE_KEY_PATH", key_files[private])
        monkeypatch.setenv("VARIAMOS_PUBLIC_KEY_PATH", key_files[public])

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
