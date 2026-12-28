import importlib
import json
import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from variamos_security import (
    SessionUser,
    VariamosSecurityException,
    has_permissions,
    has_roles,
    is_authenticated,
    is_named_account,
    load_keys,
    variamos_security_exception_handler,
)
from variamos_security.config.token_lifetime import DEFAULT_JWT_EXP_IN_SECONDS

REPOSITORY = Path(__file__).resolve().parents[2]
NODE_SCRIPT = REPOSITORY / "scripts" / "python-test-token.mjs"
# The CommonJS build the services require, as scripts/python-test-token.mjs
NODE_LIBRARY = REPOSITORY / "dist" / "index.js"


# The guards the contracts (contract/*.json) play, with the rights they ask for
GUARD_PATHS = {
    "authenticated": "/me",
    "namedAccount": "/named",
    "permission": "/projects",
    "role": "/developers",
}


def session_claims(roles, permissions, expires_in):
    """The claims of a session, as the admin service signs them."""
    now = int(time.time())
    return {
        "sub": "user-1", "name": "Ada", "userName": "ada", "email": "ada@example.com",
        "roles": roles, "permissions": permissions,
        "iat": now - 900, "exp": now + expires_in,
        "iss": "variamos_ms_admin", "aud": ["variamos-platform", "app.variamos.com"],
    }


def guard_client():
    """A FastAPI application with one route behind each guard."""
    app = FastAPI()
    app.add_exception_handler(VariamosSecurityException, variamos_security_exception_handler)

    @app.get("/me")
    def me(user: SessionUser = Depends(is_authenticated)):
        return {"user": user.user}

    @app.get("/named")
    def named(user: SessionUser = Depends(is_named_account)):
        return {"user": user.user}

    @app.get("/projects")
    def projects(user: SessionUser = Depends(has_permissions(["projects::query"]))):
        return {"user": user.user}

    @app.get("/developers")
    def developers(user: SessionUser = Depends(has_roles(["Developer"]))):
        return {"user": user.user}

    return TestClient(app)


def _use_keys(monkeypatch, private_path, public_path, previous_public_path=None):
    if private_path:
        monkeypatch.setenv("VARIAMOS_PRIVATE_KEY_PATH", str(private_path))
    else:
        monkeypatch.delenv("VARIAMOS_PRIVATE_KEY_PATH", raising=False)
    if public_path:
        monkeypatch.setenv("VARIAMOS_PUBLIC_KEY_PATH", str(public_path))
    else:
        monkeypatch.delenv("VARIAMOS_PUBLIC_KEY_PATH", raising=False)
    if previous_public_path:
        monkeypatch.setenv("VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH", str(previous_public_path))
    else:
        monkeypatch.delenv("VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH", raising=False)
    load_keys()


@pytest.fixture(scope="session")
def python_key_pair(tmp_path_factory):
    """A key pair of the tests alone, written as the services read theirs."""
    directory = tmp_path_factory.mktemp("python-keys")
    # PKCS#1, as rsa.newkeys wrote them before 0.2.0 (the PKCS#8 and SPKI
    # keys of openssl: test_security_config and the Node keys)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (directory / "private.pem").write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    (directory / "public.pem").write_bytes(private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.PKCS1,
    ))
    return directory


@pytest.fixture
def python_keys(monkeypatch, python_key_pair):
    """Signs and verifies with the Python package, as before 0.0.17."""
    _use_keys(
        monkeypatch,
        python_key_pair / "private.pem",
        python_key_pair / "public.pem",
    )


@pytest.fixture
def python_private_key_only(monkeypatch, python_key_pair):
    """Only the private key is configured: the issuer's own setting."""
    _use_keys(monkeypatch, python_key_pair / "private.pem", None)


@pytest.fixture
def sign_expired(monkeypatch):
    """
    Signs with create_jwt as if it were a minute past the default lifetime
    ago: the token is expired already. A negative lifetime now counts as the
    default, so the clock is moved back instead.
    """
    # The module, not the create_jwt function the package exports by that name
    module = importlib.import_module("variamos_security.functions.create_jwt")
    past = datetime.now(timezone.utc) - timedelta(seconds=DEFAULT_JWT_EXP_IN_SECONDS + 60)

    class _Past(datetime):
        @classmethod
        def now(cls, tz=None):
            return past

    def sign(user, aud=None):
        with monkeypatch.context() as clock:
            clock.setattr(module, "datetime", _Past)
            return module.create_jwt(user, aud)

    return sign


@pytest.fixture(scope="session")
def node_signed(tmp_path_factory):
    """
    Session tokens signed by the built Node library ("session", and with
    another issuer or audience: "otherIssuer", "otherAudience"), with the
    public key that verifies them. Skipped without Node or without the build, unless
    VARIAMOS_REQUIRE_NODE_TOKEN=1 (the CI), where it must work.
    """
    required = os.getenv("VARIAMOS_REQUIRE_NODE_TOKEN") == "1"
    node = shutil.which("node")
    if not node or not NODE_LIBRARY.exists():
        if required:
            pytest.fail("Node and the built library (npm run build) are required")
        pytest.skip("Node or the built library (npm run build) is missing")
    signed = json.loads(
        subprocess.run(
            [node, str(NODE_SCRIPT)],
            check=True,
            capture_output=True,
            text=True,
            cwd=REPOSITORY,
        ).stdout
    )
    keys_dir = tmp_path_factory.mktemp("node-keys")
    public_path = keys_dir / "public.pem"
    public_path.write_text(signed["publicKey"])
    previous_public_path = keys_dir / "previous-public.pem"
    previous_public_path.write_text(signed["previousPublicKey"])
    return signed["tokens"], public_path, previous_public_path


@pytest.fixture
def node_tokens(monkeypatch, node_signed):
    """Verifies with the public key of the Node issuer only, as a service does."""
    tokens, public_path, _ = node_signed
    _use_keys(monkeypatch, None, public_path)
    return tokens


@pytest.fixture
def node_tokens_with_previous(monkeypatch, node_signed):
    """Verifies with both the current and previous public keys of the Node issuer."""
    tokens, public_path, previous_public_path = node_signed
    _use_keys(monkeypatch, None, public_path, previous_public_path)
    return tokens


@pytest.fixture
def node_keys(node_tokens):
    """The session token of the Node issuer."""
    return node_tokens["session"]


@pytest.fixture(autouse=True)
def claims_settings(monkeypatch):
    """Each test starts from the default issuer, audience and mode."""
    for name in ("VARIAMOS_JWT_ISSUER", "VARIAMOS_JWT_AUDIENCE", "VARIAMOS_JWT_CLAIMS_MODE"):
        monkeypatch.delenv(name, raising=False)
