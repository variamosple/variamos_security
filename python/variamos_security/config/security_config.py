import os
import logging
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

# Get the logger for this module
logger = logging.getLogger(__name__)

# Define private variables
_private_key = None
_public_key = None
_previous_public_key = None
_verification_keys = []

class SecurityKeysError(RuntimeError):
    """A key cannot be loaded: the service should not start."""


def _read_rsa_key(pem):
    """
    The RSA key of a PEM file, private or public, PKCS#1 or PKCS#8/SPKI, as
    python-jose read them before 0.2.0.
    """
    try:
        key = load_pem_private_key(pem, password=None)
    except ValueError:
        key = load_pem_public_key(pem)
    if not isinstance(key, (RSAPrivateKey, RSAPublicKey)):
        # The tokens are RS256: any other key would only fail at signing
        raise ValueError("not an RSA key")
    return key


def _load_key(variable, public=False):
    """
    The key whose path the variable gives, None when it gives none, or why it
    cannot be loaded: an error type, never the key. A private key given as
    the public key gives its public half.
    """
    key_path = (os.getenv(variable) or "").strip()
    if not key_path:
        return None, None
    try:
        with open(key_path, 'rb') as f:
            key = _read_rsa_key(f.read())
    except Exception as err:
        return None, f"{variable} does not lead to a readable key ({type(err).__name__})"
    if public and isinstance(key, RSAPrivateKey):
        key = key.public_key()
    return key, None


def load_keys():
    """
    Loads the private key (VARIAMOS_PRIVATE_KEY_PATH), the current public key
    (VARIAMOS_PUBLIC_KEY_PATH), and the optional previous public key
    (VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH) for zero-downtime key rotation, each
    on its own: an unreadable private key does not keep the public key out.
    When VARIAMOS_PUBLIC_KEY_PATH is absent and a private key is loaded, its
    public half is derived once here and cached for token verification. A
    service without a primary key answers 401 to every request, so
    SecurityKeysError is raised when a variable is set but its file is
    missing, unreadable or not an RSA key, and when neither
    VARIAMOS_PUBLIC_KEY_PATH nor VARIAMOS_PRIVATE_KEY_PATH is set: the service
    should not start. As initKeyStore in the Node library. The message names
    the variable, never the key or its path.
    """
    logger.info("Loading security keys")
    global _private_key, _public_key, _previous_public_key, _verification_keys

    _private_key, private_problem = _load_key('VARIAMOS_PRIVATE_KEY_PATH')
    _public_key, public_problem = _load_key('VARIAMOS_PUBLIC_KEY_PATH', public=True)
    _previous_public_key, previous_problem = _load_key('VARIAMOS_PREVIOUS_PUBLIC_KEY_PATH', public=True)

    primary_verification_key = _public_key
    if primary_verification_key is None and _private_key is not None:
        logger.warning("No public key (VARIAMOS_PUBLIC_KEY_PATH): the public half of the private key verifies the session")
        # A public key given as the private key verifies as it is
        primary_verification_key = (
            _private_key.public_key() if isinstance(_private_key, RSAPrivateKey) else _private_key
        )

    _verification_keys = [
        key for key in (primary_verification_key, _previous_public_key) if key is not None
    ]

    if _private_key:
        logger.info("Private key loaded successfully")
    if _public_key:
        logger.info("Public key loaded successfully")
    if _previous_public_key:
        logger.info("Previous public key loaded successfully")

    problems = [problem for problem in (private_problem, public_problem, previous_problem) if problem]
    if not problems and not _private_key and not _public_key:
        problems.append("neither VARIAMOS_PUBLIC_KEY_PATH nor VARIAMOS_PRIVATE_KEY_PATH is set")
    if problems:
        raise SecurityKeysError("VariaMos-security keys: " + "; ".join(problems))

def get_private_key():
    return _private_key

def get_public_key():
    return _public_key

def get_previous_public_key():
    return _previous_public_key

def get_verification_keys():
    return list(_verification_keys)