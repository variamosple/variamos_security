import os
import logging
from jose import jwk

# Get the logger for this module
logger = logging.getLogger(__name__)

# Define private variables
_private_key = None
_public_key = None

class SecurityKeysError(RuntimeError):
    """A key cannot be loaded: the service should not start."""


def _load_key(variable):
    """
    The key whose path the variable gives, None when it gives none, or why it
    cannot be loaded: an error type, never the key.
    """
    key_path = (os.getenv(variable) or "").strip()
    if not key_path:
        return None, None
    try:
        with open(key_path, 'r') as f:
            return jwk.construct(f.read(), algorithm='RS256'), None
    except Exception as err:
        return None, f"{variable} does not lead to a readable key ({type(err).__name__})"


def load_keys():
    """
    Loads the private key (VARIAMOS_PRIVATE_KEY_PATH) and the public key
    (VARIAMOS_PUBLIC_KEY_PATH), each on its own: an unreadable private key
    does not keep the public key out. A service without a key answers 401 to
    every request, so SecurityKeysError is raised when a variable is set but
    its file is missing, unreadable or not a key, and when neither variable
    is set: the service should not start. As initKeyStore in the Node
    library. The message names the variable, never the key.
    """
    logger.info("Loading security keys")
    global _private_key, _public_key

    _private_key, private_problem = _load_key('VARIAMOS_PRIVATE_KEY_PATH')
    _public_key, public_problem = _load_key('VARIAMOS_PUBLIC_KEY_PATH')

    if _private_key:
        logger.info("Private key loaded successfully")
    if _public_key:
        logger.info("Public key loaded successfully")

    problems = [problem for problem in (private_problem, public_problem) if problem]
    if not problems and not _private_key and not _public_key:
        problems.append("neither VARIAMOS_PUBLIC_KEY_PATH nor VARIAMOS_PRIVATE_KEY_PATH is set")
    if problems:
        raise SecurityKeysError("VariaMos-security keys: " + "; ".join(problems))

def get_private_key():
    return _private_key

def get_public_key():
    return _public_key