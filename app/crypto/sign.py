"""RSA PKCS#1 v1.5 SHA-256 sign/verify."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend


def sign_rsa(private_key, data: bytes) -> bytes:
    """
    Sign data using RSA PKCS#1 v1.5 with SHA-256.
    """
    signature = private_key.sign(
        data,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    return signature


def verify_rsa(public_key, data: bytes, signature: bytes) -> bool:
    """
    Verify RSA signature using PKCS#1 v1.5 with SHA-256.
    Returns True if signature is valid, False otherwise.
    """
    try:
        public_key.verify(
            signature,
            data,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


def load_private_key(key_path: str):
    """Load RSA private key from PEM file."""
    with open(key_path, "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None,
            backend=default_backend()
        )
    return private_key


def get_public_key_from_cert(cert):
    """Extract public key from certificate."""
    return cert.public_key()
