""""X.509 validation: signed-by-CA, validity window, CN/SAN."""

from datetime import datetime, timezone
from typing import Optional
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID
# --- FIX 1: Import padding ---
from cryptography.hazmat.primitives.asymmetric import padding


def load_certificate(cert_path: str) -> x509.Certificate:
    """Load X.509 certificate from file."""
    with open(cert_path, "rb") as f:
        cert_data = f.read()
        return x509.load_pem_x509_certificate(cert_data, default_backend())


def load_certificate_from_bytes(cert_data: bytes) -> x509.Certificate:
    """Load X.509 certificate from bytes."""
    return x509.load_pem_x509_certificate(cert_data, default_backend())


def load_ca_certificate(ca_cert_path: str) -> x509.Certificate:
    """Load CA certificate from file."""
    return load_certificate(ca_cert_path)


def verify_certificate_chain(cert: x509.Certificate, ca_cert: x509.Certificate) -> bool:
    """Verify that cert is signed by ca_cert."""
    try:
        # Get CA's public key
        ca_public_key = ca_cert.public_key()
        
        # --- FIX 2: Explicitly use PKCS1v15 padding and hash algorithm ---
        # The previous code passed the wrong arguments here, causing a crash.
        ca_public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
        return True
    except Exception as e:
        # It is helpful to print the error during debugging
        print(f"DEBUG: Chain verification failed: {e}")
        return False


def verify_certificate_validity(cert: x509.Certificate) -> bool:
    """Check if certificate is within validity period."""
    # --- FIX 3: Use timezone-aware UTC to match the generator script ---
    now = datetime.now(timezone.utc)
    
    # Handle both naive and aware cert objects for compatibility
    not_before = cert.not_valid_before_utc if hasattr(cert, 'not_valid_before_utc') else cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = cert.not_valid_after_utc if hasattr(cert, 'not_valid_after_utc') else cert.not_valid_after.replace(tzinfo=timezone.utc)
    
    return not_before <= now <= not_after


def get_certificate_cn(cert: x509.Certificate) -> Optional[str]:
    """Extract Common Name from certificate."""
    try:
        attributes = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not attributes:
            return None
        return attributes[0].value
    except (IndexError, AttributeError):
        return None


def verify_certificate(cert: x509.Certificate, ca_cert: x509.Certificate, expected_cn: Optional[str] = None) -> tuple[bool, Optional[str]]:
    """
    Comprehensive certificate verification.
    Returns (is_valid, error_message).
    """
    # Check if certificate is signed by CA
    if not verify_certificate_chain(cert, ca_cert):
        return False, "Certificate not signed by trusted CA"
    
    # Check validity period
    if not verify_certificate_validity(cert):
        return False, "Certificate expired or not yet valid"
    
    # Check if self-signed (should not be for client/server)
    if cert.issuer == cert.subject:
        return False, "Self-signed certificate rejected"
    
    # Check CN if provided
    if expected_cn:
        cn = get_certificate_cn(cert)
        if cn != expected_cn:
            return False, f"Certificate CN mismatch: expected {expected_cn}, got {cn}"
    
    return True, None


def get_certificate_public_key(cert: x509.Certificate):
    """Extract public key from certificate."""
    return cert.public_key()

# Helper needed for your other files
def load_private_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(), password=None, backend=default_backend()
        )

def get_public_key_from_cert(cert):
    return cert.public_key()