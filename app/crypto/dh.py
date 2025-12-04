"""Classic DH helpers + Trunc16(SHA256(Ks)) derivation."""

import hashlib
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend


# Standard DH parameters (RFC 3526, 2048-bit MODP Group)
def get_dh_parameters():
    """Get standard 2048-bit DH parameters."""
    p = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF
    g = 2
    
    pn = dh.DHParameterNumbers(p, g)
    return pn.parameters(default_backend())


def generate_dh_keypair():
    """Generate a new DH keypair."""
    parameters = get_dh_parameters()
    private_key = parameters.generate_private_key()
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_public_key(public_key) -> bytes:
    """Serialize DH public key to bytes."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


def deserialize_public_key(public_key_bytes: bytes):
    """Deserialize DH public key from bytes."""
    return serialization.load_pem_public_key(public_key_bytes, backend=default_backend())


def derive_shared_secret(private_key, peer_public_key) -> bytes:
    """Derive shared secret from DH key exchange."""
    shared_secret = private_key.exchange(peer_public_key)
    return shared_secret


def derive_aes_key(shared_secret: bytes) -> bytes:
    """
    Derive AES-128 key from shared secret.
    K = Trunc16(SHA256(Ks))
    """
    # Hash the shared secret
    hash_value = hashlib.sha256(shared_secret).digest()
    # Truncate to 16 bytes (128 bits) for AES-128
    return hash_value[:16]
