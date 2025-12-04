import os
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

def generate_all():
    print("--- NUKE AND REGENERATE ALL CERTIFICATES ---")
    
    if not os.path.exists("certs"):
        os.makedirs("certs")

    # 1. Generate CA Key
    print("Generating CA Key...")
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    
    # 2. Generate CA Cert (Self-signed)
    print("Generating CA Certificate...")
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FAST-NU Root CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "FAST-NU Root CA"),
    ])
    ca_cert = x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(
        ca_key.public_key()
    ).serial_number(x509.random_serial_number()).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=3650)
    ).add_extension(
        x509.BasicConstraints(ca=True, path_length=None), critical=True
    ).sign(ca_key, hashes.SHA256(), default_backend())

    # Save CA
    with open("certs/ca.key", "wb") as f:
        f.write(ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    with open("certs/ca.crt", "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    # 3. Helper to generate child certs
    def generate_child(name, filename):
        print(f"Generating {name} Certificate...")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
        
        child_subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FAST-NU"),
            x509.NameAttribute(NameOID.COMMON_NAME, name),
        ])
        
        cert = x509.CertificateBuilder().subject_name(child_subject).issuer_name(
            ca_cert.subject # Use the CA we just made
        ).public_key(
            key.public_key()
        ).serial_number(x509.random_serial_number()).not_valid_before(
            datetime.utcnow()
        ).not_valid_after(
            datetime.utcnow() + timedelta(days=365)
        ).sign(ca_key, hashes.SHA256(), default_backend()) # Sign with the CA Key we just made

        with open(f"certs/{filename}.key", "wb") as f:
            f.write(key.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption()))
        with open(f"certs/{filename}.crt", "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))

    generate_child("server.local", "server")
    generate_child("client.local", "client")
    
    print("✅ DONE. All certificates regenerated and guaranteed to match.")

if __name__ == "__main__":
    generate_all()