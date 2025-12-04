"""Issue server/client cert signed by Root CA (SAN=DNSName(CN))."""

import argparse
import os
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend


def load_ca(ca_key_path: str, ca_cert_path: str):
    """Load CA private key and certificate."""
    with open(ca_key_path, "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())
    
    with open(ca_cert_path, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read(), default_backend())
    
    return ca_key, ca_cert


def issue_certificate(cn: str, ca_key_path: str, ca_cert_path: str, output_prefix: str, output_dir: str = "certs"):
    """Issue a certificate signed by the Root CA."""
    # Create output directory if it doesn't exist
    os.makedirs(output_dir, exist_ok=True)
    
    # Load CA
    ca_key, ca_cert = load_ca(ca_key_path, ca_cert_path)
    
    # Generate RSA private key for the new certificate
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Create certificate
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Punjab"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "Lahore"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FAST-NU"),
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
    ])
    
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        ca_cert.subject
    ).public_key(
        private_key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=365)  # 1 year
    ).add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName(cn),
        ]),
        critical=False,
    ).add_extension(
        x509.KeyUsage(
            digital_signature=True,
            key_encipherment=True,
            key_agreement=False,
            content_commitment=False,
            data_encipherment=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    ).add_extension(
        x509.ExtendedKeyUsage([
            x509.ExtendedKeyUsageOID.SERVER_AUTH,
            x509.ExtendedKeyUsageOID.CLIENT_AUTH,
        ]),
        critical=False,
    ).sign(ca_key, hashes.SHA256(), default_backend())
    
    # Save private key
    key_path = os.path.join(output_dir, f"{output_prefix}.key")
    with open(key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    print(f"✓ Private key saved to {key_path}")
    
    # Save certificate
    cert_path = os.path.join(output_dir, f"{output_prefix}.crt")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"✓ Certificate saved to {cert_path}")
    
    return private_key, cert


def main():
    parser = argparse.ArgumentParser(description="Issue certificate signed by Root CA")
    parser.add_argument("--cn", required=True, help="Common Name (hostname)")
    parser.add_argument("--out", required=True, help="Output prefix (e.g., 'server' or 'client')")
    parser.add_argument("--ca-key", default="certs/ca.key", help="CA private key path")
    parser.add_argument("--ca-cert", default="certs/ca.crt", help="CA certificate path")
    parser.add_argument("--dir", default="certs", help="Output directory")
    args = parser.parse_args()
    
    issue_certificate(args.cn, args.ca_key, args.ca_cert, args.out, args.dir)
    print(f"\n✓ Certificate for {args.cn} issued successfully!")


if __name__ == "__main__":
    main()
