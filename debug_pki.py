import os
import sys
from dotenv import load_dotenv
from app.crypto.pki import load_certificate, load_ca_certificate, verify_certificate

# Load environment variables to get paths
load_dotenv()

def test_pki():
    print("=== DEBUGGING PKI CERTIFICATES ===")
    
    # 1. Define paths
    ca_path = os.getenv("CA_CERT_PATH", "certs/ca.crt")
    client_path = os.getenv("CLIENT_CERT_PATH", "certs/client.crt")
    
    print(f"1. Checking file existence:")
    print(f"   - CA Path: {ca_path} [{'FOUND' if os.path.exists(ca_path) else 'MISSING'}]")
    print(f"   - Client Path: {client_path} [{'FOUND' if os.path.exists(client_path) else 'MISSING'}]")

    if not os.path.exists(ca_path) or not os.path.exists(client_path):
        print("CRITICAL: One or more certificate files are missing!")
        return

    try:
        # 2. Load Certificates
        print("\n2. Loading Certificates...")
        ca_cert = load_ca_certificate(ca_path)
        client_cert = load_certificate(client_path)
        print("   - CA Certificate loaded successfully")
        print("   - Client Certificate loaded successfully")
        
        # 3. Print Details
        print(f"   - CA Subject: {ca_cert.subject}")
        print(f"   - Client Issuer: {client_cert.issuer}")
        
        # Check if they match visually
        if ca_cert.subject == client_cert.issuer:
            print("   - MATCH: Client Issuer matches CA Subject.")
        else:
            print("   - MISMATCH: Client Issuer does NOT match CA Subject!")
            print("     (This is why verification is failing)")

        # 4. Perform Verification
        print("\n3. Running verify_certificate()...")
        is_valid, error_msg = verify_certificate(client_cert, ca_cert)
        
        if is_valid:
            print("\n✅ SUCCESS: The Client certificate is correctly signed by the CA.")
            print("   (If this passes, the problem is in your Server code/caching)")
        else:
            print(f"\n❌ FAILURE: Verification failed.")
            print(f"   Error Message: {error_msg}")
            print("   (The problem is in how certificates were GENERATED)")

    except Exception as e:
        print(f"\nCRITICAL EXCEPTION: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    test_pki()