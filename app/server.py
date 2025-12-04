"""Server skeleton — plain TCP; no TLS. See assignment spec."""

import json
import os
import socket
import sys
from typing import Optional, Dict
from dotenv import load_dotenv

from app.common.protocol import (
    Hello, ServerHello, DHClient, DHServer, Register, Login,
    AuthResponse, Message, SessionReceipt, Error, RegisterData, LoginData
)
from app.common.utils import b64e, b64d, now_ms, sha256_hex
from cryptography.hazmat.primitives import serialization
from app.crypto.pki import (
    load_certificate, load_ca_certificate, verify_certificate,
    get_certificate_public_key, load_certificate_from_bytes
)
from app.crypto.dh import (
    generate_dh_keypair, serialize_public_key, deserialize_public_key,
    derive_shared_secret, derive_aes_key
)
from app.crypto.aes import encrypt_aes128, decrypt_aes128
from app.crypto.sign import sign_rsa, verify_rsa, load_private_key, get_public_key_from_cert
from app.storage.db import register_user, verify_user
from app.storage.transcript import Transcript

load_dotenv()


class SecureChatServer:
    def __init__(self, host: str = "localhost", port: int = 8888):
        self.host = host
        self.port = port
        self.ca_cert_path = os.getenv("CA_CERT_PATH", "certs/ca.crt")
        self.server_cert_path = os.getenv("SERVER_CERT_PATH", "certs/server.crt")
        self.server_key_path = os.getenv("SERVER_KEY_PATH", "certs/server.key")
        
        # Load server certificate and key
        self.server_cert = load_certificate(self.server_cert_path)
        self.server_key = load_private_key(self.server_key_path)
        self.ca_cert = load_ca_certificate(self.ca_cert_path)
        
        # Session state
        self.client_cert: Optional[object] = None
        self.client_public_key: Optional[object] = None
        self.temp_dh_private_key: Optional[object] = None
        self.temp_aes_key: Optional[bytes] = None
        self.session_dh_private_key: Optional[object] = None
        self.session_aes_key: Optional[bytes] = None
        self.authenticated_user: Optional[str] = None
        self.expected_seqno: int = 0
        self.transcript: Optional[Transcript] = None
    
    def send_message(self, conn: socket.socket, message: dict):
        """Send JSON message to client."""
        data = json.dumps(message) + "\n"
        conn.sendall(data.encode('utf-8'))
    
    def receive_message(self, conn: socket.socket) -> dict:
        """Receive JSON message from client."""
        buffer = b""
        while b"\n" not in buffer:
            chunk = conn.recv(4096)
            if not chunk:
                raise ConnectionError("Connection closed")
            buffer += chunk
        line = buffer.split(b"\n", 1)[0]
        return json.loads(line.decode('utf-8'))
    
    def handle_hello(self, conn: socket.socket, data: dict):
        """Handle client hello - exchange certificates."""
        hello = Hello(**data)
        client_cert_data = b64d(hello.cert)
        self.client_cert = load_certificate_from_bytes(client_cert_data)
        
        # Verify client certificate
        is_valid, error_msg = verify_certificate(self.client_cert, self.ca_cert)
        if not is_valid:
            self.send_message(conn, Error(
                type="error",
                code="BAD_CERT",
                message=error_msg or "Invalid certificate"
            ).model_dump())
            return False
        
        # Extract client public key
        self.client_public_key = get_public_key_from_cert(self.client_cert)
        
        # Send server hello with server certificate
        server_cert_data = self.server_cert.public_bytes(
            encoding=serialization.Encoding.PEM
        )
        self.send_message(conn, ServerHello(
            type="server_hello",
            cert=b64e(server_cert_data)
        ).model_dump())
        
        return True
    
    def handle_dh_exchange(self, conn: socket.socket, is_temp: bool = True):
        """Handle Diffie-Hellman key exchange."""
        # Generate server DH keypair
        if is_temp:
            self.temp_dh_private_key, temp_public_key = generate_dh_keypair()
        else:
            self.session_dh_private_key, temp_public_key = generate_dh_keypair()
        
        # Send server public value
        self.send_message(conn, DHServer(
            type="dh_server",
            public_value=b64e(serialize_public_key(temp_public_key))
        ).model_dump())
        
        # Receive client public value
        data = self.receive_message(conn)
        if data.get("type") != "dh_client":
            return False
        
        dh_client = DHClient(**data)
        client_public_key = deserialize_public_key(b64d(dh_client.public_value))
        
        # Derive shared secret
        if is_temp:
            shared_secret = derive_shared_secret(self.temp_dh_private_key, client_public_key)
            self.temp_aes_key = derive_aes_key(shared_secret)
        else:
            shared_secret = derive_shared_secret(self.session_dh_private_key, client_public_key)
            self.session_aes_key = derive_aes_key(shared_secret)
        
        return True
    
    def handle_register_login(self, conn: socket.socket, data: dict):
        """Handle encrypted registration or login."""
        msg_type = data.get("type")
        
        if msg_type == "register":
            register = Register(**data)
            encrypted_data = b64d(register.data)
            decrypted_data = decrypt_aes128(self.temp_aes_key, encrypted_data)
            user_data = json.loads(decrypted_data.decode('utf-8'))
            register_data = RegisterData(**user_data)
            
            # Register user
            success, error_msg = register_user(
                register_data.email,
                register_data.username,
                register_data.password
            )
            
            if success:
                self.authenticated_user = register_data.username
                
                self.send_message(conn, AuthResponse(
                    type="auth_response",
                    status="success",
                    message="Registration successful"
                ).model_dump())
                return True
            else:
                self.send_message(conn, AuthResponse(
                    type="auth_response",
                    status="error",
                    message=error_msg or "Registration failed"
                ).model_dump())
                return False
        
        elif msg_type == "login":
            login = Login(**data)
            encrypted_data = b64d(login.data)
            decrypted_data = decrypt_aes128(self.temp_aes_key, encrypted_data)
            user_data = json.loads(decrypted_data.decode('utf-8'))
            login_data = LoginData(**user_data)
            
            # Verify user
            success, error_msg, username = verify_user(
                login_data.email,
                login_data.password
            )
            
            if success:
                self.authenticated_user = username
                self.send_message(conn, AuthResponse(
                    type="auth_response",
                    status="success",
                    message="Login successful"
                ).model_dump())
                return True
            else:
                self.send_message(conn, AuthResponse(
                    type="auth_response",
                    status="error",
                    message=error_msg or "Login failed"
                ).model_dump())
                return False
        
        return False
    
    def handle_message(self, conn: socket.socket, data: dict):
        """Handle encrypted chat message."""
        msg = Message(**data)
        
        # Check sequence number (strictly increasing)
        if msg.seqno <= self.expected_seqno:
            self.send_message(conn, Error(
                type="error",
                code="REPLAY",
                message=f"Invalid sequence number: {msg.seqno} <= {self.expected_seqno}"
            ).model_dump())
            return False
        
        # Recompute hash: h = SHA256(seqno || timestamp || ciphertext)
        ct_bytes = b64d(msg.ct)
        hash_input = f"{msg.seqno}{msg.ts}".encode('utf-8') + ct_bytes
        computed_hash = sha256_hex(hash_input).encode('utf-8')
        
        # Verify signature
        sig_bytes = b64d(msg.sig)
        if not verify_rsa(self.client_public_key, computed_hash, sig_bytes):
            self.send_message(conn, Error(
                type="error",
                code="SIG_FAIL",
                message="Signature verification failed"
            ).model_dump())
            return False
        
        # Decrypt message
        plaintext = decrypt_aes128(self.session_aes_key, ct_bytes)
        
        # Update expected sequence number
        self.expected_seqno = msg.seqno
        
        # Log to transcript
        if self.transcript:
            self.transcript.append_message(
                msg.seqno, msg.ts, msg.ct, msg.sig, "received"
            )
        
        print(f"[{self.authenticated_user}] {plaintext.decode('utf-8')}")
        
        # Echo back (for testing)
        return True
    
    def handle_receipt(self, conn: socket.socket, data: dict):
        """Handle session receipt from client."""
        receipt = SessionReceipt(**data)
        
        # Verify client's receipt signature
        transcript_hash_bytes = receipt.transcript_hash.encode('utf-8')
        sig_bytes = b64d(receipt.sig)
        
        if not verify_rsa(self.client_public_key, transcript_hash_bytes, sig_bytes):
            print("Client receipt signature verification failed")
            return False
        
        # Generate server receipt
        if self.transcript:
            server_transcript_hash = self.transcript.compute_transcript_hash()
            server_sig = sign_rsa(self.server_key, server_transcript_hash.encode('utf-8'))
            
            self.send_message(conn, SessionReceipt(
                type="receipt",
                transcript_hash=server_transcript_hash,
                sig=b64e(server_sig)
            ).model_dump())
            
            print(f"Session receipt exchanged. Transcript hash: {server_transcript_hash}")
        
        return True
    
    def handle_client(self, conn: socket.socket, addr):
        """Handle a client connection."""
        print(f"Client connected from {addr}")
        
        # Reset session state for this client
        self.client_cert = None
        self.client_public_key = None
        self.temp_dh_private_key = None
        self.temp_aes_key = None
        self.session_dh_private_key = None
        self.session_aes_key = None
        self.authenticated_user = None
        self.expected_seqno = 0
        self.transcript = None
        
        try:
            # Step 1: Certificate exchange
            data = self.receive_message(conn)
            if data.get("type") != "hello":
                return
            
            if not self.handle_hello(conn, data):
                return
            
            # Step 2: Temporary DH exchange for login/register
            if not self.handle_dh_exchange(conn, is_temp=True):
                return
            
            # Step 3: Handle registration or login
            authenticated = False
            while not authenticated:
                data = self.receive_message(conn)
                if data.get("type") in ["register", "login"]:
                    authenticated = self.handle_register_login(conn, data)
                else:
                    break
            
            if not authenticated:
                return
            
            # Step 4: Session DH exchange for chat
            if not self.handle_dh_exchange(conn, is_temp=False):
                return
            
            # Initialize transcript
            transcript_dir = os.getenv("TRANSCRIPT_DIR", "transcripts")
            os.makedirs(transcript_dir, exist_ok=True)
            transcript_file = os.path.join(transcript_dir, f"server_{addr[0]}_{addr[1]}.txt")
            self.transcript = Transcript(transcript_file)
            
            print(f"Secure session established with {self.authenticated_user}")
            
            # Step 5: Handle chat messages
            while True:
                data = self.receive_message(conn)
                msg_type = data.get("type")
                
                if msg_type == "msg":
                    self.handle_message(conn, data)
                elif msg_type == "receipt":
                    self.handle_receipt(conn, data)
                    break
                elif msg_type == "error":
                    print(f"Error from client: {data.get('message')}")
                    break
                else:
                    print(f"Unknown message type: {msg_type}")
                    break
        
        except Exception as e:
            print(f"Error handling client: {e}")
            import traceback
            traceback.print_exc()
        finally:
            conn.close()
            print(f"Client {addr} disconnected")
    
    def run(self):
        """Start the server."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(5)
        
        print(f"Secure Chat Server listening on {self.host}:{self.port}")
        print("Waiting for clients...")
        
        try:
            while True:
                conn, addr = sock.accept()
                self.handle_client(conn, addr)
        except KeyboardInterrupt:
            print("\nShutting down server...")
        finally:
            sock.close()


def main():
    host = os.getenv("SERVER_HOST", "localhost")
    port = int(os.getenv("SERVER_PORT", 8888))
    
    server = SecureChatServer(host, port)
    server.run()


if __name__ == "__main__":
    main()
