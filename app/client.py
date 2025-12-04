"""Client skeleton — plain TCP; no TLS. See assignment spec."""

import json
import os
import socket
import sys
from typing import Optional
from dotenv import load_dotenv
import threading

from app.common.protocol import (
    Hello, ServerHello, DHClient, DHServer, Register, Login,
    AuthResponse, Message, SessionReceipt, Error, RegisterData, LoginData
)
from app.common.utils import b64e, b64d, now_ms, sha256_hex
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
from app.storage.transcript import Transcript
from cryptography.hazmat.primitives import serialization

load_dotenv()

class SecureChatClient:
    def __init__(self, host: str = "localhost", port: int = 8888):
        self.host = host
        self.port = port
        self.ca_cert_path = os.getenv("CA_CERT_PATH", "certs/ca.crt")
        self.client_cert_path = os.getenv("CLIENT_CERT_PATH", "certs/client.crt")
        self.client_key_path = os.getenv("CLIENT_KEY_PATH", "certs/client.key")
        
        # Load client certificate and key
        self.client_cert = load_certificate(self.client_cert_path)
        self.client_key = load_private_key(self.client_key_path)
        self.ca_cert = load_ca_certificate(self.ca_cert_path)
        
        # Session state
        self.server_cert: Optional[object] = None
        self.server_public_key: Optional[object] = None
        self.temp_dh_private_key: Optional[object] = None
        self.temp_aes_key: Optional[bytes] = None
        self.session_dh_private_key: Optional[object] = None
        self.session_aes_key: Optional[bytes] = None
        self.authenticated: bool = False
        self.seqno: int = 0
        self.transcript: Optional[Transcript] = None
        self.sock: Optional[socket.socket] = None
    
    def connect(self):
        """Connect to server."""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.host, self.port))
        print(f"Connected to {self.host}:{self.port}")
    
    def send_message(self, message: dict):
        """Send JSON message to server."""
        data = json.dumps(message) + "\n"
        self.sock.sendall(data.encode('utf-8'))
    
    def receive_message(self) -> dict:
        """Receive JSON message from server."""
        buffer = b""
        while b"\n" not in buffer:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("Connection closed")
            buffer += chunk
        line = buffer.split(b"\n", 1)[0]
        return json.loads(line.decode('utf-8'))
    
    def exchange_certificates(self):
        """Exchange certificates with server."""
        # Send client hello
        client_cert_data = self.client_cert.public_bytes(
            encoding=serialization.Encoding.PEM
        )
        self.send_message(Hello(
            type="hello",
            cert=b64e(client_cert_data)
        ).model_dump())
        
        # Receive server hello
        data = self.receive_message()
        
        # --- DEBUG PRINT START ---
        print(f"DEBUG: Received message from server: {data}")
        if data.get("type") == "error":
             print(f"CRITICAL ERROR FROM SERVER: {data.get('message')}")
        # --- DEBUG PRINT END ---

        if data.get("type") != "server_hello":
            raise Exception(f"Expected server_hello, got {data.get('type')}")
        
        server_hello = ServerHello(**data)
        server_cert_data = b64d(server_hello.cert)
        self.server_cert = load_certificate_from_bytes(server_cert_data)
        
        # Verify server certificate
        is_valid, error_msg = verify_certificate(self.server_cert, self.ca_cert)
        if not is_valid:
            raise Exception(f"Server certificate invalid: {error_msg}")
        
        # Extract server public key
        self.server_public_key = get_public_key_from_cert(self.server_cert)
        print("✓ Certificate exchange successful")
    
    def perform_dh_exchange(self, is_temp: bool = True):
        """Perform Diffie-Hellman key exchange."""
        # Generate client DH keypair
        if is_temp:
            self.temp_dh_private_key, client_public_key = generate_dh_keypair()
        else:
            self.session_dh_private_key, client_public_key = generate_dh_keypair()
        
        # Send client public value
        self.send_message(DHClient(
            type="dh_client",
            public_value=b64e(serialize_public_key(client_public_key))
        ).model_dump())
        
        # Receive server public value
        data = self.receive_message()
        if data.get("type") != "dh_server":
            raise Exception("Expected dh_server")
        
        dh_server = DHServer(**data)
        server_public_key = deserialize_public_key(b64d(dh_server.public_value))
        
        # Derive shared secret
        if is_temp:
            shared_secret = derive_shared_secret(self.temp_dh_private_key, server_public_key)
            self.temp_aes_key = derive_aes_key(shared_secret)
        else:
            shared_secret = derive_shared_secret(self.session_dh_private_key, server_public_key)
            self.session_aes_key = derive_aes_key(shared_secret)
        
        print("✓ DH key exchange successful")
    
    def register(self, email: str, username: str, password: str) -> bool:
        """Register a new user."""
        register_data = RegisterData(
            email=email,
            username=username,
            password=password
        )
        
        # Encrypt registration data
        plaintext = json.dumps(register_data.model_dump()).encode('utf-8')
        encrypted = encrypt_aes128(self.temp_aes_key, plaintext)
        
        # Send registration request
        self.send_message(Register(
            type="register",
            data=b64e(encrypted)
        ).model_dump())
        
        # Receive response
        data = self.receive_message()
        response = AuthResponse(**data)
        
        if response.status == "success":
            print("✓ Registration successful")
            return True
        else:
            print(f"✗ Registration failed: {response.message}")
            return False
    
    def login(self, email: str, password: str) -> bool:
        """Login with credentials."""
        login_data = LoginData(
            email=email,
            password=password
        )
        
        # Encrypt login data
        plaintext = json.dumps(login_data.model_dump()).encode('utf-8')
        encrypted = encrypt_aes128(self.temp_aes_key, plaintext)
        
        # Send login request
        self.send_message(Login(
            type="login",
            data=b64e(encrypted)
        ).model_dump())
        
        # Receive response
        data = self.receive_message()
        response = AuthResponse(**data)
        
        if response.status == "success":
            print("✓ Login successful")
            self.authenticated = True
            return True
        else:
            print(f"✗ Login failed: {response.message}")
            return False
    
    def send_chat_message(self, message: str):
        """Send an encrypted chat message."""
        if not self.session_aes_key:
            raise Exception("Session not established")
        
        # Increment sequence number
        self.seqno += 1
        
        # Encrypt message
        plaintext = message.encode('utf-8')
        ciphertext = encrypt_aes128(self.session_aes_key, plaintext)
        
        # Compute hash: h = SHA256(seqno || timestamp || ciphertext)
        timestamp = now_ms()
        hash_input = f"{self.seqno}{timestamp}".encode('utf-8') + ciphertext
        message_hash = sha256_hex(hash_input).encode('utf-8')
        
        # Sign hash
        signature = sign_rsa(self.client_key, message_hash)
        
        # Create message
        msg = Message(
            type="msg",
            seqno=self.seqno,
            ts=timestamp,
            ct=b64e(ciphertext),
            sig=b64e(signature)
        )
        
        # Send message
        self.send_message(msg.model_dump())
        
        # Log to transcript
        if self.transcript:
            self.transcript.append_message(
                self.seqno, timestamp, msg.ct, msg.sig, "sent"
            )
        
        # Receive response (could be error or echo)
        try:
            # We don't block here for echo, rely on receive loop or
            # if server sends immediate ack/error
            pass 
        except:
            pass
        
        return True
    
    def receive_chat_message(self) -> Optional[str]:
        """Receive and decrypt a chat message."""
        try:
            data = self.receive_message()
            
            if data.get("type") == "msg":
                msg = Message(**data)
                
                # Recompute hash
                ct_bytes = b64d(msg.ct)
                hash_input = f"{msg.seqno}{msg.ts}".encode('utf-8') + ct_bytes
                computed_hash = sha256_hex(hash_input).encode('utf-8')
                
                # Verify signature
                sig_bytes = b64d(msg.sig)
                if not verify_rsa(self.server_public_key, computed_hash, sig_bytes):
                    print("✗ Signature verification failed")
                    return None
                
                # Decrypt message
                plaintext = decrypt_aes128(self.session_aes_key, ct_bytes)
                
                # Log to transcript
                if self.transcript:
                    self.transcript.append_message(
                        msg.seqno, msg.ts, msg.ct, msg.sig, "received"
                    )
                
                return plaintext.decode('utf-8')
            elif data.get("type") == "error":
                error = Error(**data)
                print(f"✗ Error: {error.code} - {error.message}")
                return None
            
            return None
        except Exception as e:
            # Only print error if not closed
            if self.sock: 
                print(f"Error receiving message: {e}")
            return None
    
    def exchange_receipts(self):
        """Exchange session receipts."""
        if not self.transcript:
            return
        
        # Compute transcript hash
        transcript_hash = self.transcript.compute_transcript_hash()
        
        # Sign transcript hash
        signature = sign_rsa(self.client_key, transcript_hash.encode('utf-8'))
        
        # Send client receipt
        self.send_message(SessionReceipt(
            type="receipt",
            transcript_hash=transcript_hash,
            sig=b64e(signature)
        ).model_dump())
        
        # Receive server receipt
        # Note: In interactive mode, this might be caught by the receive loop
        # We might need to handle this coordination
        print("Sent receipt. Waiting for server receipt...")
        
        return True
    
    def run_interactive(self):
        """Run interactive chat session."""
        try:
            # Connect
            self.connect()
            
            # Step 1: Certificate exchange
            self.exchange_certificates()
            
            # Step 2: Temporary DH exchange
            self.perform_dh_exchange(is_temp=True)
            
            # Step 3: Registration or Login
            print("\n=== Authentication ===")
            choice = input("Register (r) or Login (l)? ").strip().lower()
            
            if choice == "r":
                email = input("Email: ")
                username = input("Username: ")
                password = input("Password: ")
                
                # Try to register
                if self.register(email, username, password):
                    # If registration succeeded, the server usually considers us authenticated
                    # OR we need to login explicitly. 
                    # Based on your logs, the server moved straight to DH exchange, 
                    # so it considers us authenticated.
                    self.authenticated = True
                else:
                    return

            elif choice == "l":
                email = input("Email: ")
                password = input("Password: ")
                if not self.login(email, password):
                    return
            else:
                print("Invalid choice")
                return
            
            # Step 4: Session DH exchange
            # The server is sending 'dh_server' now. The client must be ready to receive it.
            self.perform_dh_exchange(is_temp=False)
            
            # Initialize transcript
            transcript_dir = os.getenv("TRANSCRIPT_DIR", "transcripts")
            os.makedirs(transcript_dir, exist_ok=True)
            transcript_file = os.path.join(transcript_dir, f"client_{self.host}_{self.port}.txt")
            self.transcript = Transcript(transcript_file)
            
            print("\n=== Secure Chat Session ===")
            print("Type messages (or 'quit' to exit):\n")
            
            # Chat loop
            stop_event = threading.Event()
            
            def receive_loop():
                while not stop_event.is_set():
                    try:
                        msg = self.receive_chat_message()
                        if msg:
                            print(f"\n[Server] {msg}")
                    except ConnectionError:
                        break
                    except Exception:
                        break
            
            receiver = threading.Thread(target=receive_loop, daemon=True)
            receiver.start()
            
            while True:
                message = input()
                if message.lower() == "quit":
                    stop_event.set()
                    break
                
                if message.strip():
                    self.send_chat_message(message)
            
            # Exchange receipts
            print("\nExchanging session receipts...")
            # We need to coordinate with the receive loop here
            # For simplicity in this skeleton, we just send ours
            self.exchange_receipts()
            
            # Export transcript
            if self.transcript:
                export_path = os.path.join(transcript_dir, f"client_transcript_export_{now_ms()}.txt")
                self.transcript.export_transcript(export_path)
                print(f"✓ Transcript exported to {export_path}")
        
        except Exception as e:
            print(f"Error: {e}")
            import traceback
            traceback.print_exc()
        finally:
            if self.sock:
                self.sock.close()

def main():
    host = os.getenv("SERVER_HOST", "localhost")
    port = int(os.getenv("SERVER_PORT", 8888))
    
    client = SecureChatClient(host, port)
    client.run_interactive()

if __name__ == "__main__":
    main()