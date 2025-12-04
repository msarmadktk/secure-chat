# Quick Start Guide

## Complete Setup in 5 Steps

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Start MySQL Database (Docker)
```bash
docker run -d --name securechat-db \
  -e MYSQL_ROOT_PASSWORD=rootpass \
  -e MYSQL_DATABASE=securechat \
  -e MYSQL_USER=scuser \
  -e MYSQL_PASSWORD=scpass \
  -p 3306:3306 \
  mysql:8
```

### 3. Initialize Database
```bash
python -m app.storage.db --init
```

### 4. Generate Certificates
```bash
# Generate Root CA
python scripts/gen_ca.py --name "FAST-NU Root CA"

# Generate Server Certificate
python scripts/gen_cert.py --cn server.local --out server

# Generate Client Certificate
python scripts/gen_cert.py --cn client.local --out client
```

### 5. Run the System

**Terminal 1 - Server:**
```bash
python -m app.server
```

**Terminal 2 - Client:**
```bash
python -m app.client
```

## What Happens Next

1. Client connects and exchanges certificates with server
2. Both verify certificates are signed by the Root CA
3. Temporary DH exchange creates encrypted channel for login
4. User registers or logs in (credentials encrypted)
5. New DH exchange creates session key for chat
6. Messages are encrypted, signed, and verified
7. Sequence numbers prevent replay attacks
8. Session ends with signed transcript receipts

## Testing Security

- **Wireshark**: Capture traffic to see encrypted payloads
- **Invalid Cert**: Modify client.crt to see BAD_CERT rejection
- **Tampering**: Modify ciphertext to see SIG_FAIL rejection  
- **Replay**: Resend old message to see REPLAY rejection
- **Non-Repudiation**: Verify transcript receipts offline

See `SETUP.md` for detailed instructions.

