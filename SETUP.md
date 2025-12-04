# Setup and Running Guide

## Prerequisites

1. **Python 3.8+** installed
2. **MySQL** database (can use Docker)
3. **pip** package manager

## Step 1: Install Dependencies

```bash
pip install -r requirements.txt
```

## Step 2: Set Up MySQL Database

### Option A: Using Docker (Recommended)

```bash
docker run -d --name securechat-db \
  -e MYSQL_ROOT_PASSWORD=rootpass \
  -e MYSQL_DATABASE=securechat \
  -e MYSQL_USER=scuser \
  -e MYSQL_PASSWORD=scpass \
  -p 3306:3306 \
  mysql:8
```

### Option B: Using Local MySQL

Create a database named `securechat` and a user with appropriate permissions.

## Step 3: Configure Environment

Create a `.env` file in the project root (copy from `.env.example` if available):

```env
DB_HOST=localhost
DB_PORT=3306
DB_USER=scuser
DB_PASSWORD=scpass
DB_NAME=securechat

SERVER_HOST=localhost
SERVER_PORT=8888

CA_CERT_PATH=certs/ca.crt
SERVER_CERT_PATH=certs/server.crt
SERVER_KEY_PATH=certs/server.key
CLIENT_CERT_PATH=certs/client.crt
CLIENT_KEY_PATH=certs/client.key

TRANSCRIPT_DIR=transcripts
```

## Step 4: Initialize Database

```bash
python -m app.storage.db --init
```

This will create the `users` table in the database.

## Step 5: Generate Certificates

### Generate Root CA:

```bash
python scripts/gen_ca.py --name "FAST-NU Root CA"
```

This creates:
- `certs/ca.key` - Root CA private key
- `certs/ca.crt` - Root CA certificate

### Generate Server Certificate:

```bash
python scripts/gen_cert.py --cn server.local --out server
```

This creates:
- `certs/server.key` - Server private key
- `certs/server.crt` - Server certificate

### Generate Client Certificate:

```bash
python scripts/gen_cert.py --cn client.local --out client
```

This creates:
- `certs/client.key` - Client private key
- `certs/client.crt` - Client certificate

## Step 6: Run the System

### Terminal 1 - Start the Server:

```bash
python -m app.server
```

You should see:
```
Secure Chat Server listening on localhost:8888
Waiting for clients...
```

### Terminal 2 - Start the Client:

```bash
python -m app.client
```

The client will:
1. Connect to the server
2. Exchange certificates
3. Perform DH key exchange
4. Prompt for registration or login
5. Establish secure chat session

## Usage Example

1. **First time - Register:**
   - Choose `r` for register
   - Enter email, username, and password
   - The system will automatically log you in after registration

2. **Subsequent times - Login:**
   - Choose `l` for login
   - Enter email and password

3. **Chat:**
   - Type messages and press Enter
   - Messages are encrypted and signed
   - Type `quit` to end the session

4. **Session Receipt:**
   - When you type `quit`, the system exchanges session receipts
   - Transcripts are saved in the `transcripts/` directory

## File Structure After Setup

```
securechat-skeleton/
├── certs/
│   ├── ca.key
│   ├── ca.crt
│   ├── server.key
│   ├── server.crt
│   ├── client.key
│   └── client.crt
├── transcripts/
│   ├── server_*.txt
│   └── client_*.txt
└── .env
```

## Testing Security Features

### 1. Invalid Certificate Test
- Modify `certs/client.crt` or use a self-signed certificate
- Server should reject with `BAD_CERT` error

### 2. Tampering Test
- Use Wireshark to capture traffic
- Modify a ciphertext byte in transit
- Receiver should reject with `SIG_FAIL` error

### 3. Replay Test
- Capture a message and resend it
- Receiver should reject with `REPLAY` error (sequence number check)

### 4. Non-Repudiation Test
- Export transcript files
- Verify session receipts using public keys
- Check transcript hash integrity

## Troubleshooting

1. **Database Connection Error:**
   - Check MySQL is running
   - Verify `.env` database credentials
   - Ensure database `securechat` exists

2. **Certificate Errors:**
   - Ensure all certificates are generated
   - Check certificate paths in `.env`
   - Verify certificates are not expired

3. **Port Already in Use:**
   - Change `SERVER_PORT` in `.env`
   - Or stop the process using port 8888

4. **Import Errors:**
   - Ensure you're running from project root
   - Check all dependencies are installed
   - Verify Python path includes project directory

