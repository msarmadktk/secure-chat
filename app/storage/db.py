"""MySQL users table + salted hashing (no chat storage)."""

import argparse
import hashlib
import os
import secrets
from typing import Optional, Tuple
import pymysql
from dotenv import load_dotenv

load_dotenv()


def get_db_connection():
    """Get MySQL database connection."""
    return pymysql.connect(
        host=os.getenv("DB_HOST", "localhost"),
        port=int(os.getenv("DB_PORT", 3306)),
        user=os.getenv("DB_USER", "scuser"),
        password=os.getenv("DB_PASSWORD", "scpass"),
        database=os.getenv("DB_NAME", "securechat"),
        charset='utf8mb4',
        cursorclass=pymysql.cursors.DictCursor
    )


def init_database():
    """Initialize the database schema."""
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    email VARCHAR(255) UNIQUE NOT NULL,
                    username VARCHAR(255) NOT NULL,
                    salt BINARY(16) NOT NULL,
                    pwd_hash VARCHAR(64) NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_email (email)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
        conn.commit()
        print("✓ Database initialized successfully")
    finally:
        conn.close()


def generate_salt() -> bytes:
    """Generate a 16-byte random salt."""
    return secrets.token_bytes(16)


def hash_password(salt: bytes, password: str) -> str:
    """
    Compute salted password hash.
    pwd_hash = hex(SHA256(salt || password))
    """
    combined = salt + password.encode('utf-8')
    hash_value = hashlib.sha256(combined).digest()
    return hash_value.hex()


def register_user(email: str, username: str, password: str) -> Tuple[bool, Optional[str]]:
    """
    Register a new user.
    Returns (success, error_message).
    """
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            # Check if user already exists
            cursor.execute("SELECT id FROM users WHERE email = %s", (email,))
            if cursor.fetchone():
                return False, "User already exists"
            
            # Generate salt and hash password
            salt = generate_salt()
            pwd_hash = hash_password(salt, password)
            
            # Insert user
            cursor.execute(
                "INSERT INTO users (email, username, salt, pwd_hash) VALUES (%s, %s, %s, %s)",
                (email, username, salt, pwd_hash)
            )
        conn.commit()
        return True, None
    except Exception as e:
        conn.rollback()
        return False, str(e)
    finally:
        conn.close()


def verify_user(email: str, password: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Verify user credentials.
    Returns (success, error_message, username).
    """
    conn = get_db_connection()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "SELECT username, salt, pwd_hash FROM users WHERE email = %s",
                (email,)
            )
            result = cursor.fetchone()
            
            if not result:
                return False, "Invalid credentials", None
            
            salt = result['salt']
            stored_hash = result['pwd_hash']
            username = result['username']
            
            # Recompute hash
            computed_hash = hash_password(salt, password)
            
            if computed_hash == stored_hash:
                return True, None, username
            else:
                return False, "Invalid credentials", None
    except Exception as e:
        return False, str(e), None
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="Database management")
    parser.add_argument("--init", action="store_true", help="Initialize database")
    args = parser.parse_args()
    
    if args.init:
        init_database()
    else:
        print("Use --init to initialize the database")


if __name__ == "__main__":
    main()
