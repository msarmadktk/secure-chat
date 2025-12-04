"""Pydantic models: hello, server_hello, register, login, dh_client, dh_server, msg, receipt."""

from typing import Optional
from pydantic import BaseModel


class Hello(BaseModel):
    """Initial client hello message with certificate."""
    type: str = "hello"
    cert: str  # Base64-encoded certificate


class ServerHello(BaseModel):
    """Server response with certificate."""
    type: str = "server_hello"
    cert: str  # Base64-encoded certificate


class DHClient(BaseModel):
    """Client sends DH public value."""
    type: str = "dh_client"
    public_value: str  # Base64-encoded DH public value


class DHServer(BaseModel):
    """Server responds with DH public value."""
    type: str = "dh_server"
    public_value: str  # Base64-encoded DH public value


class Register(BaseModel):
    """Registration request (encrypted)."""
    type: str = "register"
    data: str  # Base64-encoded encrypted JSON


class Login(BaseModel):
    """Login request (encrypted)."""
    type: str = "login"
    data: str  # Base64-encoded encrypted JSON


class RegisterData(BaseModel):
    """Decrypted registration data."""
    email: str
    username: str
    password: str


class LoginData(BaseModel):
    """Decrypted login data."""
    email: str
    password: str


class AuthResponse(BaseModel):
    """Authentication response."""
    type: str
    status: str  # "success" or "error"
    message: Optional[str] = None


class Message(BaseModel):
    """Chat message."""
    type: str = "msg"
    seqno: int
    ts: int  # timestamp in milliseconds
    ct: str  # Base64-encoded ciphertext
    sig: str  # Base64-encoded signature


class SessionReceipt(BaseModel):
    """Session receipt with transcript hash and signature."""
    type: str = "receipt"
    transcript_hash: str  # SHA256 hex of transcript
    sig: str  # Base64-encoded signature


class Error(BaseModel):
    """Error message."""
    type: str = "error"
    code: str  # Error code (e.g., "BAD_CERT", "SIG_FAIL", "REPLAY")
    message: str
