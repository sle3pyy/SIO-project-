"""
Cryptographic utilities for file encryption/decryption.

Supports two cipher modes as required by the SecureShare specification:
1. AES-256-GCM (Authenticated Encryption with Associated Data)
2. ChaCha20 + HMAC-SHA256 (Encrypt-then-MAC)

Both modes provide confidentiality and integrity protection.
"""

import hashlib
import hmac
import os
from enum import Enum
from typing import Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305


class CipherMode(str, Enum):
    """Supported cipher modes for file encryption."""
    AES_GCM = "AES-256-GCM"
    CHACHA20_HMAC = "ChaCha20-HMAC-SHA256"


# Header format: 1 byte cipher mode + mode-specific data
CIPHER_MODE_BYTE = {
    CipherMode.AES_GCM: b'\x01',
    CipherMode.CHACHA20_HMAC: b'\x02',
}

CIPHER_MODE_FROM_BYTE = {v: k for k, v in CIPHER_MODE_BYTE.items()}

# Constants
AES_GCM_NONCE_SIZE = 12
AES_GCM_KEY_SIZE = 32  # 256 bits

CHACHA20_KEY_SIZE = 32  # 256 bits
CHACHA20_NONCE_SIZE = 16
HMAC_KEY_SIZE = 32  # 256 bits for HMAC-SHA256
HMAC_TAG_SIZE = 32  # SHA-256 output


def generate_file_key(cipher_mode: CipherMode) -> bytes:
    """
    Generate a random symmetric key for the specified cipher mode.
    
    For AES-GCM: 32 bytes (256-bit key)
    For ChaCha20-HMAC: 64 bytes (32 for ChaCha20 + 32 for HMAC)
    """
    if cipher_mode == CipherMode.AES_GCM:
        return AESGCM.generate_key(bit_length=256)
    elif cipher_mode == CipherMode.CHACHA20_HMAC:
        # Combined key: encryption key + HMAC key
        return os.urandom(CHACHA20_KEY_SIZE + HMAC_KEY_SIZE)
    else:
        raise ValueError(f"Unsupported cipher mode: {cipher_mode}")


def encrypt_file(data: bytes, key: bytes, cipher_mode: CipherMode) -> bytes:
    """
    Encrypt file data using the specified cipher mode.
    
    Returns: cipher_mode_byte + nonce + ciphertext [+ hmac_tag for ChaCha20-HMAC]
    
    For AES-GCM:
        - 1 byte: mode identifier (0x01)
        - 12 bytes: nonce
        - N bytes: ciphertext with integrated authentication tag
    
    For ChaCha20-HMAC (Encrypt-then-MAC):
        - 1 byte: mode identifier (0x02)
        - 16 bytes: nonce
        - N bytes: ciphertext
        - 32 bytes: HMAC-SHA256 tag over (nonce + ciphertext)
    """
    mode_byte = CIPHER_MODE_BYTE[cipher_mode]
    
    if cipher_mode == CipherMode.AES_GCM:
        nonce = os.urandom(AES_GCM_NONCE_SIZE)
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, data, None)
        return mode_byte + nonce + ciphertext
    
    elif cipher_mode == CipherMode.CHACHA20_HMAC:
        # Split the combined key
        enc_key = key[:CHACHA20_KEY_SIZE]
        mac_key = key[CHACHA20_KEY_SIZE:CHACHA20_KEY_SIZE + HMAC_KEY_SIZE]
        
        # Generate nonce and encrypt with ChaCha20-Poly1305
        # Note: We use ChaCha20-Poly1305 for encryption (provides AEAD)
        # but also add HMAC-SHA256 as an outer MAC for the assignment requirement
        nonce = os.urandom(CHACHA20_NONCE_SIZE)
        
        # ChaCha20-Poly1305 uses 12-byte nonce, so we'll use first 12 bytes
        chacha = ChaCha20Poly1305(enc_key)
        ciphertext = chacha.encrypt(nonce[:12], data, None)
        
        # Compute HMAC-SHA256 over nonce + ciphertext (Encrypt-then-MAC)
        hmac_data = nonce + ciphertext
        hmac_tag = hmac.new(mac_key, hmac_data, hashlib.sha256).digest()
        
        return mode_byte + nonce + ciphertext + hmac_tag
    
    else:
        raise ValueError(f"Unsupported cipher mode: {cipher_mode}")


def decrypt_file(encrypted_data: bytes, key: bytes) -> Tuple[bytes, CipherMode]:
    """
    Decrypt file data, auto-detecting the cipher mode from the header.
    
    Returns: (plaintext, cipher_mode_used)
    
    Raises:
        ValueError: If decryption fails (wrong key, corrupted data, or invalid MAC)
    """
    if len(encrypted_data) < 2:
        raise ValueError("Encrypted data too short")
    
    mode_byte = encrypted_data[0:1]
    cipher_mode = CIPHER_MODE_FROM_BYTE.get(mode_byte)
    
    if cipher_mode is None:
        # Fallback: try legacy format (no mode byte, assume AES-GCM)
        return _decrypt_legacy_aes_gcm(encrypted_data, key), CipherMode.AES_GCM
    
    payload = encrypted_data[1:]
    
    if cipher_mode == CipherMode.AES_GCM:
        return _decrypt_aes_gcm(payload, key), cipher_mode
    
    elif cipher_mode == CipherMode.CHACHA20_HMAC:
        return _decrypt_chacha20_hmac(payload, key), cipher_mode
    
    else:
        raise ValueError(f"Unsupported cipher mode: {cipher_mode}")


def _decrypt_legacy_aes_gcm(encrypted_data: bytes, key: bytes) -> bytes:
    """Decrypt legacy AES-GCM format (nonce + ciphertext, no mode byte)."""
    if len(encrypted_data) < AES_GCM_NONCE_SIZE + 16:  # nonce + minimum auth tag
        raise ValueError("Encrypted data too short for AES-GCM")
    
    nonce = encrypted_data[:AES_GCM_NONCE_SIZE]
    ciphertext = encrypted_data[AES_GCM_NONCE_SIZE:]
    
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, None)
    except Exception as e:
        raise ValueError(f"AES-GCM decryption failed: {e}")


def _decrypt_aes_gcm(payload: bytes, key: bytes) -> bytes:
    """Decrypt AES-256-GCM encrypted payload."""
    if len(payload) < AES_GCM_NONCE_SIZE + 16:
        raise ValueError("Payload too short for AES-GCM")
    
    nonce = payload[:AES_GCM_NONCE_SIZE]
    ciphertext = payload[AES_GCM_NONCE_SIZE:]
    
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, None)
    except Exception as e:
        raise ValueError(f"AES-GCM decryption failed: {e}")


def _decrypt_chacha20_hmac(payload: bytes, key: bytes) -> bytes:
    """Decrypt ChaCha20-HMAC-SHA256 encrypted payload."""
    min_size = CHACHA20_NONCE_SIZE + 16 + HMAC_TAG_SIZE  # nonce + min ciphertext + hmac
    if len(payload) < min_size:
        raise ValueError("Payload too short for ChaCha20-HMAC")
    
    # Split the combined key
    enc_key = key[:CHACHA20_KEY_SIZE]
    mac_key = key[CHACHA20_KEY_SIZE:CHACHA20_KEY_SIZE + HMAC_KEY_SIZE]
    
    # Extract components
    nonce = payload[:CHACHA20_NONCE_SIZE]
    hmac_tag = payload[-HMAC_TAG_SIZE:]
    ciphertext = payload[CHACHA20_NONCE_SIZE:-HMAC_TAG_SIZE]
    
    # Verify HMAC first (Encrypt-then-MAC: verify before decrypt)
    hmac_data = nonce + ciphertext
    expected_tag = hmac.new(mac_key, hmac_data, hashlib.sha256).digest()
    
    if not hmac.compare_digest(expected_tag, hmac_tag):
        raise ValueError("HMAC verification failed - data may be corrupted or tampered")
    
    # Decrypt with ChaCha20-Poly1305
    chacha = ChaCha20Poly1305(enc_key)
    try:
        return chacha.decrypt(nonce[:12], ciphertext, None)
    except Exception as e:
        raise ValueError(f"ChaCha20 decryption failed: {e}")


def get_cipher_display_name(cipher_mode: CipherMode) -> str:
    """Get a human-readable name for the cipher mode."""
    return cipher_mode.value


def parse_cipher_choice(choice: str) -> CipherMode:
    """Parse user input to select a cipher mode."""
    choice = choice.strip().upper()
    
    if choice in ("1", "AES", "AES-GCM", "AES-256-GCM", "AESGCM"):
        return CipherMode.AES_GCM
    elif choice in ("2", "CHACHA", "CHACHA20", "CHACHA20-HMAC", "CHACHA20-HMAC-SHA256"):
        return CipherMode.CHACHA20_HMAC
    else:
        raise ValueError(f"Invalid cipher choice: {choice}. Use '1' for AES-GCM or '2' for ChaCha20-HMAC")


