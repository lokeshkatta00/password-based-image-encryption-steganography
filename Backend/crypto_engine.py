import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

class CryptoEngine:
    def __init__(self):
        self.SALT_SIZE = 16
        self.NONCE_SIZE = 12  # 12 bytes is standard for GCM
        self.KEY_SIZE = 32    # 256-bit key

    def derive_key(self, password: str, salt: bytes) -> bytes:
        """Derives a key using PBKDF2-HMAC-SHA256."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=self.KEY_SIZE,
            salt=salt,
            iterations=480000, # do not change: existing images would stop decrypting
        )
        return kdf.derive(password.encode('utf-8'))

    def encrypt(self, data: bytes, password: str) -> bytes:
        """
        Encrypts data. 
        Returns: Salt + Nonce + Ciphertext
        """
        salt = os.urandom(self.SALT_SIZE)
        key = self.derive_key(password, salt)
        aesgcm = AESGCM(key)
        nonce = os.urandom(self.NONCE_SIZE)
        
        # Encrypt (AESGCM appends the authentication tag automatically)
        ciphertext = aesgcm.encrypt(nonce, data, None)
        
        # Return format: Salt | Nonce | Ciphertext
        return salt + nonce + ciphertext

    def decrypt(self, encrypted_blob: bytes, password: str) -> bytes:
        """
        Decrypts data.
        Input: Salt + Nonce + Ciphertext
        """
        if len(encrypted_blob) < self.SALT_SIZE + self.NONCE_SIZE:
            raise ValueError("Invalid data format")
        
        salt = encrypted_blob[:self.SALT_SIZE]
        nonce = encrypted_blob[self.SALT_SIZE : self.SALT_SIZE + self.NONCE_SIZE]
        ciphertext = encrypted_blob[self.SALT_SIZE + self.NONCE_SIZE :]
        
        key = self.derive_key(password, salt)
        aesgcm = AESGCM(key)
        
        try:
            return aesgcm.decrypt(nonce, ciphertext, None)
        except Exception:
            raise ValueError("Decryption failed. Wrong password or corrupted data.")