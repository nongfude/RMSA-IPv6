"""
Cryptography Module for MH-SKAP Protocol
Implements ECDSA-256 signatures and AES-GCM-128 encryption
"""

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
import os
from typing import Tuple, Dict


class CryptographyModule:
    """
    Cryptographic operations for MH-SKAP protocol.

    Implements:
    - ECDSA-256 (Elliptic Curve Digital Signature Algorithm)
    - AES-GCM-128 (Advanced Encryption Standard - Galois/Counter Mode)
    """

    def __init__(self, config: Dict):
        """
        Initialize cryptography module.

        Args:
            config: Configuration with crypto parameters
        """
        self.config = config

        # Signature algorithm configuration
        sig_config = config.get('signature', {})
        self.signature_algorithm = sig_config.get('algorithm', 'ECDSA')
        self.curve_name = sig_config.get('curve', 'P-256')

        # Encryption algorithm configuration
        enc_config = config.get('encryption', {})
        self.encryption_algorithm = enc_config.get('algorithm', 'AES-GCM')
        self.key_size_bits = enc_config.get('key_size_bits', 128)

        # Key storage
        self.private_key = None
        self.public_key = None
        self.symmetric_keys = {}  # Session keys

    def generate_key_pair(self) -> Tuple[bytes, bytes]:
        """
        Generate ECDSA key pair on NIST P-256 curve.

        Returns:
            Tuple of (private_key_bytes, public_key_bytes)
        """
        # Generate private key
        self.private_key = ec.generate_private_key(
            ec.SECP256R1(),  # NIST P-256 curve
            default_backend()
        )

        # Derive public key
        self.public_key = self.private_key.public_key()

        # Serialize keys
        private_bytes = self.private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        public_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        return private_bytes, public_bytes

    def sign_message(self, message: bytes) -> bytes:
        """
        Sign message using ECDSA-256.

        Args:
            message: Message to sign

        Returns:
            Digital signature bytes
        """
        if self.private_key is None:
            raise ValueError("Private key not initialized. Call generate_key_pair() first.")

        signature = self.private_key.sign(
            message,
            ec.ECDSA(hashes.SHA256())
        )

        return signature

    def verify_signature(self, message: bytes, signature: bytes,
                        public_key_bytes: bytes) -> bool:
        """
        Verify ECDSA signature.

        Args:
            message: Original message
            signature: Signature to verify
            public_key_bytes: Signer's public key (DER format)

        Returns:
            True if signature is valid
        """
        try:
            # Load public key
            public_key = serialization.load_der_public_key(
                public_key_bytes,
                backend=default_backend()
            )

            # Verify signature
            public_key.verify(
                signature,
                message,
                ec.ECDSA(hashes.SHA256())
            )
            return True
        except Exception:
            return False

    def generate_session_key(self, session_id: str) -> bytes:
        """
        Generate AES-128 session key.

        Args:
            session_id: Unique session identifier

        Returns:
            128-bit (16 bytes) session key
        """
        key = AESGCM.generate_key(bit_length=self.key_size_bits)
        self.symmetric_keys[session_id] = key
        return key

    def encrypt(self, plaintext: bytes, session_id: str,
                associated_data: bytes = b'') -> Tuple[bytes, bytes]:
        """
        Encrypt data using AES-GCM-128.

        Args:
            plaintext: Data to encrypt
            session_id: Session identifier for key lookup
            associated_data: Additional authenticated data (AAD)

        Returns:
            Tuple of (ciphertext, nonce)
        """
        if session_id not in self.symmetric_keys:
            raise ValueError(f"No session key found for session {session_id}")

        key = self.symmetric_keys[session_id]
        aesgcm = AESGCM(key)

        # Generate random nonce (96 bits recommended for GCM)
        nonce = os.urandom(12)

        # Encrypt with authentication
        ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)

        return ciphertext, nonce

    def decrypt(self, ciphertext: bytes, nonce: bytes, session_id: str,
                associated_data: bytes = b'') -> bytes:
        """
        Decrypt data using AES-GCM-128.

        Args:
            ciphertext: Encrypted data
            nonce: Nonce used during encryption
            session_id: Session identifier for key lookup
            associated_data: Additional authenticated data (must match encryption)

        Returns:
            Decrypted plaintext

        Raises:
            cryptography.exceptions.InvalidTag: If authentication fails
        """
        if session_id not in self.symmetric_keys:
            raise ValueError(f"No session key found for session {session_id}")

        key = self.symmetric_keys[session_id]
        aesgcm = AESGCM(key)

        # Decrypt and verify authentication tag
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data)

        return plaintext

    def derive_shared_key(self, peer_public_key_bytes: bytes) -> bytes:
        """
        Derive shared secret using ECDH (Elliptic Curve Diffie-Hellman).

        Args:
            peer_public_key_bytes: Peer's public key (DER format)

        Returns:
            Shared secret bytes
        """
        if self.private_key is None:
            raise ValueError("Private key not initialized")

        # Load peer's public key
        peer_public_key = serialization.load_der_public_key(
            peer_public_key_bytes,
            backend=default_backend()
        )

        # Perform ECDH key exchange
        shared_key = self.private_key.exchange(
            ec.ECDH(),
            peer_public_key
        )

        return shared_key

    def hash_data(self, data: bytes) -> bytes:
        """
        Compute SHA-256 hash of data.

        Args:
            data: Data to hash

        Returns:
            32-byte hash digest
        """
        digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
        digest.update(data)
        return digest.finalize()

    def cleanup_session(self, session_id: str):
        """
        Remove session key from memory.

        Args:
            session_id: Session to clean up
        """
        if session_id in self.symmetric_keys:
            # Overwrite key before deletion (security practice)
            self.symmetric_keys[session_id] = b'\x00' * len(self.symmetric_keys[session_id])
            del self.symmetric_keys[session_id]

    def get_key_size_bytes(self) -> int:
        """Return session key size in bytes."""
        return self.key_size_bits // 8
