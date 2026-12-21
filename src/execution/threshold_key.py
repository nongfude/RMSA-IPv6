"""
Threshold Key Management using Shamir Secret Sharing
Implements (2,3)-threshold scheme for MH-SKAP
"""

import secrets
from typing import List, Tuple
import numpy as np


class ThresholdKeyManager:
    """
    Shamir (t,n)-threshold secret sharing for multi-homing key management.

    From paper: (2,3)-threshold scheme where any 2 of 3 satellite shares
    can reconstruct the session key.
    """

    def __init__(self, config: Dict):
        """
        Initialize threshold key manager.

        Args:
            config: Configuration with threshold parameters
        """
        self.config = config

        # Threshold parameters from config/algorithms.yaml
        threshold_cfg = config.get('threshold_key_generation', {})
        self.threshold_t = threshold_cfg.get('threshold_t', 2)
        self.total_shares_n = threshold_cfg.get('total_shares_n', 3)

        # The field must contain every 128-bit AES key, including keys >= 2^127.
        self.prime = 2**128 + 51

        if self.threshold_t > self.total_shares_n:
            raise ValueError(f"Invalid threshold: t={self.threshold_t} > n={self.total_shares_n}")

    def split_secret(self, secret: bytes) -> List[Tuple[int, bytes]]:
        """
        Split secret into n shares using (t,n)-threshold scheme.

        Args:
            secret: Secret to split (e.g., 128-bit AES key)

        Returns:
            List of (share_id, share_value) tuples
        """
        # Convert secret bytes to integer
        secret_int = int.from_bytes(secret, byteorder='big')

        # Ensure secret fits in field
        if secret_int >= self.prime:
            raise ValueError("Secret value exceeds finite field size")

        # Generate random polynomial coefficients
        # P(x) = a_0 + a_1*x + a_2*x^2 + ... + a_{t-1}*x^{t-1}
        # where a_0 = secret
        coefficients = [secret_int]
        for _ in range(self.threshold_t - 1):
            coeff = secrets.randbelow(self.prime)
            coefficients.append(coeff)

        # Evaluate polynomial at n points to generate shares
        shares = []
        for share_id in range(1, self.total_shares_n + 1):
            # Compute P(share_id) mod prime
            share_value = self._evaluate_polynomial(coefficients, share_id)
            share_bytes = share_value.to_bytes(17, byteorder='big')
            shares.append((share_id, share_bytes))

        return shares

    def reconstruct_secret(self, shares: List[Tuple[int, bytes]]) -> bytes:
        """
        Reconstruct secret from t or more shares using Lagrange interpolation.

        Args:
            shares: List of at least t (share_id, share_value) tuples

        Returns:
            Reconstructed secret bytes

        Raises:
            ValueError: If insufficient shares provided
        """
        if len(shares) < self.threshold_t:
            raise ValueError(
                f"Insufficient shares: need {self.threshold_t}, got {len(shares)}"
            )

        # Take only first t shares (any t shares work)
        shares = shares[:self.threshold_t]

        # Convert share values to integers
        share_points = []
        for share_id, share_bytes in shares:
            share_value = int.from_bytes(share_bytes, byteorder='big')
            share_points.append((share_id, share_value))

        # Lagrange interpolation to find P(0) = secret
        secret_int = self._lagrange_interpolate(share_points, x=0)

        # Convert back to the fixed-size AES-128 key.
        secret_bytes = secret_int.to_bytes(16, byteorder='big')

        return secret_bytes

    def _evaluate_polynomial(self, coefficients: List[int], x: int) -> int:
        """
        Evaluate polynomial at point x using Horner's method.

        Args:
            coefficients: Polynomial coefficients [a_0, a_1, ..., a_{t-1}]
            x: Evaluation point

        Returns:
            P(x) mod prime
        """
        result = 0
        for coeff in reversed(coefficients):
            result = (result * x + coeff) % self.prime
        return result

    def _lagrange_interpolate(self, points: List[Tuple[int, int]], x: int) -> int:
        """
        Lagrange interpolation in finite field.

        Args:
            points: List of (x_i, y_i) points
            x: Point to interpolate at (typically 0 for secret recovery)

        Returns:
            Interpolated value at x, mod prime
        """
        result = 0

        for i, (x_i, y_i) in enumerate(points):
            # Compute Lagrange basis polynomial L_i(x)
            numerator = 1
            denominator = 1

            for j, (x_j, y_j) in enumerate(points):
                if i != j:
                    numerator = (numerator * (x - x_j)) % self.prime
                    denominator = (denominator * (x_i - x_j)) % self.prime

            # Compute modular inverse of denominator
            denominator_inv = self._mod_inverse(denominator, self.prime)

            # Add y_i * L_i(x) to result
            lagrange_term = (y_i * numerator * denominator_inv) % self.prime
            result = (result + lagrange_term) % self.prime

        return result

    def _mod_inverse(self, a: int, m: int) -> int:
        """
        Compute modular multiplicative inverse using Extended Euclidean Algorithm.

        Args:
            a: Number to invert
            m: Modulus

        Returns:
            a^(-1) mod m
        """
        if a < 0:
            a = (a % m + m) % m

        # Extended Euclidean Algorithm
        g, x, _ = self._extended_gcd(a, m)

        if g != 1:
            raise ValueError(f"Modular inverse does not exist for {a} mod {m}")

        return x % m

    def _extended_gcd(self, a: int, b: int) -> Tuple[int, int, int]:
        """
        Extended Euclidean Algorithm.

        Args:
            a, b: Input integers

        Returns:
            Tuple (gcd, x, y) where gcd = a*x + b*y
        """
        if a == 0:
            return b, 0, 1

        gcd, x1, y1 = self._extended_gcd(b % a, a)

        x = y1 - (b // a) * x1
        y = x1

        return gcd, x, y

    def verify_shares(self, shares: List[Tuple[int, bytes]],
                     original_secret: bytes) -> bool:
        """
        Verify that shares correctly reconstruct the original secret.

        Args:
            shares: List of shares to verify
            original_secret: Expected secret value

        Returns:
            True if reconstruction succeeds
        """
        try:
            reconstructed = self.reconstruct_secret(shares)
            return reconstructed == original_secret
        except Exception:
            return False

    def update_share(self, old_shares: List[Tuple[int, bytes]],
                    share_id_to_update: int) -> Tuple[int, bytes]:
        """
        Proactive secret sharing: update a share without changing the secret.

        Args:
            old_shares: Existing shares
            share_id_to_update: ID of share to refresh

        Returns:
            New share tuple (share_id, new_share_value)
        """
        # First reconstruct the secret
        secret = self.reconstruct_secret(old_shares)

        # Generate new shares
        new_shares = self.split_secret(secret)

        # Return the requested share
        for share_id, share_value in new_shares:
            if share_id == share_id_to_update:
                return (share_id, share_value)

        raise ValueError(f"Share ID {share_id_to_update} not found")
