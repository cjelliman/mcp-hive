"""Pure-Python AWS Cognito SRP-6a and HKDF cryptographic helpers.

Follows Amazon Cognito's SRP authentication specification
(amazon-cognito-identity-js AuthenticationHelper).
"""

from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import hmac
import os
import re

# 3072-bit safe prime N and generator g used by AWS Cognito SRP-6a.
N_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
)
G_HEX = "2"
INFO_BITS = b"Caldera Derived Key"

BIG_N = int(N_HEX, 16)
BIG_G = int(G_HEX, 16)


def hex_to_long(hex_string: str) -> int:
    """Convert a hex string into a Python integer."""
    return int(hex_string, 16)


def long_to_hex(long_num: int) -> str:
    """Convert a positive integer into a lowercase hex string without 0x prefix."""
    return f"{long_num:x}"


def get_random_int(nbytes: int) -> int:
    """Generate a cryptographically random integer of ``nbytes`` bytes."""
    return int.from_bytes(os.urandom(nbytes), byteorder="big")


def hash_sha256(buf: bytes) -> str:
    """Return a 64-character zero-padded SHA-256 hex digest."""
    return hashlib.sha256(buf).hexdigest().zfill(64)


def hex_hash(hex_string: str) -> str:
    """SHA-256 hash a hex-encoded byte string."""
    return hash_sha256(bytearray.fromhex(hex_string))


def pad_hex(value: int | str) -> str:
    """Pad a hex value according to AWS Cognito's signed-bignum convention."""
    hex_str = long_to_hex(value) if isinstance(value, int) else str(value)
    if len(hex_str) % 2 == 1:
        hex_str = f"0{hex_str}"
    elif hex_str[0] in "89ABCDEFabcdef":
        hex_str = f"00{hex_str}"
    return hex_str


BIG_K = hex_to_long(hex_hash(pad_hex(N_HEX) + pad_hex(G_HEX)))


def calculate_u(big_a: int, big_b: int) -> int:
    """Calculate the SRP scrambling parameter u = H(pad(A) | pad(B))."""
    u_hex = hex_hash(pad_hex(big_a) + pad_hex(big_b))
    return hex_to_long(u_hex)


def compute_hkdf(ikm: bytes | bytearray, salt: bytes | bytearray) -> bytes:
    """Derive the 16-byte Cognito HKDF key."""
    prk = hmac.new(bytes(salt), bytes(ikm), hashlib.sha256).digest()
    info_update = INFO_BITS + b"\x01"
    hmac_hash = hmac.new(prk, info_update, hashlib.sha256).digest()
    return hmac_hash[:16]


def generate_srp_ephemeral() -> tuple[int, int]:
    """Generate a fresh SRP client ephemeral keypair (a, A)."""
    small_a = get_random_int(128) % BIG_N
    large_a = pow(BIG_G, small_a, BIG_N)
    if large_a % BIG_N == 0:
        raise ValueError("SRP safety check failed: A mod N == 0")
    return small_a, large_a


def cognito_timestamp(now: datetime.datetime | None = None) -> str:
    """Format a UTC timestamp in AWS Cognito's expected format (no leading day zero)."""
    dt = now or datetime.datetime.now(datetime.UTC)
    return re.sub(r" 0(\d) ", r" \1 ", dt.strftime("%a %b %d %H:%M:%S UTC %Y"))


def compute_srp_hkdf(
    identity_prefix: str,
    username_or_key: str,
    password: str,
    server_b_hex: str,
    salt_hex: str,
    small_a: int,
    large_a: int,
) -> bytes:
    """Compute the Cognito SRP HKDF key for user or device authentication."""
    server_b = hex_to_long(server_b_hex)
    u_value = calculate_u(large_a, server_b)
    if u_value == 0:
        raise ValueError("SRP u parameter cannot be zero")

    combined = f"{identity_prefix}{username_or_key}:{password}".encode()
    combined_hash = hash_sha256(combined)
    x_value = hex_to_long(hex_hash(pad_hex(salt_hex) + combined_hash))
    g_mod_pow_xn = pow(BIG_G, x_value, BIG_N)
    int_value2 = (server_b - BIG_K * g_mod_pow_xn) % BIG_N
    exp = small_a + u_value * x_value
    s_value = pow(int_value2, exp, BIG_N)
    return compute_hkdf(
        binascii.unhexlify(pad_hex(s_value)),
        binascii.unhexlify(pad_hex(long_to_hex(u_value))),
    )


def compute_claim_signature(
    hkdf_key: bytes,
    identity_prefix: str,
    username_or_key: str,
    secret_block_b64: str,
    timestamp: str,
) -> str:
    """Compute the base64 HMAC-SHA256 PASSWORD_CLAIM_SIGNATURE."""
    secret_block_bytes = base64.standard_b64decode(secret_block_b64)
    msg = (
        identity_prefix.encode("utf-8")
        + username_or_key.encode("utf-8")
        + secret_block_bytes
        + timestamp.encode("utf-8")
    )
    digest = hmac.new(hkdf_key, msg, digestmod=hashlib.sha256).digest()
    return base64.standard_b64encode(digest).decode("utf-8")


def generate_device_verifier(
    device_group_key: str,
    device_key: str,
) -> tuple[str, dict[str, str]]:
    """Generate a random device password and Cognito DeviceSecretVerifierConfig."""
    device_password = base64.standard_b64encode(os.urandom(40)).decode("utf-8")
    combined = f"{device_group_key}{device_key}:{device_password}".encode()
    combined_hash = hash_sha256(combined)
    salt = pad_hex(get_random_int(16))

    x_value = hex_to_long(hex_hash(salt + combined_hash))
    verifier = pad_hex(pow(BIG_G, x_value, BIG_N))
    verifier_config = {
        "PasswordVerifier": base64.standard_b64encode(bytes.fromhex(verifier)).decode("utf-8"),
        "Salt": base64.standard_b64encode(bytes.fromhex(salt)).decode("utf-8"),
    }
    return device_password, verifier_config
