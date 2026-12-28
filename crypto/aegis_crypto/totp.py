"""RFC 6238 TOTP (and RFC 4226 HOTP) — time-based one-time passwords for MFA.

Pure-stdlib implementation (hmac + hashlib), no extra dependency. Compatible with Google
Authenticator / Authy when the base32 secret is provisioned via an otpauth:// URI.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time


def generate_secret(length: int = 20) -> str:
    """Returns a random base32 secret (default 160-bit, the RFC-recommended size)."""
    return base64.b32encode(secrets.token_bytes(length)).decode("ascii")


def _b32decode(secret_b32: str) -> bytes:
    # Accept secrets with stripped padding and any case (authenticator apps print them that way).
    padded = secret_b32 + "=" * (-len(secret_b32) % 8)
    return base64.b32decode(padded, casefold=True)


def hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    """RFC 4226 HOTP for a given counter."""
    digest = hmac.new(_b32decode(secret_b32), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_now(secret_b32: str, t: float | None = None, step: int = 30, digits: int = 6) -> str:
    """Current TOTP code for the secret."""
    if t is None:
        t = time.time()
    return hotp(secret_b32, int(t // step), digits)


def matched_counter(
    secret_b32: str,
    code: str,
    t: float | None = None,
    step: int = 30,
    digits: int = 6,
    window: int = 1,
) -> int | None:
    """The time step a submitted code belongs to (+/- `window` steps for clock skew), or None.

    The caller records the step to refuse the same code a second time (RFC 6238, section 5.2).
    """
    if not code:
        return None
    if t is None:
        t = time.time()
    counter = int(t // step)
    # Bytes: compare_digest raises TypeError on a non-ASCII str (e.g. fullwidth digits).
    target = str(code).strip().zfill(digits).encode()
    for step_no in range(counter - window, counter + window + 1):
        if hmac.compare_digest(hotp(secret_b32, step_no, digits).encode(), target):
            return step_no
    return None


def verify_totp(
    secret_b32: str,
    code: str,
    t: float | None = None,
    step: int = 30,
    digits: int = 6,
    window: int = 1,
) -> bool:
    """Constant-time check of a submitted code, allowing +/- `window` steps for clock skew."""
    return matched_counter(secret_b32, code, t, step, digits, window) is not None
