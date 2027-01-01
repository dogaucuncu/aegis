"""Key generation, saving and loading.

- Ed25519 signing key pair (PEM)
- AES-256 symmetric key (base64)

Note (Phase 2, dev-grade): the AES key is assumed to be pre-shared between agent and
server. In production, deriving a per-session key via ECDH is recommended.
"""
import base64
import datetime as dt
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)


def _for_the_owner(path, flags):
    return os.open(path, flags, 0o600)


def write_secret(path: str | Path, data: bytes) -> None:
    """Write a file that only its owner can read. Windows has no such bits: there the folder decides."""
    with open(path, "wb", opener=_for_the_owner) as f:
        os.chmod(path, 0o600)  # one that is already there would keep its old mode
        f.write(data)


def generate_ed25519() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def save_private_key(key: Ed25519PrivateKey, path: str | Path) -> None:
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    write_secret(path, pem)


def save_public_key(key: Ed25519PrivateKey, path: str | Path) -> None:
    pub = key.public_key()
    pem = pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    Path(path).write_bytes(pem)


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    return serialization.load_pem_public_key(Path(path).read_bytes())


# --- X25519 (ECDH key exchange) ---
def generate_x25519() -> X25519PrivateKey:
    return X25519PrivateKey.generate()


def save_x25519_private(key: X25519PrivateKey, path: str | Path) -> None:
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    write_secret(path, pem)


def save_x25519_public(key: X25519PrivateKey, path: str | Path) -> None:
    pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    Path(path).write_bytes(pem)


def load_x25519_private(path: str | Path) -> X25519PrivateKey:
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def load_x25519_public(path: str | Path) -> X25519PublicKey:
    return serialization.load_pem_public_key(Path(path).read_bytes())


def rotate_x25519(priv_path: str | Path, pub_path: str | Path) -> X25519PrivateKey:
    """Archive the existing X25519 keypair (timestamped .bak) and write a fresh one.

    Returns the new private key. Peers that pinned/cached the old public key must refresh it
    (Milestone 4 key-rotation hygiene).
    """
    priv_path, pub_path = Path(priv_path), Path(pub_path)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for p in (priv_path, pub_path):
        if p.exists():
            archived = p.replace(p.with_name(p.name + f".{stamp}.bak"))
            if p == priv_path:
                archived.chmod(0o600)
    new = generate_x25519()
    save_x25519_private(new, priv_path)
    save_x25519_public(new, pub_path)
    return new


def generate_aes_key() -> bytes:
    return os.urandom(32)  # AES-256 (now only for tests/tools)


def save_aes_key(key: bytes, path: str | Path) -> None:
    write_secret(path, base64.b64encode(key))


def load_aes_key(path: str | Path) -> bytes:
    return base64.b64decode(Path(path).read_text(encoding="utf-8"))
