"""Milestone 4 crypto tests: cert-pin helpers and X25519 key rotation."""
import hashlib
import os
import stat

import pytest
from aegis_crypto import keys, tlspin

posix_only = pytest.mark.skipif(os.name == "nt", reason="Windows has no such permission bits")


def test_cert_sha256_matches_hashlib():
    der = b"\x30\x82demo-der-bytes"
    assert tlspin.cert_sha256(der) == hashlib.sha256(der).hexdigest()


def test_verify_pin_match_and_mismatch(monkeypatch):
    fixed = "ab" * 32
    monkeypatch.setattr(tlspin, "get_server_cert_sha256", lambda *a, **k: fixed)
    assert tlspin.verify_pin("h", 443, fixed.upper()) is True       # case-insensitive
    assert tlspin.verify_pin("h", 443, "cd" * 32) is False


def test_rotate_x25519_archives_old_and_writes_new(tmp_path):
    priv, pub = tmp_path / "s.key", tmp_path / "s.pub"
    original = keys.generate_x25519()
    keys.save_x25519_private(original, priv)
    keys.save_x25519_public(original, pub)
    old_pub_bytes = pub.read_bytes()

    keys.rotate_x25519(priv, pub)

    assert pub.read_bytes() != old_pub_bytes               # a fresh key was written
    backups = list(tmp_path.glob("s.pub.*.bak"))
    assert len(backups) == 1 and backups[0].read_bytes() == old_pub_bytes  # old key archived
    keys.load_x25519_private(priv)  # the new private key loads cleanly


def _mode(path):
    return oct(stat.S_IMODE(path.stat().st_mode))


@posix_only
@pytest.mark.parametrize("save", [
    lambda path: keys.save_private_key(keys.generate_ed25519(), path),
    lambda path: keys.save_x25519_private(keys.generate_x25519(), path),
    lambda path: keys.save_aes_key(keys.generate_aes_key(), path),
], ids=["ed25519", "x25519", "aes"])
def test_secret_keys_can_be_read_by_their_owner_only(tmp_path, save):
    fresh, older = tmp_path / "fresh.key", tmp_path / "older.key"
    older.write_text("written by an older version")
    older.chmod(0o644)
    for path in (fresh, older):
        save(path)
        assert _mode(path) == "0o600"


@posix_only
def test_rotation_locks_the_archived_key_as_well(tmp_path):
    priv, pub = tmp_path / "s.key", tmp_path / "s.pub"
    original = keys.generate_x25519()
    keys.save_x25519_private(original, priv)
    keys.save_x25519_public(original, pub)
    priv.chmod(0o644)  # as the older version left it
    keys.rotate_x25519(priv, pub)
    (archived,) = tmp_path.glob("s.key.*.bak")
    assert (_mode(priv), _mode(archived)) == ("0o600", "0o600")


@posix_only
def test_certificate_keys_can_be_read_by_their_owner_only(tmp_path, monkeypatch):
    import gen_certs

    monkeypatch.setattr(gen_certs, "CERTS", tmp_path)
    gen_certs.main()
    assert {p.name: _mode(p) for p in tmp_path.glob("*.key")} == dict.fromkeys(
        ("ca.key", "server.key", "client.key"), "0o600")
