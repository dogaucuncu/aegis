"""Login hardening tests: Argon2, JWT (HS256/EdDSA), TOTP, and the /api/auth endpoints."""
import concurrent.futures
import time

import pytest
from aegis_crypto import jwt_tokens, keys, passwords, totp


# ---------------- crypto primitives ----------------
def test_argon2_roundtrip():
    h = passwords.hash_password("hunter2")
    assert h != "hunter2"  # never stored in plaintext
    assert passwords.verify_password(h, "hunter2") is True
    assert passwords.verify_password(h, "wrong") is False
    assert passwords.verify_password("not-a-hash", "x") is False  # malformed → False, no raise


def test_jwt_hs256():
    token = jwt_tokens.issue_hs256("alice", "secret", ttl=60, role="admin")
    claims = jwt_tokens.verify_hs256(token, "secret")
    assert claims["sub"] == "alice" and claims["role"] == "admin"
    with pytest.raises(jwt_tokens.JWTError):
        jwt_tokens.verify_hs256(token, "wrong-secret")


def test_jwt_eddsa_reuses_ed25519():
    priv = keys.generate_ed25519()
    token = jwt_tokens.issue_eddsa("bob", priv)
    assert jwt_tokens.verify_eddsa(token, priv.public_key())["sub"] == "bob"


def test_totp_roundtrip():
    secret = totp.generate_secret()
    assert totp.verify_totp(secret, totp.totp_now(secret)) is True
    wrong = totp.hotp(secret, int(time.time() // 30) + 1000)  # far outside the window
    assert totp.verify_totp(secret, wrong) is False


# ---------------- endpoint flow ----------------
def test_register_and_login(client):
    assert client.post("/api/auth/register", json={"username": "neo", "password": "matrix"}).status_code == 200
    r = client.post("/api/auth/login", json={"username": "neo", "password": "matrix"})
    assert r.status_code == 200 and "access_token" in r.json()


def test_login_wrong_password(client):
    client.post("/api/auth/register", json={"username": "trinity", "password": "zion"})
    assert client.post("/api/auth/login", json={"username": "trinity", "password": "nope"}).status_code == 401


def test_account_lockout(client):
    client.post("/api/auth/register", json={"username": "morpheus", "password": "redpill"})
    for _ in range(5):
        client.post("/api/auth/login", json={"username": "morpheus", "password": "bad"})
    # Correct password is now rejected because the account is locked.
    r = client.post("/api/auth/login", json={"username": "morpheus", "password": "redpill"})
    assert r.status_code == 423


def test_totp_second_factor(client):
    reg = client.post(
        "/api/auth/register",
        json={"username": "oracle", "password": "cookies", "enable_totp": True},
    ).json()
    secret = reg["totp_secret"]
    assert secret
    # Password alone is not enough once TOTP is enrolled.
    assert client.post("/api/auth/login", json={"username": "oracle", "password": "cookies"}).status_code == 401
    r = client.post(
        "/api/auth/login",
        json={"username": "oracle", "password": "cookies", "totp": totp.totp_now(secret)},
    )
    assert r.status_code == 200


@pytest.mark.parametrize(
    "name",
    [
        "\u0430dmin",  # Cyrillic a: looks exactly like "admin"
        "admin\u200b",  # zero-width space
        "\u202enimda",  # right-to-left override
        "\uff41dmin",  # fullwidth a
        "admin\n",
        "ad min",
        "",
        "a" * 65,
    ],
)
def test_register_rejects_lookalike_usernames(client, name):
    r = client.post("/api/auth/register", json={"username": name, "password": "x"})
    assert r.status_code == 422


def test_register_rejects_same_name_in_other_case(client):
    assert client.post("/api/auth/register", json={"username": "Admin", "password": "x"}).status_code == 200
    assert client.post("/api/auth/register", json={"username": "admin", "password": "x"}).status_code == 409


def test_attempted_username_is_shown_escaped(client):
    """An invisible character in an attempted name must be visible to the analyst."""
    client.post("/api/auth/login", json={"username": "admin\u200b", "password": "x"})
    assert client.get("/api/events").json()[0]["data"]["username"] == "admin\\u200b"


def test_unknown_user_behaves_like_a_real_one(client, monkeypatch):
    """Neither the lockout status nor the password work may reveal whether an account exists."""
    from app.api import auth_login

    checked = []
    real = auth_login.passwords.verify_password
    monkeypatch.setattr(auth_login.passwords, "verify_password", lambda h, p: checked.append(h) or real(h, p))
    client.post("/api/auth/register", json={"username": "tank", "password": "x"})
    codes = {
        name: [client.post("/api/auth/login", json={"username": name, "password": "bad"}).status_code for _ in range(7)]
        for name in ("tank", "nobody")
    }
    assert codes["tank"] == codes["nobody"] == [401] * 5 + [423] * 2
    assert len(checked) == 10  # an Argon2 check ran for the unknown name too


def test_lockout_holds_under_parallel_guesses(client):
    client.post("/api/auth/register", json={"username": "switch", "password": "right"})

    def guess(_):
        return client.post("/api/auth/login", json={"username": "switch", "password": "bad"}).status_code

    with concurrent.futures.ThreadPoolExecutor(20) as pool:
        codes = list(pool.map(guess, range(20)))
    assert codes.count(401) == 5 and codes.count(423) == 15


def test_last_allowed_attempt_can_still_succeed(client):
    client.post("/api/auth/register", json={"username": "dozer", "password": "right"})
    for _ in range(2):  # the second round proves that success reset the counter
        for _ in range(4):
            client.post("/api/auth/login", json={"username": "dozer", "password": "bad"})
        ok = client.post("/api/auth/login", json={"username": "dozer", "password": "right"})
        assert ok.status_code == 200


def test_totp_code_works_only_once(client):
    secret = client.post(
        "/api/auth/register", json={"username": "apoc", "password": "x", "enable_totp": True}
    ).json()["totp_secret"]
    body = {"username": "apoc", "password": "x", "totp": totp.totp_now(secret)}
    assert client.post("/api/auth/login", json=body).status_code == 200
    assert client.post("/api/auth/login", json=body).status_code == 401
