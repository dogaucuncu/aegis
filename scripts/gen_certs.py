"""Generates self-signed CA + server + client certificates for mTLS.

Output (certs/):
  ca.pem / ca.key            root certificate authority
  server.pem / server.key    server (CN=localhost, SAN: localhost,127.0.0.1)
  client.pem / client.key    agent client certificate

Run the server with mTLS:
  uvicorn app.main:app --port 8443 \
    --ssl-keyfile ../certs/server.key --ssl-certfile ../certs/server.pem \
    --ssl-ca-certs ../certs/ca.pem --ssl-cert-reqs 2
"""
import datetime as dt
import ipaddress
from pathlib import Path

from aegis_crypto.keys import write_secret
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CERTS = Path(__file__).resolve().parent.parent / "certs"


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _save_key(key, path):
    write_secret(
        path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )


def _save_cert(cert, path):
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _usage(**allowed):
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
             "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    return x509.KeyUsage(**{name: allowed.get(name, False) for name in names})


def _certificate(name, key, issuer=None, issuer_key=None, extensions=()):
    """Signed by `issuer`, or by itself. Since version 3.13 Python refuses a certificate that does not name
    the key of its issuer, and a CA that does not say what it may be used for."""
    now = dt.datetime.now(dt.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer_key = issuer_key or key
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=825))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False
        )
    )
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical)
    return builder.sign(issuer_key, hashes.SHA256())


def main():
    CERTS.mkdir(parents=True, exist_ok=True)

    ca_key = _key()
    ca_cert = _certificate("Aegis Dev CA", ca_key, extensions=[
        (x509.BasicConstraints(ca=True, path_length=None), True),
        (_usage(key_cert_sign=True, crl_sign=True), True),
    ])
    _save_key(ca_key, CERTS / "ca.key")
    _save_cert(ca_cert, CERTS / "ca.pem")

    names = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    for file, name, purpose, extra in [
        ("server", "localhost", ExtendedKeyUsageOID.SERVER_AUTH, [(x509.SubjectAlternativeName(names), False)]),
        ("client", "aegis-agent", ExtendedKeyUsageOID.CLIENT_AUTH, []),
    ]:
        key = _key()
        cert = _certificate(name, key, ca_cert, ca_key, extensions=[
            (x509.BasicConstraints(ca=False, path_length=None), True),
            (_usage(digital_signature=True, key_encipherment=True), True),
            (x509.ExtendedKeyUsage([purpose]), False),
            *extra,
        ])
        _save_key(key, CERTS / f"{file}.key")
        _save_cert(cert, CERTS / f"{file}.pem")

    print(f"[gen_certs] Certificates generated: {CERTS}")
    for f in ["ca.pem", "server.pem", "server.key", "client.pem", "client.key"]:
        print(f"  {f}")


if __name__ == "__main__":
    main()
