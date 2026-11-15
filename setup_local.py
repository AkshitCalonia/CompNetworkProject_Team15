"""Generate local-only credentials for the educational file-transfer demo.
NEVER commit generated credentials to GitHub.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import ipaddress
import secrets
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
now = datetime.now(timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=14))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost'),
                                                    x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), critical=False)
        .sign(key, hashes.SHA256()))
Path('key.pem').write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
Path('cert.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
Path('transfer_key.txt').write_text(secrets.token_hex(32), encoding='utf-8')
print('Created local TLS certificate and a temporary UDP key.')
print('IMPORTANT: key.pem and transfer_key.txt are private and excluded by .gitignore.')
