"""Stage 1 - create the certificate the audit script uses to sign in to the Pearson tenant.

Why a certificate and not a client secret: the private key is generated here, in memory,
and is stored ONLY in the macOS Keychain. It is never shown on screen, never written to
disk and never copied anywhere. The Pearson app registration only receives the PUBLIC
half (a .cer file), which is useless to an attacker on its own.

Usage (from the repository root, with the virtual environment active):
    python tools/make_cert.py            # first time
    python tools/make_cert.py --replace  # rotation: overwrite the Keychain entry
"""

import argparse
import datetime as dt
import sys
from pathlib import Path

import keyring
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

# Where the private key lives: macOS Keychain, item "chat-with-your-entra" / "pearson-reader-certificate".
# These names are labels, not secrets.
KEYCHAIN_SERVICE = "chat-with-your-entra"
KEYCHAIN_ACCOUNT = "pearson-reader-certificate"

VALID_DAYS = 30  # short on purpose: a forgotten or stolen key expires on its own
COMMON_NAME = "chat-with-your-entra-reader"  # same name as the app registration
PUBLIC_CERT_FILE = Path("chat-with-your-entra-reader-public.cer")  # git-ignored (*.cer)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--replace", action="store_true", help="overwrite an existing Keychain entry")
    args = parser.parse_args()

    # 1. Never overwrite a working key by accident.
    if keyring.get_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT) is not None and not args.replace:
        print("A certificate already exists in the Keychain. Use --replace only for a planned rotation.")
        return 1

    # 2. Key pair: RSA 2048, because the Azure SDK signs its sign-in assertion with RS256.
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    # 3. Self-signed certificate = the public key plus a name and a validity period.
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, COMMON_NAME)])
    now = dt.datetime.now(dt.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)  # issuer = subject -> self-signed (fine for a lab, see Known Issues)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))  # small margin for clock differences
        .not_valid_after(now + dt.timedelta(days=VALID_DAYS))
        .sign(private_key, hashes.SHA256())
    )

    # 4. Private key + certificate in one PEM text: the format CertificateCredential expects.
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),  # protected by the Keychain instead
    )
    public_pem = certificate.public_bytes(serialization.Encoding.PEM)
    keyring.set_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, (private_pem + public_pem).decode())

    # 5. Only the public half goes to disk, for the upload to the app registration.
    PUBLIC_CERT_FILE.write_bytes(public_pem)

    thumbprint = certificate.fingerprint(hashes.SHA1()).hex().upper()  # the portal shows SHA-1
    print(f"Private key stored in the macOS Keychain: {KEYCHAIN_SERVICE} / {KEYCHAIN_ACCOUNT}")
    print(f"Public certificate written to: {PUBLIC_CERT_FILE}  (upload it, then delete the file)")
    print(f"Valid until (UTC): {certificate.not_valid_after_utc:%Y-%m-%d %H:%M}")
    print(f"Thumbprint to compare with the portal: {thumbprint}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
