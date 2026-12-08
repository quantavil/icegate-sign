"""BE/SB/TXT/XML signing in the nCode text format (ICEGATE's "Text or XML" signer).

Reproduces nCode's signTextFiles/signTextSHA2 (`SigningServiceSHA2.signSHA2`):
computes SHA-256 of the trimmed text, then tries RSA PKCS#1 v1.5 with SHA-1 over
that digest and falls back to SHA-256 over that digest when the token rejects SHA-1.
XML gets no special treatment from nCode: the tags are simply appended after the document.
Bytes are signed as they are on disk.
"""
import base64
import hashlib
import re

import pkcs11
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

VERSION = "V-NCODE_01.05.2013"
# nCode refuses input containing any of these (isInputFilefilesigned).
_MARKERS = (b"<START-SIGNATURE>", b"</START-SIGNATURE>", b"<START-CERTIFICATE>", b"</START-CERTIFICATE>", b"</SIGNER-VERSION>")
_SIGNED = re.compile(rb"(.*?)\n<START-SIGNATURE>(.*?)</START-SIGNATURE>\n<START-CERTIFICATE>(.*?)</START-CERTIFICATE>\n"
                     rb"<SIGNER-VERSION>" + re.escape(VERSION.encode()) + rb"</SIGNER-VERSION>", re.S)
_HASHES = (
    ("sha1", hashlib.sha1, hashes.SHA1),
    ("sha256", hashlib.sha256, hashes.SHA256),
)


def check(data: bytes) -> bytes:
    """Return the trimmed text nCode would sign, or raise ValueError."""
    text = data.strip(bytes(range(33)))
    if not text:
        raise ValueError("file is empty")
    if b"\0" in text:
        raise ValueError("binary file (contains NUL bytes)")
    if any(m in text for m in _MARKERS):
        raise ValueError("file already signed")
    return text


def sign(data: bytes, key) -> bytes:
    """`key` has cert_der and sign_hashed(hash_name, digest)."""
    text = check(data)
    inner = hashlib.sha256(text).digest()
    last = None
    for name, make_hash, _ in _HASHES:
        try:
            sig = key.sign_hashed(name, make_hash(inner).digest())
            break
        except pkcs11.PKCS11Error as e:
            last = e
    else:
        raise last
    b64 = base64.b64encode
    return (text + b"\n<START-SIGNATURE>" + b64(sig) + b"</START-SIGNATURE>\n"
            b"<START-CERTIFICATE>" + b64(key.cert_der) + b"</START-CERTIFICATE>\n"
            b"<SIGNER-VERSION>" + VERSION.encode() + b"</SIGNER-VERSION>")


def verify(signed: bytes) -> bytes:
    """Check a signed file against its embedded certificate; return the body. Raises ValueError."""
    m = _SIGNED.fullmatch(signed)
    if not m:
        raise ValueError("not an nCode-signed text file")
    try:
        sig, der = base64.b64decode(m[2], validate=True), base64.b64decode(m[3], validate=True)
        pub = x509.load_der_x509_certificate(der).public_key()
        if not isinstance(pub, rsa.RSAPublicKey):
            raise ValueError("signer certificate is not RSA")
        inner = hashlib.sha256(m[1]).digest()
    except Exception as e:
        raise ValueError(f"signature invalid: {e}") from e
    last = None
    for _, make_hash, alg in _HASHES:
        try:
            pub.verify(sig, make_hash(inner).digest(), padding.PKCS1v15(), Prehashed(alg()))
            return m[1]
        except InvalidSignature as e:
            last = e
    raise ValueError(f"signature invalid: {last}") from last
