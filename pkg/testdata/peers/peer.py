from base64 import b64decode, b64encode, urlsafe_b64decode, urlsafe_b64encode

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key


def encode(data):
    return urlsafe_b64encode(data).rstrip(b"=")


key = load_der_public_key(b64decode(input()))
if not isinstance(key, mldsa.MLDSA65PublicKey):
    raise ValueError("expected ML-DSA-65")
header, claims, signature = input().encode("ascii").split(b".")
try:
    key.verify(urlsafe_b64decode(signature + b"=" * (-len(signature) % 4)), header + b"." + claims)
except InvalidSignature:
    raise SystemExit(3)

private = mldsa.MLDSA65PrivateKey.generate()
public = private.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
message = encode(b'{"typ":"application/at+jwt","alg":"ML-DSA-65"}') + b"." + claims
print(b64encode(public).decode("ascii"))
print((message + b"." + encode(private.sign(message))).decode("ascii"))
