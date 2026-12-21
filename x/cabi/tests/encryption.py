"""Exercise native JWE and cross-check compact RSA-OAEP-256 with Node."""
import ctypes as c
import json
from pathlib import Path
import subprocess
import sys

library = {"darwin": "libjose.dylib", "win32": "jose.dll"}.get(sys.platform, "libjose.so")
lib = c.CDLL(str(Path("build", library).resolve()))
span = [c.c_char_p, c.c_size_t]
output = [c.POINTER(c.c_uint8), c.c_size_t]
encrypt = lib.jose_v1_jwe_encrypt
decrypt = lib.jose_v1_jwe_decrypt
for fn in (encrypt, decrypt):
    fn.argtypes = span + [c.c_int32] + span + span + output
    fn.restype = c.c_int32


def call(fn, key, data, fmt=1, aad=None, capacity=4096, error=None):
    buf = (c.c_uint8 * capacity)()
    c.memset(buf, 0xCC, capacity)
    raw = json.dumps(key).encode()
    n = fn(raw, len(raw), fmt, data, len(data), aad, len(aad or b""), buf, capacity)
    if error:
        assert n == error and bytes(buf) == b"\xcc" * capacity, (fn.__name__, n)
        return
    assert 0 <= n <= capacity, (fn.__name__, n)
    return bytes(buf[:n])


node = ["node", "tests/encryption.mjs"]
payload = bytes([0, 255, 46, 128])
for pair in json.loads(subprocess.check_output(node + ["generate"])):
    rsa = pair["pub"]["kty"] == "RSA"
    for alg in (["RSA-OAEP-256"] if rsa else [
            "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"]):
        pub = dict(pair["pub"], alg=alg, use="enc", key_ops=["wrapKey" if rsa else "deriveKey"])
        priv = dict(pair["priv"], alg=alg, use="enc", key_ops=["unwrapKey" if rsa else "deriveKey"])
        wire = call(encrypt, pub, payload)
        if rsa:
            assert call(decrypt, priv, pair["wire"].encode()) == payload
            subprocess.run(node, input=json.dumps(dict(priv=pair["priv"], wire=wire.decode())).encode(),
                           check=True)
        assert call(decrypt, priv, wire) == payload
        call(decrypt, priv, wire, capacity=3, error=-4)
        call(decrypt, priv, wire[:-2] + (b"A" if wire[-2] != 65 else b"B") + wire[-1:], error=-3)
        call(encrypt, pub, payload, aad=b"", error=-1)
        call(encrypt, dict(pub, use="sig"), payload, error=-1)
        call(encrypt, dict(pub, key_ops=["verify"]), payload, error=-1)
        call(encrypt, dict(pub, alg="ES256"), payload, error=-1)
        call(encrypt, priv, payload, error=-1)
        for aad in (None, b"", b"tenant\0id"):
            data = payload if aad is not None else b""
            wire = call(encrypt, pub, data, 2, aad)
            assert call(decrypt, priv, wire, 2, aad) == data
            call(decrypt, priv, wire, 2, b"" if aad is None else None, error=-3)
            call(decrypt, priv, wire, 2, b"other", error=-3)
print("JWE interop passed")
