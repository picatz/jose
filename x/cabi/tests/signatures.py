"""Check native signatures in both directions against Node/OpenSSL."""
import base64
import ctypes as c
import hashlib
import json
from pathlib import Path
import subprocess
import sys

library = {"darwin": "libjose.dylib", "win32": "jose.dll"}.get(sys.platform, "libjose.so")
lib = c.CDLL(str(Path("build", library).resolve()))
span = [c.c_char_p, c.c_size_t]
output = [c.POINTER(c.c_uint8), c.c_size_t]
for name in ("jwk_public", "jwk_thumbprint", "jws_sign", "jws_verify"):
    fn = getattr(lib, "jose_v1_" + name)
    fn.argtypes = span + ([c.c_int32, *span] if name.startswith("jws") else []) + output
    fn.restype = c.c_int32


def call(fn, key, message=None, fmt=1, capacity=16384, error=None):
    buf = (c.c_uint8 * capacity)()
    c.memset(buf, 0xCC, capacity)
    raw = json.dumps(key).encode()
    args = [] if message is None else [fmt, message, len(message)]
    n = fn(raw, len(raw), *args, buf, capacity)
    if error:
        assert n == error and bytes(buf) == b"\xcc" * capacity, (fn.__name__, n)
        return
    assert 0 <= n <= capacity, (fn.__name__, n)
    return bytes(buf[:n])


payload = bytes([0, 255, 46, 128])
results = []
sign = lib.jose_v1_jws_sign
verify = lib.jose_v1_jws_verify
for row in json.loads(subprocess.check_output(["node", "tests/signatures.mjs", "generate"])):
    alg = row["alg"]
    pub = dict(row["pub"], alg=alg)
    priv = dict(row["priv"], alg=alg)
    public = json.loads(call(lib.jose_v1_jwk_public, priv))
    assert public == row["pub"]
    canonical = json.dumps(public, sort_keys=True, separators=(",", ":")).encode()
    expected = base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b"=")
    assert call(lib.jose_v1_jwk_thumbprint, pub) == expected
    call(lib.jose_v1_jwk_thumbprint, priv, error=-1)
    assert call(verify, pub, row["wire"].encode()) == payload
    for fmt in (1, 2):
        wire = call(sign, priv, payload, fmt)
        results.append(dict(alg=alg, pub=row["pub"], wire=wire.decode(), format=fmt))
        assert call(verify, pub, wire, fmt) == payload
        call(verify, pub, wire, fmt, capacity=3, error=-4)
        call(verify, pub, wire[:-1], fmt, error=-3)
        if fmt == 2:
            flat = json.loads(wire)
            general = {"payload": flat.pop("payload"), "signatures": [flat]}
            assert call(verify, pub, json.dumps(general).encode(), fmt) == payload
        call(verify, priv, wire, fmt, error=-1)
        call(sign, dict(priv, use="enc"), payload, fmt, error=-1)
        call(verify, dict(pub, key_ops=["sign"]), wire, fmt, error=-1)
        call(verify, dict(pub, alg="none"), wire, fmt, error=-1)
        assert call(verify, pub, call(sign, priv, b"", fmt), fmt) == b""
subprocess.run(["node", "tests/signatures.mjs", "verify"], input=json.dumps(results).encode(), check=True)
