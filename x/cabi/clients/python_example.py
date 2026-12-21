"""Run from x/cabi with python3 clients/python_example.py."""
from contextlib import contextmanager
import ctypes as c
import sys
from pathlib import Path

build = Path(__file__).resolve().parents[1] / "build"
library = {"darwin": "libjose.dylib", "win32": "jose.dll"}.get(sys.platform, "libjose.so")
lib = c.CDLL(str(build / library))
span = [c.c_char_p, c.c_size_t]
lib.jose_v1_new.argtypes = span * 3
lib.jose_v1_new.restype = c.c_int64
lib.jose_v1_subject.argtypes = [
    c.c_int64, *span, c.POINTER(c.c_char), c.c_size_t
]
lib.jose_v1_subject.restype = c.c_int32
lib.jose_v1_close.argtypes = [c.c_int64]
lib.jose_v1_close.restype = c.c_int32
REJECTED = -3
MAX_BYTES = 16384


@contextmanager
def verifier(key: bytes, issuer: str, audience: str):
    if type(key) is not bytes:
        raise TypeError("expected raw public key bytes")
    if type(issuer) is not str or type(audience) is not str:
        raise TypeError("expected issuer and audience strings")
    iss, aud = issuer.encode(), audience.encode()
    handle = lib.jose_v1_new(key, len(key), iss, len(iss), aud, len(aud))
    if handle <= 0:
        raise ValueError(f"verifier setup failed ({handle})")

    def subject(token: bytes) -> str | None:
        if type(token) is not bytes:
            raise TypeError("expected token bytes")
        out = c.create_string_buffer(MAX_BYTES)
        n = lib.jose_v1_subject(handle, token, len(token), out, len(out))
        if n == REJECTED:
            return None
        if not 0 < n <= len(out):
            raise RuntimeError(f"verification failed ({n})")
        return out[:n].decode()

    try:
        yield subject
    finally:
        if lib.jose_v1_close(handle) != 0:
            raise RuntimeError("close failed")


if __name__ == "__main__":
    raw, *invalid = (build / "tokens").read_bytes().splitlines()
    with verifier((build / "key").read_bytes(), "https://issuer.example", "orders") as check:
        assert check(raw) == "Zoë"
        assert all(check(token) is None for token in invalid)
        assert check(raw + b"\0") is None
    try:
        check(raw)
    except RuntimeError:
        pass
    else:
        raise AssertionError("used a closed verifier")
