"""Recheck of the SLH-DSA test vectors in draft-dogru-cose-slh-dsa-256s-01, Appendix A, with the slh-dsa package from PyPI.
Usage: python3 check_slh_dsa.py <input folder with pub_, sig_, tbs_<set>.hex>
Output: one line per check, OK or FAIL, and a summary line. Exit code 0 only if every check passes."""
import sys

import slhdsa
import slhdsa.lowlevel.slhdsa as low
from slhdsa import PublicKey, SecretKey

folder = sys.argv[1]
failed = 0


def read(name):
    with open("%s/%s.hex" % (folder, name)) as f:
        return bytes.fromhex(f.read().strip())


def check(name, ok):
    global failed
    failed += not ok
    print("%s %s" % ("OK  " if ok else "FAIL", name), flush=True)


print("library slh-dsa", slhdsa.__version__)
# slh-dsa takes SHA-256, SHA-512 and SHAKE256 from hashlib and HMAC from hmac.digest. Show what backs them in this run:
# the hash constructors slh-dsa itself holds, and every hmac.digest call that actually reached OpenSSL, counted while the checks run.
import hashlib
import hmac
import platform
import ssl
import slhdsa.lowlevel.parameters as low_params
print("python", platform.python_version(), "|", ssl.OPENSSL_VERSION)
for name in ("sha256", "sha512", "shake_256"):
    held = getattr(low_params, name)
    print("slh-dsa holds %s = %s, the same object as hashlib.%s: %s" % (name, held.__name__, name, held is getattr(hashlib, name)))
openssl = getattr(hmac, "_hashopenssl", None)
hmac_calls = {"openssl": 0}
if openssl is not None:
    real_hmac_digest = openssl.hmac_digest

    def counted_hmac_digest(key, msg, digest):
        result = real_hmac_digest(key, msg, digest)
        hmac_calls["openssl"] += 1
        return result
    openssl.hmac_digest = counted_hmac_digest
# If OpenSSL refused a digest, hmac.digest would fall back to pure-Python HMAC built on hashlib.new; count those calls too.
hmac_fallback = {"calls": 0}
real_hashlib_new = hashlib.new


def counted_hashlib_new(*args, **kwargs):
    hmac_fallback["calls"] += 1
    return real_hashlib_new(*args, **kwargs)


hashlib.new = counted_hashlib_new
for name, params in (("sha2", slhdsa.sha2_256s), ("shake", slhdsa.shake_256s)):
    pub, sig, tbs = read("pub_" + name), read("sig_" + name), read("tbs_" + name)
    seed = bytes(range(0x60))   # SK.seed, SK.prf, PK.seed as in the draft
    secret = (seed[0:32], seed[32:64], seed[64:96], pub[32:])
    check("%s PK.root recomputed from SK.seed and PK.seed equals the draft" % name, low.validate_secretkey(secret, params))
    pk = PublicKey.from_digest(pub, params)
    check("%s signature verifies over ToBeSigned, empty context" % name, pk.verify_pure(tbs, sig, b""))
    again = SecretKey(secret, params).sign_pure(tbs, randomize=False, ctx=b"")
    check("%s deterministic re-signing gives the same bytes" % name, again == sig)
    check("%s last signature byte flipped, rejected" % name, not pk.verify_pure(tbs, sig[:-1] + bytes([sig[-1] ^ 1]), b""))
    check("%s last ToBeSigned byte flipped, rejected" % name, not pk.verify_pure(tbs[:-1] + bytes([tbs[-1] ^ 1]), sig, b""))
    check("%s context of one zero byte instead of empty, rejected" % name, not pk.verify_pure(tbs, sig, b"\x00"))
    check('%s bare payload "fake" instead of ToBeSigned, rejected' % name, not pk.verify_pure(b"fake", sig, b""))
print("hmac.digest calls that returned from OpenSSL: %d; calls of hashlib.new, which the pure-Python fallback would use: %d" % (hmac_calls["openssl"], hmac_fallback["calls"]))
print("RESULT slh-dsa %s: %d failed" % (slhdsa.__version__, failed))
sys.exit(1 if failed else 0)
