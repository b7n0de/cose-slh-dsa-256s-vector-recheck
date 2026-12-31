# cose-slh-dsa-256s-vector-recheck

This repository rechecks the SLH-DSA test vectors in Section 6 and Appendix A of draft-dogru-cose-slh-dsa-256s-01 with two SLH-DSA implementations that the draft does not name.

### What was run

- **Implementations.** [fips205](https://crates.io/crates/fips205) 0.4.1 (Rust, with SHA-2 and SHA-3 from the RustCrypto crates) and [slh-dsa](https://pypi.org/project/slh-dsa/) 0.2.5 (Python, wheel sha256 `8decd7ccd21fa93fcdde921f0bf7097a4f7b36b49b2b68593a5bb79f19cc4f47`). This repository holds no code of either, only their names and versions.
- **Inputs.** `inputs/` holds, for SLH-DSA-SHA2-256s (`sha2`) and SLH-DSA-SHAKE-256s (`shake`), the public key, the signature and the 26 bytes that were signed, as hex. The public key is copied from Section 6 of the draft and the signature from Appendix A; the signature is the last 29,792 bytes of the COSE_Sign1. The signed bytes, which Section 6 also gives, are the COSE Sig_structure of that example: `"Signature1"`, the protected header (`a1013a00010000` for SHA2, `a1013a00010001` for SHAKE), an empty external_aad and the payload `fake`.
- **Key pair.** The draft gives the 96 seed bytes `00` to `5f`. The Rust program derives the whole key pair from them and compares the public key with the draft. The Python program recomputes the public key root from the seeds and compares it with the root in the draft's public key; it signs with the seeds and that root.
- **Seven checks per algorithm and implementation.** The public key root follows from the seeds; the signature verifies with an empty context; deterministic signing reproduces it byte for byte; and four altered inputs are rejected.
- **The four altered inputs.** The last byte of the signature with its lowest bit flipped; the last byte of the signed bytes with its lowest bit flipped; a context of one zero byte instead of the empty context; and the bare payload `fake` instead of the Sig_structure. The logs call the first two "flipped"; both programs XOR the byte with 1.

### Results

- **Rust.** `outputs/rust_fips205_0.4.1.txt`: 14 of 14 checks pass, 0 failed.
- **Python.** `outputs/python_slh-dsa_0.2.5.txt`: 14 of 14 checks pass, 0 failed. The log also shows where the hash functions came from in this run: Python 3.10.12 with OpenSSL 3.0.2, the SHA-256, SHA-512 and SHAKE256 functions that slh-dsa holds are the OpenSSL ones from hashlib, and the one HMAC call of the run returned from OpenSSL, with no call of the pure-Python fallback.
- **Where it ran.** Linux, rustc 1.95.0, without network: the crates and the wheel were fetched beforehand.

### How to run it

- **Rust.** `cd rust && cargo run --release -- ../inputs`. `Cargo.lock` pins fips205 0.4.1 and the versions of its dependencies.
- **Python.** `pip install slh-dsa==0.2.5`, then `python3 python/check_slh_dsa.py inputs`.

Each program prints one line per check and ends with exit code 0 only if all 14 pass.

MIT License, see `LICENSE`.

Assisted by little helpers.
