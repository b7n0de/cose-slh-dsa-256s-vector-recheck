// Recheck of the SLH-DSA test vectors in draft-dogru-cose-slh-dsa-256s-01, Appendix A, with the fips205 crate.
// Input: a folder with pub_<set>.hex, sig_<set>.hex and tbs_<set>.hex for set in sha2 and shake.
// Output: one line per check, OK or FAIL, and a summary line. Exit code 0 only if every check passes.
use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use std::{env, fs};

fn hex(path: &str) -> Vec<u8> {
    let t = fs::read_to_string(path).expect("read input");
    let t = t.trim();
    (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).expect("hex")).collect()
}

macro_rules! check_set {
    ($m:ident, $set:expr, $dir:expr, $failed:ident) => {{
        use fips205::$m as p;
        let pub_bytes = hex(&format!("{}/pub_{}.hex", $dir, $set));
        let sig_bytes = hex(&format!("{}/sig_{}.hex", $dir, $set));
        let tbs = hex(&format!("{}/tbs_{}.hex", $dir, $set));
        // The draft derives the key pair from the 96 seed bytes 0x00..0x5f (SK.seed, SK.prf, PK.seed).
        let seed: Vec<u8> = (0u8..0x60).collect();
        let (a, b, c): ([u8; 32], [u8; 32], [u8; 32]) =
            (seed[0..32].try_into().unwrap(), seed[32..64].try_into().unwrap(), seed[64..96].try_into().unwrap());
        let (pk, sk) = p::KG::keygen_with_seeds(&a, &b, &c);
        let mut check = |name: &str, ok: bool| {
            println!("{} {} {}", if ok { "OK  " } else { "FAIL" }, $set, name);
            if !ok { $failed += 1; }
        };
        check("public key from the seed equals the draft", pk.clone().into_bytes().to_vec() == pub_bytes);
        let sig: [u8; 29792] = sig_bytes.clone().try_into().expect("29792 bytes");
        check("signature verifies over ToBeSigned, empty context", pk.verify(&tbs, &sig, b""));
        let again = sk.try_sign(&tbs, b"", false).expect("sign");
        check("deterministic re-signing gives the same bytes", again.to_vec() == sig_bytes);
        let mut s2 = sig; s2[29791] ^= 1;
        check("last signature byte flipped, rejected", !pk.verify(&tbs, &s2, b""));
        let mut t2 = tbs.clone(); let n = t2.len(); t2[n - 1] ^= 1;
        check("last ToBeSigned byte flipped, rejected", !pk.verify(&t2, &sig, b""));
        check("context of one zero byte instead of empty, rejected", !pk.verify(&tbs, &sig, &[0u8]));
        check("bare payload \"fake\" instead of ToBeSigned, rejected", !pk.verify(b"fake", &sig, b""));
    }};
}

fn main() {
    let dir = env::args().nth(1).expect("input folder");
    let mut failed = 0;
    check_set!(slh_dsa_sha2_256s, "sha2", dir, failed);
    check_set!(slh_dsa_shake_256s, "shake", dir, failed);
    println!("RESULT fips205 0.4.1: {} failed", failed);
    std::process::exit(if failed == 0 { 0 } else { 1 });
}
