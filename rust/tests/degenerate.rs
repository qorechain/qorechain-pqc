// ML-DSA public keys whose t1 part (every byte after the 32-byte rho) is all
// zero: verify refuses them and is_degenerate_public_key flags them, using the
// shared cases in ../vectors/ml-dsa-degenerate.json. Valid keys are unaffected.
use serde_json::Value;
use std::fs;

fn load(name: &str) -> Value {
    let p = format!("{}/../vectors/{}", env!("CARGO_MANIFEST_DIR"), name);
    serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap()
}
fn hb(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}
fn cases(alg: &str) -> Vec<Value> {
    load("ml-dsa-degenerate.json")["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["algorithm"] == alg)
        .cloned()
        .collect()
}

macro_rules! degenerate_tests {
    ($name:ident, $alg:expr, $level:path) => {
        mod $name {
            use super::*;
            use $level as s;

            #[test]
            fn vectors_cover_both_kinds() {
                let mut kinds: Vec<String> =
                    cases($alg).iter().map(|c| c["kind"].as_str().unwrap().to_string()).collect();
                kinds.sort();
                assert_eq!(kinds, vec!["all-zero", "zero-t1"]);
            }

            #[test]
            fn verify_refuses() {
                for c in cases($alg) {
                    assert!(
                        !s::verify(&hb(&c, "publicKey"), &hb(&c, "message"), &hb(&c, "signature")),
                        "{} {} must not verify",
                        $alg,
                        c["kind"]
                    );
                }
            }

            #[test]
            fn is_degenerate_public_key_flags() {
                for c in cases($alg) {
                    assert!(s::is_degenerate_public_key(&hb(&c, "publicKey")), "{} {}", $alg, c["kind"]);
                }
            }

            #[test]
            fn valid_keys_unaffected() {
                for v in load(&format!("{}.json", $alg))["cases"].as_array().unwrap() {
                    assert!(!s::is_degenerate_public_key(&hb(v, "publicKey")));
                    assert!(s::verify(&hb(v, "publicKey"), &hb(v, "message"), &hb(v, "signature")));
                }
                let (pk, _) = s::keygen().unwrap();
                assert!(!s::is_degenerate_public_key(&pk));
                let zero = hb(
                    cases($alg).iter().find(|c| c["kind"] == "zero-t1").unwrap(),
                    "publicKey",
                );
                // wrong length: not judged here (verify refuses it on length)
                assert!(!s::is_degenerate_public_key(&zero[..zero.len() - 1]));
                let mut one = zero.clone();
                *one.last_mut().unwrap() = 1;
                assert!(!s::is_degenerate_public_key(&one));
            }
        }
    };
}

degenerate_tests!(ml_dsa_44, "ml-dsa-44", qorechain_pqc::mldsa::ml_dsa_44);
degenerate_tests!(ml_dsa_65, "ml-dsa-65", qorechain_pqc::mldsa::ml_dsa_65);
degenerate_tests!(ml_dsa_87, "ml-dsa-87", qorechain_pqc::mldsa::ml_dsa_87);
