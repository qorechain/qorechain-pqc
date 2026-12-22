// Key structure rule (version 2) through the public API: the shared vectors
// (verdicts computed by the chain), scope, and encapsulate refusing what the
// rule refuses (ML-KEM-1024). The key structure probe bytes are checked by
// the unit test in src/key_structure.rs.
use qorechain_pqc::{is_weak_public_key, mldsa, mlkem};
use serde_json::Value;
use std::fs;

#[test]
fn shared_vectors() {
    let p = format!(
        "{}/../vectors/key-structure-v2.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let data: Value = serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap();
    for v in data["vectors"].as_array().unwrap() {
        let name = v["Name"].as_str().unwrap();
        let pk = hex::decode(v["PublicKey"].as_str().unwrap()).unwrap();
        let weak = v["WeakV2"].as_bool().unwrap();
        match v["Algorithm"].as_str().unwrap() {
            "ML-DSA-65" => assert_eq!(mldsa::ml_dsa_65::is_weak_public_key(&pk), weak, "{name}"),
            "ML-DSA-87" => assert_eq!(mldsa::ml_dsa_87::is_weak_public_key(&pk), weak, "{name}"),
            "ML-KEM-1024" => {
                assert_eq!(mlkem::ml_kem_1024::is_weak_public_key(&pk), weak, "{name}");
                assert_eq!(
                    mlkem::ml_kem_1024::encapsulate(&pk).is_err(),
                    weak,
                    "{name}"
                );
            }
            other => panic!("{name}: unexpected algorithm {other}"),
        }
    }
}

fn t1_all_512(len: usize) -> Vec<u8> {
    let mut pk = vec![0u8; 32];
    while pk.len() < len {
        pk.extend_from_slice(&[0x00, 0x02, 0x08, 0x20, 0x80]);
    }
    pk
}

#[test]
fn scope() {
    assert!(is_weak_public_key("ml-dsa-87", &t1_all_512(2592)));
    assert!(is_weak_public_key("ml-dsa-65", &t1_all_512(1952)));
    assert!(!is_weak_public_key("ml-dsa-44", &t1_all_512(1312)));
    assert!(!mldsa::ml_dsa_44::is_weak_public_key(&t1_all_512(1312)));
    assert!(!is_weak_public_key("ml-dsa-87", &t1_all_512(2592)[1..]));
    assert!(!is_weak_public_key("ML-DSA-99", &t1_all_512(2592)));
    let mut ek = vec![0u8; 1184];
    ek[0] = 1;
    assert!(!mlkem::ml_kem_768::is_weak_public_key(&ek));
}

#[test]
fn honest_keys_are_not_weak() {
    assert!(!mldsa::ml_dsa_44::is_weak_public_key(
        &mldsa::ml_dsa_44::keygen().unwrap().0
    ));
    assert!(!mldsa::ml_dsa_65::is_weak_public_key(
        &mldsa::ml_dsa_65::keygen().unwrap().0
    ));
    assert!(!mldsa::ml_dsa_87::is_weak_public_key(
        &mldsa::ml_dsa_87::keygen().unwrap().0
    ));
    assert!(!mlkem::ml_kem_512::is_weak_public_key(
        &mlkem::ml_kem_512::keygen().unwrap().0
    ));
    assert!(!mlkem::ml_kem_768::is_weak_public_key(
        &mlkem::ml_kem_768::keygen().unwrap().0
    ));
    assert!(!mlkem::ml_kem_1024::is_weak_public_key(
        &mlkem::ml_kem_1024::keygen().unwrap().0
    ));
}
