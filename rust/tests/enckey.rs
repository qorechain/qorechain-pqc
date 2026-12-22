// ML-KEM encapsulation keys: ByteEncode12(t_hat) || rho. encapsulate refuses a
// key whose t_hat part is all zero; the FIPS 203 modulus check still applies.
// At ML-KEM-512 / 768 a key with any non-zero t_hat byte is accepted; at
// ML-KEM-1024 the key structure rule applies (tests/key_structure.rs).
use qorechain_pqc::mlkem;

fn zero_t_hat_key(len: usize) -> Vec<u8> {
    let mut ek = vec![0u8; len];
    for (i, b) in ek.iter_mut().enumerate().skip(len - 32) {
        *b = i as u8; // arbitrary rho
    }
    ek
}

macro_rules! enckey_tests {
    ($name:ident, $level:path) => {
        mod $name {
            use super::*;
            use $level as k;

            #[test]
            fn refuses_zero_t_hat() {
                assert!(k::encapsulate(&zero_t_hat_key(k::PUBLIC_KEY_LEN)).is_err());
                assert!(k::encapsulate(&vec![0u8; k::PUBLIC_KEY_LEN]).is_err());
            }

            #[test]
            fn one_non_zero_coefficient() {
                let mut ek = zero_t_hat_key(k::PUBLIC_KEY_LEN);
                ek[0] = 1;
                // Only ML-KEM-1024 applies the key structure rule.
                assert_eq!(k::encapsulate(&ek).is_ok(), k::PUBLIC_KEY_LEN != 1568);
            }

            #[test]
            fn keeps_modulus_check() {
                // An honest key with its first coefficient set to 4095 >= q:
                // the key structure rule passes it, the FIPS 203 modulus check
                // does not.
                let (mut ek, _) = k::keygen().unwrap();
                ek[0] = 0xff;
                ek[1] |= 0x0f;
                assert!(!k::is_weak_public_key(&ek));
                assert!(k::encapsulate(&ek).is_err());
            }

            #[test]
            fn round_trip() {
                let (pk, sk) = k::keygen().unwrap();
                let (ct, ss) = k::encapsulate(&pk).unwrap();
                assert_eq!(k::decapsulate(&sk, &ct).unwrap(), ss);
            }
        }
    };
}

enckey_tests!(ml_kem_512, mlkem::ml_kem_512);
enckey_tests!(ml_kem_768, mlkem::ml_kem_768);
enckey_tests!(ml_kem_1024, mlkem::ml_kem_1024);
