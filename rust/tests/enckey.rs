// ML-KEM encapsulation keys: ByteEncode12(t_hat) || rho. encapsulate refuses a
// key whose t_hat part is all zero; the FIPS 203 modulus check still applies,
// and a key with any non-zero t_hat byte is accepted.
use qorechain_pqc::mlkem;

fn zero_t_hat_key(len: usize) -> Vec<u8> {
    let mut ek = vec![0u8; len];
    for i in len - 32..len {
        ek[i] = i as u8; // arbitrary rho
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
            fn accepts_one_non_zero_coefficient() {
                let mut ek = zero_t_hat_key(k::PUBLIC_KEY_LEN);
                ek[0] = 1;
                assert!(k::encapsulate(&ek).is_ok());
            }

            #[test]
            fn keeps_modulus_check() {
                let mut ek = zero_t_hat_key(k::PUBLIC_KEY_LEN);
                ek[0] = 0xff;
                ek[1] = 0x0f; // first coefficient 4095 >= q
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
