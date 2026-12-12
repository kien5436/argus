use vault_core::utils::encodings::{b64u_decode, b64u_encode, generate_id, validate_id};

#[test]
fn validate_id_accepts_26_char_lowercase_base32() {
    assert!(validate_id("abcdefghijklmnopqrstuvwxyz").is_ok());
    assert!(validate_id("23456723456723456723456723").is_ok());
}

#[test]
fn validate_id_rejects_bad_input() {
    assert!(validate_id("too-short").is_err());
    assert!(validate_id("abcdefghijklmnopqrstuvwxyz234567").is_err());
    assert!(validate_id("ABCDEFGHIJKLMNOPQRSTUVWXYZ").is_err());
    assert!(validate_id("abcdefghijklmnopqrstuvw019").is_err());
    assert!(validate_id("abcdefghijklmnopqrstuvw!@#").is_err());
    assert!(validate_id("").is_err());
}

#[test]
fn generated_ids_are_valid_and_unique() {
    let mut rng = rand::rng();
    let a = generate_id(&mut rng);
    let b = generate_id(&mut rng);
    assert!(validate_id(&a).is_ok());
    assert!(validate_id(&b).is_ok());
    assert_ne!(a, b);
}

#[test]
fn b64u_round_trips_without_padding() {
    let bytes: Vec<u8> = (0u8..=255u8).collect();
    let encoded = b64u_encode(&bytes);
    assert!(!encoded.contains('='));
    assert_eq!(b64u_decode(&encoded).unwrap(), bytes);
    assert_eq!(b64u_encode(&[]), "");
    assert!(b64u_decode("!!!").is_err());
}
