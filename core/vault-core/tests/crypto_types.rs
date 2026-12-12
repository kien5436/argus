use subtle::ConstantTimeEq;
use vault_core::crypto::device_id::{DeviceId, InvalidDeviceId};
use vault_core::crypto::device_key::DeviceKeyError;
use vault_core::crypto::kdf::KdfError;
use vault_core::crypto::secrets::{MasterPassword, PrivateKey};
use vault_core::utils::encodings::EncodingError;
use vault_core::ErrorKind;

#[test]
fn device_id_accepts_26_char_base32() {
    let id = DeviceId::parse("abcdefghijklmnopqrstuvwxyz").unwrap();
    assert_eq!(id.as_str(), "abcdefghijklmnopqrstuvwxyz");
}

#[test]
fn device_id_rejects_bad_input() {
    assert!(DeviceId::parse("too-short").is_err());
    assert!(DeviceId::parse("ABCDEFGHIJKLMNOPQRSTUVWXYZ2345").is_err());
    assert!(DeviceId::parse("abcdefghijklmnopqrstuvwx!@#$%^").is_err());
    let err = DeviceId::parse("nope").unwrap_err();
    assert_eq!(err, InvalidDeviceId);
    assert!(!format!("{err}").is_empty());
}

#[test]
fn secrets_expose_their_bytes_and_compare_in_constant_time() {
    let a = MasterPassword::new(b"correct horse".to_vec());
    let b = MasterPassword::new(b"correct horse".to_vec());
    let c = MasterPassword::new(b"wrong horse!!".to_vec());
    assert_eq!(a.expose(), b"correct horse");
    assert!(a.ct_eq(&b).unwrap_u8() == 1);
    assert!(a.ct_eq(&c).unwrap_u8() == 0);

    let k = PrivateKey::new(vec![7u8; 32]);
    assert_eq!(k.expose(), &[7u8; 32]);
}

#[test]
fn error_kinds_are_stable_machine_strings() {
    assert_eq!(InvalidDeviceId.kind(), "device_id");
    assert_eq!(InvalidDeviceId.reason(), "id");
    assert_eq!(KdfError::Failed.kind(), "kdf");
    assert_eq!(KdfError::Failed.reason(), "failed");
    let cases: &[(DeviceKeyError, &str)] = &[
        (DeviceKeyError::WrongPassword, "wrong-password"),
        (DeviceKeyError::Corrupt("magic"), "magic"),
        (DeviceKeyError::EmptyPassword, "empty-password"),
        (DeviceKeyError::InvalidPassword, "invalid-password"),
        (DeviceKeyError::Kdf, "kdf"),
        (DeviceKeyError::Io("read device.key"), "read device.key"),
    ];
    for (err, reason) in cases {
        assert_eq!(err.kind(), "device_key");
        assert_eq!(&err.reason(), reason);
    }
    assert_eq!(EncodingError::Base64.kind(), "encodings");
    assert_eq!(EncodingError::Base64.reason(), "base64url");
    assert_eq!(EncodingError::Id("length").reason(), "length");
    for shown in [
        format!("{}", KdfError::Failed),
        format!("{}", EncodingError::Base64),
        format!("{}", EncodingError::Id("length")),
    ] {
        assert!(!shown.is_empty());
    }
}

#[test]
fn secrets_never_print_their_contents() {
    let pw = MasterPassword::new(b"hunter2".to_vec());
    for shown in [format!("{pw:?}"), format!("{pw}")] {
        assert!(!shown.contains("hunter2"), "leak in {shown:?}");
    }
    let k = PrivateKey::new(vec![9u8; 32]);
    assert_eq!(format!("{k:?}"), "[redacted]");
}
