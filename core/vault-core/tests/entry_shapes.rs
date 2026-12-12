use vault_core::entry::{Algorithm, Entry};

fn ts() -> String {
    "2026-11-19T09:00:00Z".to_owned()
}

#[test]
fn credential_requires_name_or_url() {
    let bad = Entry::new_credential("a", &ts(), "", "", "u", "p", "n");
    assert!(bad.is_err(), "empty name+url must be rejected");
    let ok = Entry::new_credential("a", &ts(), "Personal Google", "", "u", "p", "n");
    assert!(ok.is_ok());
}

#[test]
fn note_round_trips_through_json() {
    let e = Entry::new_note("a", &ts(), "receipt", "content").unwrap();
    let json = e.to_json().unwrap();
    let back = Entry::from_json(&json).unwrap();
    assert_eq!(e, back);
}

#[test]
fn otp_rejects_digits_outside_6_to_8_and_both_period_and_counter() {
    assert!(Entry::new_otp(
        "a",
        &ts(),
        "l",
        "i",
        "JBSWY3DPEHPK3PXP",
        Algorithm::Sha1,
        5,
        Some(30),
        None,
        None
    )
    .is_err());
    assert!(Entry::new_otp(
        "a",
        &ts(),
        "l",
        "i",
        "JBSWY3DPEHPK3PXP",
        Algorithm::Sha1,
        6,
        Some(30),
        Some(1),
        None
    )
    .is_err());
    assert!(Entry::new_otp(
        "a",
        &ts(),
        "l",
        "i",
        "JBSWY3DPEHPK3PXP",
        Algorithm::Sha1,
        6,
        Some(30),
        None,
        None
    )
    .is_ok());
}

#[test]
fn unknown_type_is_kept_not_dropped() {
    let raw = r#"{"v":1,"id":"abcdefghijklmnopqrstuvwx","type":"future","rev":1,"created":"2026-11-19T09:00:00Z","updated":"2026-11-19T09:00:00Z","data":{"x":1}}"#;
    let e = Entry::from_json(raw.as_bytes()).unwrap();
    let out = e.to_json().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v["type"], "future");
    assert_eq!(v["data"]["x"], 1);
}
