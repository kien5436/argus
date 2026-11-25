//! OTP parsing and codes (T6.6; 03 section 3.4, 06 section 6.5.9).
//!
//! Time is injected (`unix_time`), so no test touches the real clock.
//! HOTP counter advance is an [`Entry`] edit staged in the working tree;
//! the commit itself follows T7.1 timing (writes do not commit).
use vault_core::entry::{Algorithm, Entry};
use vault_core::otp;
use vault_core::secrets::{OtpCode, OtpSecret};

/// Raw RFC secret bytes as an [`OtpSecret`].
fn secret(bytes: &[u8]) -> OtpSecret {
    OtpSecret::new(bytes.to_vec())
}

fn code_bytes(code: &OtpCode) -> Vec<u8> {
    code.expose().to_vec()
}

/// T6.6-01: RFC 6238 Appendix B TOTP vectors (8 digits).
#[test]
fn totp_rfc6238_vectors() {
    // (time, expected SHA1, expected SHA256, expected SHA512).
    let cases: &[(u64, &str, &str, &str)] = &[
        (59, "94287082", "46119246", "90693936"),
        (1_111_111_109, "07081804", "68084774", "25091201"),
        (1_111_111_111, "14050471", "67062674", "99943326"),
        (1_234_567_890, "89005924", "91819424", "93441116"),
        (2_000_000_000, "69279037", "90698825", "38618901"),
        (20_000_000_000, "65353130", "77737706", "47863826"),
    ];
    let sha1 = secret(b"12345678901234567890");
    let sha256 = secret(b"12345678901234567890123456789012");
    let sha512 = secret(b"1234567890123456789012345678901234567890123456789012345678901234");
    for (t, e1, e256, e512) in cases {
        let (c, _) = otp::totp(&sha1, *t, 30, Algorithm::Sha1, 8).unwrap();
        assert_eq!(code_bytes(&c), e1.as_bytes(), "SHA1 at t={t}");
        let (c, _) = otp::totp(&sha256, *t, 30, Algorithm::Sha256, 8).unwrap();
        assert_eq!(code_bytes(&c), e256.as_bytes(), "SHA256 at t={t}");
        let (c, _) = otp::totp(&sha512, *t, 30, Algorithm::Sha512, 8).unwrap();
        assert_eq!(code_bytes(&c), e512.as_bytes(), "SHA512 at t={t}");
    }
}

/// T6.6-02: RFC 4226 Appendix D HOTP vectors (counter 0 to 9, 6 digits).
#[test]
fn hotp_rfc4226_vectors() {
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    let s = secret(b"12345678901234567890");
    for (counter, want) in expected.iter().enumerate() {
        let code = otp::hotp(&s, counter as u64, Algorithm::Sha1, 6).unwrap();
        assert_eq!(code_bytes(&code), want.as_bytes(), "counter {counter}");
    }
}

/// T6.6-03: `otpauth://totp/...` with `period` and `digits` parses.
#[test]
fn parse_totp_url() {
    let p = otp::parse_otpauth_url(
        "otpauth://totp/Example:ada@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&period=30&digits=8",
    )
    .unwrap();
    assert_eq!(p.label, "ada@example.com");
    assert_eq!(p.issuer, "Example");
    assert_eq!(p.algorithm, Algorithm::Sha1);
    assert_eq!(p.digits, 8);
    assert_eq!(p.period, Some(30));
    assert_eq!(p.counter, None);
    // Secret decodes to "Hello!\xDE\xAD\xBE\xEF".
    assert_eq!(p.secret.expose(), b"Hello!\xDE\xAD\xBE\xEF");
}

/// T6.6-04: `otpauth://hotp/...` with `counter` parses.
#[test]
fn parse_hotp_url() {
    let p = otp::parse_otpauth_url(
        "otpauth://hotp/Example:bob?secret=JBSWY3DPEHPK3PXP&issuer=Example&counter=7",
    )
    .unwrap();
    assert_eq!(p.label, "bob");
    assert_eq!(p.issuer, "Example");
    assert_eq!(p.counter, Some(7));
    assert_eq!(p.period, None);
}

/// T6.6-05: a missing `secret` is refused.
#[test]
fn missing_secret_is_refused() {
    let err = otp::parse_otpauth_url("otpauth://totp/Example:bob?issuer=Example").unwrap_err();
    assert_eq!(err, otp::Error::Invalid("secret"));
}

/// T6.6-06: a `secret` that is not base32 is refused.
#[test]
fn non_base32_secret_is_refused() {
    let err = otp::parse_otpauth_url(
        "otpauth://totp/Example:bob?secret=not-valid-base32!!!&issuer=Example",
    )
    .unwrap_err();
    assert_eq!(err, otp::Error::Invalid("secret"));
}

/// T6.6-07: an unknown `algorithm` is refused.
#[test]
fn unknown_algorithm_is_refused() {
    let err =
        otp::parse_otpauth_url("otpauth://totp/Example:bob?secret=JBSWY3DPEHPK3PXP&algorithm=MD5")
            .unwrap_err();
    assert_eq!(err, otp::Error::Invalid("algorithm"));
}

/// T6.6-08: `digits` outside 6 to 8 is refused.
#[test]
fn digits_outside_6_to_8_are_refused() {
    for digits in ["5", "9", "abc"] {
        let url = format!("otpauth://totp/Example:bob?secret=JBSWY3DPEHPK3PXP&digits={digits}");
        let err = otp::parse_otpauth_url(&url).unwrap_err();
        assert_eq!(err, otp::Error::Invalid("digits"), "digits={digits}");
    }
}

/// T6.6-09: label and issuer come from the path and the `issuer` parameter;
/// a mismatch between the path prefix and the parameter is reported.
#[test]
fn label_issuer_and_mismatch() {
    // No issuer prefix in the path: issuer comes from the parameter.
    let p = otp::parse_otpauth_url("otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&issuer=Example")
        .unwrap();
    assert_eq!(p.label, "bob");
    assert_eq!(p.issuer, "Example");
    // Path prefix agrees with the parameter.
    let p =
        otp::parse_otpauth_url("otpauth://totp/Example:bob?secret=JBSWY3DPEHPK3PXP&issuer=Example")
            .unwrap();
    assert_eq!(p.label, "bob");
    // Mismatch is reported as an error, never silently relabelled.
    let err =
        otp::parse_otpauth_url("otpauth://totp/Example:bob?secret=JBSWY3DPEHPK3PXP&issuer=Other")
            .unwrap_err();
    assert_eq!(err, otp::Error::Invalid("issuer"));
}

/// T6.6-10: code time is injected; the same entry gives different codes at
/// different times with no clock involved.
#[test]
fn code_time_is_injected() {
    let mut entry = Entry::new_otp(
        "aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "2026-11-19T09:00:00Z",
        "bob",
        "Example",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        Algorithm::Sha1,
        8,
        Some(30),
        None,
        None,
    )
    .unwrap();
    let _ = &mut entry;
    let entry = entry;
    let (early, _) = entry.totp_code(59).unwrap();
    let (late, _) = entry.totp_code(60).unwrap();
    assert_eq!(code_bytes(&early), b"94287082");
    assert_ne!(code_bytes(&early), code_bytes(&late));
}

/// T6.6-11: HOTP: generating a code advances the counter (`rev` plus one);
/// the change is staged in the working tree and commits per T7.1 timing
/// (no commit is made here).
#[test]
fn hotp_advance_increments_counter_and_rev() {
    let mut entry = Entry::new_otp(
        "aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "2026-11-19T09:00:00Z",
        "bob",
        "Example",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        Algorithm::Sha1,
        6,
        None,
        Some(0),
        None,
    )
    .unwrap();
    let rev = entry.rev();
    let code = entry.advance_hotp("2026-11-19T10:00:00Z").unwrap();
    // "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" is base32 for
    // "12345678901234567890": counter 0 gives 755224 (RFC 4226).
    assert_eq!(code_bytes(&code), b"755224");
    assert_eq!(entry.as_otp().unwrap().counter, Some(1));
    assert_eq!(entry.rev(), rev + 1);
    // Advancing a TOTP entry is refused.
    let mut totp = Entry::new_otp(
        "aaaaaaaaaaaaaaaaaaaaaaaaaa",
        "2026-11-19T09:00:00Z",
        "bob",
        "Example",
        "JBSWY3DPEHPK3PXP",
        Algorithm::Sha1,
        6,
        Some(30),
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        totp.advance_hotp("2026-11-19T10:00:00Z").unwrap_err(),
        vault_core::entry::Error::Invalid("period/counter")
    );
}

/// T6.6-12: a code is zero-padded to its digit count.
#[test]
fn code_is_zero_padded() {
    // RFC 6238: T=1111111109 SHA1 is 07081804 (leading zero kept).
    let s = secret(b"12345678901234567890");
    let (code, _) = otp::totp(&s, 1_111_111_109, 30, Algorithm::Sha1, 8).unwrap();
    let bytes = code_bytes(&code);
    assert_eq!(bytes.len(), 8);
    assert_eq!(bytes, b"07081804");
}

/// T6.6-13: seconds remaining are correct, including at period boundaries.
#[test]
fn seconds_remaining_at_boundaries() {
    let s = secret(b"12345678901234567890");
    let (_, left) = otp::totp(&s, 59, 30, Algorithm::Sha1, 8).unwrap();
    assert_eq!(left, 1);
    let (_, left) = otp::totp(&s, 60, 30, Algorithm::Sha1, 8).unwrap();
    assert_eq!(left, 30);
    let (_, left) = otp::totp(&s, 0, 30, Algorithm::Sha1, 8).unwrap();
    assert_eq!(left, 30);
}

/// T6.6 edge cases: malformed URLs, bad parameters, and entry-level
/// refusals. Every failure is a static reason, never secret text.
#[test]
fn malformed_urls_and_parameters_are_refused() {
    // Wrong scheme and unknown type.
    for url in [
        "https://example.com/?secret=JBSWY3DPEHPK3PXP",
        "otpauth://steam/bob?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp",
    ] {
        assert_eq!(
            otp::parse_otpauth_url(url).unwrap_err(),
            otp::Error::Invalid("url"),
            "{url}"
        );
    }
    // Empty label.
    assert_eq!(
        otp::parse_otpauth_url("otpauth://totp/?secret=JBSWY3DPEHPK3PXP").unwrap_err(),
        otp::Error::Invalid("label")
    );
    // Query pair without '='.
    assert_eq!(
        otp::parse_otpauth_url("otpauth://totp/bob?secret").unwrap_err(),
        otp::Error::Invalid("url")
    );
    // Bad period and counter values.
    for (url, reason) in [
        (
            "otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&period=0",
            "period",
        ),
        (
            "otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&period=abc",
            "period",
        ),
        (
            "otpauth://hotp/bob?secret=JBSWY3DPEHPK3PXP&counter=abc",
            "counter",
        ),
        (
            "otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&counter=1",
            "period/counter",
        ),
        (
            "otpauth://hotp/bob?secret=JBSWY3DPEHPK3PXP&period=30",
            "period/counter",
        ),
    ] {
        assert_eq!(
            otp::parse_otpauth_url(url).unwrap_err(),
            otp::Error::Invalid(reason),
            "{url}"
        );
    }
    // Bad percent-encoding and non-UTF8 label.
    for url in [
        "otpauth://totp/Example%2G:bob?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/Example%?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/%FF?secret=JBSWY3DPEHPK3PXP",
    ] {
        assert_eq!(
            otp::parse_otpauth_url(url).unwrap_err(),
            otp::Error::Invalid("url"),
            "{url}"
        );
    }
    // Empty secret.
    assert_eq!(
        otp::parse_otpauth_url("otpauth://totp/bob?secret=").unwrap_err(),
        otp::Error::Invalid("secret")
    );
    // Direct API guards.
    let s = secret(b"12345678901234567890");
    assert_eq!(
        otp::hotp(&s, 0, Algorithm::Sha1, 5).unwrap_err(),
        otp::Error::Invalid("digits")
    );
    assert_eq!(
        otp::totp(&s, 59, 0, Algorithm::Sha1, 8).unwrap_err(),
        otp::Error::Invalid("period")
    );
    // Entry-level refusals.
    let cred = Entry::new_credential("a", "t", "https://x.example", "u", "p", "");
    assert_eq!(
        cred.totp_code(59).unwrap_err(),
        vault_core::entry::Error::Invalid("type")
    );
    let mut cred = cred;
    assert_eq!(
        cred.advance_hotp("t").unwrap_err(),
        vault_core::entry::Error::Invalid("type")
    );
    let hotp_entry = Entry::new_otp(
        "a",
        "t",
        "bob",
        "Example",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        Algorithm::Sha1,
        6,
        None,
        Some(0),
        None,
    )
    .unwrap();
    assert_eq!(
        hotp_entry.totp_code(59).unwrap_err(),
        vault_core::entry::Error::Invalid("period/counter")
    );
    // Error display carries no secret.
    assert_eq!(
        format!("{}", otp::Error::Invalid("secret")),
        "invalid OTP: secret"
    );
}

/// T6.6 edge cases: secret spellings (unpadded, lowercase, whitespace),
/// `+`-as-space and `%XX` labels, and issuer defaults.
#[test]
fn secret_spellings_labels_and_issuer_defaults() {
    // "MY" without padding decodes to "f".
    assert_eq!(otp::decode_secret("MY").unwrap().expose(), b"f");
    assert_eq!(otp::decode_secret("my === ").unwrap().expose(), b"f");
    let p = otp::parse_otpauth_url("otpauth://totp/bob?secret=my").unwrap();
    assert_eq!(p.secret.expose(), b"f");
    // Percent-encoding and '+' in the label.
    let p = otp::parse_otpauth_url(
        "otpauth://totp/Example:ada%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
    )
    .unwrap();
    assert_eq!(p.label, "ada@example.com");
    let p = otp::parse_otpauth_url(
        "otpauth://totp/Example:ada+lovelace?secret=JBSWY3DPEHPK3PXP&issuer=Example",
    )
    .unwrap();
    assert_eq!(p.label, "ada lovelace");
    // No issuer anywhere: empty string, both types.
    let p = otp::parse_otpauth_url("otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP").unwrap();
    assert_eq!((p.issuer.as_str(), p.period), ("", Some(30)));
    let p = otp::parse_otpauth_url("otpauth://hotp/bob?secret=JBSWY3DPEHPK3PXP").unwrap();
    assert_eq!((p.issuer.as_str(), p.counter), ("", Some(0)));
    // HOTP issuer mismatch is reported.
    assert_eq!(
        otp::parse_otpauth_url("otpauth://hotp/Example:bob?secret=JBSWY3DPEHPK3PXP&issuer=Other")
            .unwrap_err(),
        otp::Error::Invalid("issuer")
    );
}
