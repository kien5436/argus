//! T6.2 index and search tests (spec 03 section 3.4; 06 section 6.3).
use vault_core::entry::{Algorithm, Entry};
use vault_core::search::{is_subsequence, search, EntryHeader, EntryKind, SearchResult};

fn credential() -> Entry {
    Entry::new_credential(
        "id1",
        "2026-11-19T09:00:00Z",
        "HTTPS://WWW.Example.COM/a/b?x=1",
        "Me@Example.com",
        "s3cret-password",
        "private note content",
    )
}

#[test]
fn t6_2_01_03_credential_header_holds_host_and_username_only() {
    let header = EntryHeader::from_entry(&credential());
    assert_eq!(header.id, "id1");
    assert_eq!(header.kind, EntryKind::Credential);
    assert_eq!(header.name, "example.com (Me@Example.com)");
    assert!(header.fields.iter().any(|f| f == "example.com"));
    assert!(header.fields.iter().any(|f| f == "me@example.com"));
    assert!(
        !header.fields.iter().any(|f| f.contains("s3cret")),
        "password must never be indexed"
    );
    assert!(
        !header.fields.iter().any(|f| f.contains("private note")),
        "note content must never be indexed"
    );
}

#[test]
fn t6_2_01_note_header_holds_name_only() {
    let entry = Entry::new_note(
        "id2",
        "2026-11-19T09:00:00Z",
        "Router PIN",
        "secret content",
    );
    let header = EntryHeader::from_entry(&entry);
    assert_eq!(header.kind, EntryKind::Note);
    assert_eq!(header.name, "Router PIN");
    assert!(header.fields.iter().any(|f| f == "router pin"));
    assert!(
        !header.fields.iter().any(|f| f.contains("secret content")),
        "note content must never be indexed"
    );
}

#[test]
fn t6_2_01_09_otp_header_holds_label_and_issuer() {
    let entry = Entry::new_otp(
        "id3",
        "2026-11-19T09:00:00Z",
        "alice@example.com",
        "ExampleMail",
        "JBSWY3DPEHPK3PXP",
        Algorithm::Sha1,
        6,
        Some(30),
        None,
        None,
    )
    .unwrap();
    let header = EntryHeader::from_entry(&entry);
    assert_eq!(header.kind, EntryKind::Otp);
    assert!(header.fields.iter().any(|f| f == "alice@example.com"));
    assert!(header.fields.iter().any(|f| f == "examplemail"));
}

#[test]
fn t6_2_03_host_normalization_drops_scheme_www_and_path() {
    for (url, host) in [
        ("https://example.com", "example.com"),
        ("http://www.example.com/path?q=1", "example.com"),
        ("HTTP://WWW.EXAMPLE.COM/A", "example.com"),
        ("example.com/a/b", "example.com"),
        ("https://sub.example.com/", "sub.example.com"),
    ] {
        let entry = Entry::new_credential("idx", "2026-11-19T09:00:00Z", url, "u", "p", "");
        let header = EntryHeader::from_entry(&entry);
        assert!(header.fields.iter().any(|f| f == host), "url {url}");
    }
}

fn headers(entries: &[Entry]) -> Vec<EntryHeader> {
    entries.iter().map(EntryHeader::from_entry).collect()
}

#[test]
fn t6_2_02_matching_ignores_case_and_uses_subsequence() {
    assert!(is_subsequence("ghub", "github.com"));
    assert!(is_subsequence("GHUB", "github.com"));
    assert!(is_subsequence(
        "me@example",
        "Me@Example.com".to_lowercase().as_str()
    ));
    assert!(!is_subsequence("hubg", "github.com"));
    assert!(!is_subsequence("githubEOF", "github.com"));
}

#[test]
fn t6_2_05_single_fuzzy_match_is_auto_selected() {
    let hs = headers(&[
        Entry::new_credential(
            "a",
            "2026-11-19T09:00:00Z",
            "https://github.com",
            "octocat",
            "p",
            "",
        ),
        Entry::new_note("b", "2026-11-19T09:00:00Z", "Router PIN", "c"),
    ]);
    match search(&hs, "ghub") {
        SearchResult::Selected(h) => assert_eq!(h.id, "a"),
        other => panic!("expected Selected, got {other:?}"),
    }
}

#[test]
fn t6_2_06_several_matches_return_sorted_list() {
    let hs = headers(&[
        Entry::new_credential(
            "a",
            "2026-11-19T09:00:00Z",
            "https://zeta.example.com",
            "zeta",
            "p",
            "",
        ),
        Entry::new_credential(
            "b",
            "2026-11-19T09:00:00Z",
            "https://accounts.google.com",
            "amy",
            "p",
            "",
        ),
        Entry::new_credential(
            "c",
            "2026-11-19T09:00:00Z",
            "https://mail.google.com",
            "amy",
            "p",
            "",
        ),
    ]);
    match search(&hs, "google") {
        SearchResult::Candidates(list) => {
            assert_eq!(list.len(), 2);
            let names: Vec<&str> = list.iter().map(|h| h.name.as_str()).collect();
            let mut sorted = names.clone();
            sorted.sort_by_key(|n| n.to_lowercase());
            assert_eq!(names, sorted, "candidates sorted by name ascending");
        }
        other => panic!("expected Candidates, got {other:?}"),
    }
}

#[test]
fn t6_2_04_exact_whole_field_match_ranks_first() {
    let hs = headers(&[
        Entry::new_note("a", "2026-11-19T09:00:00Z", "github Allianz fund", "c"),
        Entry::new_credential(
            "b",
            "2026-11-19T09:00:00Z",
            "https://github.com",
            "octocat",
            "p",
            "",
        ),
    ]);
    // "github.com" is a fuzzy subsequence of the note name too, but only the
    // credential matches a whole field exactly.
    match search(&hs, "github.com") {
        SearchResult::Selected(h) => assert_eq!(h.id, "b"),
        other => panic!("expected Selected(b), got {other:?}"),
    }
}

#[test]
fn t6_2_09_otp_issuer_keyword_returns_otp() {
    let hs = headers(&[
        Entry::new_note("n", "2026-11-19T09:00:00Z", "Shopping", "c"),
        Entry::new_otp(
            "o",
            "2026-11-19T09:00:00Z",
            "alice@example.com",
            "ExampleMail",
            "JBSWY3DPEHPK3PXP",
            Algorithm::Sha1,
            6,
            Some(30),
            None,
            None,
        )
        .unwrap(),
    ]);
    match search(&hs, "examplemail") {
        SearchResult::Selected(h) => {
            assert_eq!(h.id, "o");
            assert_eq!(h.kind, EntryKind::Otp);
        }
        other => panic!("expected Selected(o), got {other:?}"),
    }
}

#[test]
fn t6_2_no_match_returns_no_match() {
    let hs = headers(&[Entry::new_note(
        "n",
        "2026-11-19T09:00:00Z",
        "Shopping",
        "c",
    )]);
    assert_eq!(search(&hs, "zzz-no-such"), SearchResult::NoMatch);
}

#[test]
fn t6_2_10_empty_keyword_returns_all_sorted_by_name() {
    use vault_core::search::search as kw_search;
    let hs = headers(&[
        Entry::new_credential(
            "a",
            "2026-11-19T09:00:00Z",
            "https://zeta.example.com",
            "zoe",
            "p",
            "",
        ),
        Entry::new_note("b", "2026-11-19T09:00:00Z", "apple note", "c"),
        Entry::new_credential(
            "c",
            "2026-11-19T09:00:00Z",
            "https://Beta.example.com",
            "bob",
            "p",
            "",
        ),
    ]);
    match kw_search(&hs, "") {
        SearchResult::Candidates(list) => {
            assert_eq!(list.len(), 3);
            let names: Vec<&str> = list.iter().map(|h| h.name.as_str()).collect();
            assert_eq!(
                names,
                vec![
                    "apple note",
                    "beta.example.com (bob)",
                    "zeta.example.com (zoe)"
                ]
            );
        }
        other => panic!("expected Candidates, got {other:?}"),
    }
}

#[test]
fn t6_2_12_reserved_words_rejected_as_names() {
    use vault_core::search::is_reserved_name;
    for w in [
        "add", "ls", "rm", "edit", "push", "pull", "mfa", "device", "lock", "passwd", "config",
        "promote",
    ] {
        assert!(is_reserved_name(w), "{w} is reserved");
        assert!(
            is_reserved_name(&w.to_uppercase()),
            "{} is reserved case-insensitively",
            w.to_uppercase()
        );
    }
    for w in ["adds", "github", "router pin", ""] {
        assert!(!is_reserved_name(w), "{w} is not reserved");
    }
}

#[test]
fn t6_2_11_search_over_1000_entries_completes_under_50ms() {
    let entries: Vec<Entry> = (0..1000)
        .map(|i| {
            Entry::new_credential(
                &format!("id{i:04}"),
                "2026-11-19T09:00:00Z",
                &format!("https://host{i:04}.example.com"),
                &format!("user{i:04}"),
                "p",
                "",
            )
        })
        .collect();
    let hs = headers(&entries);
    let start = std::time::Instant::now();
    let result = search(&hs, "host0042");
    let elapsed = start.elapsed();
    let first = match &result {
        SearchResult::Selected(h) => h.id.clone(),
        SearchResult::Candidates(list) => {
            assert!(!list.is_empty());
            list[0].id.clone()
        }
        SearchResult::NoMatch => panic!("expected a match for host0042"),
    };
    assert_eq!(first, "id0042");
    assert!(elapsed.as_millis() < 50, "search took {elapsed:?}");
}
