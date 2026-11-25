//! T6.7 OTP separation: entry listing excludes OTP, MFA listing is OTP-only,
//! edit refuses OTP, both sorted by name (06 6.5.3; 07 sec 2).
use std::fs;
use std::path::PathBuf;
use vault_core::device_key::Kdf;
use vault_core::entry::{Algorithm, Entry};
use vault_core::git::{Author, Libgit2Backend};
use vault_core::secrets::MasterPassword;

struct FixedRng(u64);
impl FixedRng {
    fn step(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn fill(&mut self, dest: &mut [u8]) {
        let mut i = 0;
        while i < dest.len() {
            let v = self.step().to_le_bytes();
            let n = (dest.len() - i).min(8);
            dest[i..i + n].copy_from_slice(&v[..n]);
            i += n;
        }
    }
}
impl rand::TryRng for FixedRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.step() as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.step())
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.fill(dest);
        Ok(())
    }
}
impl rand::TryCryptoRng for FixedRng {}
struct FastKdf;
impl Kdf for FastKdf {
    fn derive(
        &self,
        out: &mut [u8],
        password: &[u8],
        salt: &[u8],
        _o: u64,
        _m: usize,
    ) -> Result<(), vault_core::device_key::Error> {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(password);
        h.update(salt);
        let d = h.finalize();
        for (i, b) in out.iter_mut().enumerate() {
            *b = d[i % 32];
        }
        Ok(())
    }
}
fn author() -> Author {
    Author::new("Argus Test", "argus-test@example.com").unwrap()
}
fn pw() -> MasterPassword {
    MasterPassword::new(b"correct horse battery staple".to_vec())
}
fn tmp(s: &str) -> PathBuf {
    let mut d = std::env::temp_dir();
    d.push(format!(
        "argus-t67-{}-{}-{}",
        std::process::id(),
        s,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}
fn bare(p: &std::path::Path) {
    std::process::Command::new("git")
        .args(["init", "--bare", "-b", "master"])
        .arg(p)
        .status()
        .unwrap();
}
const NOW: &str = "2026-11-19T09:00:00Z";
struct Seed {
    work: PathBuf,
    data: PathBuf,
}
fn seed_first(s: &str) -> Seed {
    let remote = tmp(&format!("{s}-remote"));
    bare(&remote);
    let work = tmp(&format!("{s}-work"));
    let data = tmp(&format!("{s}-data"));
    let backend = Libgit2Backend;
    let mut rng = FixedRng(0xaaaa);
    vault_core::init::init(
        &work,
        &data,
        remote.to_str().unwrap(),
        vault_core::git::InitSource::Empty,
        "laptop",
        &pw(),
        &mut rng,
        &FastKdf,
        &backend,
        &author(),
        NOW,
        &mut |_| {},
    )
    .unwrap();
    Seed { work, data }
}
fn vault(seed: &Seed) -> vault_core::vault::Vault<'_> {
    vault_core::vault::Vault::open(&seed.work, &seed.data, &pw(), &FastKdf).unwrap()
}
fn cred(url: &str, user: &str) -> Entry {
    Entry::new_credential("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, url, user, "p", "")
}
fn note(name: &str) -> Entry {
    Entry::new_note("aaaaaaaaaaaaaaaaaaaaaaaaaa", NOW, name, "c")
}
fn otp(label: &str, issuer: &str) -> Entry {
    Entry::new_otp(
        "aaaaaaaaaaaaaaaaaaaaaaaaaa",
        NOW,
        label,
        issuer,
        "JBSWY3DPEHPK3PXP",
        Algorithm::Sha1,
        6,
        Some(30),
        None,
        None,
    )
    .unwrap()
}
fn seed_mixed(s: &str) -> (Seed, String, String, String) {
    let seed = seed_first(s);
    let v = vault(&seed);
    let e = v.entries();
    let mut rng = FixedRng(0x67);
    let mut c = cred("https://github.com", "octocat");
    let cid = e.create(&mut c, &mut rng).unwrap();
    let mut n = note("Router PIN");
    let nid = e.create(&mut n, &mut rng).unwrap();
    let mut o = otp("alice@example.com", "ExampleMail");
    let oid = e.create(&mut o, &mut rng).unwrap();
    (seed, cid, nid, oid)
}

#[test]
fn t6_7_01_entry_listing_excludes_otp() {
    let (seed, cid, nid, oid) = seed_mixed("t6701");
    let v = vault(&seed);
    let list = v.entries().list().unwrap();
    let ids: Vec<&str> = list.iter().map(|h| h.id.as_str()).collect();
    assert!(ids.contains(&cid.as_str()));
    assert!(ids.contains(&nid.as_str()));
    assert!(
        !ids.contains(&oid.as_str()),
        "OTP must not appear in entry listing"
    );
}

#[test]
fn t6_7_02_mfa_listing_includes_only_otp() {
    let (seed, cid, nid, oid) = seed_mixed("t6702");
    let v = vault(&seed);
    let list = v.entries().list_mfa().unwrap();
    let ids: Vec<&str> = list.iter().map(|h| h.id.as_str()).collect();
    assert_eq!(ids, vec![oid.as_str()]);
    assert!(!ids.contains(&cid.as_str()));
    assert!(!ids.contains(&nid.as_str()));
}

#[test]
fn t6_7_03_edit_on_otp_is_refused() {
    let (seed, _, _, oid) = seed_mixed("t6703");
    let v = vault(&seed);
    let err = v
        .entries()
        .update(&oid, NOW, |e| e.set_rotate(true))
        .unwrap_err();
    assert_eq!(err, vault_core::entries::Error::Invalid("otp"));
}

#[test]
fn t6_7_04_mfa_listing_excludes_credentials_and_notes() {
    let (seed, _, _, _) = seed_mixed("t6704");
    let v = vault(&seed);
    let list = v.entries().list_mfa().unwrap();
    for h in &list {
        assert_eq!(h.kind, vault_core::search::EntryKind::Otp);
    }
    assert_eq!(list.len(), 1);
}

#[test]
fn t6_7_05_both_listings_sorted_by_name_ascending() {
    let seed = seed_first("t6705");
    let v = vault(&seed);
    let e = v.entries();
    let mut rng = FixedRng(0x6705);
    for (url, user) in [
        ("https://zeta.example.com", "zoe"),
        ("https://Beta.example.com", "bob"),
    ] {
        let mut c = cred(url, user);
        e.create(&mut c, &mut rng).unwrap();
    }
    for name in ["zeta note", "Apple note"] {
        let mut n = note(name);
        e.create(&mut n, &mut rng).unwrap();
    }
    for (label, issuer) in [("zeta-otp", "Z"), ("apple-otp", "A")] {
        let mut o = otp(label, issuer);
        e.create(&mut o, &mut rng).unwrap();
    }
    let list = e.list().unwrap();
    let names: Vec<&str> = list.iter().map(|h| h.name.as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort_by_key(|n| n.to_lowercase());
    assert_eq!(names, sorted);
    assert_eq!(list.len(), 4);
    let mfa = e.list_mfa().unwrap();
    let mnames: Vec<&str> = mfa.iter().map(|h| h.name.as_str()).collect();
    let mut msorted = mnames.clone();
    msorted.sort_by_key(|n| n.to_lowercase());
    assert_eq!(mnames, msorted);
    assert_eq!(mfa.len(), 2);
}
