use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;

#[derive(Debug, PartialEq, Eq)]
pub enum EntryError {
    Schema(&'static str),
    Value(&'static str),
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EntryError::Schema(reason) => write!(f, "invalid entry schema: {reason}"),
            EntryError::Value(reason) => write!(f, "invalid entry: {reason}"),
        }
    }
}

impl std::error::Error for EntryError {}

impl crate::ErrorKind for EntryError {
    fn kind(&self) -> &'static str {
        "entry"
    }

    fn reason(&self) -> &'static str {
        match self {
            EntryError::Schema(reason) | EntryError::Value(reason) => reason,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Algorithm {
    #[default]
    #[serde(rename = "SHA1")]
    Sha1,
    #[serde(rename = "SHA256")]
    Sha256,
    #[serde(rename = "SHA512")]
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialData {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteData {
    pub name: String,
    pub content: String,
}

/// `period` and `counter` are mutually exclusive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtpData {
    pub label: String,
    pub issuer: String,
    pub secret: String,
    #[serde(default)]
    pub algorithm: Algorithm,
    pub digits: u8,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub period: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub counter: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub link: Option<String>,
}

impl OtpData {
    pub fn is_valid(&self) -> Result<(), EntryError> {
        if self.secret.is_empty() {
            return Err(EntryError::Value("otp needs a secret"));
        }
        if !(6..=8).contains(&self.digits) {
            return Err(EntryError::Value("otp digits must be 6-8"));
        }
        if self.period.is_some() && self.counter.is_some() {
            return Err(EntryError::Value("otp period and counter are exclusive"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    Credential(CredentialData),
    SecureNote(NoteData),
    Otp(OtpData),
    Unsupported { type_name: String, data: Value },
}

#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    id: String,
    rev: u64,
    created: String,
    updated: String,
    kind: EntryKind,
    conflict_of: Option<String>,
    rotate: bool,
    extra: Map<String, Value>,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match &self.kind {
            EntryKind::Credential(_) => "credential",
            EntryKind::SecureNote(_) => "note",
            EntryKind::Otp(_) => "otp",
            EntryKind::Unsupported { type_name, .. } => type_name.as_str(),
        };
        f.debug_struct("Entry")
            .field("id", &self.id)
            .field("type", &kind)
            .field("rev", &self.rev)
            .field("data", &"[redacted]")
            .finish()
    }
}

impl Entry {
    pub fn new_credential(
        id: &str,
        created: &str,
        name: &str,
        url: &str,
        username: &str,
        password: &str,
        note: &str,
    ) -> Result<Entry, EntryError> {
        if name.is_empty() && url.is_empty() {
            return Err(EntryError::Value("credential needs name or url"));
        }
        Ok(Entry {
            id: id.to_owned(),
            rev: 1,
            created: created.to_owned(),
            updated: created.to_owned(),
            kind: EntryKind::Credential(CredentialData {
                name: name.to_owned(),
                url: url.to_owned(),
                username: username.to_owned(),
                password: password.to_owned(),
                note: note.to_owned(),
            }),
            conflict_of: None,
            rotate: false,
            extra: Map::new(),
        })
    }

    pub fn new_note(
        id: &str,
        created: &str,
        name: &str,
        content: &str,
    ) -> Result<Entry, EntryError> {
        if name.is_empty() {
            return Err(EntryError::Value("note needs a name"));
        }
        Ok(Entry {
            id: id.to_owned(),
            rev: 1,
            created: created.to_owned(),
            updated: created.to_owned(),
            kind: EntryKind::SecureNote(NoteData {
                name: name.to_owned(),
                content: content.to_owned(),
            }),
            conflict_of: None,
            rotate: false,
            extra: Map::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_otp(
        id: &str,
        created: &str,
        label: &str,
        issuer: &str,
        secret: &str,
        algorithm: Algorithm,
        digits: u8,
        period: Option<u64>,
        counter: Option<u64>,
        link: Option<String>,
    ) -> Result<Entry, EntryError> {
        let otp = OtpData {
            label: label.to_owned(),
            issuer: issuer.to_owned(),
            secret: secret.to_owned(),
            algorithm,
            digits,
            period,
            counter,
            link,
        };
        otp.is_valid()?;
        Ok(Entry {
            id: id.to_owned(),
            rev: 1,
            created: created.to_owned(),
            updated: created.to_owned(),
            kind: EntryKind::Otp(otp),
            conflict_of: None,
            rotate: false,
            extra: Map::new(),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn rev(&self) -> u64 {
        self.rev
    }

    pub fn kind(&self) -> &EntryKind {
        &self.kind
    }

    pub fn as_credential(&self) -> Result<&CredentialData, EntryError> {
        match &self.kind {
            EntryKind::Credential(c) => Ok(c),
            _ => Err(EntryError::Value("not this entry type")),
        }
    }

    pub fn as_note(&self) -> Result<&NoteData, EntryError> {
        match &self.kind {
            EntryKind::SecureNote(n) => Ok(n),
            _ => Err(EntryError::Value("not this entry type")),
        }
    }

    pub fn as_otp(&self) -> Result<&OtpData, EntryError> {
        match &self.kind {
            EntryKind::Otp(o) => Ok(o),
            _ => Err(EntryError::Value("not this entry type")),
        }
    }

    pub fn prepare_edit(&mut self, updated: &str) {
        self.rev += 1;
        self.updated = updated.to_owned();
    }

    /// Unknown `type` values and unknown fields round-trip.
    pub fn to_json(&self) -> Result<Vec<u8>, EntryError> {
        let mut value = Map::new();
        value.insert("v".to_owned(), Value::from(1));
        value.insert("id".to_owned(), Value::from(self.id.clone()));
        let (type_name, data) = match &self.kind {
            EntryKind::Credential(c) => ("credential", serde_json::to_value(c)),
            EntryKind::SecureNote(n) => ("note", serde_json::to_value(n)),
            EntryKind::Otp(o) => ("otp", serde_json::to_value(o)),
            EntryKind::Unsupported { type_name, data } => (type_name.as_str(), Ok(data.clone())),
        };
        let data = data.map_err(|_| EntryError::Schema("data is not serializable"))?;
        value.insert("type".to_owned(), Value::from(type_name));
        value.insert("rev".to_owned(), Value::from(self.rev));
        value.insert("created".to_owned(), Value::from(self.created.clone()));
        value.insert("updated".to_owned(), Value::from(self.updated.clone()));
        value.insert("data".to_owned(), data);
        if let Some(conflict_of) = &self.conflict_of {
            value.insert("conflictOf".to_owned(), Value::from(conflict_of.clone()));
        }
        if self.rotate {
            value.insert("rotate".to_owned(), Value::from(true));
        }
        for (k, v) in &self.extra {
            value.insert(k.clone(), v.clone());
        }
        serde_json::to_vec(&Value::Object(value))
            .map_err(|_| EntryError::Schema("entry is not serializable"))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Entry, EntryError> {
        let root: Value =
            serde_json::from_slice(bytes).map_err(|_| EntryError::Schema("body is not JSON"))?;
        let obj = root
            .as_object()
            .ok_or(EntryError::Schema("root is not an object"))?;
        match obj.get("v") {
            Some(v) if *v == Value::from(1) => {}
            Some(_) => return Err(EntryError::Schema("v must be 1")),
            None => return Err(EntryError::Schema("missing v")),
        }
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .ok_or(EntryError::Schema("missing id"))?;
        let type_name = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or(EntryError::Schema("missing type"))?;
        let rev = obj
            .get("rev")
            .and_then(Value::as_u64)
            .ok_or(EntryError::Schema("bad rev"))?;
        let created = obj
            .get("created")
            .and_then(Value::as_str)
            .ok_or(EntryError::Schema("missing created"))?;
        let updated = obj
            .get("updated")
            .and_then(Value::as_str)
            .ok_or(EntryError::Schema("missing updated"))?;
        let data_value = obj.get("data").ok_or(EntryError::Schema("missing data"))?;
        let kind = match type_name {
            "credential" => {
                let c: CredentialData = serde_json::from_value(data_value.clone())
                    .map_err(|_| EntryError::Schema("bad credential data"))?;
                if c.name.is_empty() && c.url.is_empty() {
                    return Err(EntryError::Value("credential needs name or url"));
                }
                EntryKind::Credential(c)
            }
            "note" => {
                let n: NoteData = serde_json::from_value(data_value.clone())
                    .map_err(|_| EntryError::Schema("bad note data"))?;
                EntryKind::SecureNote(n)
            }
            "otp" => {
                let o: OtpData = serde_json::from_value(data_value.clone())
                    .map_err(|_| EntryError::Schema("bad otp data"))?;
                o.is_valid()?;
                EntryKind::Otp(o)
            }
            other => EntryKind::Unsupported {
                type_name: other.to_owned(),
                data: data_value.clone(),
            },
        };
        let conflict_of = obj
            .get("conflictOf")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let rotate = obj.get("rotate").and_then(Value::as_bool).unwrap_or(false);
        let mut extra = Map::new();
        for (k, v) in obj {
            match k.as_str() {
                "v" | "id" | "type" | "rev" | "created" | "updated" | "data" | "sig"
                | "conflictOf" | "rotate" => {}
                _ => {
                    extra.insert(k.clone(), v.clone());
                }
            }
        }
        Ok(Entry {
            id: id.to_owned(),
            rev,
            created: created.to_owned(),
            updated: updated.to_owned(),
            kind,
            conflict_of,
            rotate,
            extra,
        })
    }
}
