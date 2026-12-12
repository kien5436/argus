use crate::utils::encodings;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceId(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidDeviceId;

impl DeviceId {
    pub fn parse(s: &str) -> Result<Self, InvalidDeviceId> {
        encodings::validate_id(s).map_err(|_| InvalidDeviceId)?;
        Ok(Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for InvalidDeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid device id")
    }
}

impl std::error::Error for InvalidDeviceId {}

impl crate::ErrorKind for InvalidDeviceId {
    fn kind(&self) -> &'static str {
        "device_id"
    }

    fn reason(&self) -> &'static str {
        "id"
    }
}
