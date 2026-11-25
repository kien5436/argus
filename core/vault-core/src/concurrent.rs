//! Concurrent device-list changes (spec 04 section 4.7).
//!
//! When a push of a list change is rejected, the change is re-applied on
//! top of the latest verified list and signed again. Lists are never
//! merged.

use crate::device_list::{DeviceEntry, DeviceList};
use std::fmt;

/// Concurrent re-apply failure. Static reasons only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The approver is no longer a member of the latest list (its change
    /// conflicts with a removal).
    Conflict(&'static str),
    /// The device is already in the latest list.
    AlreadyMember,
    /// Two divergent lists must never be combined field-wise.
    MergeRefused,
    Invalid(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Conflict(r) => write!(f, "concurrent change conflicts: {r}"),
            Error::AlreadyMember => write!(f, "device already in list"),
            Error::MergeRefused => write!(f, "device lists are never merged"),
            Error::Invalid(r) => write!(f, "invalid concurrent change: {r}"),
        }
    }
}

impl std::error::Error for Error {}

/// Re-apply an add of `new_device` by `approver_id` on top of the latest
/// verified list. Returns the new list at `latest.version + 1` with `prev`
/// set to the hash of `latest`.
pub fn reapply_add(
    latest: &DeviceList,
    mut new_device: DeviceEntry,
    approver_id: &str,
    now: &str,
) -> Result<DeviceList, Error> {
    if now.is_empty() {
        return Err(Error::Invalid("updated"));
    }
    if !latest.devices.iter().any(|d| d.id == approver_id) {
        return Err(Error::Conflict("approverRemoved"));
    }
    if latest.devices.iter().any(|d| d.id == new_device.id) {
        return Err(Error::AlreadyMember);
    }
    let prev = latest.hash_hex().map_err(|_| Error::Invalid("hash"))?;
    new_device.added = now.to_owned();
    new_device.added_by = approver_id.to_owned();
    let mut devices = latest.devices.clone();
    devices.push(new_device);
    Ok(DeviceList {
        store_id: latest.store_id.clone(),
        version: latest.version + 1,
        prev,
        updated: now.to_owned(),
        devices,
    })
}

/// Merging two divergent lists is never allowed (04 section 4.8, T5.6-04).
/// This function always refuses; the caller must re-apply instead.
pub fn merge_lists() -> Result<(), Error> {
    Err(Error::MergeRefused)
}
