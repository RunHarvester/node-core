//! Owner preferences kept as JSON in the data directory.

use std::{
    fs,
    io::{self, Write},
    path::Path,
};

use serde::{Deserialize, Serialize};

use crate::{error::Result, limits::Limits};

pub const SETTINGS_FILE: &str = "settings.json";
const TEMPORARY_EXTENSION: &str = "tmp";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Display name sent at registration; the computer name when empty.
    pub node_name: Option<String>,
    /// Id returned by device registration; cleared on sign-out.
    pub node_id: Option<String>,
    pub limits: Limits,
    /// Desktop shell only; off by default.
    pub autostart: bool,
    /// Consumed by the updater.
    pub install_updates_automatically: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            node_name: None,
            node_id: None,
            limits: Limits::default(),
            autostart: false,
            install_updates_automatically: true,
        }
    }
}

impl Settings {
    pub fn load(data_dir: &Path) -> Result<Self> {
        Ok(read_json(&data_dir.join(SETTINGS_FILE))?.unwrap_or_default())
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        write_atomically(&data_dir.join(SETTINGS_FILE), &serde_json::to_vec_pretty(self)?)
    }
}

pub(crate) fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Write, flush to the disk, then rename, so neither a crash nor a power cut leaves a half-written file behind.
pub fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let temporary = path.with_extension(TEMPORARY_EXTENSION);

    let mut file = fs::File::create(&temporary)?;

    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_automatic_updates_and_fills_missing_fields() {
        let settings: Settings = serde_json::from_str(r#"{"node_name":"desk"}"#).unwrap();

        assert!(settings.install_updates_automatically);
        assert!(!settings.autostart);
        assert!(settings.limits.pause_on_battery);
        assert_eq!(settings.node_name.as_deref(), Some("desk"));
    }
}
