//! Persisted P2P Hole-Punching Signaling configuration (`~/.apusdesk/mesh_settings.json`).
//!
//! Strictly configures the lightweight X25519-encrypted MQTT rendezvous broker and optional
//! signaling room isolation key used during `ad1_...` Ticket NAT traversal handshakes.
//! Zero desktop video/audio/input bytes ever traverse MQTT.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::rendezvous::{
    CN_PUBLIC_MQTT_BROKER, DEFAULT_PUBLIC_MQTT_BROKER, GLOBAL_PUBLIC_MQTT_BROKER,
    LEGACY_POISONED_CN_MQTT_BROKER_HOST, derive_mesh_namespace_id, parse_mqtt_broker_endpoint,
    sanitize_mqtt_broker_endpoint,
};

/// Persisted P2P Hole-Punching Signaling broker & optional room isolation key
/// (`~/.apusdesk/mesh_settings.json`, symmetrically mirrored with `~/.zerotwo/mesh_settings.json`
/// for backward compatibility with existing installations).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedMeshSettings {
    /// `"cn"` (国内信令节点) | `"global"` (国际信令节点) | `"custom"` (自定义 MQTT 信令 host:port)
    pub preset: String,
    #[serde(default)]
    pub custom_broker: String,
    /// Optional P2P signaling room isolation key (`""` = zero-config default signaling prefix).
    #[serde(default)]
    pub mesh_key: String,
}

impl Default for PersistedMeshSettings {
    fn default() -> Self {
        Self {
            preset: "cn".to_string(),
            custom_broker: String::new(),
            mesh_key: String::new(),
        }
    }
}

impl PersistedMeshSettings {
    pub fn normalized(mut self) -> Self {
        self.preset = match self.preset.trim().to_ascii_lowercase().as_str() {
            "global" => "global".to_string(),
            "custom" => "custom".to_string(),
            _ => "cn".to_string(),
        };
        self.custom_broker = self.custom_broker.trim().to_string();
        if self.preset == "custom"
            && let Ok(parsed) = parse_mqtt_broker_endpoint(&self.custom_broker, true)
            && parsed
                .host
                .eq_ignore_ascii_case(LEGACY_POISONED_CN_MQTT_BROKER_HOST)
        {
            self.preset = "cn".to_string();
            self.custom_broker.clear();
        }
        self.mesh_key = self.mesh_key.trim().to_string();
        self
    }

    pub fn effective_broker(&self) -> String {
        match self.preset.as_str() {
            "global" => GLOBAL_PUBLIC_MQTT_BROKER.to_string(),
            "custom" if !self.custom_broker.trim().is_empty() => {
                sanitize_mqtt_broker_endpoint(&self.custom_broker)
            }
            _ => CN_PUBLIC_MQTT_BROKER.to_string(),
        }
    }

    pub fn to_virtual_mesh_config(&self) -> VirtualMeshConfig {
        VirtualMeshConfig::new(self.effective_broker(), self.mesh_key.clone())
    }
}

pub fn mesh_settings_path() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(std::env::temp_dir);
    home.join(".apusdesk").join("mesh_settings.json")
}

pub fn legacy_zerotwo_mesh_settings_path() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(std::env::temp_dir);
    home.join(".zerotwo").join("mesh_settings.json")
}

pub fn load_mesh_settings_from(path: &Path) -> PersistedMeshSettings {
    let Ok(bytes) = fs::read(path) else {
        return PersistedMeshSettings::default();
    };
    serde_json::from_slice::<PersistedMeshSettings>(&bytes)
        .map(PersistedMeshSettings::normalized)
        .unwrap_or_default()
}

pub fn save_mesh_settings_to(path: &Path, settings: &PersistedMeshSettings) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let clean = settings.clone().normalized();
    let encoded = serde_json::to_vec_pretty(&clean)?;
    let tmp = path.with_extension("json.tmp");
    let renamed = fs::write(&tmp, &encoded).and_then(|_| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)
    });
    if renamed.is_err() {
        let _ = fs::remove_file(&tmp);
        fs::write(path, &encoded)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

pub fn load_persisted_mesh_settings() -> PersistedMeshSettings {
    let primary = mesh_settings_path();
    let legacy = legacy_zerotwo_mesh_settings_path();
    match (primary.is_file(), legacy.is_file()) {
        (true, true) => {
            let p_mtime = fs::metadata(&primary).and_then(|m| m.modified()).ok();
            let l_mtime = fs::metadata(&legacy).and_then(|m| m.modified()).ok();
            if l_mtime > p_mtime {
                load_mesh_settings_from(&legacy)
            } else {
                load_mesh_settings_from(&primary)
            }
        }
        (true, false) => load_mesh_settings_from(&primary),
        (false, true) => load_mesh_settings_from(&legacy),
        (false, false) => PersistedMeshSettings::default(),
    }
}

pub fn save_persisted_mesh_settings(settings: &PersistedMeshSettings) -> Result<()> {
    let primary = mesh_settings_path();
    save_mesh_settings_to(&primary, settings)?;
    let legacy = legacy_zerotwo_mesh_settings_path();
    if legacy != primary {
        let _ = save_mesh_settings_to(&legacy, settings);
    }
    Ok(())
}

/// Active MQTT broker and optional signaling room isolation key for X25519 P2P hole-punching
/// rendezvous handshakes (`MqttRendezvousTransport`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualMeshConfig {
    pub broker: String,
    pub namespace_key: String,
}

impl Default for VirtualMeshConfig {
    fn default() -> Self {
        Self {
            broker: DEFAULT_PUBLIC_MQTT_BROKER.to_string(),
            namespace_key: String::new(),
        }
    }
}

impl VirtualMeshConfig {
    pub fn new(broker: impl Into<String>, namespace_key: impl Into<String>) -> Self {
        let b = broker.into();
        let clean_broker = if b.trim().is_empty() {
            DEFAULT_PUBLIC_MQTT_BROKER.to_string()
        } else {
            sanitize_mqtt_broker_endpoint(&b)
        };
        Self {
            broker: clean_broker,
            namespace_key: namespace_key.into().trim().to_string(),
        }
    }

    pub fn namespace_id(&self) -> Option<String> {
        derive_mesh_namespace_id(&self.namespace_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_signaling_settings_roundtrip_and_namespace_derivation() {
        let tmp = std::env::temp_dir().join(format!(
            "apusdesk-signaling-settings-test-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

        let def = load_mesh_settings_from(&tmp);
        assert_eq!(def.preset, "cn");
        assert_eq!(def.effective_broker(), CN_PUBLIC_MQTT_BROKER);
        assert!(def.to_virtual_mesh_config().namespace_id().is_none());

        let custom = PersistedMeshSettings {
            preset: " CUSTOM ".into(),
            custom_broker: " 120.79.10.20:1883 ".into(),
            mesh_key: " team-alpha ".into(),
        };
        save_mesh_settings_to(&tmp, &custom).expect("save signaling settings");
        let loaded = load_mesh_settings_from(&tmp);
        assert_eq!(loaded.preset, "custom");
        assert_eq!(loaded.effective_broker(), "120.79.10.20:1883");
        assert_eq!(loaded.mesh_key, "team-alpha");
        assert!(loaded.to_virtual_mesh_config().namespace_id().is_some());

        let _ = fs::remove_file(&tmp);
    }
}
