//! Typed per-alias records that every binding keeps the same way.
//!
//! An identifier whose keys sit in an external [`KeyProvider`] needs, besides
//! its event log, a few records the KEL does not hold: which provider labels
//! are its current and next keys, and where its witnesses and watchers are.
//! Each binding used to keep these in a format of its own, so a store written
//! by one could not be opened by another. They now live in the store's
//! metadata database under the fields below.
//!
//! The field names are the file names the mobile bindings used to write under
//! `<root>/<alias>/`. [`KeriStore::read_meta`] falls back to such a file and
//! moves its content into the database on first read, so stores written
//! before these records existed are migrated without a step of their own.
//!
//! [`KeyProvider`]: keri_keyprovider::KeyProvider

use keri_core::oobi::LocationScheme;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::error::{Error, Result};
use super::store::KeriStore;

/// Field holding an alias's [`KeyLabels`].
pub const KEY_LABELS_FIELD: &str = "key_state.json";
/// Field holding an alias's witness locations.
pub const WITNESSES_FIELD: &str = "witnesses.json";
/// Field holding an alias's watcher locations.
pub const WATCHERS_FIELD: &str = "watchers.json";

/// Which key-provider labels an alias signs with.
///
/// `current_label` signs now; `next_label` is the pre-rotated key its last
/// establishment event committed to. `version` counts rotations and mints
/// the next label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyLabels {
    pub current_label: String,
    pub next_label: String,
    pub version: u64,
    /// The provider backend holding the keys (e.g. `"secure-enclave"`), for
    /// stores that use more than one; `None` when there is only one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
}

impl KeriStore {
    /// The key labels recorded for `alias`, or `None` for an alias whose
    /// keys are seeds in this store.
    pub fn key_labels(&self, alias: &str) -> Result<Option<KeyLabels>> {
        self.read_record(alias, KEY_LABELS_FIELD)
    }

    /// Record the key labels `alias` signs with.
    pub fn set_key_labels(&self, alias: &str, labels: &KeyLabels) -> Result<()> {
        self.write_record(alias, KEY_LABELS_FIELD, labels)
    }

    /// Where `alias`'s witnesses are, in the order they were configured;
    /// empty when none are recorded.
    pub fn witness_locations(&self, alias: &str) -> Result<Vec<LocationScheme>> {
        Ok(self
            .read_record(alias, WITNESSES_FIELD)?
            .unwrap_or_default())
    }

    /// Replace the witness locations recorded for `alias`.
    pub fn set_witness_locations(&self, alias: &str, locations: &[LocationScheme]) -> Result<()> {
        self.write_record(alias, WITNESSES_FIELD, &locations)
    }

    /// Where `alias`'s watchers are, in the order they were authorised;
    /// empty when none are recorded.
    pub fn watcher_locations(&self, alias: &str) -> Result<Vec<LocationScheme>> {
        Ok(self.read_record(alias, WATCHERS_FIELD)?.unwrap_or_default())
    }

    /// Replace the watcher locations recorded for `alias`.
    pub fn set_watcher_locations(&self, alias: &str, locations: &[LocationScheme]) -> Result<()> {
        self.write_record(alias, WATCHERS_FIELD, &locations)
    }

    fn read_record<T: DeserializeOwned>(&self, alias: &str, field: &str) -> Result<Option<T>> {
        match self.read_meta(alias, field)? {
            // An empty legacy file meant "nothing recorded".
            Some(content) if content.trim().is_empty() => Ok(None),
            Some(content) => serde_json::from_str(&content)
                .map(Some)
                .map_err(|e| Error::PersistenceError(format!("corrupt {field} of {alias}: {e}"))),
            None => Ok(None),
        }
    }

    fn write_record<T: Serialize + ?Sized>(
        &self,
        alias: &str,
        field: &str,
        value: &T,
    ) -> Result<()> {
        let content = serde_json::to_string(value)
            .map_err(|e| Error::PersistenceError(format!("cannot encode {field}: {e}")))?;
        self.write_meta(alias, field, &content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advanced::types::StorageConfig;
    use keri_core::oobi::Scheme;
    use std::path::PathBuf;

    fn location(eid: &str, url: &str) -> LocationScheme {
        LocationScheme::new(eid.parse().unwrap(), Scheme::Http, url.parse().unwrap())
    }

    const EID_A: &str = "BJq7UABlttINuWJh1Xl2lkqZG4NTdUdqnbFJDa6ZyxCC";
    const EID_B: &str = "BOyqg2PhYGVLM6CCD06KgWXqY5k_KjiTbk7ZT8URBi4z";

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "keri-alias-record-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn records_round_trip() {
        let root = temp_root("round-trip");
        let store = KeriStore::open_with_storage(root.clone(), StorageConfig::InMemory).unwrap();

        assert_eq!(store.key_labels("alice").unwrap(), None);
        assert!(store.witness_locations("alice").unwrap().is_empty());
        assert!(store.watcher_locations("alice").unwrap().is_empty());

        let labels = KeyLabels {
            current_label: "alice_v1".into(),
            next_label: "alice_v2".into(),
            version: 1,
            backend: None,
        };
        store.set_key_labels("alice", &labels).unwrap();
        let witnesses = vec![location(EID_A, "http://w1.example:5631")];
        store.set_witness_locations("alice", &witnesses).unwrap();
        let watchers = vec![location(EID_B, "http://watcher.example:3236")];
        store.set_watcher_locations("alice", &watchers).unwrap();

        assert_eq!(store.key_labels("alice").unwrap(), Some(labels));
        assert_eq!(store.witness_locations("alice").unwrap(), witnesses);
        assert_eq!(store.watcher_locations("alice").unwrap(), watchers);
        assert_eq!(store.key_labels("bob").unwrap(), None);
        let _ = std::fs::remove_dir_all(root);
    }

    /// A store the mobile bindings wrote, with the records as side files,
    /// opens with its records intact, and they stay after the files go.
    #[test]
    fn side_files_of_older_stores_are_taken_over() {
        let root = temp_root("side-files");
        let alias_dir = root.join("alice");
        std::fs::create_dir_all(&alias_dir).unwrap();
        std::fs::write(
            alias_dir.join("key_state.json"),
            r#"{ "current_label": "alice_v3", "next_label": "alice_v4", "version": 3 }"#,
        )
        .unwrap();
        std::fs::write(
            alias_dir.join("witnesses.json"),
            format!(
                r#"[ {{ "eid": "{EID_A}", "scheme": "http", "url": "http://w1.example:5631/" }} ]"#
            ),
        )
        .unwrap();
        std::fs::write(alias_dir.join("watchers.json"), "").unwrap();

        let store = KeriStore::open_with_storage(root.clone(), StorageConfig::Redb).unwrap();
        let labels = store.key_labels("alice").unwrap().unwrap();
        assert_eq!(labels.current_label, "alice_v3");
        assert_eq!(labels.next_label, "alice_v4");
        assert_eq!(labels.version, 3);
        assert_eq!(labels.backend, None);
        let witnesses = store.witness_locations("alice").unwrap();
        assert_eq!(witnesses, vec![location(EID_A, "http://w1.example:5631/")]);
        assert!(store.watcher_locations("alice").unwrap().is_empty());

        for file in ["key_state.json", "witnesses.json", "watchers.json"] {
            std::fs::remove_file(alias_dir.join(file)).unwrap();
        }
        assert_eq!(
            store.key_labels("alice").unwrap().unwrap().current_label,
            "alice_v3"
        );
        assert_eq!(store.witness_locations("alice").unwrap(), witnesses);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_corrupt_record_is_an_error_not_an_absence() {
        let root = temp_root("corrupt");
        let store = KeriStore::open_with_storage(root.clone(), StorageConfig::InMemory).unwrap();
        store
            .write_meta("alice", KEY_LABELS_FIELD, "{not json")
            .unwrap();
        assert!(store.key_labels("alice").is_err());
        let _ = std::fs::remove_dir_all(root);
    }
}
