pub mod escrow_database;
#[cfg(feature = "query")]
pub(crate) mod ksn_log;
pub mod loging;
pub mod snapshot;
pub(crate) use super::rkyv_adapter;

/// Kel storage. (identifier, sn) -> event digest
/// The `KELS` table links an identifier and sequence number to the digest of an event,
/// referencing the actual event stored in the `EVENTS` table.
const KELS: TableDefinition<(&str, u64), &[u8]> = TableDefinition::new("kels");

/// Key states storage. (identifier) -> key state
/// The `KEY_STATES` table stores the state of each identifier, which is updated
/// as events are processed.
const KEY_STATES: TableDefinition<&str, &[u8]> = TableDefinition::new("key_states");

/// Disputed branches. (identifier, ordinal) -> event digest
/// The events a superseding recovery took off a KEL, numbered in the order
/// they were superseded.
const DISPUTED: TableDefinition<(&str, u64), &[u8]> = TableDefinition::new("disputed_events");

/// First-seen order. (identifier, fn) -> event digest
/// Every event a KEL accepted, numbered in the order it was first seen.
const FIRST_SEEN: TableDefinition<(&str, u64), &[u8]> = TableDefinition::new("first_seen");

use std::{path::Path, sync::Arc, u64};

#[cfg(feature = "query")]
use crate::query::reply_event::SignedReply;
#[cfg(feature = "query")]
use ksn_log::AcceptedKsn;
use loging::LogDatabase;
use redb::{Database, ReadableTable, TableDefinition};
use said::{sad::SerializationFormats, SelfAddressingIdentifier};

use crate::{
    event::{receipt::Receipt, KeyEvent},
    event_message::{
        keri_version::KeriVersion,
        msg::KeriEvent,
        signature::{Nontransferable, Transferable},
        signed_event_message::{
            SignedEventMessage, SignedNontransferableReceipt, SignedTransferableReceipt,
        },
    },
    prefix::IdentifierPrefix,
    state::IdentifierState,
};
use cesrox::primitives::CesrPrimitive;

use super::{timestamped, EventDatabase, LogDatabase as LogDatabaseTrait, QueryParameters};

#[derive(Debug, thiserror::Error)]
pub enum RedbError {
    #[error("Failed to create database. Reason: {0}")]
    DatabaseCreationFiled(#[from] redb::DatabaseError),
    #[error("Failed to save to database. Reason: {0}")]
    TransactionFiled(#[from] redb::TransactionError),
    #[error("Failed to save to database. Reason: {0}")]
    CommitFiled(#[from] redb::CommitError),
    #[error("Table opening error. Reason: {0}")]
    TableError(#[from] redb::TableError),
    #[error("Saving element error. Reason: {0}")]
    InsertingError(#[from] redb::StorageError),
    #[error("Retrieving element error. Reason: {0}")]
    RetrievingError(redb::Error),
    #[error("Value format error")]
    WrongValue,
    #[error("Key format error: {0}")]
    WrongKey(#[from] KeyError),
    #[error("No event for digest {0} found")]
    NotFound(SelfAddressingIdentifier),
    #[error("No digest in provided event")]
    MissingDigest,
    #[error("Rkyv error: {0}")]
    Rkyv(#[from] rkyv::rancor::Error),
    #[error("Already saved: {0}")]
    AlreadySaved(SelfAddressingIdentifier),
    #[error("The database stores key events in layout {0}, newer than this keriox reads")]
    UnsupportedLayout(u64),
    #[error("Migrating stored key events failed: {0}")]
    Migration(String),
    #[error("Compacting the database failed: {0}")]
    Compaction(#[from] redb::CompactionError),
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("Can't parse said in key")]
    UnparsableSaid,
    #[error("Can't parse index in key")]
    UnparsableIndex,
}

/// Represents the mode for executing database transactions.
pub enum WriteTxnMode<'a> {
    /// Initiates a new transaction that is committed after operations are executed.
    CreateNew,
    /// Utilizes an already active transaction for operations.
    UseExisting(&'a redb::WriteTransaction),
}
pub struct RedbDatabase {
    pub(crate) db: Arc<Database>,
    pub(crate) log_db: Arc<LogDatabase>,
    #[cfg(feature = "query")]
    accepted_rpy: Arc<AcceptedKsn>,
}

/// Page cache a database file opened by [`RedbDatabase::new`] may hold.
/// redb's own default is 1 GiB, more than a small container is given.
pub const CACHE_SIZE: usize = 64 * 1024 * 1024;

impl RedbDatabase {
    /// Opens or creates the database file at `db_path`, with a page cache of
    /// [`CACHE_SIZE`]. Deletes key state notices that are neither accepted
    /// nor escrowed, and shrinks the file if it deleted any.
    pub fn new(db_path: &Path) -> Result<Self, RedbError> {
        #[allow(unused_mut)]
        let mut db = Database::builder()
            .set_cache_size(CACHE_SIZE)
            .create(db_path)?;
        #[cfg(feature = "query")]
        if ksn_log::prune_unreferenced(&db)? > 0 {
            db.compact()?;
        }
        Self::from_database(Arc::new(db))
    }

    /// Database backed by redb's in-memory backend — nothing touches disk.
    /// State lives exactly as long as this instance; intended for tests and
    /// ephemeral identifiers.
    pub fn new_in_memory() -> Result<Self, RedbError> {
        let db = Arc::new(
            Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?,
        );
        Self::from_database(db)
    }

    /// Build on an already-open redb `Database` (file-backed or in-memory).
    /// Deletes key state notices that are neither accepted nor escrowed.
    pub fn from_database(db: Arc<Database>) -> Result<Self, RedbError> {
        #[cfg(feature = "query")]
        ksn_log::prune_unreferenced(&db)?;
        let log_db = Arc::new(LogDatabase::new(db.clone())?);
        // Create tables
        let write_txn = db.begin_write()?;
        {
            let kels = write_txn.open_table(KELS)?;
            write_txn.open_table(KEY_STATES)?;
            let mut first_seen = write_txn.open_table(FIRST_SEEN)?;
            // A KEL accepted before first-seen numbers were kept was seen in
            // the order of its sequence numbers.
            // (identifier, whether its events need numbering)
            let mut kel: Option<(String, bool)> = None;
            for entry in kels.iter()? {
                let (key, digest) = entry?;
                let (id, sn) = key.value();
                let unnumbered = match &kel {
                    Some((seen, unnumbered)) if seen == id => *unnumbered,
                    _ => {
                        let unnumbered = first_seen.get((id, 0))?.is_none();
                        kel = Some((id.to_string(), unnumbered));
                        unnumbered
                    }
                };
                if unnumbered {
                    first_seen.insert((id, sn), digest.value())?;
                }
            }
        }
        write_txn.commit()?;
        Ok(Self {
            db: db.clone(),
            log_db,
            #[cfg(feature = "query")]
            accepted_rpy: Arc::new(AcceptedKsn::new(db.clone())?),
        })
    }

    pub fn raw_db(&self) -> Arc<Database> {
        self.db.clone()
    }

    /// Write a consistent copy of this database (KELs, escrows, OOBIs,
    /// registries and everything else sharing its file) to a new file at
    /// `dest`, without closing it. See [`snapshot::copy_database`].
    pub fn snapshot_to(&self, dest: &Path) -> Result<(), snapshot::SnapshotError> {
        snapshot::copy_database(&self.db, dest)
    }
}

impl EventDatabase for RedbDatabase {
    type Error = RedbError;
    type LogDatabaseType = LogDatabase;

    fn get_log_db(&self) -> Arc<Self::LogDatabaseType> {
        self.log_db.clone()
    }

    fn add_kel_finalized_event(
        &self,
        signed_event: SignedEventMessage,
        _id: &IdentifierPrefix,
    ) -> Result<(), RedbError> {
        let write_txn = self.db.begin_write()?;
        let txn_mode = WriteTxnMode::UseExisting(&write_txn);

        // A validated event at a location the KEL already holds supersedes
        // the events from there on.
        self.fork_at(&write_txn, &signed_event.event_message)?;
        self.update_key_state(&txn_mode, &signed_event.event_message)?;
        self.number_first_seen(&write_txn, &signed_event.event_message)?;
        self.log_db.log_event(&txn_mode, &signed_event)?;

        self.save_to_kel(&txn_mode, &signed_event.event_message)?;

        write_txn.commit()?;
        Ok(())
    }

    fn add_receipt_t(
        &self,
        receipt: SignedTransferableReceipt,
        _id: &IdentifierPrefix,
    ) -> Result<(), RedbError> {
        let digest = receipt.body.receipted_event_digest;
        let transferable = Transferable::Seal(receipt.validator_seal, receipt.signatures);
        self.log_db.insert_trans_receipt(&digest, &[transferable])
    }

    fn add_receipt_nt(
        &self,
        receipt: SignedNontransferableReceipt,
        _id: &IdentifierPrefix,
    ) -> Result<(), RedbError> {
        let receipted_event_digest = receipt.body.receipted_event_digest;
        let receipts = receipt.signatures;
        self.log_db.insert_nontrans_receipt(
            &WriteTxnMode::CreateNew,
            &receipted_event_digest,
            &receipts,
        )
    }

    fn get_key_state(&self, id: &IdentifierPrefix) -> Option<IdentifierState> {
        let read_txn = self.db.begin_read().unwrap();
        let table = read_txn.open_table(KEY_STATES).unwrap();
        let key = id.to_str();
        if let Some(key_state) = table.get(key.as_str()).unwrap() {
            let bytes = key_state.value();
            Some(rkyv_adapter::deserialize_identifier_state(bytes).unwrap())
        } else {
            None
        }
    }

    fn get_kel_finalized_events(
        &self,
        params: super::QueryParameters,
    ) -> Option<impl DoubleEndedIterator<Item = super::timestamped::TimestampedSignedEventMessage>>
    {
        let out = match params {
            QueryParameters::BySn { id, sn } => self
                .get_kel(&id, sn, 1)
                .map(|el| Some(el.into_iter()))
                .unwrap(),
            QueryParameters::Range { id, start, limit } => self
                .get_kel(&id, start, limit)
                .map(|el| Some(el.into_iter()))
                .unwrap(),
            QueryParameters::All { id } => self.get_full_kel(id).map(|kel| kel.into_iter()),
        };
        out
    }

    fn get_receipts_t(
        &self,
        params: super::QueryParameters,
    ) -> Option<impl DoubleEndedIterator<Item = Transferable>> {
        match params {
            QueryParameters::BySn { id, sn } => {
                if let Ok(Some(said)) = self.get_event_digest(&id, sn) {
                    let receipts = self.log_db.get_trans_receipts(&said).ok()?;
                    Some(receipts.collect::<Vec<_>>().into_iter())
                } else {
                    None
                }
            }
            QueryParameters::Range {
                id: _,
                start: _,
                limit: _,
            } => todo!(),
            QueryParameters::All { id: _ } => todo!(),
        }
    }

    fn get_receipts_nt(
        &self,
        params: super::QueryParameters,
    ) -> Option<impl DoubleEndedIterator<Item = SignedNontransferableReceipt>> {
        match params {
            QueryParameters::BySn { id, sn } => self
                .get_nontrans_receipts_range(&id.to_str(), sn, 1)
                .ok()
                .map(|e| e.into_iter()),
            QueryParameters::Range { id, start, limit } => self
                .get_nontrans_receipts_range(&id.to_str(), start, limit)
                .ok()
                .map(|e| e.into_iter()),
            QueryParameters::All { id } => self
                .get_nontrans_receipts_range(&id.to_str(), 0, u64::MAX)
                .ok()
                .map(|e| e.into_iter()),
        }
    }

    fn accept_to_kel(&self, event: &KeriEvent<KeyEvent>) -> Result<(), RedbError> {
        // As add_kel_finalized_event, for an event already in the log.
        let write_txn = self.db.begin_write()?;
        let txn_mode = WriteTxnMode::UseExisting(&write_txn);
        self.fork_at(&write_txn, event)?;
        self.update_key_state(&txn_mode, event)?;
        self.number_first_seen(&write_txn, event)?;
        self.save_to_kel(&txn_mode, event)?;
        write_txn.commit()?;
        Ok(())
    }

    fn get_first_seen(
        &self,
        id: &IdentifierPrefix,
    ) -> Result<Vec<SelfAddressingIdentifier>, RedbError> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(FIRST_SEEN)?;
        let id = id.to_str();
        table
            .range((id.as_str(), 0)..=(id.as_str(), u64::MAX))?
            .map(|entry| {
                let (_, digest) = entry?;
                rkyv_adapter::deserialize_said(digest.value()).map_err(RedbError::from)
            })
            .collect()
    }

    fn get_disputed_events(
        &self,
        id: &IdentifierPrefix,
    ) -> Result<Vec<SelfAddressingIdentifier>, RedbError> {
        let read_txn = self.db.begin_read()?;
        let table = match read_txn.open_table(DISPUTED) {
            Ok(table) => table,
            // Nothing was ever superseded.
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(vec![]),
            Err(e) => return Err(e.into()),
        };
        let id = id.to_str();
        table
            .range((id.as_str(), 0)..=(id.as_str(), u64::MAX))?
            .map(|entry| {
                let (_, digest) = entry?;
                rkyv_adapter::deserialize_said(digest.value()).map_err(RedbError::from)
            })
            .collect()
    }

    #[cfg(feature = "query")]
    fn save_reply(&self, reply: SignedReply) -> Result<(), Self::Error> {
        self.accepted_rpy.insert(reply)
    }

    #[cfg(feature = "query")]
    fn get_reply(&self, id: &IdentifierPrefix, from_who: &IdentifierPrefix) -> Option<SignedReply> {
        self.accepted_rpy.get(id, from_who).unwrap()
    }
}

impl RedbDatabase {
    /// Saves KEL event of given identifier. Key is identifier and sn of event, and value is event digest.
    fn save_to_kel(
        &self,
        txn_mode: &WriteTxnMode,
        event: &KeriEvent<KeyEvent>,
    ) -> Result<(), RedbError> {
        let digest = event.digest().map_err(|_e| RedbError::MissingDigest)?;

        execute_in_transaction(self.db.clone(), txn_mode, |write_txn| {
            let mut table = write_txn.open_table(KELS)?;
            let id = event.data.prefix.to_str();
            let sn = event.data.sn;
            let serialized_said = rkyv_adapter::serialize_said(&digest)?;
            table.insert((id.as_str(), sn), &serialized_said.as_slice())?;
            Ok(())
        })
    }

    /// Gives `event` the next first-seen number of its KEL.
    fn number_first_seen(
        &self,
        write_txn: &redb::WriteTransaction,
        event: &KeriEvent<KeyEvent>,
    ) -> Result<(), RedbError> {
        let id = event.data.prefix.to_str();
        let digest = event.digest().map_err(|_e| RedbError::MissingDigest)?;
        let mut table = write_txn.open_table(FIRST_SEEN)?;
        let next = table
            .range((id.as_str(), 0)..=(id.as_str(), u64::MAX))?
            .next_back()
            .transpose()?
            .map_or(0, |(key, _)| key.value().1 + 1);
        let serialized = rkyv_adapter::serialize_said(&digest)?;
        table.insert((id.as_str(), next), serialized.as_slice())?;
        Ok(())
    }

    /// When the KEL of `event` already holds an event at its location,
    /// takes the events from there on off the KEL, so `event` supersedes
    /// them, and sets the key state back to the one before its location.
    /// The superseded events stay in the event log.
    fn fork_at(
        &self,
        write_txn: &redb::WriteTransaction,
        event: &KeriEvent<KeyEvent>,
    ) -> Result<(), RedbError> {
        let id = event.data.prefix.to_str();
        let sn = event.data.sn;
        let mut kels = write_txn.open_table(KELS)?;
        if kels.get((id.as_str(), sn))?.is_none() {
            return Ok(());
        }
        let superseded: Vec<(u64, Vec<u8>)> = kels
            .range((id.as_str(), sn)..=(id.as_str(), u64::MAX))?
            .map(|entry| entry.map(|(key, digest)| (key.value().1, digest.value().to_vec())))
            .collect::<Result<_, _>>()?;
        let mut disputed = write_txn.open_table(DISPUTED)?;
        let mut ordinal = disputed
            .range((id.as_str(), 0)..=(id.as_str(), u64::MAX))?
            .next_back()
            .transpose()?
            .map_or(0, |(key, _)| key.value().1 + 1);
        for (later, digest) in superseded {
            kels.remove((id.as_str(), later))?;
            disputed.insert((id.as_str(), ordinal), digest.as_slice())?;
            ordinal += 1;
        }
        let mut state = IdentifierState::default();
        for entry in kels.range((id.as_str(), 0)..(id.as_str(), sn))? {
            let (_, digest) = entry?;
            let kept = self
                .log_db
                .get_signed_event_by_serialized_key(digest.value())?
                .ok_or(RedbError::MissingDigest)?;
            state = state
                .apply(&kept.signed_event_message.event_message)
                .map_err(|_| RedbError::MissingDigest)?;
        }
        let mut states = write_txn.open_table(KEY_STATES)?;
        let value = rkyv::to_bytes::<rkyv::rancor::Error>(&state)?;
        states.insert(id.as_str(), value.as_ref())?;
        Ok(())
    }

    fn update_key_state(
        &self,
        txn_mode: &WriteTxnMode,
        event: &KeriEvent<KeyEvent>,
    ) -> Result<(), RedbError> {
        execute_in_transaction(self.db.clone(), txn_mode, |write_txn| {
            let mut table = write_txn.open_table(KEY_STATES)?;
            let key = event.data.prefix.to_str();

            let key_state = if let Some(key_state) = table.get(key.as_str())? {
                let bytes = key_state.value();
                rkyv_adapter::deserialize_identifier_state(bytes).unwrap()
            } else {
                IdentifierState::default()
            };

            let key_state = key_state
                .apply(event)
                .map_err(|_e| RedbError::AlreadySaved(event.digest().unwrap()))?;
            let value = rkyv::to_bytes::<rkyv::rancor::Error>(&key_state)?;
            table.insert(key.as_str(), value.as_ref())?;

            Ok(())
        })
    }

    fn get_event_digest(
        &self,
        identifier: &IdentifierPrefix,
        sn: u64,
    ) -> Result<Option<SelfAddressingIdentifier>, RedbError> {
        Ok({
            let read_txn = self.db.begin_read().unwrap();
            let table = read_txn.open_table(KELS)?;
            table
                .get((identifier.to_str().as_str(), sn))?
                .map(|value| -> Result<SelfAddressingIdentifier, RedbError> {
                    let digest: SelfAddressingIdentifier =
                        rkyv_adapter::deserialize_said(value.value())?;
                    Ok(digest)
                })
                .transpose()?
        })
    }

    fn get_nontrans_receipts_range(
        &self,
        id: &str,
        start: u64,
        limit: u64,
    ) -> Result<Vec<SignedNontransferableReceipt>, RedbError> {
        let corresponding_digests = {
            let read_txn = self.db.begin_read()?;
            let table = read_txn.open_table(KELS)?;
            table.range((id, start)..(id, start + limit))
        }?;
        let out = corresponding_digests
            .map(|digest| match digest {
                Ok((key, value)) => {
                    let sn = key.value().1;
                    let said = rkyv_adapter::deserialize_said(value.value()).unwrap();
                    let nontrans = self
                        .log_db
                        .get_nontrans_couplets_by_key(value.value())
                        .unwrap()
                        .map(|vec| vec.collect())
                        .unwrap_or_default();
                    let identifier = id.parse().unwrap();
                    // The receipt is written in the receipted event's version.
                    let version = self
                        .log_db
                        .get_event(&said)
                        .ok()
                        .flatten()
                        .map(|event| KeriVersion::of(&event.serialization_info))
                        .unwrap_or_default();
                    let rct =
                        Receipt::new(version, SerializationFormats::JSON, said, identifier, sn);
                    SignedNontransferableReceipt {
                        body: rct,
                        signatures: nontrans,
                    }
                }
                Err(_) => todo!(),
            })
            .collect();
        Ok(out)
    }

    #[allow(dead_code)]
    fn get_all_nontrans_receipts_couplets(
        &self,
        id: &str,
    ) -> Result<Box<dyn DoubleEndedIterator<Item = Nontransferable>>, RedbError> {
        let corresponding_digests = {
            let read_txn = self.db.begin_read()?;
            let table = read_txn.open_table(KELS)?;
            table.range((id, 0)..(id, u64::MAX))
        }?;
        let out = corresponding_digests
            .map(|digest| match digest {
                Ok((_, value)) => self
                    .log_db
                    .get_nontrans_couplets_by_key(value.value())
                    .unwrap()
                    .unwrap(),
                Err(_) => todo!(),
            })
            .flatten();

        Ok(Box::new(out.collect::<Vec<_>>().into_iter()))
    }

    fn get_kel<'a>(
        &'a self,
        id: &IdentifierPrefix,
        from: u64,
        limit: u64,
    ) -> Result<Vec<timestamped::Timestamped<SignedEventMessage>>, RedbError> {
        let digests = {
            let read_txn = self.db.begin_read()?;
            let table = read_txn.open_table(KELS)?;
            table.range((id.to_str().as_str(), from)..(id.to_str().as_str(), from + limit))?
        };

        digests
            .filter_map(|entry| {
                let (_, value) = entry.unwrap();
                self.log_db
                    .get_signed_event_by_serialized_key(value.value())
                    .transpose()
            })
            .collect()
    }

    fn get_full_kel<'a>(
        &'a self,
        id: &IdentifierPrefix,
    ) -> Option<Vec<timestamped::Timestamped<SignedEventMessage>>> {
        let digests = {
            let read_txn = self.db.begin_read().unwrap();
            let table = read_txn.open_table(KELS);
            match table {
                Ok(table) => table
                    .range((id.to_str().as_str(), 0)..(id.to_str().as_str(), u64::MAX))
                    .unwrap(),
                Err(_e) => return None,
            }
        };

        let kel = digests
            .map(|entry| {
                let (_key, value) = entry.unwrap();
                self.log_db
                    .get_signed_event_by_serialized_key(value.value())
                    .unwrap()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        if kel.is_empty() {
            None
        } else {
            Some(kel)
        }
    }
}

/// Executes a given operation within a transaction context.
/// Uses an existing transaction if `WriteTxnMode::UseExisting` is specified.
/// Creates and commits a new transaction if `WriteTxnMode::CreateNew` is specified.
pub fn execute_in_transaction<F>(
    db: Arc<Database>,
    txn_mode: &WriteTxnMode,
    operation: F,
) -> Result<(), RedbError>
where
    F: FnOnce(&redb::WriteTransaction) -> Result<(), RedbError>,
{
    match *txn_mode {
        WriteTxnMode::UseExisting(existing_txn) => {
            operation(existing_txn)?;
        }
        WriteTxnMode::CreateNew => {
            let txn = db.begin_write()?;
            operation(&txn)?;
            txn.commit()?;
        }
    };

    Ok(())
}

#[test]
fn test_retrieve_kel() -> Result<(), RedbError> {
    use crate::actor::parse_event_stream;
    use crate::event_message::signed_event_message::{Message, Notice};
    use crate::event_message::EventTypeTag;
    use tempfile::NamedTempFile;
    // Create test db path.
    let file_path = NamedTempFile::new().unwrap();

    let db = RedbDatabase::new(file_path.path()).unwrap();

    let icp_raw: &[u8] = br#"-_AAACAA{"v":"KERI10JSON0001e7_","t":"icp","d":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","i":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","s":"0","kt":"2","k":["DErocgXD2RGSyvn3MObcx59jeOsEQhv2TqHirVkzrp0Q","DFXLiTjiRdSBPLL6hLa0rskIxk3dh4XwJLfctkJFLRSS","DE9YgIQVgpLwocTVrG8tidKScsQSMWwLWywNC48fhq4f"],"nt":"2","n":["EDJk5EEpC4-tQ7YDwBiKbpaZahh1QCyQOnZRF7p2i8k8","EAXfDjKvUFRj-IEB_o4y-Y_qeJAjYfZtOMD9e7vHNFss","EN8l6yJC2PxribTN0xfri6bLz34Qvj-x3cNwcV3DvT2m"],"bt":"0","b":[],"c":[],"a":[]}-KBCAAD4SyJSYlsQG22MGXzRGz2PTMqpkgOyUfq7cS99sC2BCWwdVmEMKiTEeWe5kv-l_d9auxdadQuArLtAGEArW8wEABD0z_vQmFImZXfdR-0lclcpZFfkJJJNXDcUNrf7a-mGsxNLprJo-LROwDkH5m7tVrb-a1jcor2dHD9Jez-r4bQIACBFeU05ywfZycLdR0FxCvAR9BfV9im8tWe1DglezqJLf-vHRQSChY1KafbYNc96hYYpbuN90WzuCRMgV8KgRsEC"#;
    let rot_raw: &[u8] = br#"-_AAACAA{"v":"KERI10JSON00021c_","t":"rot","d":"EHjzZj4i_-RpTN2Yh-NocajFROJ_GkBtlByhRykqiXgz","i":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","s":"1","p":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","kt":"2","k":["DCjxOXniUc5EUzDqERlXdptfKPHy6jNo_ZGsS4Vd8fAE","DNZHARO4dCJlluv0qezEMRmErIWWc-lzOzolBOQ15tHV","DOCQ4KN1jUlKbfjRteDYt9fxgpq1NK9_MqO5IA7shpED"],"nt":"2","n":["EN8l6yJC2PxribTN0xfri6bLz34Qvj-x3cNwcV3DvT2m","EATiZAHl0kzKID6faaQP2O7zB3Hj7eH3bE-vgKVAtsyU","EG6e7dJhh78ZqeIZ-eMbe-OB3TwFMPmrSsh9k75XIjLP"],"bt":"0","br":[],"ba":[],"a":[]}-KBCAAAqV6xpsAAEB_FJP5UdYO5qiJphz8cqXbTjB9SRy8V0wIim-lgafF4o-b7TW0spZtzx2RXUfZLQQCIKZsw99k8AABBP8nfF3t6bf4z7eNoBgUJR-hdhw7wnlljMZkeY5j2KFRI_s8wqtcOFx1A913xarGJlO6UfrqFWo53e9zcD8egIACB8DKLMZcCGICuk98RCEVuS0GsqVngi1d-7gAX0jid42qUcR3aiYDMp2wJhqJn-iHJVvtB-LK7TRTggBtMDjuwB"#;
    let ixn_raw: &[u8] = br#"-_AAACAA{"v":"KERI10JSON0000cb_","t":"ixn","d":"EL6Dpm72KXayaUHYvVHlhPplg69fBvRt1P3YzuOGVpmz","i":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","s":"2","p":"EHjzZj4i_-RpTN2Yh-NocajFROJ_GkBtlByhRykqiXgz","a":[]}-KBCAABgep0kbpgl91vvcXziJ7tHY1WVTAcUJyYCBNqTcNuK9AfzLHfKHhJeSC67wFRU845qjLSAC-XwWaqWgyAgw_8MABD5wTnqqJcnLWMA7NZ1vLOTzDspInJrly7O4Kt6Jwzue9z2TXkDXi1jr69JeKbzUQ6c2Ka1qPXAst0JzrOiyuAPACAcLHnOz1Owtgq8mcR_-PpAr91zOTK_Zj9r0V-9P47vzGsYwAxcVshclfhCMhu73aZuZbvQhy9Rxcj-qRz96cIL"#;
    let second_icp_raw = br#"-_AAACAA{"v":"KERI10JSON000159_","t":"icp","d":"EIGOIa5-Ec5HySxixlc_53ILhXxUXfdvVRJfE17lwvoy","i":"EIGOIa5-Ec5HySxixlc_53ILhXxUXfdvVRJfE17lwvoy","s":"0","kt":"1","k":["DD8N2oHmq7zF8Xw1nfhRcXd2nS3_89TOlC586agt-w2y"],"nt":"1","n":["EH0-8xnnp6HVMLFLWoQmVI3R9Y8VLamPVA-eSUvpzrib"],"bt":"0","b":["BOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs"],"c":[],"a":[]}-KAWAACUWG3_s4zQ60I6bDT76zhEd6p0GJn-ipgd9FvGAot9C38EyQGYneYU1Db-c6c5n5_H7FDjFgzpMGpwqHGFIN8M"#;

    let first_id: IdentifierPrefix = "EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen"
        .parse()
        .unwrap();

    for event in [icp_raw, rot_raw, ixn_raw, second_icp_raw] {
        let evs = parse_event_stream(event).unwrap();
        let ev = evs.first().unwrap();
        match ev {
            Message::Notice(Notice::Event(event)) => {
                db.add_kel_finalized_event(event.clone(), &event.event_message.data.get_prefix())
                    .unwrap();
            }
            _ => unreachable!(),
        }
    }

    let first_event = &db.get_kel(&first_id, 0, 1)?[0].signed_event_message;

    let expected_event = &icp_raw[8..8 + 487]; // icp body, after the genus counter
    assert_eq!(first_event.event_message.encode().unwrap(), expected_event);

    let sigs_from_db = &first_event.signatures;
    assert_eq!(sigs_from_db.len(), 3);

    // Retrieve KEL in range
    let mut part_of_kel_events = db.get_kel(&first_id, 1, 2)?.into_iter();

    let rot = part_of_kel_events.next().unwrap();
    assert_eq!(
        rot.signed_event_message.event_message.event_type,
        EventTypeTag::Rot
    );
    assert_eq!(
        rot.signed_event_message.event_message.digest,
        Some(
            "EHjzZj4i_-RpTN2Yh-NocajFROJ_GkBtlByhRykqiXgz"
                .parse::<SelfAddressingIdentifier>()
                .unwrap()
                .into()
        )
    );
    assert_eq!(rot.signed_event_message.signatures.len(), 3);

    let ixn = part_of_kel_events.next().unwrap();
    assert_eq!(
        ixn.signed_event_message.event_message.event_type,
        EventTypeTag::Ixn
    );
    assert_eq!(
        ixn.signed_event_message.event_message.digest,
        Some(
            "EL6Dpm72KXayaUHYvVHlhPplg69fBvRt1P3YzuOGVpmz"
                .parse::<SelfAddressingIdentifier>()
                .unwrap()
                .into()
        )
    );
    assert_eq!(ixn.signed_event_message.signatures.len(), 3);

    assert_eq!(part_of_kel_events.next(), None);

    // Retrieve KEL in range
    let mut part_of_kel_events = db.get_kel(&first_id, 0, 2)?.into_iter();
    let icp = part_of_kel_events.next().unwrap();
    assert_eq!(
        icp.signed_event_message.event_message.event_type,
        EventTypeTag::Icp
    );
    assert_eq!(
        icp.signed_event_message.event_message.digest,
        Some(
            "EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen"
                .parse::<SelfAddressingIdentifier>()
                .unwrap()
                .into()
        )
    );
    assert_eq!(icp.signed_event_message.signatures.len(), 3);

    let rot = part_of_kel_events.next().unwrap();
    assert_eq!(
        rot.signed_event_message.event_message.event_type,
        EventTypeTag::Rot
    );
    assert_eq!(
        rot.signed_event_message.event_message.digest,
        Some(
            "EHjzZj4i_-RpTN2Yh-NocajFROJ_GkBtlByhRykqiXgz"
                .parse::<SelfAddressingIdentifier>()
                .unwrap()
                .into()
        )
    );
    assert_eq!(rot.signed_event_message.signatures.len(), 3);

    assert_eq!(part_of_kel_events.next(), None);

    let key_state = db.get_key_state(&first_id).unwrap();
    assert_eq!(key_state.sn, 2);
    assert_eq!(
        key_state.last_event_digest,
        "EL6Dpm72KXayaUHYvVHlhPplg69fBvRt1P3YzuOGVpmz"
            .parse::<SelfAddressingIdentifier>()
            .unwrap()
            .into()
    );
    Ok(())
}

#[cfg(test)]
mod first_seen_tests {
    use std::sync::Arc;

    use redb::Database;

    use super::{RedbDatabase, FIRST_SEEN};
    use crate::{
        database::EventDatabase,
        event_message::{event_msg_builder::EventMsgBuilder, EventTypeTag},
        prefix::{BasicPrefix, IndexedSignature, SelfSigningPrefix},
        signer::Signer,
    };

    /// A database written before first-seen numbers were kept numbers its
    /// KELs in the order of their sequence numbers when opened, and goes on
    /// counting from there.
    #[test]
    fn a_kel_stored_before_first_seen_numbers_is_numbered_by_sn() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let raw = Arc::new(Database::create(file.path()).unwrap());
        let db = RedbDatabase::from_database(raw.clone()).unwrap();
        let (k0, k1) = (Signer::new(), Signer::new());
        let icp = EventMsgBuilder::new(EventTypeTag::Icp)
            .with_keys(vec![BasicPrefix::Ed25519(k0.public_key())])
            .with_next_keys(vec![BasicPrefix::Ed25519(k1.public_key())])
            .build()
            .unwrap();
        let id = icp.data.get_prefix();
        let ixn = |sn: u64, prior: &crate::event_message::msg::KeriEvent<_>| {
            EventMsgBuilder::new(EventTypeTag::Ixn)
                .with_prefix(&id)
                .with_sn(sn)
                .with_previous_event(&prior.digest().unwrap())
                .build()
                .unwrap()
        };
        let ixn1 = ixn(1, &icp);
        let ixn2 = ixn(2, &ixn1);
        let signed = |event: &crate::event_message::msg::KeriEvent<_>| {
            let sig = SelfSigningPrefix::Ed25519Sha512(k0.sign(event.encode().unwrap()).unwrap());
            event.sign(vec![IndexedSignature::new_both_same(sig, 0)], None, None)
        };
        db.add_kel_finalized_event(signed(&icp), &id).unwrap();
        db.add_kel_finalized_event(signed(&ixn1), &id).unwrap();
        // As written before the numbers were kept.
        let txn = raw.begin_write().unwrap();
        txn.delete_table(FIRST_SEEN).unwrap();
        txn.commit().unwrap();
        drop(db);

        let db = RedbDatabase::from_database(raw).unwrap();
        db.add_kel_finalized_event(signed(&ixn2), &id).unwrap();

        let digests = [&icp, &ixn1, &ixn2].map(|e| e.digest().unwrap());
        assert_eq!(db.get_first_seen(&id).unwrap(), digests);
    }
}
