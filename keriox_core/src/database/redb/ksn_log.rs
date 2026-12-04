use std::sync::Arc;

use redb::{
    Database, MultimapTableDefinition, ReadableMultimapTable, ReadableTable, TableDefinition,
    WriteTransaction,
};
use said::SelfAddressingIdentifier;

use crate::{
    prefix::IdentifierPrefix,
    query::reply_event::{ReplyRoute, SignedReply},
};

use super::{execute_in_transaction, rkyv_adapter, RedbError, WriteTxnMode};

/// Key State Notices store. (event digest) -> ksn
/// The `KSN` table directly stores the event data, which other tables reference
/// by its digest.
const KSN: TableDefinition<&[u8], &[u8]> = TableDefinition::new("ksns");

///
const ACCEPTED_KSN: TableDefinition<(&str, &str), &str> = TableDefinition::new("accepted");

/// Escrowed Key State Notices. (identifier, sn) -> notice digest
/// Notices whose key events have not arrived yet. Their bodies live in the
/// `KSN` table too.
pub(crate) const REPLY_ESCROW_TABLE: &str = "reply_escrow";
const REPLY_ESCROW: MultimapTableDefinition<(&str, u64), &[u8]> =
    MultimapTableDefinition::new(REPLY_ESCROW_TABLE);

/// Notices deleted per write transaction when pruning, so that a large
/// backlog does not have to fit in one transaction.
const PRUNE_BATCH: usize = 10_000;

/// Deletes every stored notice that is neither accepted nor escrowed and
/// returns how many it deleted.
///
/// Before notices were deleted once superseded, every notice a node accepted
/// stayed in the `KSN` table for good. This cleans up such a database.
pub(crate) fn prune_unreferenced(db: &Database) -> Result<usize, RedbError> {
    let unreferenced = {
        let write_txn = db.begin_write()?;
        let mut referenced = std::collections::HashSet::new();
        let unreferenced = {
            let accepted = write_txn.open_table(ACCEPTED_KSN)?;
            for entry in accepted.iter()? {
                let (_, digest) = entry?;
                let said: SelfAddressingIdentifier =
                    digest.value().parse().map_err(|_| RedbError::WrongValue)?;
                referenced.insert(rkyv_adapter::serialize_said(&said)?.to_vec());
            }
            let escrow = write_txn.open_multimap_table(REPLY_ESCROW)?;
            for entry in escrow.iter()? {
                let (_, digests) = entry?;
                for digest in digests {
                    referenced.insert(digest?.value().to_vec());
                }
            }
            let ksns = write_txn.open_table(KSN)?;
            let mut unreferenced = vec![];
            for entry in ksns.iter()? {
                let (key, _) = entry?;
                if !referenced.contains(key.value()) {
                    unreferenced.push(key.value().to_vec());
                }
            }
            unreferenced
        };
        // Commits the tables it created on a fresh database.
        write_txn.commit()?;
        unreferenced
    };

    for batch in unreferenced.chunks(PRUNE_BATCH) {
        let write_txn = db.begin_write()?;
        {
            let mut ksns = write_txn.open_table(KSN)?;
            for key in batch {
                ksns.remove(key.as_slice())?;
            }
        }
        write_txn.commit()?;
    }
    if !unreferenced.is_empty() {
        tracing::info!(
            deleted = unreferenced.len(),
            "Deleted key state notices that were neither accepted nor escrowed"
        );
    }
    Ok(unreferenced.len())
}

/// Stores last accepted Key State Notices for performing BADA logic.  
pub struct AcceptedKsn {
    pub ksn_log: Arc<KsnLogDatabase>,
    db: Arc<Database>,
}

impl AcceptedKsn {
    pub fn new(db: Arc<Database>) -> Result<Self, RedbError> {
        let ksn_log = Arc::new(KsnLogDatabase::new(db.clone())?);
        // Create tables
        let write_txn = db.begin_write()?;
        {
            write_txn.open_table(ACCEPTED_KSN)?;
        }
        write_txn.commit()?;
        Ok(Self { db, ksn_log })
    }

    /// Accepts `reply` as the latest notice its sender gave about its
    /// subject, and deletes the notice it supersedes unless that one is
    /// still escrowed.
    pub fn insert(&self, reply: SignedReply) -> Result<(), RedbError> {
        let (from_who, about_who) = match reply.reply.get_route() {
            ReplyRoute::Ksn(id, ksn) => (id, ksn.state.prefix),
            // Without `oobi`, a key state notice is the only route.
            #[allow(unreachable_patterns)]
            _ => return Err(RedbError::WrongValue),
        };
        let digest = reply
            .reply
            .digest()
            .map_err(|_e| RedbError::MissingDigest)?;

        let write_txn = self.db.begin_write()?;
        {
            let mut table = (&write_txn).open_table(ACCEPTED_KSN)?;
            let superseded = table
                .insert(
                    (
                        about_who.to_string().as_str(),
                        from_who.to_string().as_str(),
                    ),
                    digest.to_string().as_str(),
                )?
                .map(|previous| previous.value().to_string());

            self.ksn_log
                .log_reply(&WriteTxnMode::UseExisting(&write_txn), &reply)?;

            // A notice's digest covers its sender and subject, so no other
            // accepted entry points at the superseded one.
            if let Some(superseded) = superseded.filter(|previous| *previous != digest.to_string())
            {
                let superseded: SelfAddressingIdentifier =
                    superseded.parse().map_err(|_| RedbError::WrongValue)?;
                self.ksn_log
                    .remove_unless_escrowed(&write_txn, &superseded)?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn get_all(&self, id: &IdentifierPrefix) -> Result<Vec<SignedReply>, RedbError> {
        let str_id = id.to_string();
        let start = (str_id.as_str(), "");

        // End of the range: ("apple\u{FFFD}", "")
        // Adding a character greater than any normal Unicode character ensures the end is exclusive
        let mut end_prefix = str_id.to_owned();
        end_prefix.push('\u{FFFD}'); // or use '\u{10FFFF}' for max valid Unicode scalar
        let end = (end_prefix.as_str(), "");

        let corresponding_digests = {
            let read_txn = self.db.begin_read().unwrap();
            let table = read_txn.open_table(ACCEPTED_KSN).unwrap();
            table.range(start..end)
        }?;

        corresponding_digests
            .filter_map(|entry| {
                let (_, value) = entry.unwrap();
                let id: SelfAddressingIdentifier = value.value().parse().unwrap();
                self.ksn_log.get_signed_reply(&id).transpose()
            })
            .collect()
    }

    pub fn get(
        &self,
        id: &IdentifierPrefix,
        from_who: &IdentifierPrefix,
    ) -> Result<Option<SignedReply>, RedbError> {
        let corresponding_digest = {
            let read_txn = self.db.begin_read().unwrap();
            let table = read_txn.open_table(ACCEPTED_KSN).unwrap();
            table.get((id.to_string().as_str(), from_who.to_string().as_str()))?
        };
        match corresponding_digest {
            Some(digest) => {
                let id: SelfAddressingIdentifier = digest.value().parse().unwrap();
                self.ksn_log.get_signed_reply(&id)
            }
            None => Ok(None),
        }
    }
}

/// Stores incoming Replay messages with inside Key State Notices.  
/// Key in the table is a digest of the event, and value is the event itself.
pub(crate) struct KsnLogDatabase {
    db: Arc<Database>,
}

impl KsnLogDatabase {
    pub fn new(db: Arc<Database>) -> Result<Self, RedbError> {
        // Create tables
        let write_txn = db.begin_write()?;
        {
            write_txn.open_table(KSN)?;
        }
        write_txn.commit()?;
        Ok(Self { db })
    }

    /// Saves provided event into key event table. Key is it's digest and value is event.
    fn insert_ksn(&self, txn_mode: &WriteTxnMode, event: &SignedReply) -> Result<(), RedbError> {
        let digest = event
            .reply
            .digest()
            .map_err(|_e| RedbError::MissingDigest)?;
        let value = serde_cbor::to_vec(event).unwrap();

        execute_in_transaction(self.db.clone(), txn_mode, |write_txn| {
            let mut table = write_txn.open_table(KSN)?;
            let key = rkyv_adapter::serialize_said(&digest)?;
            table.insert(key.as_slice(), &value.as_ref())?;
            tracing::trace!(?digest, "Inserted KSN");
            Ok(())
        })
    }

    pub fn log_reply(
        &self,
        txn_mode: &WriteTxnMode,
        signed_event: &SignedReply,
    ) -> Result<(), RedbError> {
        self.insert_ksn(&txn_mode, &signed_event)?;
        Ok(())
    }

    /// Deletes the notice with digest `said` unless the reply escrow still
    /// holds it.
    pub(crate) fn remove_unless_escrowed(
        &self,
        write_txn: &WriteTransaction,
        said: &SelfAddressingIdentifier,
    ) -> Result<(), RedbError> {
        let key = rkyv_adapter::serialize_said(said)?;
        let mut ksns = write_txn.open_table(KSN)?;
        let escrowed_at = match ksns.get(key.as_slice())? {
            Some(stored) => {
                let reply: SignedReply =
                    serde_cbor::from_slice(stored.value()).map_err(|_| RedbError::WrongValue)?;
                match reply.reply.get_route() {
                    ReplyRoute::Ksn(_, ksn) => (ksn.state.prefix.to_string(), ksn.state.sn),
                    // Without `oobi`, a key state notice is the only route.
                    #[allow(unreachable_patterns)]
                    _ => return Err(RedbError::WrongValue),
                }
            }
            None => return Ok(()),
        };
        let escrow = write_txn.open_multimap_table(REPLY_ESCROW)?;
        let escrowed = escrow
            .get((escrowed_at.0.as_str(), escrowed_at.1))?
            .filter_map(Result::ok)
            .any(|escrowed| escrowed.value() == key.as_slice());
        if !escrowed {
            ksns.remove(key.as_slice())?;
            tracing::trace!(?said, "Deleted superseded KSN");
        }
        Ok(())
    }

    /// Deletes `reply` unless it is the notice accepted from its sender
    /// about its subject. For a notice that leaves the reply escrow.
    pub(crate) fn remove_unless_accepted(&self, reply: &SignedReply) -> Result<(), RedbError> {
        let (from_who, about_who) = match reply.reply.get_route() {
            ReplyRoute::Ksn(id, ksn) => (id, ksn.state.prefix),
            // Without `oobi`, a key state notice is the only route.
            #[allow(unreachable_patterns)]
            _ => return Err(RedbError::WrongValue),
        };
        let digest = reply
            .reply
            .digest()
            .map_err(|_e| RedbError::MissingDigest)?;
        let write_txn = self.db.begin_write()?;
        {
            let accepted = write_txn.open_table(ACCEPTED_KSN)?;
            let is_accepted = accepted
                .get((
                    about_who.to_string().as_str(),
                    from_who.to_string().as_str(),
                ))?
                .is_some_and(|accepted| accepted.value() == digest.to_string());
            if !is_accepted {
                let mut ksns = write_txn.open_table(KSN)?;
                ksns.remove(rkyv_adapter::serialize_said(&digest)?.as_slice())?;
            }
        }
        write_txn.commit()?;
        Ok(())
    }

    pub fn get_signed_reply(
        &self,
        said: &SelfAddressingIdentifier,
    ) -> Result<Option<SignedReply>, RedbError> {
        let key = rkyv_adapter::serialize_said(said)?;

        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(KSN)?;

        if let Some(event) = table.get(key.as_slice())? {
            let bytes = event.value().to_vec();
            let deser: SignedReply = serde_cbor::from_slice(&bytes).unwrap();
            Ok(Some(deser))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use redb::{Database, ReadableTableMetadata};
    use tempfile::NamedTempFile;

    use super::{AcceptedKsn, KSN, REPLY_ESCROW_TABLE};
    use crate::{
        database::{
            redb::{escrow_database::SnKeyDatabase, RedbDatabase, WriteTxnMode},
            SequencedEventDatabase,
        },
        processor::escrow::reply_escrow::SnKeyReplyEscrow,
        query::key_state_notice::fixtures::{kel, ksn_reply},
    };

    fn stored_notices(db: &Database) -> u64 {
        let read_txn = db.begin_read().unwrap();
        read_txn.open_table(KSN).unwrap().len().unwrap()
    }

    fn reply_escrow(db: &Arc<Database>, accepted: &AcceptedKsn) -> SnKeyReplyEscrow {
        SnKeyReplyEscrow::new(
            Arc::new(SnKeyDatabase::new(db.clone(), REPLY_ESCROW_TABLE).unwrap()),
            accepted.ksn_log.clone(),
        )
    }

    /// Only the latest notice a sender gave about a subject is kept.
    #[test]
    fn accepting_a_notice_deletes_the_one_it_supersedes() {
        let file = NamedTempFile::new().unwrap();
        let db = RedbDatabase::new(file.path()).unwrap().raw_db();
        let accepted = AcceptedKsn::new(db.clone()).unwrap();
        let kel = kel();
        let (older, newer) = (ksn_reply(&kel, 3), ksn_reply(&kel, 8));

        accepted.insert(older.clone()).unwrap();
        accepted.insert(newer.clone()).unwrap();
        // The same notice again leaves it in place.
        accepted.insert(newer.clone()).unwrap();

        assert_eq!(stored_notices(&db), 1);
        assert_eq!(accepted.get(&kel.id, &kel.id).unwrap(), Some(newer));
        let older_digest = older.reply.digest().unwrap();
        assert_eq!(
            accepted.ksn_log.get_signed_reply(&older_digest).unwrap(),
            None
        );
    }

    /// A superseded notice the reply escrow still holds stays readable.
    #[test]
    fn a_superseded_notice_still_escrowed_is_kept() {
        let file = NamedTempFile::new().unwrap();
        let db = RedbDatabase::new(file.path()).unwrap().raw_db();
        let accepted = AcceptedKsn::new(db.clone()).unwrap();
        let escrow = reply_escrow(&db, &accepted);
        let kel = kel();
        let (older, newer) = (ksn_reply(&kel, 3), ksn_reply(&kel, 8));

        accepted.insert(older.clone()).unwrap();
        escrow.insert(&older).unwrap();
        accepted.insert(newer).unwrap();

        assert_eq!(stored_notices(&db), 2);
        assert_eq!(
            escrow.get_from_sn(&kel.id, 0).unwrap().next(),
            Some(older.clone())
        );

        // Leaving the escrow, the superseded notice goes.
        escrow.remove(&older).unwrap();
        assert_eq!(stored_notices(&db), 1);
    }

    /// A notice dropped from the escrow without being accepted goes; the
    /// accepted one stays when it leaves the escrow.
    #[test]
    fn leaving_the_escrow_deletes_only_a_notice_that_is_not_accepted() {
        let file = NamedTempFile::new().unwrap();
        let db = RedbDatabase::new(file.path()).unwrap().raw_db();
        let accepted = AcceptedKsn::new(db.clone()).unwrap();
        let escrow = reply_escrow(&db, &accepted);
        let kel = kel();
        let (stale, current) = (ksn_reply(&kel, 3), ksn_reply(&kel, 8));

        escrow.insert(&stale).unwrap();
        escrow.insert(&current).unwrap();
        escrow.remove(&stale).unwrap();
        accepted.insert(current.clone()).unwrap();
        escrow.remove(&current).unwrap();

        assert_eq!(stored_notices(&db), 1);
        assert_eq!(accepted.get(&kel.id, &kel.id).unwrap(), Some(current));
    }

    /// Opening a database that kept every notice it ever accepted deletes
    /// the ones nothing refers to and gives the space back.
    #[test]
    fn opening_deletes_notices_neither_accepted_nor_escrowed() {
        let file = NamedTempFile::new().unwrap();
        let kel = kel();
        let (accepted_notice, escrowed_notice) = (ksn_reply(&kel, 8), ksn_reply(&kel, 2));
        {
            let db = RedbDatabase::new(file.path()).unwrap().raw_db();
            let accepted = AcceptedKsn::new(db.clone()).unwrap();
            // What earlier releases left behind: superseded notices.
            for _ in 0..300 {
                for sn in 0..8 {
                    accepted
                        .ksn_log
                        .log_reply(&WriteTxnMode::CreateNew, &ksn_reply(&kel, sn))
                        .unwrap();
                }
            }
            accepted.insert(accepted_notice.clone()).unwrap();
            reply_escrow(&db, &accepted)
                .insert(&escrowed_notice)
                .unwrap();
            assert!(stored_notices(&db) > 2);
        }
        let size_before = std::fs::metadata(file.path()).unwrap().len();

        let db = RedbDatabase::new(file.path()).unwrap().raw_db();
        assert_eq!(stored_notices(&db), 2);
        let accepted = AcceptedKsn::new(db.clone()).unwrap();
        assert_eq!(
            accepted.get(&kel.id, &kel.id).unwrap(),
            Some(accepted_notice)
        );
        let escrowed: Vec<_> = reply_escrow(&db, &accepted)
            .get_from_sn(&kel.id, 0)
            .unwrap()
            .collect();
        assert_eq!(escrowed, vec![escrowed_notice]);
        drop((accepted, db));
        assert!(std::fs::metadata(file.path()).unwrap().len() < size_before);
    }
}
