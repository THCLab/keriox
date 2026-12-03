//! The error type returned by the high-level API.
//!
//! Every variant's message states what happened **and** what to do next, so
//! errors can be shown to developers (or logged) without a KERI background.
//! Lower-level failures that have no friendly mapping are passed through as
//! [`Error::Advanced`].

use std::path::PathBuf;

use crate::ids::{CredentialId, IdentityId};

/// The error type of the high-level API.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The alias is not present in this store.
    #[error("identity '{0}' not found in this store; create it with Keri::new_identity(\"{0}\")")]
    IdentityNotFound(String),

    /// The alias is already taken in this store.
    #[error("identity '{0}' already exists; load it with Keri::identity(\"{0}\")")]
    IdentityExists(String),

    /// A signature was made by an identity whose history is not known locally.
    #[error("unknown signer {id}; import their identity first: keri.import_contact(\"<their witness or OOBI URL>\").await")]
    UnknownSigner {
        /// The identity that produced the signature.
        id: IdentityId,
    },

    /// The signature did not verify against the signer's known keys.
    #[error("signature check failed: the message was not signed by {claimed} (it may be forged or altered)")]
    InvalidSignature {
        /// The identity the message claims as its signer.
        claimed: IdentityId,
    },

    /// The signature verifies, but under keys its signer has since replaced
    /// (rotated away from, or, for a group, dropped with a removed member).
    /// It stands as a record of what was signed then, not for the signer now.
    #[error("{signer} signed with keys it replaced since (its keys at sn {signed_at}, now at sn {current}); this does not speak for {signer} now")]
    KeysNotCurrent {
        /// The identity the message claims as its signer.
        signer: IdentityId,
        /// The establishment event whose keys made the signature.
        signed_at: u64,
        /// The signer's latest establishment event known here.
        current: u64,
    },

    /// A witness could not be reached, even after retrying.
    #[error("could not reach witness at {url} after {attempts} attempts: {cause}; check the URL and that the witness is running")]
    WitnessUnreachable {
        /// The witness base URL that failed.
        url: String,
        /// How many attempts were made before giving up.
        attempts: u32,
        /// The underlying transport error.
        cause: String,
    },

    /// The credential is not known locally or to the issuer's registry.
    #[error("credential {id} not found; if it was issued by someone else, import the issuer first with import_contact()")]
    CredentialNotFound {
        /// The credential that could not be found.
        id: CredentialId,
    },

    /// An input string or payload could not be parsed.
    #[error("this input is not a valid {expected}: {cause}")]
    InvalidInput {
        /// What the input was expected to be.
        expected: &'static str,
        /// Why parsing failed.
        cause: String,
    },

    /// Reading or writing local state failed.
    #[error("storage error at {path}: {cause}")]
    Storage {
        /// The file or directory involved.
        path: PathBuf,
        /// The underlying I/O error.
        cause: String,
    },

    /// Importing a contact's key history failed.
    #[error("could not import contact {id}: {cause}")]
    ContactImportFailed {
        /// The identity whose history could not be imported.
        id: String,
        /// What went wrong.
        cause: String,
    },

    /// A multi-party flow (delegation, multisig) is waiting on another party.
    #[error("a step in a multi-party flow is pending: {what}; deliver the request to the other party, who receives and approves it")]
    PendingApproval {
        /// Which approval is outstanding.
        what: String,
    },

    /// The identity is abandoned: its key history is final.
    #[error("identity {id} is abandoned: its key history is final, so it can no longer sign, rotate or speak for itself; treat anything signed with its final keys as untrusted")]
    Abandoned {
        /// The abandoned identity.
        id: IdentityId,
    },

    /// A lower-level SDK error with no friendlier mapping.
    #[error(transparent)]
    Advanced(crate::advanced::Error),
}

impl From<crate::advanced::Error> for Error {
    fn from(e: crate::advanced::Error) -> Self {
        match e {
            crate::advanced::Error::IdentifierAbandoned(id) => Error::Abandoned {
                id: IdentityId::from(id),
            },
            crate::advanced::Error::AbandonmentAwaitingApproval { id, delegator } => {
                Error::PendingApproval {
                    what: format!(
                        "abandonment of {id} by its delegator {delegator}; once approved, \
                         call abandon() again"
                    ),
                }
            }
            e => Error::Advanced(e),
        }
    }
}

impl From<keri_controller::identifier::mechanics::MechanicsError> for Error {
    fn from(e: keri_controller::identifier::mechanics::MechanicsError) -> Self {
        crate::advanced::Error::from(e).into()
    }
}

impl Error {
    /// Whether retrying the same operation may succeed (network-flavoured
    /// failures). Drives the facade's internal retry loop.
    pub(crate) fn is_transient(&self) -> bool {
        match self {
            Error::WitnessUnreachable { .. } => true,
            Error::Advanced(inner) => advanced_is_transient(inner),
            _ => false,
        }
    }
}

fn advanced_is_transient(e: &crate::advanced::Error) -> bool {
    use keri_controller::error::ControllerError;
    match e {
        crate::advanced::Error::Mechanics(m) => mechanics_is_transient(m),
        crate::advanced::Error::Controller(ControllerError::SendingError(_)) => true,
        crate::advanced::Error::Controller(ControllerError::Mechanic(m)) => {
            mechanics_is_transient(m)
        }
        _ => false,
    }
}

fn mechanics_is_transient(m: &keri_controller::identifier::mechanics::MechanicsError) -> bool {
    use keri_controller::identifier::mechanics::MechanicsError;
    matches!(
        m,
        MechanicsError::Transport(_) | MechanicsError::SendingError(_)
    )
}

/// Convenience alias — all high-level API functions return this type.
pub type Result<T> = std::result::Result<T, Error>;
