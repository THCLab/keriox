use std::convert::{TryFrom, TryInto};

use cesrox::{
    group::{Group, NontransReceiptCouple, SealSourceCouple},
    payload::{parse_payload, Payload},
    primitives::IndexedSignature as CesrIndexedSignature,
    universal_codes::{GenusCountCode, UniversalCode, UniversalGroupCode},
    value::Value,
    Counting,
};
use said::version::format::SerializationFormats;
use serde::{Deserialize, Serialize};

use crate::{
    event::{event_data::EventData, receipt::Receipt, sections::seal::EventSeal, KeyEvent},
    prefix::{
        cesr_adapter::{
            from_receipt_couple, from_trans_idx_sig_group, receipt_couple, trans_idx_sig_group,
        },
        BasicPrefix, IndexedSignature, SelfSigningPrefix,
    },
};

#[cfg(feature = "query")]
use crate::event_message::signed_event_message::Op;

#[cfg(feature = "query")]
use super::signature::signatures_into_groups;
#[cfg(feature = "query")]
use crate::query::{
    query_event::SignedQueryMessage,
    query_event::{QueryEvent, SignedKelQuery},
    reply_event::{ReplyEvent, SignedReply},
};

#[cfg(feature = "exchange")]
use crate::{
    event_message::signature,
    exchange::{ExchangeMessage, SignedExchange},
    query::mailbox::{MailboxQuery, SignedMailboxQuery},
};

use super::routed::{BareMessage, ProdMessage, XipMessage};
use super::{
    keri_version::KeriVersion,
    msg::{KeriEvent, TypedEvent},
    signature::Nontransferable,
    signed_event_message::{
        Message, Notice, SignedEventMessage, SignedNontransferableReceipt,
        SignedTransferableReceipt,
    },
    Typeable,
};

#[derive(Debug, thiserror::Error, Serialize, Deserialize)]
pub enum ParseError {
    #[error("Cesr error: {0}")]
    CesrError(String),
    #[error("Deserialize error: {0}")]
    DeserializeError(String),
    #[error("Wrong attachment: {0}")]
    AttachmentError(String),
    #[error("Wrong event type: {0}")]
    WrongEventType(String),
}

impl From<crate::prefix::error::Error> for ParseError {
    fn from(e: crate::prefix::error::Error) -> Self {
        ParseError::AttachmentError(e.to_string())
    }
}

pub fn indexed_signatures(
    sigs: impl IntoIterator<Item = CesrIndexedSignature>,
) -> Result<Vec<IndexedSignature>, ParseError> {
    sigs.into_iter()
        .map(|sig| IndexedSignature::try_from(sig).map_err(ParseError::from))
        .collect()
}

/// The identifiers and signatures of non-transferable receipt couples.
pub fn receipt_couples(
    couples: impl IntoIterator<Item = NontransReceiptCouple>,
) -> Result<Vec<(BasicPrefix, SelfSigningPrefix)>, ParseError> {
    couples
        .into_iter()
        .map(|couple| from_receipt_couple(couple).map_err(ParseError::from))
        .collect()
}

#[derive(Clone, Debug, PartialEq)]
pub struct CesrMessage {
    pub payload: Payload,
    pub attachments: Vec<Group>,
    /// Messages carried in this one's attachments, each with attachments of
    /// its own, as a forward carries the message it forwards.
    pub nested: Vec<CesrMessage>,
}

impl CesrMessage {
    /// The message with its attachments in CESR 2.0. A KERI 1.0 body is
    /// preceded by the CESR 2.0 genus counter, as its version string
    /// otherwise implies the CESR 1.0 code table.
    pub fn to_cesr(&self) -> Result<Vec<u8>, ()> {
        let mut result = if is_keri_1_0(&self.payload) {
            GENUS_2_0.as_bytes().to_vec()
        } else {
            vec![]
        };
        result.extend_from_slice(&self.payload.to_vec());
        if self.nested.is_empty() {
            for att in &self.attachments {
                result.extend_from_slice(att.to_cesr_str().as_bytes());
            }
        } else {
            // In an attachment group, so that a nested message is never
            // read as the next message of the stream.
            let attachments = self.attachment_values()?;
            let group =
                Value::universal_group(UniversalCode::Attachments, attachments).map_err(|_| ())?;
            result.extend_from_slice(&group.to_cesr());
        }
        Ok(result)
    }

    /// The attachments, then each nested message framed with its own.
    fn attachment_values(&self) -> Result<Vec<Value>, ()> {
        let mut values: Vec<Value> = self
            .attachments
            .iter()
            .cloned()
            .map(Value::SpecificGroup)
            .collect();
        for nested in &self.nested {
            let mut frame = vec![Value::non_native_body(&nested.payload).map_err(|_| ())?];
            frame.extend(nested.attachment_values()?);
            values.push(
                Value::universal_group(UniversalCode::BodyWithAttachments, frame)
                    .map_err(|_| ())?,
            );
        }
        Ok(values)
    }
}

/// How deep messages may nest in each other's attachments.
const MAX_NESTING: usize = 4;

/// A message framed with its attachments: its body, then its attachment
/// groups and the messages nested in it.
fn framed(values: Vec<Value>, depth: usize) -> Result<CesrMessage, ParseError> {
    if depth > MAX_NESTING {
        return Err(ParseError::CesrError(format!(
            "messages nested deeper than {MAX_NESTING}"
        )));
    }
    let mut values = values.into_iter();
    let payload = match values.next() {
        Some(Value::Payload(payload)) => payload,
        Some(
            enclosed @ Value::UniversalGroup(
                UniversalGroupCode::Group {
                    code: UniversalCode::NonNativeBody,
                    ..
                },
                _,
            ),
        ) => enclosed
            .enclosed_payload()
            .map_err(|e| ParseError::CesrError(e.to_string()))?,
        Some(Value::UniversalGroup(
            UniversalGroupCode::Group {
                code: UniversalCode::FixBody | UniversalCode::MapBody,
                ..
            },
            _,
        )) => {
            return Err(ParseError::DeserializeError(
                "native CESR message bodies are not supported".into(),
            ))
        }
        _ => {
            return Err(ParseError::CesrError(
                "a framed message without a body".into(),
            ))
        }
    };
    let mut message = CesrMessage {
        payload,
        attachments: vec![],
        nested: vec![],
    };
    attach(&mut message, values.collect(), depth)?;
    Ok(message)
}

/// Adds `values` to the attachments of `message`: groups, and messages
/// framed with their attachments, which are nested in it.
fn attach(message: &mut CesrMessage, values: Vec<Value>, depth: usize) -> Result<(), ParseError> {
    for value in values {
        match value {
            Value::SpecificGroup(group) => message.attachments.push(group),
            Value::UniversalGroup(UniversalGroupCode::Group { code, .. }, inner) => match code {
                UniversalCode::Attachments | UniversalCode::GenericGroup => {
                    attach(message, inner, depth)?
                }
                UniversalCode::BodyWithAttachments => {
                    message.nested.push(framed(inner, depth + 1)?)
                }
                other => {
                    return Err(ParseError::AttachmentError(format!(
                        "unexpected {other:?} group among attachments"
                    )))
                }
            },
            other => {
                return Err(ParseError::AttachmentError(format!(
                    "unexpected value among attachments: {}",
                    String::from_utf8_lossy(&other.to_cesr())
                )))
            }
        }
    }
    Ok(())
}

/// The genus/version counter of CESR 2.0 for the KERI/ACDC genus.
pub const GENUS_2_0: &str = "-_AAACAA";

/// `stream` without a leading CESR 2.0 genus counter.
pub fn strip_genus_2_0(stream: &[u8]) -> &[u8] {
    stream.strip_prefix(GENUS_2_0.as_bytes()).unwrap_or(stream)
}

/// Whether the body is a KERI 1.0 message. A body without a version
/// string, such as signed arbitrary data, is not.
fn is_keri_1_0(payload: &Payload) -> bool {
    #[derive(Deserialize)]
    struct Versioned {
        v: said::version::SerializationInfo,
    }
    let versioned: Option<Versioned> = match payload {
        Payload::JSON(body) => serde_json::from_slice(body).ok(),
        Payload::CBOR(body) => serde_cbor::from_slice(body).ok(),
        Payload::MGPK(body) => rmp_serde::from_slice(body).ok(),
        #[allow(unreachable_patterns)]
        _ => None,
    };
    versioned.is_some_and(|body| {
        body.v.protocol_code == "KERI" && KeriVersion::of(&body.v) == KeriVersion::V1_0
    })
}

/// Messages being assembled from parsed CESR values: each body starts a new
/// message, and the groups after it are its attachments.
#[derive(Default)]
struct Messages {
    done: Vec<CesrMessage>,
    current: Option<CesrMessage>,
}

impl Messages {
    fn body(&mut self, payload: Payload) {
        self.done.extend(self.current.take());
        self.current = Some(CesrMessage {
            payload,
            attachments: vec![],
            nested: vec![],
        });
    }

    fn current(&mut self) -> Result<&mut CesrMessage, ParseError> {
        self.current
            .as_mut()
            .ok_or_else(|| ParseError::AttachmentError("attachment before any message".into()))
    }

    fn attachment(&mut self, group: Group) -> Result<(), ParseError> {
        self.current
            .as_mut()
            .ok_or_else(|| ParseError::AttachmentError("attachment before any message".into()))?
            .attachments
            .push(group);
        Ok(())
    }

    /// Adds `values`, entering the universal groups that frame messages and
    /// their attachments. Anything that is not a message body or an
    /// attachment, such as a native CESR body, is an error rather than
    /// being skipped, so no message is lost silently.
    fn add(&mut self, values: Vec<Value>) -> Result<(), ParseError> {
        for value in values {
            match value {
                Value::Payload(payload) => self.body(payload),
                Value::SpecificGroup(group) => self.attachment(group)?,
                Value::VersionGenus(GenusCountCode::Keri { major: 2, .. }) => {}
                Value::VersionGenus(genus) => {
                    return Err(ParseError::CesrError(format!(
                        "only CESR 2.0 attachments are read, not genus version -{genus}"
                    )))
                }
                Value::UniversalGroup(UniversalGroupCode::Genus(_), inner) => self.add(inner)?,
                Value::UniversalGroup(UniversalGroupCode::Group { code, .. }, inner) => {
                    match code {
                        UniversalCode::GenericGroup => self.add(inner)?,
                        // A message framed with its attachments.
                        UniversalCode::BodyWithAttachments => {
                            let message = framed(inner, 0)?;
                            self.done.extend(self.current.take());
                            self.done.push(message);
                        }
                        UniversalCode::Attachments => attach(self.current()?, inner, 0)?,
                        UniversalCode::NonNativeBody => {
                            let enclosed = Value::UniversalGroup(
                                UniversalGroupCode::Group { code, quadlets: 0 },
                                inner,
                            );
                            let payload = enclosed
                                .enclosed_payload()
                                .map_err(|e| ParseError::CesrError(e.to_string()))?;
                            self.body(payload)
                        }
                        UniversalCode::FixBody | UniversalCode::MapBody => {
                            return Err(ParseError::DeserializeError(
                                "native CESR message bodies are not supported".into(),
                            ))
                        }
                        other => {
                            return Err(ParseError::CesrError(format!(
                                "unexpected {other:?} group in a message stream"
                            )))
                        }
                    }
                }
                other => {
                    return Err(ParseError::CesrError(format!(
                        "unexpected value outside a message: {}",
                        String::from_utf8_lossy(&other.to_cesr())
                    )))
                }
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Vec<CesrMessage> {
        self.done.extend(self.current.take());
        self.done
    }
}

/// Groups parsed CESR values into messages with their attachments.
fn messages(values: Vec<Value>) -> Result<Vec<CesrMessage>, ParseError> {
    let mut messages = Messages::default();
    messages.add(values)?;
    Ok(messages.finish())
}

/// The only message in `values`.
fn single_message(values: Vec<Value>) -> Result<CesrMessage, ParseError> {
    let mut all = messages(values)?;
    match all.len() {
        1 => Ok(all.remove(0)),
        0 => Err(ParseError::CesrError("No payload found".into())),
        n => Err(ParseError::CesrError(format!(
            "expected one message, found {n}"
        ))),
    }
}

impl TryFrom<&[u8]> for CesrMessage {
    type Error = ParseError;

    fn try_from(stream: &[u8]) -> Result<Self, Self::Error> {
        parse_cesr_stream(stream)
    }
}

pub fn parse_cesr_stream_many(stream: &[u8]) -> Result<Vec<CesrMessage>, ParseError> {
    let values = cesrox::parse_with(stream, Counting::Quadlets)
        .map_err(|e| ParseError::CesrError(e.to_string()))?;
    messages(values)
}

pub fn parse_cesr_stream(stream: &[u8]) -> Result<CesrMessage, ParseError> {
    let values = cesrox::parse_with(stream, Counting::Quadlets)
        .map_err(|e| ParseError::CesrError(e.to_string()))?;
    single_message(values)
}

/// Parses the CESR values at the start of `stream` and returns the part of
/// the stream that is not CESR, with the message.
pub fn parse_cesr_stream_extra(stream: &[u8]) -> Result<(&[u8], CesrMessage), ParseError> {
    let mut parsed = cesrox::values_with(stream, Counting::Quadlets);
    let values: Vec<_> = parsed.by_ref().map_while(Result::ok).collect();
    let rest = parsed.remaining();

    Ok((rest, single_message(values)?))
}

/// The message body at the start of `input`, after the CESR 2.0 genus
/// counter that keriox writes before a KERI 1.0 body.
pub fn parse_event_type(input: &[u8]) -> Result<EventType, ParseError> {
    parse_payload(strip_genus_2_0(input))
        .map_err(|e| ParseError::CesrError(e.to_string()))?
        .0
        .try_into()
}

#[derive(Clone, Debug, PartialEq)]
pub enum EventType {
    KeyEvent(KeriEvent<KeyEvent>),
    Receipt(Receipt),
    #[cfg(feature = "exchange")]
    Exn(ExchangeMessage),
    #[cfg(feature = "query")]
    Qry(QueryEvent),
    #[cfg(feature = "exchange")]
    MailboxQry(MailboxQuery),
    #[cfg(any(feature = "query", feature = "oobi"))]
    Rpy(ReplyEvent),
    /// Read, but not served.
    Xip(XipMessage),
    /// Read, but not served.
    Pro(ProdMessage),
    /// Read, but not served.
    Bar(BareMessage),
}

impl EventType {
    /// The message's version string.
    pub fn version(&self) -> &said::version::SerializationInfo {
        match self {
            EventType::KeyEvent(event) => &event.serialization_info,
            EventType::Receipt(rcp) => &rcp.serialization_info,
            #[cfg(feature = "query")]
            EventType::Qry(qry) => &qry.serialization_info,
            #[cfg(any(feature = "query", feature = "oobi"))]
            EventType::Rpy(rpy) => &rpy.serialization_info,
            #[cfg(feature = "exchange")]
            EventType::Exn(exn) => &exn.serialization_info,
            #[cfg(feature = "exchange")]
            EventType::MailboxQry(qry) => &qry.serialization_info,
            EventType::Xip(xip) => &xip.serialization_info,
            EventType::Pro(pro) => &pro.serialization_info,
            EventType::Bar(bar) => &bar.serialization_info,
        }
    }

    pub fn serialize(&self) -> Result<Vec<u8>, crate::error::Error> {
        match self {
            EventType::KeyEvent(event) => event.encode(),
            EventType::Receipt(rcp) => rcp.encode(),
            #[cfg(feature = "query")]
            EventType::Qry(qry) => qry.encode(),
            #[cfg(feature = "query")]
            EventType::Rpy(rpy) => rpy.encode(),
            #[cfg(feature = "exchange")]
            EventType::Exn(exn) => exn.encode(),
            #[cfg(feature = "exchange")]
            EventType::MailboxQry(qry) => qry.encode(),
            EventType::Xip(xip) => xip.encode(),
            EventType::Pro(pro) => pro.encode(),
            EventType::Bar(bar) => bar.encode(),
        }
    }
}

fn encode_transferable_seal(seal: &EventSeal, sigs: Vec<CesrIndexedSignature>) -> Vec<Group> {
    vec![Group::TransIdxSigGroups(vec![trans_idx_sig_group(
        seal.clone(),
        sigs,
    )])]
}

impl From<&SignedEventMessage> for CesrMessage {
    fn from(ev: &SignedEventMessage) -> Self {
        let mut attachments: Vec<Group> = if let Some(seal) = ev.delegator_seal.clone() {
            vec![Group::SourceSealCouples(vec![SealSourceCouple::from(seal)])]
        } else {
            vec![]
        };
        let sigs = ev
            .signatures
            .clone()
            .into_iter()
            .map(|sig| sig.into())
            .collect();
        let signatures = Group::IndexedControllerSignatures(sigs);
        attachments.push(signatures);

        if let Some(witness_rcts) = &ev.witness_receipts {
            witness_rcts.iter().for_each(|rcts| match rcts {
                Nontransferable::Indexed(indexed) => {
                    let witness_sigs: Vec<CesrIndexedSignature> =
                        indexed.iter().map(|sig| sig.clone().into()).collect();
                    attachments.push(Group::IndexedWitnessSignatures(witness_sigs))
                }
                Nontransferable::Couplet(couplets) => {
                    let couples = couplets
                        .iter()
                        .map(|(bp, sp)| receipt_couple(bp.clone(), sp.clone()))
                        .collect();
                    attachments.push(Group::NontransReceiptCouples(couples))
                }
            });
        };

        CesrMessage {
            payload: ev.event_message.clone().into(),
            attachments,
            nested: vec![],
        }
    }
}

impl<T: Serialize + Clone, D: Typeable<TypeTag = T> + Serialize + Clone> From<TypedEvent<T, D>>
    for Payload
{
    fn from(pd: TypedEvent<T, D>) -> Self {
        match pd.serialization_info.kind {
            SerializationFormats::JSON => Payload::JSON(pd.encode().unwrap()),
            SerializationFormats::MGPK => Payload::MGPK(pd.encode().unwrap()),
            SerializationFormats::CBOR => Payload::CBOR(pd.encode().unwrap()),
            _ => unreachable!("events are encoded as JSON, CBOR or MessagePack"),
        }
    }
}

impl From<SignedNontransferableReceipt> for CesrMessage {
    fn from(rcp: SignedNontransferableReceipt) -> CesrMessage {
        let attachments: Vec<Group> = rcp.signatures.into_iter().map(|sig| sig.into()).collect();
        CesrMessage {
            payload: rcp.body.into(),
            attachments,
            nested: vec![],
        }
    }
}

impl From<SignedTransferableReceipt> for CesrMessage {
    fn from(rcp: SignedTransferableReceipt) -> CesrMessage {
        let seal = rcp.validator_seal;
        let signatures: Vec<CesrIndexedSignature> =
            rcp.signatures.into_iter().map(|sig| sig.into()).collect();
        let attachments = encode_transferable_seal(&seal, signatures);

        CesrMessage {
            payload: rcp.body.into(),
            attachments,
            nested: vec![],
        }
    }
}

#[cfg(feature = "query")]
impl From<SignedReply> for CesrMessage {
    fn from(ev: SignedReply) -> Self {
        let attachments = signatures_into_groups(&[ev.signature]);
        CesrMessage {
            payload: ev.reply.into(),
            attachments,
            nested: vec![],
        }
    }
}

#[cfg(feature = "query")]
impl From<SignedKelQuery> for CesrMessage {
    fn from(ev: SignedKelQuery) -> Self {
        let groups = signatures_into_groups(&[ev.signature]);

        CesrMessage {
            payload: ev.query.into(),
            attachments: groups,
            nested: vec![],
        }
    }
}

#[cfg(feature = "exchange")]
impl From<SignedMailboxQuery> for CesrMessage {
    fn from(ev: SignedMailboxQuery) -> Self {
        let groups = signatures_into_groups(&[ev.signature]);

        CesrMessage {
            payload: ev.query.into(),
            attachments: groups,
            nested: vec![],
        }
    }
}

#[cfg(feature = "query")]
impl From<SignedQueryMessage> for CesrMessage {
    fn from(ev: SignedQueryMessage) -> Self {
        match ev {
            SignedQueryMessage::KelQuery(kqry) => CesrMessage::from(kqry),
            #[cfg(feature = "exchange")]
            SignedQueryMessage::MailboxQuery(mqry) => CesrMessage::from(mqry),
        }
    }
}

#[cfg(feature = "exchange")]
impl From<SignedExchange> for CesrMessage {
    fn from(ev: SignedExchange) -> Self {
        CesrMessage {
            payload: ev.exchange_message.into(),
            attachments: signature::signatures_into_groups(&ev.signature),
            nested: ev.nested.into_iter().map(CesrMessage::from).collect(),
        }
    }
}

/// Reads a message body as the type its `t` field names, so a body is never
/// taken for another type of the same shape.
fn read_by_type(raw: &[u8], kind: &SerializationFormats) -> Result<EventType, ParseError> {
    fn decode<T: serde::de::DeserializeOwned>(
        raw: &[u8],
        kind: &SerializationFormats,
    ) -> Result<T, String> {
        match kind {
            SerializationFormats::JSON => serde_json::from_slice(raw).map_err(|e| e.to_string()),
            SerializationFormats::CBOR => serde_cbor::from_slice(raw).map_err(|e| e.to_string()),
            SerializationFormats::MGPK => rmp_serde::from_slice(raw).map_err(|e| e.to_string()),
            _ => Err("unsupported message body".to_string()),
        }
    }
    #[derive(Deserialize)]
    struct Ilk {
        t: super::EventTypeTag,
    }
    use super::EventTypeTag as T;
    let ilk = decode::<Ilk>(raw, kind)
        .map_err(|e| ParseError::DeserializeError(format!("message type: {e}")))?
        .t;
    match ilk {
        T::Icp | T::Rot | T::Ixn | T::Dip | T::Drt => decode(raw, kind).map(EventType::KeyEvent),
        T::Rct => decode(raw, kind).map(EventType::Receipt),
        #[cfg(feature = "exchange")]
        T::Exn => decode(raw, kind).map(EventType::Exn),
        #[cfg(feature = "query")]
        T::Qry => {
            let query = decode(raw, kind).map(EventType::Qry);
            #[cfg(feature = "exchange")]
            let query = query.or_else(|_| decode(raw, kind).map(EventType::MailboxQry));
            query
        }
        #[cfg(any(feature = "query", feature = "oobi"))]
        T::Rpy => decode(raw, kind).map(EventType::Rpy),
        T::Xip => decode(raw, kind).map(EventType::Xip),
        T::Pro => decode(raw, kind).map(EventType::Pro),
        T::Bar => decode(raw, kind).map(EventType::Bar),
        #[allow(unreachable_patterns)]
        other => Err(format!("{other:?} messages are not read")),
    }
    .map_err(ParseError::DeserializeError)
}

impl TryFrom<Payload> for EventType {
    type Error = ParseError;

    /// Signatures and SAIDs are checked over keriox's own encoding of a
    /// message, so a body is only accepted if that encoding reproduces it
    /// byte for byte and its version string gives its real size. Otherwise
    /// keriox would vouch for bytes other than the ones that were signed.
    fn try_from(value: Payload) -> Result<Self, Self::Error> {
        let raw = value.to_vec();
        let body_kind = match &value {
            Payload::JSON(_) => SerializationFormats::JSON,
            Payload::CBOR(_) => SerializationFormats::CBOR,
            Payload::MGPK(_) => SerializationFormats::MGPK,
            #[allow(unreachable_patterns)]
            _ => {
                return Err(ParseError::DeserializeError(
                    "unsupported message body".into(),
                ))
            }
        };
        let event = read_by_type(&raw, &body_kind)?;

        // Every message read here is a KERI message; a body whose version
        // string names another protocol (ACDC, ...) is not one.
        KeriVersion::read(event.version()).map_err(ParseError::DeserializeError)?;
        // Stored events keep only these kinds, and the body is re-encoded in
        // the kind its version string names.
        let kind = &event.version().kind;
        if kind != &body_kind {
            return Err(ParseError::DeserializeError(format!(
                "version string names a {kind:?} body, the body is {body_kind:?}"
            )));
        }
        // A KERI 2.0 routed message names its sender in `i`; a 1.0 one has
        // no `i`.
        let named_sender: Option<bool> = match &event {
            #[cfg(feature = "query")]
            EventType::Qry(qry) => Some(qry.data.sender.is_some()),
            #[cfg(any(feature = "query", feature = "oobi"))]
            EventType::Rpy(rpy) => Some(rpy.data.sender.is_some()),
            #[cfg(feature = "exchange")]
            EventType::MailboxQry(qry) => Some(qry.data.sender.is_some()),
            EventType::Pro(pro) => Some(pro.data.sender.is_some()),
            EventType::Bar(bar) => Some(bar.data.sender.is_some()),
            _ => None,
        };
        // The KERI specification defines the exchange messages, prods and
        // bare messages in KERI 2.0 only.
        let keri2_only = match &event {
            #[cfg(feature = "exchange")]
            EventType::Exn(_) => Some("an exchange message"),
            EventType::Xip(_) => Some("an exchange transaction inception"),
            EventType::Pro(_) => Some("a prod"),
            EventType::Bar(_) => Some("a bare message"),
            _ => None,
        };
        if let Some(message) = keri2_only {
            if KeriVersion::of(event.version()) != KeriVersion::V2_0 {
                return Err(ParseError::DeserializeError(format!(
                    "{message} is a KERI 2.0 message"
                )));
            }
        }
        if let Some(named) = named_sender {
            if named != (KeriVersion::of(event.version()) == KeriVersion::V2_0) {
                return Err(ParseError::DeserializeError(
                    "a KERI 2.0 routed message names its sender in i, a KERI 1.0 one does not"
                        .into(),
                ));
            }
        }
        let size = event.version().size;
        if size != raw.len() {
            return Err(ParseError::DeserializeError(format!(
                "version string gives size {size}, the body has {} bytes",
                raw.len()
            )));
        }
        let encoded = event
            .serialize()
            .map_err(|e| ParseError::DeserializeError(e.to_string()))?;
        if encoded != raw {
            return Err(ParseError::DeserializeError(
                "body differs from its canonical serialization".into(),
            ));
        }
        Ok(event)
    }
}

impl TryFrom<CesrMessage> for Message {
    type Error = ParseError;

    fn try_from(value: CesrMessage) -> Result<Self, Self::Error> {
        let event: EventType = value.payload.try_into()?;
        // Only an exchange carries other messages; none is dropped unread.
        #[cfg(feature = "exchange")]
        let carries = matches!(event, EventType::Exn(_));
        #[cfg(not(feature = "exchange"))]
        let carries = false;
        if !carries && !value.nested.is_empty() {
            return Err(ParseError::AttachmentError(
                "only an exchange carries nested messages".into(),
            ));
        }
        let msg = match event {
            EventType::KeyEvent(ev) => Message::Notice(signed_key_event(ev, value.attachments)?),
            EventType::Receipt(rct) => Message::Notice(signed_receipt(rct, value.attachments)?),
            #[cfg(feature = "query")]
            EventType::Qry(qry) => Message::Op(signed_query(qry, value.attachments)?),
            #[cfg(feature = "query")]
            EventType::Rpy(rpy) => Message::Op(signed_reply(rpy, value.attachments)?),
            #[cfg(feature = "exchange")]
            EventType::Exn(exn) => {
                Message::Op(signed_exchange(exn, value.attachments, value.nested)?)
            }
            #[cfg(feature = "exchange")]
            EventType::MailboxQry(qry) => {
                Message::Op(signed_management_query(qry, value.attachments)?)
            }
            EventType::Xip(_) | EventType::Pro(_) | EventType::Bar(_) => {
                return Err(ParseError::WrongEventType(
                    "xip, pro and bar messages are read but not served".into(),
                ))
            }
        };
        Ok(msg)
    }
}

impl TryFrom<CesrMessage> for Notice {
    type Error = ParseError;

    fn try_from(value: CesrMessage) -> Result<Self, Self::Error> {
        match Message::try_from(value)? {
            Message::Notice(notice) => Ok(notice),
            #[cfg(feature = "query")]
            _ => Err(ParseError::WrongEventType(
                "Cannot convert SignedEventData to Notice".to_string(),
            )),
        }
    }
}

#[cfg(any(feature = "query", feature = "oobi"))]
impl TryFrom<CesrMessage> for Op {
    type Error = ParseError;

    fn try_from(value: CesrMessage) -> Result<Self, Self::Error> {
        match Message::try_from(value)? {
            Message::Op(op) => Ok(op),
            Message::Notice(_) => Err(ParseError::WrongEventType(
                "Cannot convert SignedEventData to Op".to_string(),
            )),
        }
    }
}

#[cfg(feature = "query")]
impl TryFrom<CesrMessage> for SignedQueryMessage {
    type Error = ParseError;

    fn try_from(value: CesrMessage) -> Result<Self, Self::Error> {
        match Op::try_from(value)? {
            Op::Query(qry) => Ok(qry),
            _ => Err(ParseError::WrongEventType(
                "Cannot convert SignedEventData to SignedQuery".to_string(),
            )),
        }
    }
}

#[cfg(feature = "query")]
impl TryFrom<CesrMessage> for SignedReply {
    type Error = ParseError;

    fn try_from(value: CesrMessage) -> Result<Self, Self::Error> {
        match Op::try_from(value)? {
            Op::Reply(rpy) => Ok(rpy),
            _ => Err(ParseError::WrongEventType(
                "Cannot convert SignedEventData to SignedReply".to_string(),
            )),
        }
    }
}

#[cfg(feature = "exchange")]
impl TryFrom<CesrMessage> for SignedExchange {
    type Error = ParseError;

    fn try_from(value: CesrMessage) -> Result<Self, Self::Error> {
        match Op::try_from(value)? {
            Op::Exchange(exn) => Ok(exn),
            _ => Err(ParseError::WrongEventType(
                "Cannot convert SignedEventData to SignedExchange".to_string(),
            )),
        }
    }
}

/// Whether `attachments` hold signatures of a transferable signer bound to
/// one of its establishment events.
fn has_transferable_seal(attachments: &[Group]) -> bool {
    attachments
        .iter()
        .any(|att| matches!(att, Group::TransIdxSigGroups(_)))
}

/// The establishment event and signatures of a transferable signer, from
/// its `-X` group.
fn decode_transferable_receipt(
    attachments: &[Group],
) -> Option<(EventSeal, Vec<crate::prefix::IndexedSignature>)> {
    let group = attachments.iter().find_map(|att| match att {
        Group::TransIdxSigGroups(groups) => groups.first().cloned(),
        _ => None,
    })?;
    let (seal, sigs) = from_trans_idx_sig_group(group).ok()?;
    Some((seal, indexed_signatures(sigs).ok()?))
}

/// A KERI 2.0 routed message names its sender, who must be its signer.
#[cfg(any(feature = "query", feature = "exchange"))]
fn check_sender(
    sender: &Option<crate::prefix::IdentifierPrefix>,
    signature: &crate::event_message::signature::Signature,
) -> Result<(), ParseError> {
    match sender {
        Some(sender) if signature.get_signer().as_ref() != Some(sender) => Err(
            ParseError::AttachmentError("the message is not signed by its sender i".into()),
        ),
        _ => Ok(()),
    }
}

#[cfg(feature = "query")]
fn signed_reply(rpy: ReplyEvent, attachments: Vec<Group>) -> Result<Op, ParseError> {
    let signed = signed_reply_of(rpy, attachments)?;
    check_sender(&signed.reply.data.sender, &signed.signature)?;
    Ok(Op::Reply(signed))
}

#[cfg(feature = "query")]
fn signed_reply_of(rpy: ReplyEvent, attachments: Vec<Group>) -> Result<SignedReply, ParseError> {
    if has_transferable_seal(&attachments) {
        if let Some((seal, sigs)) = decode_transferable_receipt(&attachments) {
            return Ok(SignedReply::new_trans(rpy, seal, sigs));
        } else {
            return Err(ParseError::AttachmentError(
                "Missing signatures for transferable reply".into(),
            ));
        }
    }

    match attachments
        .into_iter()
        .next_back()
        .ok_or_else(|| ParseError::AttachmentError("Missing attachment".into()))?
    {
        Group::NontransReceiptCouples(couplets) => {
            let (signer, signature) = from_receipt_couple(
                couplets
                    .into_iter()
                    .next()
                    .ok_or_else(|| ParseError::AttachmentError("Missing signature".into()))?,
            )?;
            Ok(SignedReply::new_nontrans(rpy, signer, signature))
        }
        _ => Err(ParseError::AttachmentError("Improper payload type".into())),
    }
}

#[cfg(feature = "query")]
fn signed_query(qry: QueryEvent, mut attachments: Vec<Group>) -> Result<Op, ParseError> {
    use super::signature::{get_signatures, Signature, SignerData};

    // A KERI 1.0 query names no sender: its signer is taken to be the
    // queried identifier.
    let signer = qry.data.sender.clone().unwrap_or_else(|| qry.get_prefix());

    let att = attachments
        .pop()
        .ok_or_else(|| ParseError::AttachmentError("Missing attachment".into()))?;
    let sigs = get_signatures(att)?;
    let signature = sigs
        .into_iter()
        .next()
        .ok_or(ParseError::AttachmentError("Missing attachment".into()))?;
    let signature = match signature {
        Signature::Transferable(SignerData::JustSignatures, indexed_sigs) => {
            Signature::Transferable(SignerData::LastEstablishment(signer), indexed_sigs)
        }
        other => other,
    };
    check_sender(&qry.data.sender, &signature)?;
    let qry = SignedQueryMessage::KelQuery(SignedKelQuery {
        query: qry,
        signature,
    });
    Ok(Op::Query(qry))
}

#[cfg(feature = "exchange")]
fn signed_management_query(
    qry: MailboxQuery,
    mut attachments: Vec<Group>,
) -> Result<Op, ParseError> {
    use super::signature::{get_signatures, Signature, SignerData};
    use crate::query::mailbox::MailboxRoute;

    let signer = match (&qry.data.sender, &qry.data.data) {
        (Some(sender), _) => sender.clone(),
        (None, MailboxRoute::Mbx { args, .. }) => args.pre.clone(),
    };

    let att = attachments
        .pop()
        .ok_or_else(|| ParseError::AttachmentError("Missing attachment".into()))?;
    let sigs = get_signatures(att)?;
    let signature = sigs
        .into_iter()
        .next()
        .ok_or(ParseError::AttachmentError("Missing attachment".into()))?;
    let signature = match signature {
        Signature::Transferable(SignerData::JustSignatures, indexed_sigs) => {
            Signature::Transferable(SignerData::LastEstablishment(signer), indexed_sigs)
        }
        other => other,
    };

    check_sender(&qry.data.sender, &signature)?;
    let qry = SignedQueryMessage::MailboxQuery(SignedMailboxQuery {
        query: qry,
        signature,
    });
    Ok(Op::Query(qry))
}

fn signed_key_event(
    event_message: KeriEvent<KeyEvent>,
    attachments: Vec<Group>,
) -> Result<Notice, ParseError> {
    // A parsed `drt` carries the same data as a `rot`; only the type tag
    // says it is delegated and may carry source seals.
    match (
        event_message.data.get_event_data(),
        &event_message.event_type,
    ) {
        (EventData::Dip(_) | EventData::Drt(_), _)
        | (_, crate::event_message::EventTypeTag::Drt) => {
            // Scan all attachment groups instead of pattern-matching the
            // last two: a witnessed delegated event in a KEL stream
            // carries source-seal couples, controller signatures *and*
            // witness receipts (see `From<&SignedEventMessage> for
            // CesrMessage`), and the order/count must not matter — same
            // as the non-delegated branch below.
            let mut seals = None;
            let mut sigs = None;
            let mut witness_sigs: Vec<Nontransferable> = vec![];
            for att in attachments {
                match att {
                    Group::SourceSealCouples(s) => seals = Some(s),
                    Group::IndexedControllerSignatures(s) => sigs = Some(s),
                    Group::IndexedWitnessSignatures(indexed) => {
                        witness_sigs.push(Nontransferable::Indexed(indexed_signatures(indexed)?))
                    }
                    Group::NontransReceiptCouples(couples) => {
                        witness_sigs.push(Nontransferable::Couplet(receipt_couples(couples)?))
                    }
                    _ => {}
                }
            }
            let sigs = sigs.ok_or_else(|| {
                ParseError::AttachmentError("Missing controller signatures attachment".into())
            })?;

            let delegator_seal = if let Some(seal) = seals {
                match seal.len() {
                    0 => Err(ParseError::AttachmentError("Missing delegator seal".into())),
                    1 => Ok(Some(seal[0].clone().try_into()?)),
                    _ => Err(ParseError::AttachmentError("Too many seals".into())),
                }
            } else {
                Ok(None)
            };
            let signatures = indexed_signatures(sigs)?;

            Ok(Notice::Event(SignedEventMessage::new(
                &event_message,
                signatures,
                if witness_sigs.is_empty() {
                    None
                } else {
                    Some(witness_sigs)
                },
                delegator_seal?,
            )))
        }
        _ => {
            let signatures = attachments;

            let controller_sigs = signatures
                .iter()
                .cloned()
                .find_map(|att| {
                    if let Group::IndexedControllerSignatures(sigs) = att {
                        Some(indexed_signatures(sigs))
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    ParseError::AttachmentError("Missing controller signatures attachment".into())
                })??;
            let witness_sigs = signatures
                .into_iter()
                .filter_map(|att| match att {
                    Group::IndexedWitnessSignatures(indexed) => {
                        Some(indexed_signatures(indexed).map(Nontransferable::Indexed))
                    }
                    Group::NontransReceiptCouples(couples) => {
                        Some(receipt_couples(couples).map(Nontransferable::Couplet))
                    }
                    _ => None,
                })
                .collect::<Result<Vec<_>, _>>()?;

            Ok(Notice::Event(SignedEventMessage::new(
                &event_message,
                controller_sigs,
                if witness_sigs.is_empty() {
                    None
                } else {
                    Some(witness_sigs)
                },
                None,
            )))
        }
    }
}

fn signed_receipt(event_message: Receipt, attachments: Vec<Group>) -> Result<Notice, ParseError> {
    let nontransferable = attachments
        .iter()
        .filter_map(|att| match att {
            Group::IndexedWitnessSignatures(sigs) => {
                Some(indexed_signatures(sigs.iter().cloned()).map(Nontransferable::Indexed))
            }
            Group::NontransReceiptCouples(couples) => {
                Some(receipt_couples(couples.iter().cloned()).map(Nontransferable::Couplet))
            }
            _ => None,
        })
        .collect::<Result<Vec<_>, _>>()?;

    let has_nontrans = attachments.iter().any(|att| {
        matches!(att, Group::NontransReceiptCouples(_))
            || matches!(att, Group::IndexedWitnessSignatures(_))
    });

    if has_transferable_seal(&attachments) {
        if let Some((seal, converted_signatures)) = decode_transferable_receipt(&attachments) {
            return Ok(Notice::TransferableRct(SignedTransferableReceipt::new(
                event_message,
                seal,
                converted_signatures,
            )));
        }
    }

    if has_nontrans {
        return Ok(Notice::NontransferableRct(SignedNontransferableReceipt {
            body: event_message,
            signatures: nontransferable,
        }));
    }

    Err(ParseError::AttachmentError("Improper payload type".into()))
}

#[cfg(feature = "exchange")]
pub fn signed_exchange(
    exn: ExchangeMessage,
    attachments: Vec<Group>,
    nested: Vec<CesrMessage>,
) -> Result<Op, ParseError> {
    use super::signature::{Nontransferable, Signature, SignerData};

    // A forward carries the one message whose body digest `a.evt` names.
    if let crate::exchange::Exchange::Fwd { .. } = &exn.data.content.data {
        let named = match nested.as_slice() {
            [message] => exn.data.content.data.forwards(&message.payload.to_vec()),
            _ => false,
        };
        if !named {
            return Err(ParseError::AttachmentError(
                "a forward carries the one message its a.evt names".into(),
            ));
        }
    }
    let nested = nested
        .into_iter()
        .map(Message::try_from)
        .collect::<Result<Vec<_>, _>>()?;

    let mut signatures = Vec::new();
    let mut i = 0;
    while i < attachments.len() {
        match &attachments[i] {
            Group::TransIdxSigGroups(_) => {
                signatures.extend(super::signature::get_signatures(attachments[i].clone())?);
                i += 1;
            }
            Group::IndexedControllerSignatures(sigs) => {
                let indexed_sigs = indexed_signatures(sigs.iter().cloned())?;
                signatures.push(Signature::Transferable(
                    SignerData::JustSignatures,
                    indexed_sigs,
                ));
                i += 1;
            }
            Group::NontransReceiptCouples(couplets) => {
                let couples = receipt_couples(couplets.iter().cloned())?;
                signatures.push(Signature::NonTransferable(Nontransferable::Couplet(
                    couples,
                )));
                i += 1;
            }
            Group::IndexedWitnessSignatures(sigs) => {
                let indexed_sigs = indexed_signatures(sigs.iter().cloned())?;
                signatures.push(Signature::NonTransferable(Nontransferable::Indexed(
                    indexed_sigs,
                )));
                i += 1;
            }
            _ => {
                return Err(ParseError::AttachmentError(
                    "Improper attachment type".into(),
                ));
            }
        }
    }

    // An exchange names its sender, who must be one of its signers.
    if !signatures
        .iter()
        .any(|signature| signature.get_signer().as_ref() == Some(&exn.data.sender))
    {
        return Err(ParseError::AttachmentError(
            "the exchange is not signed by its sender i".into(),
        ));
    }

    Ok(Op::Exchange(SignedExchange {
        exchange_message: exn,
        signature: signatures,
        nested,
    }))
}

#[cfg(test)]
pub mod test {
    use crate::{
        event::{receipt::Receipt, KeyEvent},
        event_message::msg::KeriEvent,
    };

    /// A signed inception, as a parsed message.
    fn inception() -> super::CesrMessage {
        use crate::{
            event_message::{event_msg_builder::EventMsgBuilder, EventTypeTag},
            prefix::{BasicPrefix, IndexedSignature, SelfSigningPrefix},
            signer::Signer,
        };
        let signer = Signer::new();
        let icp = EventMsgBuilder::new(EventTypeTag::Icp)
            .with_keys(vec![BasicPrefix::Ed25519(signer.public_key())])
            .with_next_keys(vec![BasicPrefix::Ed25519(Signer::new().public_key())])
            .build()
            .unwrap();
        let sig = SelfSigningPrefix::Ed25519Sha512(signer.sign(icp.encode().unwrap()).unwrap());
        let signed = icp.sign(vec![IndexedSignature::new_both_same(sig, 0)], None, None);
        super::CesrMessage::from(&signed)
    }

    /// A message nested in another's attachments is read back nested, not
    /// as the next message of the stream; a message framed in a -B group at
    /// the top of a stream is a message of its own.
    #[test]
    fn a_nested_message_stays_nested() {
        let (outer, inner) = (inception(), inception());
        let mut carrying = outer.clone();
        carrying.nested.push(inner.clone());
        let cesr = carrying.to_cesr().unwrap();

        let read = super::parse_cesr_stream_many(&cesr).unwrap();
        assert_eq!(read, vec![carrying]);

        // The same inner message framed on its own at the top level.
        let mut framed = outer.to_cesr().unwrap();
        let frame = cesrox::value::Value::universal_group(
            cesrox::universal_codes::UniversalCode::BodyWithAttachments,
            std::iter::once(cesrox::value::Value::non_native_body(&inner.payload).unwrap())
                .chain(
                    inner
                        .attachments
                        .iter()
                        .cloned()
                        .map(cesrox::value::Value::SpecificGroup),
                )
                .collect(),
        )
        .unwrap();
        framed.extend(frame.to_cesr());
        assert_eq!(
            super::parse_cesr_stream_many(&framed).unwrap(),
            vec![outer, inner]
        );
    }

    /// Nesting has a depth limit, and only an exchange may carry messages.
    #[test]
    fn nesting_is_limited_and_only_for_exchanges() {
        use std::convert::TryFrom;

        let mut deep = inception();
        for _ in 0..6 {
            let mut outer = inception();
            outer.nested.push(deep);
            deep = outer;
        }
        assert!(super::parse_cesr_stream_many(&deep.to_cesr().unwrap()).is_err());

        let mut carrying = inception();
        carrying.nested.push(inception());
        let read = super::parse_cesr_stream(&carrying.to_cesr().unwrap()).unwrap();
        assert!(matches!(
            super::Message::try_from(read),
            Err(super::ParseError::AttachmentError(_))
        ));
    }

    /// A body is read as the type its `t` names, never as another type of
    /// the same shape: a query labelled as a prod is a prod, and one
    /// labelled with a type of another shape is refused.
    #[cfg(feature = "query")]
    #[test]
    fn a_body_is_read_as_the_type_it_names() {
        use super::EventType;

        let qry = r#"{"v":"KERICAACAAJSONAAEe.","t":"qry","d":"EEiUK4cVgcyA1Dk6g2jFzqc5JerkaSnJi3IosutVCyYO","i":"EHqSsH1Imc2MEcgzEordBUFqJKWTcRyTz2GRc2SG3aur","dt":"2025-08-21T17:50:00.000000+00:00","r":"/oobi","rr":"/oobi/process","q":{"i":"EPR7FWsN3tOM8PqfMap2FRfF4MFQ4v3ZXjBUcMVtvhmB","role":"witness"}}"#;
        assert!(matches!(
            super::parse_event_type(qry.as_bytes()),
            Ok(EventType::Qry(_))
        ));
        let prod = qry.replacen(r#""t":"qry""#, r#""t":"pro""#, 1);
        assert!(matches!(
            super::parse_event_type(prod.as_bytes()),
            Ok(EventType::Pro(_))
        ));
        for other in ["rpy", "bar", "exn", "xip", "icp", "rct"] {
            let relabelled = qry.replacen(r#""t":"qry""#, &format!(r#""t":"{other}""#), 1);
            assert!(
                super::parse_event_type(relabelled.as_bytes()).is_err(),
                "a qry labelled {other} was read"
            );
        }
        let unknown = qry.replacen(r#""t":"qry""#, r#""t":"zzz""#, 1);
        assert!(super::parse_event_type(unknown.as_bytes()).is_err());
    }

    /// The version string's serialization kind has to name the encoding the
    /// body is actually in, as stored events keep only those kinds.
    #[test]
    fn a_version_string_naming_another_kind_is_refused() {
        let json = br#"{"v":"KERI10JSON0001e7_","t":"icp","d":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","i":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","s":"0","kt":"2","k":["DErocgXD2RGSyvn3MObcx59jeOsEQhv2TqHirVkzrp0Q","DFXLiTjiRdSBPLL6hLa0rskIxk3dh4XwJLfctkJFLRSS","DE9YgIQVgpLwocTVrG8tidKScsQSMWwLWywNC48fhq4f"],"nt":"2","n":["EDJk5EEpC4-tQ7YDwBiKbpaZahh1QCyQOnZRF7p2i8k8","EAXfDjKvUFRj-IEB_o4y-Y_qeJAjYfZtOMD9e7vHNFss","EN8l6yJC2PxribTN0xfri6bLz34Qvj-x3cNwcV3DvT2m"],"bt":"0","b":[],"c":[],"a":[]}"#;
        assert!(super::parse_event_type(json).is_ok());
        for kind in ["CBOR", "MGPK", "CESR"] {
            let relabelled = String::from_utf8(json.to_vec()).unwrap().replacen(
                "KERI10JSON",
                &format!("KERI10{kind}"),
                1,
            );
            assert!(
                super::parse_event_type(relabelled.as_bytes()).is_err(),
                "a JSON body labelled {kind} must be refused"
            );
        }
    }

    /// Attachments in the format keriox wrote before CESR 2.0, whose groups
    /// count items instead of quadlets, are not read.
    #[test]
    fn legacy_attachments_are_refused() {
        let legacy = br#"{"v":"KERI10JSON0001e7_","t":"icp","d":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","i":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","s":"0","kt":"2","k":["DErocgXD2RGSyvn3MObcx59jeOsEQhv2TqHirVkzrp0Q","DFXLiTjiRdSBPLL6hLa0rskIxk3dh4XwJLfctkJFLRSS","DE9YgIQVgpLwocTVrG8tidKScsQSMWwLWywNC48fhq4f"],"nt":"2","n":["EDJk5EEpC4-tQ7YDwBiKbpaZahh1QCyQOnZRF7p2i8k8","EAXfDjKvUFRj-IEB_o4y-Y_qeJAjYfZtOMD9e7vHNFss","EN8l6yJC2PxribTN0xfri6bLz34Qvj-x3cNwcV3DvT2m"],"bt":"0","b":[],"c":[],"a":[]}-KADAAD4SyJSYlsQG22MGXzRGz2PTMqpkgOyUfq7cS99sC2BCWwdVmEMKiTEeWe5kv-l_d9auxdadQuArLtAGEArW8wEABD0z_vQmFImZXfdR-0lclcpZFfkJJJNXDcUNrf7a-mGsxNLprJo-LROwDkH5m7tVrb-a1jcor2dHD9Jez-r4bQIACBFeU05ywfZycLdR0FxCvAR9BfV9im8tWe1DglezqJLf-vHRQSChY1KafbYNc96hYYpbuN90WzuCRMgV8KgRsEC"#;
        assert!(super::parse_cesr_stream(legacy).is_err());
    }

    /// A KERI 1.0 message is written after the CESR 2.0 genus counter, so a
    /// reader that goes by the body's version uses the CESR 2.0 code table.
    #[test]
    fn a_keri_1_0_message_is_written_after_the_genus_counter() {
        let stream = br#"{"v":"KERI10JSON000091_","t":"rct","d":"EKKccCumVQdgxvsrSXvuTtjmS28Xqf3zRJ8T6peKgl9J","i":"DFs8BBx86uytIM0D2BhsE5rrqVIT8ef8mflpNceHo4XH","s":"0"}"#;
        let written = super::parse_cesr_stream(stream).unwrap().to_cesr().unwrap();
        assert_eq!(written, [super::GENUS_2_0.as_bytes(), stream].concat());
        assert_eq!(
            super::parse_cesr_stream(&written)
                .unwrap()
                .to_cesr()
                .unwrap(),
            written
        );
    }

    #[test]
    fn test_signed_event() {
        let stream = br#"-_AAACAA{"v":"KERI10JSON0001e7_","t":"icp","d":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","i":"EBfxc4RiVY6saIFmUfEtETs1FcqmktZW88UkbnOg0Qen","s":"0","kt":"2","k":["DErocgXD2RGSyvn3MObcx59jeOsEQhv2TqHirVkzrp0Q","DFXLiTjiRdSBPLL6hLa0rskIxk3dh4XwJLfctkJFLRSS","DE9YgIQVgpLwocTVrG8tidKScsQSMWwLWywNC48fhq4f"],"nt":"2","n":["EDJk5EEpC4-tQ7YDwBiKbpaZahh1QCyQOnZRF7p2i8k8","EAXfDjKvUFRj-IEB_o4y-Y_qeJAjYfZtOMD9e7vHNFss","EN8l6yJC2PxribTN0xfri6bLz34Qvj-x3cNwcV3DvT2m"],"bt":"0","b":[],"c":[],"a":[]}-KBCAAD4SyJSYlsQG22MGXzRGz2PTMqpkgOyUfq7cS99sC2BCWwdVmEMKiTEeWe5kv-l_d9auxdadQuArLtAGEArW8wEABD0z_vQmFImZXfdR-0lclcpZFfkJJJNXDcUNrf7a-mGsxNLprJo-LROwDkH5m7tVrb-a1jcor2dHD9Jez-r4bQIACBFeU05ywfZycLdR0FxCvAR9BfV9im8tWe1DglezqJLf-vHRQSChY1KafbYNc96hYYpbuN90WzuCRMgV8KgRsEC"#;
        let parsed = super::parse_cesr_stream(stream);
        assert!(parsed.is_ok());
        assert_eq!(parsed.unwrap().to_cesr().unwrap(), stream);
    }

    #[test]
    fn test_key_event_parsing() {
        let stream = br#"{"v":"KERI10JSON0000fd_","t":"icp","d":"EMW0zK3bagYPO6gx3w7Ua90f-I7x5kGIaI4Xeq9W8_As","i":"BFs8BBx86uytIM0D2BhsE5rrqVIT8ef8mflpNceHo4XH","s":"0","kt":"1","k":["BFs8BBx86uytIM0D2BhsE5rrqVIT8ef8mflpNceHo4XH"],"nt":"0","n":[],"bt":"0","b":[],"c":[],"a":[]}"#;
        let event: KeriEvent<KeyEvent> = serde_json::from_slice(stream).unwrap();
        assert_eq!(event.encode().unwrap(), stream);

        let stream = br#"{"v":"KERI10JSON000160_","t":"rot","d":"EFl8nvRCbN2xQJI75nBXp-gaXuHJw8zheVjwMN_rB-pb","i":"DFs8BBx86uytIM0D2BhsE5rrqVIT8ef8mflpNceHo4XH","s":"1","p":"EJQUyxnzIAtmZPoq9f4fExeGN0qfJmaFnUEKTwIiTBPj","kt":"1","k":["DB4GWvru73jWZKpNgMQp8ayDRin0NG0Ymn_RXQP_v-PQ"],"nt":"1","n":["EIsKL3B6Zz5ICGxCQp-SoLXjwOrdlSbLJrEn21c2zVaU"],"bt":"0","br":[],"ba":[],"a":[]}"#;
        let event: KeriEvent<KeyEvent> = serde_json::from_slice(stream).unwrap();
        assert_eq!(event.encode().unwrap(), stream);

        let stream = br#"{"v":"KERI10JSON0000cb_","t":"ixn","d":"EKKccCumVQdgxvsrSXvuTtjmS28Xqf3zRJ8T6peKgl9J","i":"DFs8BBx86uytIM0D2BhsE5rrqVIT8ef8mflpNceHo4XH","s":"2","p":"ECauhEzA4DJDXVDnNQiGQ0sKXa6sx_GgS8Ebdzm4E-kQ","a":[]}"#;
        let event: KeriEvent<KeyEvent> = serde_json::from_slice(stream).unwrap();
        assert_eq!(event.encode().unwrap(), stream);

        let stream = br#"{"v":"KERI10JSON00013a_","t":"ixn","d":"EJtQndkvwnMpVGE5oVVbLWSCm-jLviGw1AOOkzBvNwsS","i":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH","s":"1","p":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH","a":[{"i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj","s":"0","d":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj"}]}"#;
        let event: KeriEvent<KeyEvent> = serde_json::from_slice(stream).unwrap();
        assert_eq!(event.encode().unwrap(), stream);

        let stream = br#"{"v":"KERI10JSON00015f_","t":"dip","d":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj","i":"EHng2fV42DdKb5TLMIs6bbjFkPNmIdQ5mSFn6BTnySJj","s":"0","kt":"1","k":["DLitcfMnabnLt-PNCaXdVwX45wsG93Wd8eW9QiZrlKYQ"],"nt":"1","n":["EDjXvWdaNJx7pAIr72Va6JhHxc7Pf4ScYJG496ky8lK8"],"bt":"0","b":[],"c":[],"a":[],"di":"EA_SbBUZYwqLVlAAn14d6QUBQCSReJlZ755JqTgmRhXH"}"#;
        let event: KeriEvent<KeyEvent> = serde_json::from_slice(stream).unwrap();
        assert_eq!(event.encode().unwrap(), stream);

        let stream = br#"{"v":"KERI10JSON000160_","t":"drt","d":"EMBBBkaLV7i6wNgfz3giib2ItrHsr548mtIflW0Hrbuv","i":"EN3PglLbr4mJblS4dyqbqlpUa735hVmLOhYUbUztxaiH","s":"4","p":"EANkcl_QewzrRSKH2p9zUskHI462CuIMS_HQIO132Z30","kt":"1","k":["DPLt4YqQsWZ5DPztI32mSyTJPRESONvE9KbETtCVYIeH"],"nt":"1","n":["EIsKL3B6Zz5ICGxCQp-SoLXjwOrdlSbLJrEn21c2zVaU"],"bt":"0","br":[],"ba":[],"a":[]}"#;
        let event: KeriEvent<KeyEvent> = serde_json::from_slice(stream).unwrap();
        assert_eq!(event.encode().unwrap(), stream);
    }

    #[test]
    fn test_receipt_parsing() {
        let stream = br#"{"v":"KERI10JSON000091_","t":"rct","d":"EKKccCumVQdgxvsrSXvuTtjmS28Xqf3zRJ8T6peKgl9J","i":"DFs8BBx86uytIM0D2BhsE5rrqVIT8ef8mflpNceHo4XH","s":"0"}"#;
        let event = super::parse_cesr_stream(stream).unwrap();
        assert_eq!(
            event.to_cesr().unwrap(),
            [super::GENUS_2_0.as_bytes(), stream].concat()
        );

        let event: Receipt = serde_json::from_slice(stream).unwrap();
        assert_eq!(event.encode().unwrap(), stream.to_vec());
    }

    #[cfg(feature = "query")]
    #[test]
    fn test_qry() {
        use std::convert::TryInto;

        use crate::event_message::cesr_adapter::EventType;

        let qry_event = br#"{"v":"KERI10JSON000105_","t":"qry","d":"EHtaQHsKzezkQUEYjMjEv6nIf4AhhR9Zy6AvcfyGCXkI","dt":"2021-01-01T00:00:00.000000+00:00","r":"logs","rr":"","q":{"s":0,"i":"EIaGMMWJFPmtXznY1IIiKDIrg-vIyge6mBl2QV8dDjI3","src":"BGKVzj4ve0VSd8z_AmvhLg4lqcC_9WYX90k03q-R_Ydo"}}"#;
        let rest = "something more".as_bytes();
        let stream = [qry_event, rest].concat();

        let (_extra, event) = super::parse_cesr_stream_extra(&stream).unwrap();
        assert!(matches!(
            event.payload.clone().try_into().unwrap(),
            EventType::Qry(_)
        ));
        assert_eq!(
            event.to_cesr().unwrap(),
            [super::GENUS_2_0.as_bytes(), qry_event].concat()
        );
    }

    #[cfg(feature = "query")]
    #[test]
    fn test_signed_qry() {
        let stream = br#"-_AAACAA{"v":"KERI10JSON0000c9_","t":"qry","d":"EOWvgxrllmjGFhpn0oOiBkAVz3-dEm3bbiV_5qwj81xo","dt":"2021-01-01T00:00:00.000000+00:00","r":"log","rr":"","q":{"i":"DCvCLRr5luWmp7keDvDuLP0kIqcyBYq79b3Dho1QvrjI"}}-KAWAACISeZIVO_wXjIrGJ-VcVMxr285OkKzAqVEQqVPFx8Ht2A9GQFB-zRA18J1lpqVphOnnXbTc51WR4uAvK90EHBg"#;
        // A stream cut off inside an attachment is rejected
        let se = super::parse_cesr_stream(&stream[..stream.len() - 1]);
        assert!(se.is_err());
        // Full stream parses with attachments
        let se = super::parse_cesr_stream(stream);
        assert!(se.is_ok());
        assert!(!se.unwrap().attachments.is_empty());
    }

    #[test]
    fn test_signed_events_stream() {
        let kerl_str= br#"-_AAACAA{"v":"KERI10JSON000120_","t":"icp","d":"EG4EuTsxPiRM7soX10XXzNsS1KqXKUp8xsQ-kW_tWHoI","i":"DCuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtWTOunRA","s":"0","kt":"1","k":["DCuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtWTOunRA"],"n":"EPYuj8mq_PYYsoBKkzX1kxSPGYBWaIya3slgCOyOtlqU","bt":"0","b":[],"c":[],"a":[]}-KAWAAAaSisI4ZZTH_6JCqsvAsEpuf_Jq6bDbvPWj_eCDnAGbSARqYHipNs-9W7MHnwnMfIXwLpcoJkKGrQ-SiaklhAw-_AAACAA{"v":"KERI10JSON000155_","t":"rot","d":"ED30AgJV14mTTs427F3kILLrP_l03a27APg2FBO0-QtA","i":"DCuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtWTOunRA","s":"1","p":"EG4EuTsxPiRM7soX10XXzNsS1KqXKUp8xsQ-kW_tWHoI","kt":"1","k":["DFcuJOOJF1IE8svqEtrSuyQjGTd2HhfAkt9y2QkUtFJI"],"n":"EOdapdcC6XR1KWmWDsNl4J_OxcGxNZw1Xd95JH5a34fI","bt":"0","br":[],"ba":[],"a":[]}-KAWAAAoiqt07w2UInzzo2DmtwkBfqX1-tTO4cYk_7YdlbJ95qA7PO5sEUkER8fZySQMNCVh64ruAh1yoew3TikwVGAQ-_AAACAA{"v":"KERI10JSON000155_","t":"rot","d":"EGtXXRjyz6IdeX4201BgXKRDBm74gGqJF2r2umMMAL6I","i":"DCuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtWTOunRA","s":"2","p":"ED30AgJV14mTTs427F3kILLrP_l03a27APg2FBO0-QtA","kt":"1","k":["DD1iAhBWCkvChxNWsby2J0pJyxBIxbAtbLA0Ljx-Grh8"],"n":"EKrLE2h2nh3ClyJNEjKaikHWT7G-ngimNpK-QgVQv9As","bt":"0","br":[],"ba":[],"a":[]}-KAWAAC_RsDfAcHkknyzh9oeliH90KGPJEI8AP3rJPyuTnpVg8yOVtSIp_JFlyRwjV5SEQOqddAcRV6JtaQO8oXtWFCQ-_AAACAA{"v":"KERI10JSON0000cb_","t":"ixn","d":"EI7E4RJXPe7FF1zQPbpSMIY-TYz9eAmNIhuprPYqTQ5o","i":"DCuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtWTOunRA","s":"3","p":"EGtXXRjyz6IdeX4201BgXKRDBm74gGqJF2r2umMMAL6I","a":[]}-KAWAABB0Ui5NHJpcifXUB6bAutmpZkhSgwxyI5jEZ2JGVBgTI02sC0Ugbq3q0EpOae7ruXW-eabUz2s0FAs26jGwVBg-_AAACAA{"v":"KERI10JSON0000cb_","t":"ixn","d":"ENVzbZieVIjYLYkPWQy0gfua11KqdRG-oku5Ut8Dl6hU","i":"DCuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtWTOunRA","s":"4","p":"EI7E4RJXPe7FF1zQPbpSMIY-TYz9eAmNIhuprPYqTQ5o","a":[]}-KAWAACITFg460TXvYvxxzN62vpqpLs-vGgeGAbd-onY3DYxd5e3AljHh85pTum4Ha48F5dui9IVYqYvuYJCG8p8KvDw-_AAACAA{"v":"KERI10JSON000155_","t":"rot","d":"EKwrLhilpPo4ePq7m7ZccEcKjwPD2q9mqzLUb_aO2Hi0","i":"DCuhyBcPZEZLK-fcw5tzHn2N46wRCG_ZOoeKtWTOunRA","s":"5","p":"ENVzbZieVIjYLYkPWQy0gfua11KqdRG-oku5Ut8Dl6hU","kt":"1","k":["DKPE5eeJRzkRTMOoRGVd2m18o8fLqM2j9kaxLhV3x8AQ"],"nt":"1","n":["EAYqAyYI6FqMrmMjmDSJVbfJjpKCS6mkzF7V3VcyzFCQ"],"bt":"0","br":[],"ba":[],"a":[]}-KAWAAAOLC3kPAV22hL1JRYbkjNI62NT4VhR6W7x2FcZ-xtW7g4diCFx46YTMeF_-TDRaHJ1zyOhR5DYjkSKBDFoFCgA"#;
        let messages = super::parse_cesr_stream_many(kerl_str).unwrap();

        assert_eq!(messages.len(), 6);
    }

    /// A signed inception in `format`, written as a CESR stream.
    #[cfg(feature = "storage-redb")]
    fn signed_inception(
        format: said::version::format::SerializationFormats,
    ) -> (crate::prefix::IdentifierPrefix, Vec<u8>) {
        use crate::{
            event::{
                event_data::InceptionEvent,
                sections::{
                    key_config::{nxt_commitment, KeyConfig},
                    threshold::SignatureThreshold,
                },
            },
            event_message::signed_event_message::{Message, Notice},
            prefix::{BasicPrefix, IndexedSignature, SelfSigningPrefix},
            signer::Signer,
        };
        use said::derivation::{HashFunction, HashFunctionCode};

        let signer = Signer::new();
        let derivation: HashFunction = HashFunctionCode::Blake3_256.into();
        let key_config = KeyConfig::new(
            vec![BasicPrefix::Ed25519(signer.public_key())],
            nxt_commitment(
                SignatureThreshold::Simple(1),
                &[BasicPrefix::Ed25519(Signer::new().public_key())],
                &derivation,
            ),
            Some(SignatureThreshold::Simple(1)),
        );
        let icp = InceptionEvent::new(key_config, None, None)
            .incept_self_addressing(
                crate::event_message::keri_version::KeriVersion::V1_0,
                derivation,
                format,
            )
            .unwrap();
        let signature =
            SelfSigningPrefix::Ed25519Sha512(signer.sign(icp.encode().unwrap()).unwrap());
        let signed = icp.sign(
            vec![IndexedSignature::new_both_same(signature, 0)],
            None,
            None,
        );
        let stream = Message::Notice(Notice::Event(signed)).to_cesr().unwrap();
        (icp.data.get_prefix(), stream)
    }

    #[cfg(feature = "storage-redb")]
    #[test]
    fn test_cbor_and_mgpk_bodies() {
        use std::sync::Arc;

        use crate::{
            actor::{parse_notice_stream, process_notice},
            database::redb::RedbDatabase,
            processor::{basic_processor::BasicProcessor, event_storage::EventStorage},
        };
        use said::version::format::SerializationFormats;

        for format in [SerializationFormats::CBOR, SerializationFormats::MGPK] {
            let (id, stream) = signed_inception(format);
            let path = tempfile::NamedTempFile::new().unwrap();
            let db = Arc::new(RedbDatabase::new(path.path()).unwrap());
            let processor = BasicProcessor::new(db.clone(), None);
            for notice in parse_notice_stream(&stream).unwrap() {
                process_notice(notice, &processor).unwrap();
            }
            let state = EventStorage::new(db).get_state(&id).unwrap();
            assert_eq!(state.sn, 0, "{format:?}");
        }
    }

    #[cfg(feature = "storage-redb")]
    #[test]
    fn test_enclosed_body() {
        use cesrox::value::Value;
        use said::version::format::SerializationFormats;

        let (_id, stream) = signed_inception(SerializationFormats::JSON);
        let message = super::parse_cesr_stream(&stream).unwrap();
        // the same message with its body enclosed in a -H group
        let mut enclosed = Value::non_native_body(&message.payload).unwrap().to_cesr();
        for group in &message.attachments {
            enclosed.extend(group.to_cesr_str().into_bytes());
        }
        let reparsed = super::parse_cesr_stream(&enclosed).unwrap();
        assert_eq!(reparsed.payload, message.payload);
        assert_eq!(reparsed.attachments, message.attachments);
    }

    #[test]
    fn test_values_that_are_not_messages_are_rejected() {
        use super::{parse_cesr_stream_many, ParseError};

        // a native CESR body (an empty -F group)
        assert!(matches!(
            parse_cesr_stream_many(b"-FAA"),
            Err(ParseError::DeserializeError(_))
        ));
        // a primitive on its own
        assert!(parse_cesr_stream_many(b"DErocgXD2RGSyvn3MObcx59jeOsEQhv2TqHirVkzrp0Q").is_err());
        // an attachment with no message before it
        let signatures = "-KAWAAD4SyJSYlsQG22MGXzRGz2PTMqpkgOyUfq7cS99sC2BCWwdVmEMKiTEeWe5kv-l_d9auxdadQuArLtAGEArW8wE";
        assert!(matches!(
            parse_cesr_stream_many(signatures.as_bytes()),
            Err(ParseError::AttachmentError(_))
        ));
    }

    #[test]
    fn test_body_must_be_canonical() {
        use super::{parse_cesr_stream_many, EventType, ParseError};

        let body = r#"{"v":"KERI10JSON000159_","t":"icp","d":"ENRc2DeK48BKJ3ST8mypvngVwEAxw9rZr_GPNP25TmQ_","i":"ENRc2DeK48BKJ3ST8mypvngVwEAxw9rZr_GPNP25TmQ_","s":"0","kt":"1","k":["DDhKvndcqZlJNx-mtC_5eTy7UiuxOPVgAV3HsmofP2Ll"],"nt":"1","n":["EOOlrw-1jQHp8IfE1mfOb_ikXpHksVSyZ0RCnu5X0Rfg"],"bt":"0","b":["DNjeO6mfXSbrFFdk5UjDmioaho6ON0Sp6JMfhKz2jJF-"],"c":[],"a":[]}"#;
        let decode = |body: &str| {
            let message = parse_cesr_stream_many(body.as_bytes()).unwrap().remove(0);
            EventType::try_from(message.payload)
        };
        assert!(decode(body).is_ok());

        // the version string gives the wrong size
        let wrong_size = body.replacen("000159", "000158", 1);
        assert!(matches!(
            decode(&wrong_size),
            Err(ParseError::DeserializeError(_))
        ));

        // not compact, with the size corrected: keriox would check SAID and
        // signatures over bytes other than these
        let spaced = body
            .replacen("000159", "00015a", 1)
            .replacen(r#","t""#, r#", "t""#, 1);
        assert!(matches!(
            decode(&spaced),
            Err(ParseError::DeserializeError(_))
        ));
    }
}
