//! Shared outer wire and status records for the R6 normal API.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Number, Value as Json};

pub const REQUEST_SCHEMA: &str = "AIC.Request/1";
pub const RESULT_SCHEMA: &str = "AIC.Result/1";
pub const COMMAND_RESPONSE_SCHEMA: &str = "AIC.CommandResponse/1";
pub const EXECUTION_PROFILE_SCHEMA: &str = "AIC.ExecutionProfile/1";
pub const MODEL_PROFILE_SCHEMA: &str = "AIC.ModelProfile/1";
pub const FORMAT_PROFILE_SCHEMA: &str = "AIC.FormatProfile/1";
pub const TARGET_PROFILE_SCHEMA: &str = "AIC.TargetProfile/1";

/// Decodes the complete document through a duplicate-detecting visitor before
/// applying typed field checks. This also covers maps nested in optional data.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> serde_json::Result<T> {
    let mut decoder = serde_json::Deserializer::from_slice(bytes);
    let strict = StrictJson::deserialize(&mut decoder)?;
    decoder.end()?;
    serde_json::from_value(strict.0)
}

struct StrictJson(Json);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

struct StrictJsonVisitor;
impl<'de> Visitor<'de> for StrictJsonVisitor {
    type Value = StrictJson;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StrictJson(Json::Bool(value)))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(StrictJson(Json::Number(Number::from(value))))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(StrictJson(Json::Number(Number::from(value))))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
        Number::from_f64(value)
            .map(|value| StrictJson(Json::Number(value)))
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        self.visit_string(value.to_owned())
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        Ok(StrictJson(Json::String(value)))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(StrictJson(Json::Null))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        while let Some(StrictJson(value)) = list.next_element()? {
            out.push(value);
        }
        Ok(StrictJson(Json::Array(out)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            let StrictJson(value) = map.next_value()?;
            out.insert(key, value);
        }
        Ok(StrictJson(Json::Object(out)))
    }
}

fn non_null_optional<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// Accepts only canonical nonnegative decimal syntax followed by a u64 range check.
pub fn parse_decimal(value: &str) -> Option<u64> {
    if value.is_empty()
        || value.len() > 20
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Decimal(pub u64);

impl Serialize for Decimal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Decimal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        parse_decimal(&String::deserialize(deserializer)?)
            .map(Self)
            .ok_or_else(|| de::Error::custom("expected a canonical u64 decimal string"))
    }
}

fn nonempty<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if value.trim().is_empty() {
        Err(de::Error::custom("expected a nonempty string"))
    } else {
        Ok(value)
    }
}

pub fn valid_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.is_ascii()
}

fn identifier<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if valid_id(&value) {
        Ok(value)
    } else {
        Err(de::Error::custom(
            "expected an ASCII identifier of 1–128 bytes",
        ))
    }
}

pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if valid_sha256(&value) {
        Ok(value)
    } else {
        Err(de::Error::custom(
            "expected a lowercase hexadecimal SHA-256 digest",
        ))
    }
}

fn value_sha256<'de, D: Deserializer<'de>>(deserializer: D) -> Result<WireValue<String>, D::Error> {
    let value = WireValue::<String>::deserialize(deserializer)?;
    if value.as_known().is_some_and(|digest| !valid_sha256(digest)) {
        Err(de::Error::custom(
            "expected a lowercase hexadecimal SHA-256 digest",
        ))
    } else {
        Ok(value)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "state",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
pub enum WireValue<T> {
    Known {
        value: T,
    },
    Unknown {
        #[serde(deserialize_with = "nonempty")]
        reason: String,
    },
    NotApplicable {
        #[serde(deserialize_with = "nonempty")]
        reason: String,
    },
}

impl<T> WireValue<T> {
    pub fn known(value: T) -> Self {
        Self::Known { value }
    }

    pub fn unknown(reason: impl Into<String>) -> Self {
        Self::Unknown {
            reason: reason.into(),
        }
    }

    pub fn not_applicable(reason: impl Into<String>) -> Self {
        Self::NotApplicable {
            reason: reason.into(),
        }
    }

    pub fn as_known(&self) -> Option<&T> {
        match self {
            Self::Known { value } => Some(value),
            Self::Unknown { .. } | Self::NotApplicable { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "availability",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
pub enum ContentRef {
    Present {
        #[serde(deserialize_with = "identifier")]
        artifact_id: String,
        #[serde(deserialize_with = "nonempty")]
        media_type: String,
        size_bytes: Decimal,
        #[serde(deserialize_with = "sha256")]
        sha256: String,
        #[serde(deserialize_with = "nonempty")]
        location: String,
    },
    HashOnly {
        #[serde(deserialize_with = "identifier")]
        artifact_id: String,
        #[serde(deserialize_with = "sha256")]
        sha256: String,
        #[serde(deserialize_with = "nonempty")]
        reason: String,
        size_bytes: WireValue<Decimal>,
        media_type: WireValue<String>,
    },
    Missing {
        #[serde(deserialize_with = "identifier")]
        artifact_id: String,
        #[serde(deserialize_with = "nonempty")]
        reason: String,
        #[serde(deserialize_with = "value_sha256")]
        sha256: WireValue<String>,
        size_bytes: WireValue<Decimal>,
        media_type: WireValue<String>,
        last_location: WireValue<String>,
    },
    NotCreated {
        #[serde(deserialize_with = "nonempty")]
        reason: String,
    },
}

impl ContentRef {
    pub fn not_created(reason: impl Into<String>) -> Self {
        Self::NotCreated {
            reason: reason.into(),
        }
    }

    pub fn present_location(&self) -> Option<&str> {
        match self {
            Self::Present { location, .. } => Some(location),
            _ => None,
        }
    }

    pub fn artifact_id(&self) -> Option<&str> {
        match self {
            Self::Present { artifact_id, .. }
            | Self::HashOnly { artifact_id, .. }
            | Self::Missing { artifact_id, .. } => Some(artifact_id),
            Self::NotCreated { .. } => None,
        }
    }
}

macro_rules! wire_enum {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
        pub enum $name { $($variant),+ }
    };
}

wire_enum!(Operation {
    Generate,
    Edit,
    Repair
});
wire_enum!(Provenance { Explicit, Inferred });
wire_enum!(Resolution {
    Resolved,
    Unresolved,
    Conflicting
});
wire_enum!(ClauseKind {
    Goal,
    Constraint,
    Assumption,
    Exclusion,
    Preserve
});
wire_enum!(OriginKind {
    Owner,
    User,
    Synthetic,
    Imported
});
wire_enum!(ColumnUnit { Utf8Byte });
wire_enum!(Stage {
    RequestCheck,
    Model,
    Extract,
    IntentRelation,
    ParseValidate,
    Build,
    Link,
    Execute,
    Oracle,
    ResultCommit,
});

impl Stage {
    pub const ORDER: [Self; 10] = [
        Self::RequestCheck,
        Self::Model,
        Self::Extract,
        Self::IntentRelation,
        Self::ParseValidate,
        Self::Build,
        Self::Link,
        Self::Execute,
        Self::Oracle,
        Self::ResultCommit,
    ];
}

wire_enum!(StageStatus {
    NotRun,
    Blocked,
    Pass,
    Fail,
    Rejected,
    Unsupported,
    Limit,
    Timeout,
    Inconclusive,
    Unknown,
});
wire_enum!(OverallStatus {
    VerifiedWithinScope,
    Rejected,
    Failed,
    Blocked,
    Inconclusive,
    CompiledUnverified,
    InterruptedUnknown,
});

impl OverallStatus {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::VerifiedWithinScope => 0,
            Self::Rejected => 2,
            Self::Failed => 3,
            Self::Blocked => 4,
            Self::Inconclusive | Self::CompiledUnverified => 5,
            Self::InterruptedUnknown => 6,
        }
    }
}

wire_enum!(DiagnosticClass {
    Invalid,
    Unsupported,
    Limit,
    Environment,
    Execution,
    Output,
    Conflict,
    Inconclusive,
});
wire_enum!(ValidationPhase {
    Encoding,
    Lex,
    Parse,
    Type,
    Cfg,
    Ssa,
    Phi,
    Capacity,
    Target
});
wire_enum!(Command {
    Run,
    Inspect,
    Verify
});
wire_enum!(AttemptKind {
    Initial,
    RepairAfterFailure,
    RetryAfterEnvironmentFailure
});
wire_enum!(Verdict {
    Pass,
    Fail,
    Inconclusive,
    NotRun,
    NotApplicable
});

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSpan {
    pub source_ref: ContentRef,
    pub start_byte: Decimal,
    pub end_byte: Decimal,
    pub line: Decimal,
    pub column: Decimal,
    pub column_unit: ColumnUnit,
}

impl SourceSpan {
    fn valid_shape(&self) -> bool {
        self.start_byte <= self.end_byte && self.line.0 > 0 && self.column.0 > 0
    }

    /// Checks the exact explicit UTF-8 byte span against the unchanged source.
    pub fn valid_for(&self, original: &ContentRef, source: &str) -> bool {
        let (Ok(start), Ok(end)) = (
            usize::try_from(self.start_byte.0),
            usize::try_from(self.end_byte.0),
        ) else {
            return false;
        };
        if !self.valid_shape()
            || !same_present_content(&self.source_ref, original)
            || !source.is_char_boundary(start)
            || !source.is_char_boundary(end)
        {
            return false;
        }
        let prefix = &source.as_bytes()[..start];
        let line = 1 + prefix.iter().filter(|&&byte| byte == b'\n').count();
        let column = prefix
            .iter()
            .rposition(|&byte| byte == b'\n')
            .map_or(start + 1, |newline| start - newline);
        u64::try_from(line).ok() == Some(self.line.0)
            && u64::try_from(column).ok() == Some(self.column.0)
    }
}

fn same_present_content(left: &ContentRef, right: &ContentRef) -> bool {
    match (left, right) {
        (
            ContentRef::Present {
                artifact_id,
                size_bytes,
                sha256,
                ..
            },
            ContentRef::Present {
                artifact_id: id,
                size_bytes: size,
                sha256: hash,
                ..
            },
        ) => artifact_id == id && size_bytes == size && sha256 == hash,
        _ => false,
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    pub requester_id: WireValue<String>,
    #[serde(deserialize_with = "nonempty")]
    pub source_channel: String,
    pub captured_at: String,
    pub kind: OriginKind,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Interpretation {
    pub provenance: Provenance,
    pub source_span: WireValue<SourceSpan>,
    #[serde(deserialize_with = "nonempty")]
    pub meaning: String,
    pub evidence: WireValue<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Clause {
    #[serde(deserialize_with = "identifier")]
    pub clause_id: String,
    pub kind: ClauseKind,
    pub required: bool,
    pub provenance: Provenance,
    pub source_span: WireValue<SourceSpan>,
    #[serde(deserialize_with = "nonempty")]
    pub meaning: String,
    pub resolution: Resolution,
    pub evidence: WireValue<String>,
}

fn valid_provenance(
    provenance: Provenance,
    span: &WireValue<SourceSpan>,
    evidence: &WireValue<String>,
) -> bool {
    match provenance {
        Provenance::Explicit => span.as_known().is_some_and(SourceSpan::valid_shape),
        Provenance::Inferred => {
            matches!(span, WireValue::NotApplicable { .. })
                && evidence
                    .as_known()
                    .is_some_and(|value| !value.trim().is_empty())
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EditContract {
    pub base_symbol: ContentRef,
    #[serde(deserialize_with = "nonempty")]
    pub base_version: String,
    pub allowed_changes: Vec<EditField>,
    pub preserved_conditions: Vec<EditField>,
    pub rename: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EditField {
    #[serde(deserialize_with = "identifier")]
    pub subject_id: String,
    #[serde(deserialize_with = "identifier")]
    pub field: String,
    #[serde(
        default,
        deserialize_with = "non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub insertion: Option<InstructionInsertion>,
}

impl EditField {
    fn has_valid_insertion_shape(&self) -> bool {
        (self.field == "insert") == self.insertion.is_some()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InstructionInsertion {
    #[serde(deserialize_with = "identifier")]
    pub block_id: String,
    pub location: InsertionLocation,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum InsertionLocation {
    BeforeInstruction {
        #[serde(deserialize_with = "identifier")]
        instruction_id: String,
    },
    BeforeTerminator {},
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    pub case_id: WireValue<String>,
    pub input_domain: WireValue<String>,
    pub input_bank: ContentRef,
    pub symbol_oracle: ContentRef,
    pub request_oracle: ContentRef,
    pub unverified_conditions: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestEnvelope {
    pub schema: String,
    #[serde(deserialize_with = "identifier")]
    pub task_id: String,
    pub request_revision: Decimal,
    pub original_request: ContentRef,
    pub origin: Origin,
    pub subject: Interpretation,
    pub goal: Interpretation,
    pub clauses: Vec<Clause>,
    pub operation: Operation,
    pub edit_contract: WireValue<EditContract>,
    pub target_profile: ContentRef,
    pub format_profile: ContentRef,
    pub model_profile: ContentRef,
    pub execution_profile: ContentRef,
    pub verification: Verification,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Json>,
}

fn valid_timestamp(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let digits = |start: usize, end: usize| {
        b.get(start..end)
            .filter(|n| n.iter().all(u8::is_ascii_digit))
            .map(|n| n.iter().fold(0u32, |a, b| a * 10 + u32::from(b - b'0')))
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        digits(0, 4),
        digits(5, 7),
        digits(8, 10),
        digits(11, 13),
        digits(14, 16),
        digits(17, 19),
    ) else {
        return false;
    };
    let last_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => return false,
    };
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
        || day == 0
        || day > last_day
        || hour > 23
        || minute > 59
        || second > 60
    {
        return false;
    }
    let mut zone = 19;
    if b[zone] == b'.' {
        zone += 1;
        let start = zone;
        while b.get(zone).is_some_and(u8::is_ascii_digit) {
            zone += 1;
        }
        if start == zone {
            return false;
        }
    }
    match b.get(zone..) {
        Some([b'Z' | b'z']) => true,
        Some([b'+' | b'-', _, _, b':', _, _]) => {
            digits(zone + 1, zone + 3).is_some_and(|value| value <= 23)
                && digits(zone + 4, zone + 6).is_some_and(|value| value <= 59)
        }
        _ => false,
    }
}

fn valid_extensions(extensions: &BTreeMap<String, Json>) -> bool {
    extensions.keys().all(|key| {
        key.split_once('.').is_some_and(|(namespace, name)| {
            !namespace.is_empty()
                && !name.is_empty()
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        })
    })
}

pub fn decode_request(bytes: &[u8]) -> Result<RequestEnvelope, Diagnostic> {
    let invalid = |message: &str| {
        Diagnostic::new(
            Stage::RequestCheck,
            "E_REQUEST_SCHEMA",
            DiagnosticClass::Invalid,
            message,
        )
    };
    let json: Json = decode(bytes)
        .map_err(|_| invalid("request must be UTF-8 JSON without duplicate object keys"))?;
    match json.get("schema").and_then(Json::as_str) {
        Some(REQUEST_SCHEMA) => {}
        Some(_) => {
            return Err(Diagnostic::new(
                Stage::RequestCheck,
                "E_REQUEST_SCHEMA",
                DiagnosticClass::Unsupported,
                "unsupported request schema",
            ));
        }
        None => return Err(invalid("request schema is missing or is not a string")),
    }

    let request: RequestEnvelope = serde_json::from_value(json)
        .map_err(|_| invalid("request contains a missing, unknown or incorrectly typed field"))?;
    if request.request_revision.0 == 0
        || !valid_timestamp(&request.origin.captured_at)
        || !valid_extensions(&request.extensions)
        || matches!(
            &request.origin.requester_id,
            WireValue::NotApplicable { .. }
        )
        || request
            .origin
            .requester_id
            .as_known()
            .is_some_and(|id| !valid_id(id))
    {
        return Err(invalid(
            "invalid request revision, origin or extension namespace",
        ));
    }
    let mut clauses = BTreeSet::new();
    for clause in &request.clauses {
        if !clauses.insert(&clause.clause_id)
            || !valid_provenance(clause.provenance, &clause.source_span, &clause.evidence)
        {
            return Err(invalid("duplicate clause id or invalid clause provenance"));
        }
    }
    for item in [&request.subject, &request.goal] {
        if !valid_provenance(item.provenance, &item.source_span, &item.evidence) {
            return Err(invalid("invalid subject or goal provenance"));
        }
    }
    match (request.operation, &request.edit_contract) {
        (Operation::Generate, WireValue::NotApplicable { .. }) => {}
        (Operation::Edit | Operation::Repair, WireValue::Known { value }) => {
            if value
                .allowed_changes
                .iter()
                .any(|field| !field.has_valid_insertion_shape())
                || value
                    .preserved_conditions
                    .iter()
                    .any(|field| field.field == "insert" || field.insertion.is_some())
            {
                return Err(invalid(
                    "only allowed insert fields may carry required insertion coordinates",
                ));
            }
        }
        _ => return Err(invalid("edit_contract applicability must match operation")),
    }
    Ok(request)
}

wire_enum!(ModelMode {
    RealLocal,
    RealRemote,
    Fixture
});
wire_enum!(ConsumerMode {
    Native,
    Vm,
    Emulated,
    Reference
});
wire_enum!(Durability {
    ProcessAtomic,
    CrashDurable
});
wire_enum!(FormatStatus {
    Baseline,
    Candidate,
    Retired
});
wire_enum!(EnforcementScope {
    DirectChild,
    OwnedProcessGroup,
    Run
});

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum ModelConnection {
    Local {
        executable: String,
        argv: Vec<String>,
        model_path: WireValue<String>,
    },
    Remote {
        provider_id: String,
        endpoint: String,
    },
    Fixture {
        response_set_ref: ContentRef,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SamplingSetting {
    #[serde(deserialize_with = "nonempty")]
    pub name: String,
    pub value: Json,
    pub applicable: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelProfile {
    pub schema: String,
    #[serde(deserialize_with = "identifier")]
    pub profile_id: String,
    #[serde(deserialize_with = "nonempty")]
    pub version: String,
    #[serde(deserialize_with = "identifier")]
    pub adapter_id: String,
    pub mode: ModelMode,
    pub connection: ModelConnection,
    #[serde(deserialize_with = "identifier")]
    pub model_id: String,
    pub revision: WireValue<String>,
    #[serde(deserialize_with = "value_sha256")]
    pub weights_hash: WireValue<String>,
    pub template_ref: ContentRef,
    pub template_parameters: BTreeMap<String, Json>,
    pub sampling: Vec<SamplingSetting>,
    pub tokenizer: WireValue<String>,
    pub context_limit: WireValue<Decimal>,
    pub capabilities: Vec<String>,
    pub credential_ref: WireValue<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Json>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FormatProfile {
    pub schema: String,
    #[serde(deserialize_with = "identifier")]
    pub format_id: String,
    #[serde(deserialize_with = "nonempty")]
    pub version: String,
    pub semantic_profile: ContentRef,
    pub schema_ref: ContentRef,
    pub parser_ref: ContentRef,
    pub canonicalizer_ref: ContentRef,
    pub capabilities: Vec<String>,
    #[serde(deserialize_with = "nonempty")]
    pub extraction_rule: String,
    pub prompt_card_ref: ContentRef,
    #[serde(deserialize_with = "nonempty")]
    pub compatibility: String,
    pub status: FormatStatus,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Json>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceSnapshot {
    pub url: WireValue<String>,
    pub version: WireValue<String>,
    pub retrieved_at: WireValue<String>,
    #[serde(deserialize_with = "value_sha256")]
    pub sha256: WireValue<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetProfile {
    pub schema: String,
    #[serde(deserialize_with = "identifier")]
    pub id: String,
    #[serde(deserialize_with = "nonempty")]
    pub version: String,
    pub semantic_profile: ContentRef,
    pub isa: String,
    pub floor: String,
    pub endianness: String,
    pub word_width: Decimal,
    pub abi: String,
    pub os_interface: String,
    pub object_format: String,
    pub symbol_contract: String,
    pub assembler_profile: ContentRef,
    pub linker_profile: ContentRef,
    pub consumer_profile: ContentRef,
    pub reference_snapshots: Vec<ReferenceSnapshot>,
    pub required_features: Vec<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Json>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostProfile {
    pub schema: String,
    pub id: String,
    pub version: String,
    pub os: String,
    pub arch: String,
    pub process_api: String,
    pub filesystem_semantics: String,
    pub tool_locations: BTreeMap<String, WireValue<String>>,
    pub available_enforcement: Vec<Enforcement>,
    pub execution_capabilities: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Enforcement {
    pub resource: String,
    pub scope: EnforcementScope,
    pub limit: Decimal,
    pub mechanism: String,
    pub capability: WireValue<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageLimits {
    pub wall_ms: Decimal,
    pub max_output_bytes: Decimal,
    #[serde(
        default,
        deserialize_with = "non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_input_tokens: Option<Decimal>,
    #[serde(
        default,
        deserialize_with = "non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_output_tokens: Option<Decimal>,
    #[serde(
        default,
        deserialize_with = "non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_attempts: Option<Decimal>,
    #[serde(
        default,
        deserialize_with = "non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_steps: Option<Decimal>,
    #[serde(
        default,
        deserialize_with = "non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_total_artifact_bytes: Option<Decimal>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLimits {
    pub stages: BTreeMap<Stage, StageLimits>,
    pub total_wall_ms: Decimal,
    pub total_model_calls: Decimal,
    pub total_artifact_bytes: Decimal,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepairPolicy {
    pub max_repair_attempts: Decimal,
    pub allowed_failure_classes: Vec<DiagnosticClass>,
    pub base_symbol_ref: ContentRef,
    pub preserved_clauses: Vec<String>,
    pub allowed_edit_scope: Vec<EditField>,
    pub model_profile: ContentRef,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionProfile {
    pub schema: String,
    #[serde(deserialize_with = "identifier")]
    pub profile_id: String,
    #[serde(deserialize_with = "nonempty")]
    pub version: String,
    pub allowed_stages: Vec<Stage>,
    pub allowed_model: WireValue<String>,
    pub allowed_tools: Vec<String>,
    #[serde(deserialize_with = "nonempty")]
    pub allowed_output_root: String,
    #[serde(deserialize_with = "nonempty")]
    pub trust_scope: String,
    pub limits: ExecutionLimits,
    pub enforcement: Vec<Enforcement>,
    pub consumer_mode: ConsumerMode,
    pub durability: Durability,
    pub repair_policy: RepairPolicy,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Json>,
}

fn schema_error(message: &str) -> serde_json::Error {
    <serde_json::Error as de::Error>::custom(message)
}

pub fn decode_execution_profile(bytes: &[u8]) -> serde_json::Result<ExecutionProfile> {
    let profile: ExecutionProfile = decode(bytes)?;
    let limits = &profile.limits;
    if profile.schema != EXECUTION_PROFILE_SCHEMA || !valid_extensions(&profile.extensions) {
        return Err(schema_error(
            "unsupported execution profile schema or extension namespace",
        ));
    }
    if profile
        .repair_policy
        .allowed_edit_scope
        .iter()
        .any(|field| !field.has_valid_insertion_shape())
    {
        return Err(schema_error(
            "repair insertion scope requires placement only on insert fields",
        ));
    }
    if profile.allowed_stages.iter().collect::<BTreeSet<_>>().len() != profile.allowed_stages.len()
        || limits.total_wall_ms.0 == 0
        || limits.total_artifact_bytes.0 == 0
        || (profile.allowed_stages.contains(&Stage::Model) && limits.total_model_calls.0 == 0)
        || profile.enforcement.iter().any(|item| item.limit.0 == 0)
    {
        return Err(schema_error(
            "duplicate allowed stage or nonpositive required execution limit",
        ));
    }

    for stage in &profile.allowed_stages {
        let Some(bound) = limits.stages.get(stage) else {
            return Err(schema_error("allowed stage has no finite limits"));
        };
        if *stage == Stage::Model
            && (bound.max_input_tokens.is_none()
                || bound.max_output_tokens.is_none()
                || bound.max_attempts.is_none())
        {
            return Err(schema_error(
                "model stage requires input, output and attempt limits",
            ));
        }
    }

    for bound in limits.stages.values() {
        if bound.wall_ms.0 == 0
            || bound.max_output_bytes.0 == 0
            || [
                bound.max_input_tokens,
                bound.max_output_tokens,
                bound.max_attempts,
                bound.max_steps,
                bound.max_total_artifact_bytes,
            ]
            .into_iter()
            .flatten()
            .any(|limit| limit.0 == 0)
        {
            return Err(schema_error("per-stage limits must be positive"));
        }
    }
    Ok(profile)
}

pub fn decode_model_profile(bytes: &[u8]) -> serde_json::Result<ModelProfile> {
    let profile: ModelProfile = decode(bytes)?;
    if profile.schema != MODEL_PROFILE_SCHEMA || !valid_extensions(&profile.extensions) {
        return Err(schema_error(
            "unsupported model profile schema or extension namespace",
        ));
    }
    if !matches!(
        (&profile.mode, &profile.connection),
        (ModelMode::RealLocal, ModelConnection::Local { .. })
            | (ModelMode::RealRemote, ModelConnection::Remote { .. })
            | (ModelMode::Fixture, ModelConnection::Fixture { .. })
    ) {
        return Err(schema_error("model mode and connection kind disagree"));
    }
    if profile
        .context_limit
        .as_known()
        .is_some_and(|limit| limit.0 == 0)
        || profile
            .sampling
            .iter()
            .map(|item| &item.name)
            .collect::<BTreeSet<_>>()
            .len()
            != profile.sampling.len()
    {
        return Err(schema_error(
            "nonpositive context limit or duplicate sampling parameter",
        ));
    }
    Ok(profile)
}

pub fn decode_format_profile(bytes: &[u8]) -> serde_json::Result<FormatProfile> {
    let profile: FormatProfile = decode(bytes)?;
    if profile.schema != FORMAT_PROFILE_SCHEMA || !valid_extensions(&profile.extensions) {
        return Err(schema_error(
            "unsupported format profile schema or extension namespace",
        ));
    }
    Ok(profile)
}

pub fn decode_target_profile(bytes: &[u8]) -> serde_json::Result<TargetProfile> {
    let profile: TargetProfile = decode(bytes)?;
    if profile.schema != TARGET_PROFILE_SCHEMA || !valid_extensions(&profile.extensions) {
        return Err(schema_error(
            "unsupported target profile schema or extension namespace",
        ));
    }
    if profile.word_width.0 == 0
        || profile.reference_snapshots.iter().any(|reference| {
            reference
                .retrieved_at
                .as_known()
                .is_some_and(|value| !valid_timestamp(value))
        })
    {
        return Err(schema_error(
            "invalid target word width or reference capture time",
        ));
    }
    Ok(profile)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub stage: Stage,
    pub phase: WireValue<ValidationPhase>,
    pub code: String,
    pub native_code: WireValue<String>,
    pub class: DiagnosticClass,
    pub message: String,
    pub source_ref: ContentRef,
    pub span: WireValue<SourceSpan>,
    pub subject_ids: Vec<String>,
    pub expected: WireValue<String>,
    pub observed: WireValue<String>,
    pub repair_scope: WireValue<String>,
    pub retry_class: WireValue<String>,
}

impl Diagnostic {
    pub fn new(
        stage: Stage,
        code: impl Into<String>,
        class: DiagnosticClass,
        message: impl Into<String>,
    ) -> Self {
        Self {
            stage,
            phase: WireValue::not_applicable("no validation phase"),
            code: code.into(),
            native_code: WireValue::not_applicable("outer diagnostic"),
            class,
            message: message.into(),
            source_ref: ContentRef::not_created("no source assigned to diagnostic"),
            span: WireValue::not_applicable("no source location"),
            subject_ids: Vec::new(),
            expected: WireValue::not_applicable("no separate expected value"),
            observed: WireValue::not_applicable("no separate observed value"),
            repair_scope: WireValue::not_applicable("no repair scope"),
            retry_class: WireValue::not_applicable("no retry classified"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StageRecord {
    pub run_id: String,
    pub attempt_id: WireValue<String>,
    pub stage: Stage,
    pub input_refs: Vec<ContentRef>,
    pub output_refs: Vec<ContentRef>,
    pub event_seq_start: WireValue<Decimal>,
    pub event_seq_end: WireValue<Decimal>,
    pub started_at: WireValue<String>,
    pub ended_at: WireValue<String>,
    pub status: StageStatus,
    pub diagnostics: Vec<Diagnostic>,
}

impl StageRecord {
    pub fn not_run(run_id: &str, attempt_id: WireValue<String>, stage: Stage) -> Self {
        Self {
            run_id: run_id.to_owned(),
            attempt_id,
            stage,
            input_refs: Vec::new(),
            output_refs: Vec::new(),
            event_seq_start: WireValue::not_applicable("stage did not start"),
            event_seq_end: WireValue::not_applicable("stage did not start"),
            started_at: WireValue::not_applicable("stage did not start"),
            ended_at: WireValue::not_applicable("stage did not start"),
            status: StageStatus::NotRun,
            diagnostics: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRecord {
    pub attempt_id: String,
    pub index: Decimal,
    pub kind: AttemptKind,
    pub requested_operation: Operation,
    pub parent_attempt_id: WireValue<String>,
    pub generation_ref: ContentRef,
    pub original_edit_base: ContentRef,
    pub repair_candidate_ref: ContentRef,
    pub stage_results: Vec<StageRecord>,
    pub terminal_status: OverallStatus,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OracleAssertion {
    pub assertion_id: String,
    pub required: bool,
    pub verdict: Verdict,
    pub explanation: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OracleReport {
    pub schema: String,
    pub oracle_id: String,
    pub version: String,
    pub source_ref: ContentRef,
    pub method: WireValue<String>,
    pub independence: WireValue<String>,
    pub domain: WireValue<String>,
    pub input_bank_ref: ContentRef,
    pub expected_ref: ContentRef,
    pub observed_ref: ContentRef,
    pub assertions: Vec<OracleAssertion>,
    pub verdict: Verdict,
    pub limits: Vec<String>,
}

impl OracleReport {
    pub fn not_run(oracle_id: &str, reason: &str) -> Self {
        Self {
            schema: "AIC.OracleReport/1".to_owned(),
            oracle_id: oracle_id.to_owned(),
            version: "1".to_owned(),
            source_ref: ContentRef::not_created(reason),
            method: WireValue::not_applicable(reason),
            independence: WireValue::not_applicable(reason),
            domain: WireValue::not_applicable(reason),
            input_bank_ref: ContentRef::not_created(reason),
            expected_ref: ContentRef::not_created(reason),
            observed_ref: ContentRef::not_created(reason),
            assertions: Vec::new(),
            verdict: Verdict::NotRun,
            limits: vec![reason.to_owned()],
        }
    }
}

wire_enum!(ResumeAction {
    InspectArtifacts,
    Reverify,
    Recompile,
    ReconcileExternalOutcome,
    Regenerate
});

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeCondition {
    pub reason: String,
    pub required_inputs: Vec<ContentRef>,
    pub allowed_actions: Vec<ResumeAction>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResultEnvelope {
    pub schema: String,
    #[serde(deserialize_with = "identifier")]
    pub task_id: String,
    pub request_revision: Decimal,
    #[serde(deserialize_with = "identifier")]
    pub run_id: String,
    pub request_ref: ContentRef,
    pub attempts: Vec<AttemptRecord>,
    pub selected_attempt_id: WireValue<String>,
    pub stage_results: Vec<StageRecord>,
    pub selected_symbol_ref: ContentRef,
    pub build_ref: ContentRef,
    pub consumer_ref: ContentRef,
    pub symbol_semantics: OracleReport,
    pub request_semantics: OracleReport,
    pub unresolved_clauses: Vec<String>,
    pub artifacts: Vec<ContentRef>,
    pub limits_applied: WireValue<ExecutionLimits>,
    pub overall_status: OverallStatus,
    pub resume_condition: WireValue<ResumeCondition>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, Json>,
}

wire_enum!(HashStatus {
    Match,
    Mismatch,
    Missing,
    NotChecked
});

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HashFinding {
    pub artifact_id: String,
    pub status: HashStatus,
    #[serde(deserialize_with = "value_sha256")]
    pub expected_sha256: WireValue<String>,
    #[serde(deserialize_with = "value_sha256")]
    pub observed_sha256: WireValue<String>,
    pub reason: WireValue<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InspectionRecord {
    pub original_status: OverallStatus,
    pub current_artifact_availability: Vec<ContentRef>,
    pub hash_findings: Vec<HashFinding>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandResponse {
    pub schema: String,
    pub command: Command,
    pub result: ContentRef,
    pub overall_status: OverallStatus,
    pub diagnostics: Vec<Diagnostic>,
    #[serde(
        default,
        deserialize_with = "non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub inspection: Option<InspectionRecord>,
}

impl CommandResponse {
    pub fn new(
        command: Command,
        result: ContentRef,
        overall_status: OverallStatus,
        diagnostics: Vec<Diagnostic>,
    ) -> Self {
        Self {
            schema: COMMAND_RESPONSE_SCHEMA.to_owned(),
            command,
            result,
            overall_status,
            diagnostics,
            inspection: None,
        }
    }
}

wire_enum!(ProviderTransport { Local, Remote });
wire_enum!(RelationStatus {
    Represented,
    Contradicted,
    Unrepresented,
    Unknown,
    NotApplicable
});
wire_enum!(ExitKind {
    Code,
    Signal,
    Timeout,
    NotStarted,
    Unknown
});

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModelUsage {
    pub input_tokens: WireValue<Decimal>,
    pub output_tokens: WireValue<Decimal>,
    pub total_tokens: WireValue<Decimal>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationRecord {
    pub schema: String,
    pub run_id: String,
    pub attempt_id: String,
    pub model_id: String,
    pub provider_id: WireValue<String>,
    pub model_revision: WireValue<String>,
    pub local_or_remote: WireValue<ProviderTransport>,
    pub template_ref: ContentRef,
    pub template_parameters: BTreeMap<String, Json>,
    pub prompt_messages_ref: ContentRef,
    pub formatted_input_ref: ContentRef,
    pub sampling: Vec<SamplingSetting>,
    pub seed: WireValue<String>,
    pub tokenizer_id: WireValue<String>,
    pub context_limit: WireValue<Decimal>,
    pub max_output_limit: Decimal,
    pub started_at: WireValue<String>,
    pub ended_at: WireValue<String>,
    pub status: StageStatus,
    pub raw_response_ref: ContentRef,
    pub candidate_content_ref: ContentRef,
    pub extraction_rule: String,
    pub usage: WireValue<ModelUsage>,
    pub finish_reason: WireValue<String>,
    pub error: WireValue<Diagnostic>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolArtifact {
    pub schema: String,
    pub format_id: String,
    pub format_version: String,
    pub raw_source: ContentRef,
    #[serde(
        default,
        deserialize_with = "non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub normalized_source: Option<ContentRef>,
    pub semantic_profile: ContentRef,
    #[serde(
        default,
        deserialize_with = "non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub edit_base: Option<ContentRef>,
    #[serde(
        default,
        deserialize_with = "non_null_optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub normalization_profile: Option<ContentRef>,
    pub intent_relation_ref: ContentRef,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum SymbolLocation {
    Id { id: String },
    Span { span: SourceSpan },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSymbolRelation {
    pub clause_id: String,
    pub symbol_ids_or_spans: Vec<SymbolLocation>,
    pub relation_status: RelationStatus,
    pub method: WireValue<String>,
    pub evidence: WireValue<String>,
    pub unrepresented_residual: WireValue<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PhaseResult {
    pub phase: ValidationPhase,
    pub status: StageStatus,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatedProfileRefs {
    pub format_profile_ref: ContentRef,
    pub semantic_profile_ref: ContentRef,
    pub target_profile_ref: ContentRef,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationReport {
    pub schema: String,
    pub symbol_ref: ContentRef,
    pub format_profile_ref: ContentRef,
    pub semantic_profile_ref: ContentRef,
    pub target_profile_ref: ContentRef,
    pub phase_results: Vec<PhaseResult>,
    pub diagnostics: Vec<Diagnostic>,
    pub validated_ir_ref: ContentRef,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompilerToolchain {
    pub rustc_version: WireValue<String>,
    pub cargo_version: WireValue<String>,
    #[serde(deserialize_with = "value_sha256")]
    pub lockfile_sha256: WireValue<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BuildRecord {
    pub schema: String,
    pub compiler_source_commit: WireValue<String>,
    pub dirty_diff_ref: ContentRef,
    #[serde(deserialize_with = "value_sha256")]
    pub compiler_binary_sha256: WireValue<String>,
    pub build_toolchain: WireValue<CompilerToolchain>,
    pub semantic_input_ref: ContentRef,
    pub validated_profile_refs: ValidatedProfileRefs,
    pub host_profile_ref: ContentRef,
    pub tool_executable_path: String,
    pub tool_version: WireValue<String>,
    #[serde(deserialize_with = "value_sha256")]
    pub tool_sha256: WireValue<String>,
    pub argv: Vec<String>,
    pub relevant_environment: WireValue<BTreeMap<String, WireValue<String>>>,
    pub assembly_ref: ContentRef,
    pub object_ref: ContentRef,
    pub status: StageStatus,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerObservation {
    pub input: Decimal,
    pub output: Decimal,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerRecord {
    pub schema: String,
    pub object_ref: ContentRef,
    pub linker_profile: ContentRef,
    pub link_inputs: Vec<ContentRef>,
    pub link_argv: Vec<String>,
    pub consumer_binary_ref: ContentRef,
    pub execution_host: ContentRef,
    pub execution_mode: ConsumerMode,
    pub input_bank_ref: ContentRef,
    pub budget: StageLimits,
    pub exit_kind: ExitKind,
    pub exit_code_or_signal: WireValue<Decimal>,
    pub stdout: ContentRef,
    pub stderr: ContentRef,
    pub decoded_observations: Vec<ConsumerObservation>,
    pub decoder_profile: ContentRef,
    pub abi_observations: Vec<OracleAssertion>,
    pub status: StageStatus,
}

pub fn decode_result(bytes: &[u8]) -> serde_json::Result<ResultEnvelope> {
    let result: ResultEnvelope = decode(bytes)?;
    if result.schema != RESULT_SCHEMA
        || result.request_revision.0 == 0
        || !valid_extensions(&result.extensions)
    {
        return Err(schema_error(
            "invalid result schema, revision or extension namespace",
        ));
    }
    Ok(result)
}
