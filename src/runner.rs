//! R6 request execution and publication.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value as Json, json};

use crate::artifacts::{self, ArtifactError, ArtifactErrorKind, RunStore};
use crate::consumer;
use crate::driver::{self, NativeLimits};
use crate::openai::{
    self, AdapterFailureKind, OpenAiResponsesConfig, PromptMessage, SamplingSetting,
};
use crate::wire::{
    self, AttemptKind, AttemptRecord, Command, CommandResponse, ContentRef, Decimal, Diagnostic,
    DiagnosticClass, ExecutionProfile, FormatProfile, ModelConnection, ModelMode, ModelProfile,
    Operation, OracleReport, OverallStatus, RequestEnvelope, ResultEnvelope, Stage, StageRecord,
    StageStatus, TargetProfile, Verdict, WireValue,
};

#[path = "saved_object.rs"]
mod saved_object;

const MAX_RECORD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROFILE_BYTES: u64 = 512 * 1024;
const BASELINE_CARD: &[u8] = include_bytes!("aic-0.2-card.txt");
const BASELINE_SCHEMA: &[u8] = include_bytes!("../docs/r6/02_AICompiler_R6_Design.jsonl");
const BASELINE_PARSER: &[u8] = include_bytes!("parser.rs");
const BASELINE_CANONICALIZER: &[u8] = include_bytes!("edit.rs");
const STAGES: [Stage; 10] = [
    Stage::RequestCheck,
    Stage::Model,
    Stage::Extract,
    Stage::IntentRelation,
    Stage::ParseValidate,
    Stage::Build,
    Stage::Link,
    Stage::Execute,
    Stage::Oracle,
    Stage::ResultCommit,
];

pub struct Invocation {
    pub response: CommandResponse,
    pub exit_code: i32,
}

impl Invocation {
    pub fn usage(command: Command, message: &str) -> Self {
        Self::failure(
            command,
            Failure::reject(Stage::RequestCheck, "E_REQUEST_SCHEMA", message),
        )
    }

    fn failure(command: Command, failure: Failure) -> Self {
        let status = failure.overall();
        Self {
            response: CommandResponse::new(
                command,
                ContentRef::not_created("no new result was committed"),
                status,
                vec![failure.diagnostic],
            ),
            exit_code: status.exit_code(),
        }
    }
}

struct Failure {
    status: StageStatus,
    diagnostic: Diagnostic,
}

impl Failure {
    fn new(
        stage: Stage,
        status: StageStatus,
        code: &str,
        class: DiagnosticClass,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            diagnostic: Diagnostic::new(stage, code, class, message),
        }
    }

    fn reject(stage: Stage, code: &str, message: impl Into<String>) -> Self {
        Self::new(
            stage,
            StageStatus::Rejected,
            code,
            DiagnosticClass::Invalid,
            message,
        )
    }

    fn unsupported(stage: Stage, code: &str, message: &str) -> Self {
        Self::new(
            stage,
            StageStatus::Unsupported,
            code,
            DiagnosticClass::Unsupported,
            message,
        )
    }

    fn blocked(stage: Stage, code: &str, message: &str) -> Self {
        Self::new(
            stage,
            StageStatus::Blocked,
            code,
            DiagnosticClass::Environment,
            message,
        )
    }

    fn resource(stage: Stage, message: &str) -> Self {
        Self::new(
            stage,
            StageStatus::Limit,
            "E_RESOURCE_LIMIT",
            DiagnosticClass::Limit,
            message,
        )
    }

    fn overall(&self) -> OverallStatus {
        match self.status {
            StageStatus::Unknown => OverallStatus::InterruptedUnknown,
            StageStatus::Rejected | StageStatus::Unsupported => OverallStatus::Rejected,
            StageStatus::Blocked => OverallStatus::Blocked,
            StageStatus::Limit | StageStatus::Timeout | StageStatus::Inconclusive
                if self.diagnostic.stage != Stage::RequestCheck =>
            {
                OverallStatus::Inconclusive
            }
            StageStatus::Limit => OverallStatus::Rejected,
            _ => OverallStatus::Failed,
        }
    }

    fn artifact(stage: Stage, err: ArtifactError) -> Self {
        let (status, class) = match err.kind {
            ArtifactErrorKind::Missing => (StageStatus::Blocked, DiagnosticClass::Environment),
            ArtifactErrorKind::HashMismatch => (StageStatus::Fail, DiagnosticClass::Output),
            ArtifactErrorKind::Conflict if stage == Stage::RequestCheck => {
                (StageStatus::Rejected, DiagnosticClass::Conflict)
            }
            ArtifactErrorKind::Conflict => (StageStatus::Fail, DiagnosticClass::Conflict),
            ArtifactErrorKind::Limit => (StageStatus::Limit, DiagnosticClass::Limit),
            ArtifactErrorKind::NotAllowed => (StageStatus::Rejected, DiagnosticClass::Unsupported),
            ArtifactErrorKind::Io => (StageStatus::Fail, DiagnosticClass::Output),
        };
        Self::new(stage, status, err.code(), class, err.message)
    }

    fn native(stage: Stage, err: crate::Diagnostic, source: ContentRef) -> Self {
        let (status, class, code) = match (stage, err.code) {
            (_, "E_DEADLINE" | "E_TIMEOUT") => {
                (StageStatus::Timeout, DiagnosticClass::Limit, "E_DEADLINE")
            }
            (Stage::ParseValidate, "E_LIMIT") => {
                (StageStatus::Limit, DiagnosticClass::Limit, err.code)
            }
            (Stage::ParseValidate, "E_UNSUPPORTED_OP" | "E_VERSION" | "E_UNSUPPORTED_VERSION") => (
                StageStatus::Unsupported,
                DiagnosticClass::Unsupported,
                err.code,
            ),
            (Stage::ParseValidate, _) => {
                (StageStatus::Rejected, DiagnosticClass::Invalid, err.code)
            }
            (_, "E_RESOURCE_LIMIT" | "E_LIMIT") => {
                (StageStatus::Limit, DiagnosticClass::Limit, err.code)
            }
            (Stage::Link, _) => (StageStatus::Fail, DiagnosticClass::Execution, "E_LINK"),
            (_, "E_ARTIFACT_HASH") => (StageStatus::Fail, DiagnosticClass::Output, err.code),
            (Stage::Execute, "E_CONSUMER_DECODE" | "E_CONSUMER_PROTOCOL") => (
                StageStatus::Fail,
                DiagnosticClass::Output,
                "E_CONSUMER_DECODE",
            ),
            (Stage::Execute, _) => (
                StageStatus::Fail,
                DiagnosticClass::Execution,
                "E_CONSUMER_EXECUTION",
            ),
            _ => (StageStatus::Fail, DiagnosticClass::Execution, err.code),
        };
        let mut failure = Self::new(stage, status, code, class, err.detail);
        failure.diagnostic.native_code = WireValue::known(err.code.into());
        failure.diagnostic.source_ref = source;
        failure
    }
}

struct Loaded {
    request: RequestEnvelope,
    request_bytes: Vec<u8>,
    root: PathBuf,
    execution: ExecutionProfile,
    execution_bytes: Vec<u8>,
}

fn open_request(path: &Path) -> Result<Loaded, Failure> {
    let request_bytes = artifacts::read_file(path, MAX_RECORD_BYTES)
        .map_err(|e| Failure::artifact(Stage::RequestCheck, e))?;
    let request = wire::decode_request(&request_bytes).map_err(|diagnostic| {
        let status = if diagnostic.class == DiagnosticClass::Unsupported {
            StageStatus::Unsupported
        } else {
            StageStatus::Rejected
        };
        Failure { status, diagnostic }
    })?;
    let root = parent_dir(path).canonicalize().map_err(|_| {
        Failure::blocked(
            Stage::RequestCheck,
            "E_ARTIFACT_MISSING",
            "request bundle is not readable",
        )
    })?;
    let execution_bytes = bundle_ref(&root, &request.execution_profile, MAX_PROFILE_BYTES)?;
    let execution = wire::decode_execution_profile(&execution_bytes).map_err(|_| {
        Failure::reject(
            Stage::RequestCheck,
            "E_REQUEST_SCHEMA",
            "invalid execution profile",
        )
    })?;
    Ok(Loaded {
        request,
        request_bytes,
        root,
        execution,
        execution_bytes,
    })
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn bundle_ref(root: &Path, reference: &ContentRef, limit: u64) -> Result<Vec<u8>, Failure> {
    artifacts::read_ref(root, reference, limit)
        .map_err(|err| Failure::artifact(Stage::RequestCheck, err))
}

fn decode_profile<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Failure> {
    wire::decode(bytes).map_err(|_| {
        Failure::reject(
            Stage::RequestCheck,
            "E_REQUEST_SCHEMA",
            "profile or referenced record has invalid wire fields",
        )
    })
}

fn object_json(bytes: &[u8]) -> Result<Json, Failure> {
    let decoded: Json = decode_profile(bytes)?;
    if !decoded.is_object() {
        return Err(Failure::reject(
            Stage::RequestCheck,
            "E_REQUEST_SCHEMA",
            "expected an object profile",
        ));
    }
    Ok(decoded)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolProfile {
    schema: String,
    id: String,
    version: String,
    executable_path: PathBuf,
}

fn tool_path(bytes: &[u8], schema: &str, execution: &ExecutionProfile) -> Result<PathBuf, Failure> {
    let tool: ToolProfile = decode_profile(bytes)?;
    if tool.schema != schema || tool.id.is_empty() || tool.version.is_empty() {
        return Err(Failure::unsupported(
            Stage::RequestCheck,
            "E_PROFILE_UNKNOWN",
            "unsupported tool profile",
        ));
    }
    if !tool.executable_path.is_absolute() {
        return Err(Failure::reject(
            Stage::RequestCheck,
            "E_ACTION_NOT_ALLOWED",
            "tool path must be absolute",
        ));
    }
    let path = tool.executable_path.canonicalize().map_err(|_| {
        Failure::blocked(
            Stage::RequestCheck,
            "E_ENFORCEMENT_UNAVAILABLE",
            "declared tool is unavailable",
        )
    })?;
    if !path.is_file()
        || !execution
            .allowed_tools
            .iter()
            .any(|allowed| Path::new(allowed) == path)
    {
        return Err(Failure::reject(
            Stage::RequestCheck,
            "E_ACTION_NOT_ALLOWED",
            "resolved executable is not in allowed_tools",
        ));
    }
    Ok(path)
}

#[derive(Clone)]
struct Prepared {
    original_ref: ContentRef,
    format: FormatProfile,
    format_ref: ContentRef,
    target_ref: ContentRef,
    semantic_ref: ContentRef,
    model: ModelProfile,
    model_ref: ContentRef,
    template_ref: ContentRef,
    operation: Operation,
    edit_base: Option<(crate::Module, ContentRef)>,
    messages: Vec<PromptMessage>,
    assembler: PathBuf,
    linker: Option<PathBuf>,
    input_bank: Option<Vec<u64>>,
    input_bank_ref: ContentRef,
    request_oracle: Option<OracleReport>,
    expected: Option<Vec<u64>>,
    expected_ref: ContentRef,
    request_oracle_ref: ContentRef,
    symbol_expected: Option<(Vec<u64>, ContentRef, ContentRef)>,
}

struct GeneratedRepairScope {
    base: crate::Module,
    contract: wire::EditContract,
    source: String,
}

struct Run {
    store: RunStore,
    execution: ExecutionProfile,
    stages: Vec<StageRecord>,
    attempt_id: String,
    attempt_index: u64,
    prior_attempts: Vec<AttemptRecord>,
    repair_parent: WireValue<String>,
    repair_candidate_ref: ContentRef,
    model_content_ref: ContentRef,
    intent_relations: Vec<wire::IntentSymbolRelation>,
    started: Instant,
    seq: u64,
    started_attempt: bool,
    original_edit_base: ContentRef,
    stored_by_stage: BTreeMap<Stage, u64>,
    generation_ref: ContentRef,
    symbol_ref: ContentRef,
    build_ref: ContentRef,
    consumer_ref: ContentRef,
    symbol_oracle: OracleReport,
    request_oracle: OracleReport,
}

impl Run {
    fn new(store: RunStore, execution: ExecutionProfile, started: Instant) -> Self {
        let attempt_id = format!("{}-0", store.run_id());
        let stages = STAGES
            .into_iter()
            .map(|stage| {
                StageRecord::not_run(
                    store.run_id(),
                    WireValue::not_applicable("no attempt ran this stage"),
                    stage,
                )
            })
            .collect();
        Self {
            store,
            execution,
            stages,
            attempt_id,
            attempt_index: 0,
            prior_attempts: Vec::new(),
            repair_parent: WireValue::not_applicable("first attempt"),
            repair_candidate_ref: absent(),
            model_content_ref: absent(),
            intent_relations: Vec::new(),
            started,
            seq: 0,
            started_attempt: false,
            original_edit_base: absent(),
            stored_by_stage: BTreeMap::new(),
            generation_ref: absent(),
            symbol_ref: absent(),
            build_ref: absent(),
            consumer_ref: absent(),
            symbol_oracle: OracleReport::not_run("symbol_semantics", "no native observation"),
            request_oracle: OracleReport::not_run("request_semantics", "no native observation"),
        }
    }

    fn stage<T>(
        &mut self,
        stage: Stage,
        inputs: Vec<ContentRef>,
        action: impl FnOnce(&mut Self) -> Result<(T, Vec<ContentRef>), Failure>,
    ) -> Result<T, Failure> {
        let index = STAGES
            .iter()
            .position(|s| *s == stage)
            .expect("known stage");
        let started = Instant::now();
        let started_at = openai::timestamp_now();
        self.seq += 1;
        let start = self.seq;
        self.event(stage, start, json!({"kind":"START","at":started_at}))?;
        let mut result = action(self);
        if result.is_ok() && !matches!(stage, Stage::RequestCheck | Stage::ResultCommit) {
            let stage_limit = self.execution.limits.stages[&stage].wall_ms.0;
            let run_limit = self.execution.limits.total_wall_ms.0;
            if started.elapsed() >= Duration::from_millis(stage_limit)
                || self.started.elapsed() >= Duration::from_millis(run_limit)
            {
                result = Err(Failure::new(
                    stage,
                    StageStatus::Timeout,
                    "E_DEADLINE",
                    DiagnosticClass::Limit,
                    "stage completed after the declared deadline",
                ));
            }
        }
        self.seq += 1;
        let ended_at = openai::timestamp_now();
        let status = result
            .as_ref()
            .err()
            .map_or(StageStatus::Pass, |e| e.status);
        self.event(
            stage,
            self.seq,
            json!({"kind":"END","status":status,"at":ended_at}),
        )?;
        let record = &mut self.stages[index];
        if self.started_attempt && !matches!(stage, Stage::RequestCheck | Stage::ResultCommit) {
            record.attempt_id = WireValue::known(self.attempt_id.clone());
        }
        record.input_refs = inputs;
        record.event_seq_start = WireValue::known(Decimal(start));
        record.event_seq_end = WireValue::known(Decimal(self.seq));
        record.started_at = WireValue::known(started_at);
        record.ended_at = WireValue::known(ended_at);
        record.status = status;
        match result {
            Ok((out, refs)) => {
                record.output_refs = refs;
                Ok(out)
            }
            Err(error) => {
                record.diagnostics.push(error.diagnostic.clone());
                Err(error)
            }
        }
    }

    fn event(&mut self, stage: Stage, sequence: u64, event: Json) -> Result<(), Failure> {
        let attempt_id = if matches!(stage, Stage::RequestCheck | Stage::ResultCommit) {
            WireValue::not_applicable("run stage")
        } else {
            WireValue::known(self.attempt_id.clone())
        };
        let bytes = serde_json::to_vec(&json!({"event_seq":Decimal(sequence),"stage":stage,
            "run_id":self.store.run_id(),"attempt_id":attempt_id,"event":event}))
        .expect("internal event serialization");
        self.store
            .append_event(sequence, &bytes)
            .map(|_| ())
            .map_err(|err| {
                Failure::new(
                    stage,
                    StageStatus::Fail,
                    "E_RESULT_COMMIT",
                    DiagnosticClass::Output,
                    err.message,
                )
            })
    }

    fn put(
        &mut self,
        stage: Stage,
        name: &str,
        media_type: &str,
        bytes: &[u8],
    ) -> Result<ContentRef, Failure> {
        let spent = self.stored_by_stage.entry(stage).or_default();
        let limit = self
            .execution
            .limits
            .stages
            .get(&stage)
            .map(|limit| {
                limit
                    .max_output_bytes
                    .0
                    .min(limit.max_total_artifact_bytes.map_or(u64::MAX, |n| n.0))
            })
            .unwrap_or_default();
        let next = spent
            .checked_add(bytes.len() as u64)
            .filter(|count| *count <= limit)
            .ok_or_else(|| {
                Failure::resource(stage, "stage artifact output exceeds its profile allowance")
            })?;
        let prefixed;
        let name = if self.attempt_index > 0
            && !matches!(stage, Stage::RequestCheck | Stage::ResultCommit)
        {
            prefixed = format!("attempt-{:x}-{name}", self.attempt_index);
            &prefixed
        } else {
            name
        };
        let reference = self
            .store
            .put(name, media_type, bytes)
            .map_err(|e| Failure::artifact(stage, e))?;
        *spent = next;
        Ok(reference)
    }

    fn put_json(
        &mut self,
        stage: Stage,
        name: &str,
        record: &impl Serialize,
    ) -> Result<ContentRef, Failure> {
        let bytes = serde_json::to_vec(record).map_err(|_| {
            Failure::new(
                stage,
                StageStatus::Fail,
                "E_RESULT_COMMIT",
                DiagnosticClass::Output,
                "cannot encode a run record",
            )
        })?;
        self.put(stage, name, "application/json", &bytes)
    }

    fn native_limits(&self, stage: Stage) -> Result<NativeLimits, Failure> {
        let limit = self.execution.limits.stages.get(&stage).ok_or_else(|| {
            Failure::reject(
                stage,
                "E_ACTION_NOT_ALLOWED",
                "no declared budget for stage",
            )
        })?;
        let remaining = Duration::from_millis(self.execution.limits.total_wall_ms.0)
            .saturating_sub(self.started.elapsed());
        let wall = remaining.min(Duration::from_millis(limit.wall_ms.0));
        if wall.is_zero() {
            return Err(Failure::new(
                stage,
                StageStatus::Timeout,
                "E_DEADLINE",
                DiagnosticClass::Limit,
                "run deadline was reached before stage start",
            ));
        }
        let max_output_bytes = usize::try_from(
            limit
                .max_output_bytes
                .0
                .min(self.execution.limits.total_artifact_bytes.0),
        )
        .map_err(|_| Failure::resource(stage, "output bound exceeds host capacity"))?;
        Ok(NativeLimits {
            wall,
            max_output_bytes,
        })
    }

    fn attempt(&self, operation: Operation, overall: OverallStatus) -> AttemptRecord {
        AttemptRecord {
            attempt_id: self.attempt_id.clone(),
            index: Decimal(self.attempt_index),
            kind: if self.attempt_index == 0 {
                AttemptKind::Initial
            } else {
                AttemptKind::RepairAfterFailure
            },
            requested_operation: operation,
            parent_attempt_id: self.repair_parent.clone(),
            generation_ref: self.generation_ref.clone(),
            original_edit_base: self.original_edit_base.clone(),
            repair_candidate_ref: self.repair_candidate_ref.clone(),
            stage_results: self
                .stages
                .iter()
                .filter(|s| !matches!(s.stage, Stage::RequestCheck | Stage::ResultCommit))
                .cloned()
                .collect(),
            terminal_status: overall,
        }
    }
}

fn absent() -> ContentRef {
    ContentRef::not_created("stage did not produce this artifact")
}

fn is_present(reference: &ContentRef) -> bool {
    matches!(reference, ContentRef::Present { .. })
}

struct RegisteredFormat {
    schema: &'static [u8],
    parser: &'static [u8],
    canonicalizer: &'static [u8],
    card: &'static [u8],
    name: &'static str,
    media_type: &'static str,
    normalization_id: &'static str,
}

fn registered_format(format: &FormatProfile) -> Option<RegisteredFormat> {
    if format.schema != "AIC.FormatProfile/1"
        || !matches!(
            format.extraction_rule.as_str(),
            "WHOLE_CONTENT" | "SOURCE_AND_RELATIONS"
        )
    {
        return None;
    }
    match (
        format.format_id.as_str(),
        format.version.as_str(),
        format.status,
    ) {
        ("AIC", "0.2", wire::FormatStatus::Baseline) => Some(RegisteredFormat {
            schema: BASELINE_SCHEMA,
            parser: BASELINE_PARSER,
            canonicalizer: BASELINE_CANONICALIZER,
            card: BASELINE_CARD,
            name: "symbol.aic",
            media_type: "text/plain; charset=utf-8",
            normalization_id: "AIC-0.2-canonical",
        }),
        (crate::candidate::FORMAT_ID, crate::candidate::VERSION, wire::FormatStatus::Candidate) => {
            Some(RegisteredFormat {
                schema: crate::candidate::SCHEMA,
                parser: crate::candidate::CODEC,
                canonicalizer: crate::candidate::CODEC,
                card: crate::candidate::CARD,
                name: "symbol-candidate.json",
                media_type: "application/json",
                normalization_id: "AIC-J-0.2-candidate.1-canonical",
            })
        }
        _ => None,
    }
}

fn parse_symbol(format: &FormatProfile, bytes: &[u8]) -> crate::Result<crate::Module> {
    match format.status {
        wire::FormatStatus::Baseline => crate::parse(bytes),
        wire::FormatStatus::Candidate => crate::candidate::decode(bytes),
        wire::FormatStatus::Retired => Err(crate::Diagnostic::global(
            "E_VERSION",
            "retired symbol format",
        )),
    }
}

fn canonical_symbol(format: &FormatProfile, module: &crate::Module) -> crate::Result<Vec<u8>> {
    match format.status {
        wire::FormatStatus::Baseline => {
            crate::edit::canonical_source(module).map(String::into_bytes)
        }
        wire::FormatStatus::Candidate => crate::candidate::encode(module),
        wire::FormatStatus::Retired => Err(crate::Diagnostic::global(
            "E_VERSION",
            "retired symbol format",
        )),
    }
}

fn same_content(left: &ContentRef, right: &ContentRef) -> bool {
    match (left, right) {
        (
            ContentRef::Present {
                sha256: a,
                size_bytes: x,
                ..
            },
            ContentRef::Present {
                sha256: b,
                size_bytes: y,
                ..
            },
        ) => a == b && x == y,
        _ => false,
    }
}

pub fn run_request(request: &Path, result_dir: &Path) -> Invocation {
    let started = Instant::now();
    let loaded = match open_request(request) {
        Ok(loaded) => loaded,
        Err(error) => return Invocation::failure(Command::Run, error),
    };
    if loaded.execution.schema != "AIC.ExecutionProfile/1"
        || !loaded
            .execution
            .allowed_stages
            .contains(&Stage::ResultCommit)
        || loaded.execution.limits.total_artifact_bytes.0 == 0
    {
        return Invocation::failure(
            Command::Run,
            Failure::reject(
                Stage::RequestCheck,
                "E_ACTION_NOT_ALLOWED",
                "a supported execution profile and output budget must permit result publication",
            ),
        );
    }
    if serde_json::to_value(&loaded.execution.durability)
        .ok()
        .as_ref()
        .and_then(Json::as_str)
        != Some("PROCESS_ATOMIC")
    {
        return Invocation::failure(
            Command::Run,
            Failure::blocked(
                Stage::RequestCheck,
                "E_ENFORCEMENT_UNAVAILABLE",
                "only PROCESS_ATOMIC result publication is implemented",
            ),
        );
    }
    let store = match RunStore::create(
        Path::new(&loaded.execution.allowed_output_root),
        result_dir,
        loaded.execution.limits.total_artifact_bytes.0,
    ) {
        Ok(store) => store,
        Err(err) => {
            return Invocation::failure(Command::Run, Failure::artifact(Stage::RequestCheck, err));
        }
    };
    let mut run = Run::new(store, loaded.execution.clone(), started);
    let request_ref = match run.put(
        Stage::RequestCheck,
        "request.json",
        "application/json",
        &loaded.request_bytes,
    ) {
        Ok(reference) => reference,
        Err(error) => return Invocation::failure(Command::Run, error),
    };
    let outcome = run
        .stage(Stage::RequestCheck, vec![request_ref.clone()], |run| {
            let prepared = prepare(run, &loaded)?;
            let outputs = vec![
                prepared.original_ref.clone(),
                prepared.format_ref.clone(),
                prepared.target_ref.clone(),
                prepared.model_ref.clone(),
            ];
            Ok((prepared, outputs))
        })
        .and_then(|prepared| execute_with_repair(&mut run, &loaded, prepared));
    finish(Command::Run, run, loaded.request, request_ref, outcome)
}

fn prepare(run: &mut Run, loaded: &Loaded) -> Result<Prepared, Failure> {
    let stage = Stage::RequestCheck;
    let req = &loaded.request;
    let profile = &loaded.execution;
    if profile.version != "1" {
        return Err(Failure::unsupported(
            stage,
            "E_PROFILE_UNKNOWN",
            "unsupported execution profile version",
        ));
    }
    if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
        || serde_json::to_value(&profile.consumer_mode)
            .ok()
            .as_ref()
            .and_then(Json::as_str)
            != Some("NATIVE")
        || !profile.enforcement.is_empty()
    {
        return Err(Failure::blocked(
            stage,
            "E_ENFORCEMENT_UNAVAILABLE",
            "this runner supports native Linux x86-64 with bounded owned tools and no additional required controls",
        ));
    }
    if profile.trust_scope != "TRUSTED_LOCAL_TOOLS" {
        return Err(Failure::unsupported(
            stage,
            "E_ACTION_NOT_ALLOWED",
            "unrecognized execution trust scope",
        ));
    }
    if req
        .clauses
        .iter()
        .any(|c| c.required && c.resolution == wire::Resolution::Conflicting)
    {
        return Err(Failure::new(
            stage,
            StageStatus::Rejected,
            "E_REQUEST_CONFLICT",
            DiagnosticClass::Conflict,
            "required clauses contain explicitly contradictory conditions",
        ));
    }
    if req
        .clauses
        .iter()
        .any(|c| c.required && c.resolution == wire::Resolution::Unresolved)
    {
        return Err(Failure::new(
            stage,
            StageStatus::Blocked,
            "E_REQUIRED_UNRESOLVED",
            DiagnosticClass::Inconclusive,
            "a required clause has unresolved meaning",
        ));
    }
    let native_consumer = is_present(&req.verification.input_bank);
    for required in STAGES
        .into_iter()
        .filter(|s| native_consumer || !matches!(s, Stage::Link | Stage::Execute | Stage::Oracle))
    {
        if !profile.allowed_stages.contains(&required)
            || !profile
                .limits
                .stages
                .get(&required)
                .is_some_and(|limit| limit.wall_ms.0 > 0 && limit.max_output_bytes.0 > 0)
        {
            return Err(Failure::reject(
                stage,
                "E_ACTION_NOT_ALLOWED",
                "a required stage lacks permission or finite limits",
            ));
        }
    }
    if profile.limits.total_wall_ms.0 == 0 || profile.limits.total_model_calls.0 < 2 {
        return Err(Failure::resource(
            stage,
            "the OpenAI path requires one token-count request and one generation request",
        ));
    }
    run.put(
        stage,
        "execution-profile.json",
        "application/json",
        &loaded.execution_bytes,
    )?;
    let source_bytes = bundle_ref(&loaded.root, &req.original_request, MAX_RECORD_BYTES)?;
    let original = String::from_utf8(source_bytes).map_err(|_| {
        Failure::reject(
            stage,
            "E_REQUEST_SCHEMA",
            "original request bytes are not UTF-8",
        )
    })?;
    if [&req.subject.source_span, &req.goal.source_span]
        .into_iter()
        .chain(req.clauses.iter().map(|clause| &clause.source_span))
        .filter_map(WireValue::as_known)
        .any(|span| !span.valid_for(&req.original_request, &original))
    {
        return Err(Failure::reject(
            stage,
            "E_REQUEST_SCHEMA",
            "request span differs from its raw UTF-8 source",
        ));
    }
    let original_ref = run.put(
        stage,
        "original-request.txt",
        "text/plain; charset=utf-8",
        original.as_bytes(),
    )?;
    let format_bytes = bundle_ref(&loaded.root, &req.format_profile, MAX_PROFILE_BYTES)?;
    let target_bytes = bundle_ref(&loaded.root, &req.target_profile, MAX_PROFILE_BYTES)?;
    let model_bytes = bundle_ref(&loaded.root, &req.model_profile, MAX_PROFILE_BYTES)?;
    let invalid_profile = |_| {
        Failure::reject(
            stage,
            "E_REQUEST_SCHEMA",
            "invalid format, target, or model profile",
        )
    };
    let format: FormatProfile =
        wire::decode_format_profile(&format_bytes).map_err(invalid_profile)?;
    let target: TargetProfile =
        wire::decode_target_profile(&target_bytes).map_err(invalid_profile)?;
    let model: ModelProfile = wire::decode_model_profile(&model_bytes).map_err(invalid_profile)?;
    let registered = registered_format(&format).ok_or_else(|| {
        Failure::unsupported(
            stage,
            "E_PROFILE_UNKNOWN",
            "the selected format and extraction rule are not registered",
        )
    })?;
    if target.schema != "AIC.TargetProfile/1"
        || target.id != "x86_64-linux-gnu"
        || target.version != "1"
        || target.isa != "x86-64"
        || target.floor != "baseline"
        || target.word_width.0 != 64
        || target.endianness != "little"
        || target.object_format != "ELF64 ET_REL"
        || target.abi != "System V AMD64 LP64"
        || target.os_interface != "Linux userspace"
        || target.symbol_contract != "aic_main(u64)->u64"
        || target.status != "BASELINE"
        || !target.required_features.is_empty()
    {
        return Err(Failure::unsupported(
            stage,
            "E_PROFILE_UNKNOWN",
            "requires the registered AIC/0.2 Linux x86-64 baseline",
        ));
    }
    if !same_content(&format.semantic_profile, &target.semantic_profile) {
        return Err(Failure::reject(
            stage,
            "E_PROFILE_MISMATCH",
            "format and target bind different semantics",
        ));
    }
    let format_ref = run.put(
        stage,
        "format-profile.json",
        "application/json",
        &format_bytes,
    )?;
    let target_ref = run.put(
        stage,
        "target-profile.json",
        "application/json",
        &target_bytes,
    )?;
    let model_ref = run.put(
        stage,
        "model-profile.json",
        "application/json",
        &model_bytes,
    )?;
    let semantic = bundle_ref(&loaded.root, &format.semantic_profile, MAX_PROFILE_BYTES)?;
    let semantic_doc = object_json(&semantic)?;
    if semantic_doc["schema"] != "AIC.SemanticProfile/1"
        || semantic_doc["id"] != "AIC"
        || semantic_doc["version"] != "0.2"
    {
        return Err(Failure::unsupported(
            stage,
            "E_PROFILE_UNKNOWN",
            "semantic profile must identify AIC/0.2",
        ));
    }
    let semantic_ref = run.put(
        stage,
        "semantic-profile.json",
        "application/json",
        &semantic,
    )?;
    for (name, reference, registered) in [
        ("format-schema", &format.schema_ref, registered.schema),
        ("format-parser", &format.parser_ref, registered.parser),
        (
            "format-canonicalizer",
            &format.canonicalizer_ref,
            registered.canonicalizer,
        ),
    ] {
        let bytes = bundle_ref(&loaded.root, reference, MAX_PROFILE_BYTES)?;
        if bytes != registered {
            return Err(Failure::reject(
                stage,
                "E_PROFILE_MISMATCH",
                "format component bytes differ from the registered implementation",
            ));
        }
        run.put(stage, name, "application/octet-stream", &bytes)?;
    }
    let card = bundle_ref(&loaded.root, &format.prompt_card_ref, MAX_PROFILE_BYTES)?;
    let template = bundle_ref(&loaded.root, &model.template_ref, MAX_PROFILE_BYTES)?;
    if card != registered.card || template != registered.card {
        return Err(Failure::reject(
            stage,
            "E_PROFILE_MISMATCH",
            "format card and model template must match the registered bytes",
        ));
    }
    let template_ref = run.put(
        stage,
        "prompt-card.txt",
        "text/plain; charset=utf-8",
        &template,
    )?;
    let assembler_bytes = bundle_ref(&loaded.root, &target.assembler_profile, MAX_PROFILE_BYTES)?;
    let assembler = tool_path(&assembler_bytes, "AIC.AssemblerProfile/1", profile)?;
    run.put(
        stage,
        "assembler-profile.json",
        "application/json",
        &assembler_bytes,
    )?;
    let mut linker = None;
    let mut input_bank = None;
    let mut input_bank_ref = absent();
    if native_consumer {
        let linker_bytes = bundle_ref(&loaded.root, &target.linker_profile, MAX_PROFILE_BYTES)?;
        linker = Some(tool_path(&linker_bytes, "AIC.LinkerProfile/1", profile)?);
        run.put(
            stage,
            "linker-profile.json",
            "application/json",
            &linker_bytes,
        )?;
        let consumer_profile =
            bundle_ref(&loaded.root, &target.consumer_profile, MAX_PROFILE_BYTES)?;
        let record = object_json(&consumer_profile)?;
        if record["schema"] != "AIC.ConsumerProfile/1"
            || record["id"] != "AIC_CPP20_ABI_PROBE"
            || record["version"] != "1"
        {
            return Err(Failure::unsupported(
                stage,
                "E_PROFILE_UNKNOWN",
                "unsupported consumer profile",
            ));
        }
        run.put(
            stage,
            "consumer-profile.json",
            "application/json",
            &consumer_profile,
        )?;
        let bytes = bundle_ref(
            &loaded.root,
            &req.verification.input_bank,
            MAX_PROFILE_BYTES,
        )?;
        let values: Vec<Decimal> = decode_profile(&bytes)?;
        if values.is_empty() {
            return Err(Failure::reject(
                stage,
                "E_REQUEST_SCHEMA",
                "declared input bank is empty",
            ));
        }
        let output_len_limit = profile.limits.stages[&Stage::Execute].max_output_bytes.0;
        if u64::try_from(values.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(21)
            > output_len_limit
        {
            return Err(Failure::resource(
                stage,
                "input bank cannot fit in the declared consumer output bound",
            ));
        }
        input_bank = Some(values.into_iter().map(|n| n.0).collect::<Vec<_>>());
        input_bank_ref = run.put(stage, "input-bank.json", "application/json", &bytes)?;
    } else if !matches!(req.verification.input_bank, ContentRef::NotCreated { .. }) {
        return Err(Failure::blocked(
            stage,
            "E_ARTIFACT_MISSING",
            "declared input bank is unavailable",
        ));
    }
    let bank_len = input_bank.as_ref().map(Vec::len);
    let request_plan = load_oracle_plan(
        run,
        &loaded.root,
        &req.verification.request_oracle,
        &req.verification.input_bank,
        bank_len,
        "request",
    )?;
    let (request_oracle, expected, expected_ref, request_oracle_ref) = match request_plan {
        Some((plan, values, expected_ref, plan_ref)) => {
            (Some(plan), Some(values), expected_ref, plan_ref)
        }
        None => (None, None, absent(), absent()),
    };
    let symbol_expected = load_oracle_plan(
        run,
        &loaded.root,
        &req.verification.symbol_oracle,
        &req.verification.input_bank,
        bank_len,
        "symbol",
    )?
    .map(|(_, values, expected_ref, plan_ref)| (values, expected_ref, plan_ref));
    let (edit_base, base_text) = if let Some(contract) = req.edit_contract.as_known() {
        if contract.base_version != format.version {
            return Err(Failure::reject(
                stage,
                "E_PROFILE_MISMATCH",
                "edit base format version differs from the selected format",
            ));
        }
        let bytes = bundle_ref(
            &loaded.root,
            &contract.base_symbol,
            crate::limits::MAX_SOURCE_BYTES as u64,
        )?;
        let module =
            parse_symbol(&format, &bytes).map_err(|err| Failure::native(stage, err, absent()))?;
        crate::edit::validate_contract(&module, contract, req.operation)
            .map_err(|error| edit_failure(stage, error))?;
        let base = run.put(stage, "edit-base.raw", registered.media_type, &bytes)?;
        run.original_edit_base = base.clone();
        let source = String::from_utf8(bytes).expect("the selected parser validated base encoding");
        (Some((module, base)), WireValue::known(source))
    } else {
        (
            None,
            WireValue::not_applicable("generation does not edit a base symbol"),
        )
    };
    let messages = vec![
        PromptMessage { role: "developer".into(), content: std::str::from_utf8(registered.card).expect("UTF-8 card").into() },
        PromptMessage { role: "user".into(), content: json!({
            "operation": req.operation, "original_request": original, "base_source": base_text,
            "extraction_rule":format.extraction_rule,
            "subject": req.subject.meaning, "goal": req.goal.meaning,
            "clauses": req.clauses.iter().map(|c| json!({"clause_id": c.clause_id,
                "required": c.required, "kind": c.kind, "meaning": c.meaning})).collect::<Vec<_>>(),
            "edit_constraints": req.edit_contract.as_known().map_or_else(
                || WireValue::not_applicable("no edit constraints"),
                |contract| WireValue::known(json!({"allowed_changes":contract.allowed_changes,
                    "preserved_conditions":contract.preserved_conditions,"rename":contract.rename}))),
        }).to_string() },
    ];
    let prepared = Prepared {
        original_ref,
        format,
        format_ref,
        target_ref,
        semantic_ref,
        model,
        model_ref,
        template_ref,
        operation: req.operation,
        edit_base,
        messages,
        assembler,
        linker,
        input_bank,
        input_bank_ref,
        request_oracle,
        expected,
        expected_ref,
        request_oracle_ref,
        symbol_expected,
    };
    let config = model_config(run, &prepared)?;
    openai::validate_config(&config, &prepared.messages).map_err(|_| {
        Failure::reject(
            stage,
            "E_MODEL_CONFIG",
            "the declared OpenAI model settings are invalid or unsupported",
        )
    })?;
    Ok(prepared)
}

fn load_oracle_plan(
    run: &mut Run,
    root: &Path,
    declared: &ContentRef,
    bank: &ContentRef,
    bank_len: Option<usize>,
    role: &str,
) -> Result<Option<(OracleReport, Vec<u64>, ContentRef, ContentRef)>, Failure> {
    let stage = Stage::RequestCheck;
    if matches!(declared, ContentRef::NotCreated { .. }) {
        return Ok(None);
    }
    let plan_bytes = bundle_ref(root, declared, MAX_PROFILE_BYTES)?;
    let plan: OracleReport = decode_profile(&plan_bytes)?;
    if plan.schema != "AIC.OracleReport/1"
        || plan.verdict != Verdict::NotRun
        || !same_content(&plan.input_bank_ref, bank)
        || !plan.assertions.iter().all(|a| a.verdict == Verdict::NotRun)
    {
        return Err(Failure::reject(
            stage,
            "E_PROFILE_MISMATCH",
            "oracle must declare an unexecuted expectation for this input bank",
        ));
    }
    let bytes = bundle_ref(root, &plan.expected_ref, MAX_PROFILE_BYTES)?;
    let values: Vec<Decimal> = decode_profile(&bytes)?;
    if bank_len != Some(values.len()) {
        return Err(Failure::reject(
            stage,
            "E_REQUEST_SCHEMA",
            "expected output count differs from input bank",
        ));
    }
    let expected = run.put(
        stage,
        &format!("{role}-expected.json"),
        "application/json",
        &bytes,
    )?;
    let plan_ref = run.put(
        stage,
        &format!("{role}-oracle-plan.json"),
        "application/json",
        &plan_bytes,
    )?;
    Ok(Some((
        plan,
        values.into_iter().map(|v| v.0).collect(),
        expected,
        plan_ref,
    )))
}

fn model_config(run: &Run, prepared: &Prepared) -> Result<OpenAiResponsesConfig, Failure> {
    let stage = Stage::RequestCheck;
    let model = &prepared.model;
    let ModelConnection::Remote {
        provider_id,
        endpoint,
    } = &model.connection
    else {
        return Err(Failure::unsupported(
            stage,
            "E_PROFILE_UNKNOWN",
            "only the OpenAI Responses remote adapter is registered",
        ));
    };
    if model.schema != "AIC.ModelProfile/1"
        || model.adapter_id != "openai-responses"
        || model.version != "1"
        || model.mode != ModelMode::RealRemote
        || provider_id != "openai"
    {
        return Err(Failure::unsupported(
            stage,
            "E_PROFILE_UNKNOWN",
            "only the OpenAI Responses remote adapter is registered",
        ));
    }
    if run.execution.allowed_model.as_known() != Some(&model.profile_id) {
        return Err(Failure::reject(
            stage,
            "E_ACTION_NOT_ALLOWED",
            "execution profile does not authorize this model profile",
        ));
    }
    let capability = match prepared.operation {
        Operation::Generate => "GENERATE",
        Operation::Edit => "EDIT",
        Operation::Repair => "REPAIR",
    };
    if !model.capabilities.iter().any(|name| name == capability)
        || !model.template_parameters.is_empty()
    {
        return Err(Failure::unsupported(
            stage,
            "E_MODEL_CONFIG",
            "this template has no parameters and the model must declare the requested operation",
        ));
    }
    let structured_relations = prepared.format.extraction_rule == "SOURCE_AND_RELATIONS";
    if structured_relations
        && !model
            .capabilities
            .iter()
            .any(|item| item == "STRUCTURED_RESPONSE")
    {
        return Err(Failure::unsupported(
            stage,
            "E_MODEL_CONFIG",
            "the selected extraction rule requires STRUCTURED_RESPONSE",
        ));
    }
    let credential_ref = model
        .credential_ref
        .as_known()
        .ok_or_else(|| {
            Failure::blocked(
                Stage::Model,
                "E_MODEL_UNAVAILABLE",
                "credential reference is not known",
            )
        })?
        .clone();
    let limit = &run.execution.limits.stages[&Stage::Model];
    let (Some(input), Some(output), Some(attempts)) = (
        limit.max_input_tokens,
        limit.max_output_tokens,
        limit.max_attempts,
    ) else {
        return Err(Failure::reject(
            stage,
            "E_REQUEST_SCHEMA",
            "MODEL requires input, output and attempt limits",
        ));
    };
    if attempts.0 == 0 || input.0 == 0 || output.0 < 16 {
        return Err(Failure::resource(
            stage,
            "MODEL limits cannot support a Responses request",
        ));
    }
    let context = model
        .context_limit
        .as_known()
        .ok_or_else(|| {
            Failure::blocked(
                stage,
                "E_REQUIRED_UNRESOLVED",
                "model context capacity is not known",
            )
        })?
        .0;
    if input
        .0
        .checked_add(output.0)
        .is_none_or(|combined| combined > context)
    {
        return Err(Failure::resource(
            stage,
            "input plus output reservation exceeds the declared context",
        ));
    }
    let bounds = run.native_limits(Stage::Model)?;
    Ok(OpenAiResponsesConfig {
        endpoint: endpoint.clone(),
        model_id: model.model_id.clone(),
        credential_ref,
        timeout_ms: bounds
            .wall
            .as_millis()
            .try_into()
            .unwrap_or(u64::MAX)
            .max(1),
        max_input_tokens: input.0,
        max_output_tokens: output.0,
        max_response_bytes: bounds.max_output_bytes as u64,
        structured_relations,
        sampling: model
            .sampling
            .iter()
            .map(|setting| SamplingSetting {
                name: setting.name.clone(),
                value: setting.value.clone(),
                applicable: setting.applicable,
            })
            .collect(),
    })
}

fn provider_failure(error: &openai::AdapterFailure) -> Failure {
    let (status, class, code) = match error.kind {
        AdapterFailureKind::Blocked => (
            StageStatus::Blocked,
            DiagnosticClass::Environment,
            "E_MODEL_UNAVAILABLE",
        ),
        AdapterFailureKind::Rejected => (
            StageStatus::Rejected,
            DiagnosticClass::Invalid,
            "E_MODEL_CONFIG",
        ),
        AdapterFailureKind::Unsupported => (
            StageStatus::Unsupported,
            DiagnosticClass::Unsupported,
            "E_CAPABILITY_UNSUPPORTED",
        ),
        AdapterFailureKind::Limit => (
            StageStatus::Limit,
            DiagnosticClass::Limit,
            "E_RESOURCE_LIMIT",
        ),
        AdapterFailureKind::Failed => (
            StageStatus::Fail,
            DiagnosticClass::Execution,
            "E_MODEL_TRANSPORT",
        ),
        AdapterFailureKind::InterruptedUnknown => (
            StageStatus::Unknown,
            DiagnosticClass::Inconclusive,
            "E_EXTERNAL_OUTCOME_UNKNOWN",
        ),
    };
    let mut failure = Failure::new(Stage::Model, status, code, class, error.detail.clone());
    failure.diagnostic.native_code = WireValue::known(error.code.clone());
    failure
}

fn generate(run: &mut Run, prepared: &Prepared) -> Result<(Vec<u8>, ContentRef), Failure> {
    let stage = Stage::Model;
    let config = model_config(run, prepared)?;
    let prompt_ref = run.put_json(stage, "prompt-messages.json", &prepared.messages)?;
    let root = std::env::current_dir().map_err(|_| {
        Failure::blocked(
            stage,
            "E_MODEL_UNAVAILABLE",
            "cannot resolve local credential directory",
        )
    })?;
    run.started_attempt = true;
    let adapter_result = openai::generate(&config, &prepared.messages, &root);
    let mut report = wire::GenerationRecord {
        schema: "AIC.GenerationRecord/1".into(),
        run_id: run.store.run_id().into(),
        attempt_id: run.attempt_id.clone(),
        model_id: prepared.model.model_id.clone(),
        provider_id: WireValue::known("openai".into()),
        model_revision: WireValue::unknown("provider did not disclose a model revision"),
        local_or_remote: WireValue::known(wire::ProviderTransport::Remote),
        template_ref: prepared.template_ref.clone(),
        template_parameters: prepared.model.template_parameters.clone(),
        prompt_messages_ref: prompt_ref,
        formatted_input_ref: ContentRef::not_created("provider-formatted prompt is not exposed"),
        sampling: prepared.model.sampling.clone(),
        seed: WireValue::not_applicable("no seed is sent by this adapter"),
        tokenizer_id: WireValue::unknown(
            "provider count is known separately from tokenizer identity",
        ),
        context_limit: prepared.model.context_limit.clone(),
        max_output_limit: Decimal(config.max_output_tokens),
        started_at: WireValue::unknown("transport timestamp unavailable"),
        ended_at: WireValue::unknown("transport timestamp unavailable"),
        status: StageStatus::NotRun,
        raw_response_ref: absent(),
        candidate_content_ref: absent(),
        extraction_rule: prepared.format.extraction_rule.clone(),
        usage: WireValue::unknown("provider usage was not obtained"),
        finish_reason: WireValue::unknown("provider finish reason was not obtained"),
        error: WireValue::not_applicable("no provider error"),
    };
    let mut provider_meta = None;
    let result = match adapter_result {
        Ok(observed) => {
            report.raw_response_ref = run.put(
                stage,
                "provider-response.json",
                "application/json",
                &observed.raw_response,
            )?;
            report.model_id = observed.model_id.clone();
            report.started_at = WireValue::known(observed.started_at);
            report.ended_at = WireValue::known(observed.ended_at);
            report.finish_reason = observed.finish_reason.map_or_else(
                || WireValue::unknown("not reported by provider"),
                WireValue::known,
            );
            let input = observed
                .usage_input_tokens
                .as_deref()
                .and_then(wire::parse_decimal);
            let output = observed
                .usage_output_tokens
                .as_deref()
                .and_then(wire::parse_decimal);
            if input.is_some() || output.is_some() {
                report.usage = WireValue::known(wire::ModelUsage {
                    input_tokens: measured(input, "provider did not report input usage"),
                    output_tokens: measured(output, "provider did not report output usage"),
                    total_tokens: measured(
                        input.zip(output).and_then(|(a, b)| a.checked_add(b)),
                        "total provider usage is not known",
                    ),
                });
            }
            provider_meta = Some(json!({
                "preflight_input_tokens": Decimal(observed.preflight_input_tokens),
                "response_id": observed.request_id.map_or_else(|| WireValue::unknown("not reported"), WireValue::known),
                "http_request_id": observed.http_request_id.map_or_else(|| WireValue::unknown("not reported"), WireValue::known),
            }));
            match observed.status.as_str() {
                "completed"
                    if input.is_some_and(|n| n > config.max_input_tokens)
                        || output.is_some_and(|n| n > config.max_output_tokens) =>
                {
                    Err(Failure::resource(
                        stage,
                        "provider reported usage above the model reservation",
                    ))
                }
                "completed" => {
                    // EXTRACT validates the configured whole-content boundary.
                    Ok(observed.candidate_content.unwrap_or_default().into_bytes())
                }
                "queued" | "in_progress" | "unknown" => Err(Failure::new(
                    stage,
                    StageStatus::Unknown,
                    "E_EXTERNAL_OUTCOME_UNKNOWN",
                    DiagnosticClass::Inconclusive,
                    "provider did not report a terminal generation outcome",
                )),
                "incomplete" => Err(Failure::new(
                    stage,
                    StageStatus::Inconclusive,
                    "E_MODEL_TRANSPORT",
                    DiagnosticClass::Inconclusive,
                    "provider generation was incomplete",
                )),
                _ => Err(Failure::new(
                    stage,
                    StageStatus::Fail,
                    "E_MODEL_TRANSPORT",
                    DiagnosticClass::Execution,
                    "provider reported a failed generation",
                )),
            }
        }
        Err(error) => {
            if let Some(bytes) = &error.raw_response {
                report.raw_response_ref = run.put(
                    stage,
                    "provider-response.bin",
                    "application/octet-stream",
                    bytes,
                )?;
            }
            Err(provider_failure(&error))
        }
    };
    match &result {
        Ok(bytes) => {
            report.status = StageStatus::Pass;
            if !bytes.is_empty() {
                report.candidate_content_ref = run.put(
                    stage,
                    "model-content.txt",
                    "text/plain; charset=utf-8",
                    bytes,
                )?;
                run.model_content_ref = report.candidate_content_ref.clone();
            }
        }
        Err(failure) => {
            report.status = failure.status;
            report.error = WireValue::known(failure.diagnostic.clone());
        }
    }
    if let Some(meta) = provider_meta {
        run.put_json(stage, "provider-observation.json", &meta)?;
    }
    let reference = run.put_json(stage, "generation.json", &report)?;
    run.generation_ref = reference.clone();
    result.map(|candidate| (candidate, reference))
}

fn measured(value: Option<u64>, reason: &str) -> WireValue<Decimal> {
    value.map_or_else(
        || WireValue::unknown(reason),
        |value| WireValue::known(Decimal(value)),
    )
}

fn execute_with_repair(
    run: &mut Run,
    loaded: &Loaded,
    mut prepared: Prepared,
) -> Result<OverallStatus, Failure> {
    let original_prompt = prepared.messages.clone();
    let mut generated_scope = None;
    loop {
        let failure = match execute(run, loaded, &prepared, generated_scope.as_ref()) {
            Ok(overall) => return Ok(overall),
            Err(failure) => failure,
        };
        if !repair_allowed(run, loaded, &prepared, &failure) {
            return Err(failure);
        }
        let source_ref = run
            .stages
            .iter()
            .find(|record| record.stage == Stage::Extract)
            .and_then(|record| record.output_refs.first());
        let candidate_ref = source_ref.unwrap_or(&run.model_content_ref).clone();
        let Ok(bytes) = artifacts::read_ref(
            run.store.dir(),
            &candidate_ref,
            crate::limits::MAX_SOURCE_BYTES as u64,
        ) else {
            return Err(failure);
        };
        let Ok(candidate) = String::from_utf8(bytes) else {
            return Err(failure);
        };
        let policy = &loaded.execution.repair_policy;
        if loaded.request.operation == Operation::Generate {
            if source_ref.is_none() {
                return Err(failure);
            }
            if generated_scope.is_none() {
                let Ok(base) = parse_symbol(&prepared.format, candidate.as_bytes()) else {
                    return Err(failure);
                };
                let contract = wire::EditContract {
                    base_symbol: candidate_ref.clone(),
                    base_version: prepared.format.version.clone(),
                    allowed_changes: policy.allowed_edit_scope.clone(),
                    preserved_conditions: Vec::new(),
                    rename: BTreeMap::new(),
                };
                if crate::edit::validate_contract(&base, &contract, Operation::Repair).is_err() {
                    return Err(failure);
                }
                generated_scope = Some(GeneratedRepairScope {
                    base,
                    contract,
                    source: candidate.clone(),
                });
            }
        }
        let next = run.attempt_index + 1;
        run.prior_attempts
            .push(run.attempt(loaded.request.operation, failure.overall()));
        run.attempt_index = next;
        run.repair_parent = WireValue::known(run.attempt_id.clone());
        run.attempt_id = format!("{}-{next:x}", run.store.run_id());
        run.repair_candidate_ref = candidate_ref;
        run.model_content_ref = absent();
        run.started_attempt = true;
        run.generation_ref = absent();
        run.symbol_ref = absent();
        run.build_ref = absent();
        run.consumer_ref = absent();
        run.intent_relations.clear();
        run.symbol_oracle =
            OracleReport::not_run("symbol_semantics", "no native observation for repair");
        run.request_oracle =
            OracleReport::not_run("request_semantics", "no native observation for repair");
        for record in run.stages.iter_mut().skip(1).take(8) {
            *record = StageRecord::not_run(
                run.store.run_id(),
                WireValue::not_applicable("stage not reached yet"),
                record.stage,
            );
            run.stored_by_stage.remove(&record.stage);
        }
        prepared.operation = Operation::Repair;
        prepared.messages = original_prompt.clone();
        let scope_source = match generated_scope.as_ref() {
            Some(scope)
                if !same_content(&scope.contract.base_symbol, &run.repair_candidate_ref) =>
            {
                WireValue::known(scope.source.as_str())
            }
            Some(_) => WireValue::not_applicable("the previous candidate is the scope base"),
            None => WireValue::not_applicable("the original request contains the edit base"),
        };
        prepared.messages.push(PromptMessage { role: "user".into(), content: json!({
            "operation":"REPAIR", "previous_candidate":candidate, "format_version":prepared.format.version,
            "diagnostic_code":failure.diagnostic.code,
            "native_code":failure.diagnostic.native_code, "span":failure.diagnostic.span,
            "allowed_edit_scope":policy.allowed_edit_scope, "preserved_clauses":policy.preserved_clauses,
            "additional_scope_base_source":scope_source,
        }).to_string() });
    }
}

fn repair_allowed(run: &Run, loaded: &Loaded, prepared: &Prepared, failure: &Failure) -> bool {
    let candidate_failure = matches!(
        (failure.diagnostic.stage, failure.status),
        (
            Stage::Extract | Stage::ParseValidate,
            StageStatus::Rejected | StageStatus::Fail | StageStatus::Unsupported
        )
    );
    let request_mismatch = failure.diagnostic.code == "E_ORACLE_MISMATCH"
        && run.symbol_oracle.verdict == Verdict::Pass
        && run.request_oracle.verdict == Verdict::Fail;
    if !(candidate_failure || request_mismatch)
        || !is_present(&run.model_content_ref)
        || !prepared
            .model
            .capabilities
            .iter()
            .any(|item| item == "REPAIR")
    {
        return false;
    }
    let policy = &run.execution.repair_policy;
    let scope_authorized = match loaded.request.edit_contract.as_known() {
        Some(edit) => {
            same_content(&policy.base_symbol_ref, &edit.base_symbol)
                && policy.allowed_edit_scope == edit.allowed_changes
        }
        None => {
            loaded.request.operation == Operation::Generate
                && matches!(policy.base_symbol_ref, ContentRef::NotCreated { .. })
                && !policy.allowed_edit_scope.is_empty()
        }
    };
    let max_attempts = run.execution.limits.stages[&Stage::Model]
        .max_attempts
        .map_or(0, |n| n.0);
    run.attempt_index < policy.max_repair_attempts.0
        && run.attempt_index.checked_add(2).is_some_and(|count| {
            count <= max_attempts
                && count
                    .checked_mul(2)
                    .is_some_and(|calls| calls <= run.execution.limits.total_model_calls.0)
        })
        && run.started.elapsed() < Duration::from_millis(run.execution.limits.total_wall_ms.0)
        && policy
            .allowed_failure_classes
            .contains(&failure.diagnostic.class)
        && scope_authorized
        && same_content(&policy.model_profile, &loaded.request.model_profile)
        && loaded
            .request
            .clauses
            .iter()
            .all(|clause| !clause.required || policy.preserved_clauses.contains(&clause.clause_id))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceAndRelations {
    source: String,
    relations: Vec<ModelRelation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelRelation {
    clause_id: String,
    symbol_ids: Vec<String>,
    relation_status: wire::RelationStatus,
    evidence: String,
}

fn relation_records(
    clause_list: &[wire::Clause],
    supplied: Vec<ModelRelation>,
) -> Result<Vec<wire::IntentSymbolRelation>, Failure> {
    let stage = Stage::IntentRelation;
    let mut records = BTreeMap::new();
    for relation in supplied {
        if !clause_list
            .iter()
            .any(|clause| clause.clause_id == relation.clause_id)
            || (relation.relation_status == wire::RelationStatus::Represented
                && (relation.symbol_ids.is_empty() || relation.evidence.trim().is_empty()))
        {
            return Err(Failure::reject(
                stage,
                "E_RESPONSE_FORMAT",
                "relationship has unknown clause or lacks evidence",
            ));
        }
        if records
            .insert(relation.clause_id.clone(), relation)
            .is_some()
        {
            return Err(Failure::reject(
                stage,
                "E_RESPONSE_FORMAT",
                "duplicate clause relationship",
            ));
        }
    }
    Ok(clause_list
        .iter()
        .map(|clause| {
            if let Some(relation) = records.remove(&clause.clause_id) {
                let known = relation.relation_status == wire::RelationStatus::Represented;
                wire::IntentSymbolRelation {
                    clause_id: relation.clause_id,
                    symbol_ids_or_spans: relation
                        .symbol_ids
                        .into_iter()
                        .map(|id| wire::SymbolLocation::Id { id })
                        .collect(),
                    relation_status: relation.relation_status,
                    method: WireValue::known("MODEL_ASSERTION".into()),
                    unrepresented_residual: if known {
                        WireValue::not_applicable("none claimed by model")
                    } else {
                        WireValue::unknown("model did not report representation")
                    },
                    evidence: if relation.evidence.trim().is_empty() {
                        WireValue::unknown("no evidence supplied")
                    } else {
                        WireValue::known(relation.evidence)
                    },
                }
            } else {
                wire::IntentSymbolRelation {
                    clause_id: clause.clause_id.clone(),
                    symbol_ids_or_spans: Vec::new(),
                    relation_status: wire::RelationStatus::Unknown,
                    method: WireValue::unknown("no clause-to-symbol relation was obtained"),
                    evidence: WireValue::not_applicable("no relation evidence"),
                    unrepresented_residual: WireValue::unknown(
                        "representation has not been established",
                    ),
                }
            }
        })
        .collect())
}

fn id_resolves(module: &crate::Module, id: &str) -> bool {
    if id == "aic_main" {
        return true;
    }
    if let Some(id) = id.strip_prefix('^') {
        return module.blocks.iter().any(|block| block.id == id);
    }
    if let Some(id) = id.strip_prefix('%') {
        return module.parameter == id
            || module
                .blocks
                .iter()
                .any(|block| block.instructions.iter().any(|op| op.id == id));
    }
    false
}

fn execute(
    run: &mut Run,
    loaded: &Loaded,
    prepared: &Prepared,
    generated_scope: Option<&GeneratedRepairScope>,
) -> Result<OverallStatus, Failure> {
    let registered = registered_format(&prepared.format).expect("format was resolved at preflight");
    let mut model_inputs = vec![prepared.model_ref.clone(), prepared.original_ref.clone()];
    if is_present(&run.repair_candidate_ref) {
        model_inputs.push(run.repair_candidate_ref.clone());
    }
    let model_content = run.stage(Stage::Model, model_inputs, |run| {
        let (candidate, reference) = generate(run, prepared)?;
        Ok((candidate, vec![reference]))
    })?;
    let (candidate, candidate_ref, supplied) =
        run.stage(Stage::Extract, vec![run.generation_ref.clone()], |run| {
            if model_content.is_empty() {
                return Err(Failure::reject(
                    Stage::Extract,
                    "E_RESPONSE_FORMAT",
                    "model returned no candidate content",
                ));
            }
            let (candidate, supplied) = if prepared.format.extraction_rule == "SOURCE_AND_RELATIONS"
            {
                let packet: SourceAndRelations = wire::decode(&model_content).map_err(|_| {
                    Failure::reject(
                        Stage::Extract,
                        "E_RESPONSE_FORMAT",
                        "structured candidate does not match the selected extraction rule",
                    )
                })?;
                (packet.source.into_bytes(), packet.relations)
            } else {
                (model_content, Vec::new())
            };
            let max = run.execution.limits.stages[&Stage::Extract]
                .max_output_bytes
                .0
                .min(crate::limits::MAX_SOURCE_BYTES as u64);
            if candidate.len() as u64 > max {
                return Err(Failure::resource(
                    Stage::Extract,
                    "candidate exceeds the explicit source bound",
                ));
            }
            let raw = run.put(
                Stage::Extract,
                registered.name,
                registered.media_type,
                &candidate,
            )?;
            Ok(((candidate, raw.clone(), supplied), vec![raw]))
        })?;
    let (symbol, symbol_metadata) = run.stage(
        Stage::IntentRelation,
        vec![candidate_ref.clone(), prepared.original_ref.clone()],
        |run| {
            let relations = relation_records(&loaded.request.clauses, supplied)?;
            let relation =
                run.put_json(Stage::IntentRelation, "intent-relations.json", &relations)?;
            run.intent_relations = relations;
            let artifact = wire::SymbolArtifact {
                schema: "AIC.SymbolArtifact/1".into(),
                format_id: prepared.format.format_id.clone(),
                format_version: prepared.format.version.clone(),
                raw_source: candidate_ref.clone(),
                normalized_source: None,
                semantic_profile: prepared.semantic_ref.clone(),
                edit_base: prepared
                    .edit_base
                    .as_ref()
                    .map(|(_, reference)| reference.clone()),
                normalization_profile: None,
                intent_relation_ref: relation.clone(),
            };
            let symbol = run.put_json(Stage::IntentRelation, "symbol.json", &artifact)?;
            run.symbol_ref = symbol.clone();
            Ok(((symbol.clone(), artifact), vec![relation, symbol]))
        },
    )?;
    let mut validation_inputs = vec![symbol.clone()];
    if let Some(scope) = generated_scope {
        validation_inputs.push(scope.contract.base_symbol.clone());
    }
    let (module, ir_ref) = run.stage(Stage::ParseValidate, validation_inputs, |run| {
        let outcome = parse_symbol(&prepared.format, &candidate).and_then(|module| {
            crate::validate(&module)?;
            Ok(module)
        });
        let stage = Stage::ParseValidate;
        let mut failure = None;
        let ir = match &outcome {
            Ok(module) => run.put_json(stage, "validated-ir.json", &ir_snapshot(module))?,
            Err(err) => {
                let mut result = Failure::native(stage, err.clone(), candidate_ref.clone());
                let phase = validation_phase(err.code);
                result.diagnostic.phase = WireValue::known(phase);
                if let Some(span) = err.span.and_then(|s| diagnostic_span(&candidate, &candidate_ref, s)) {
                    result.diagnostic.span = WireValue::known(span);
                }
                failure = Some(result);
                absent()
            }
        };
        let phases = [wire::ValidationPhase::Encoding, wire::ValidationPhase::Lex, wire::ValidationPhase::Parse,
            wire::ValidationPhase::Capacity, wire::ValidationPhase::Type, wire::ValidationPhase::Cfg,
            wire::ValidationPhase::Ssa, wire::ValidationPhase::Phi, wire::ValidationPhase::Target];
        let phase_results = phases.into_iter().map(|phase| {
            let status = match &failure {
                None => StageStatus::Pass,
                Some(error) if error.diagnostic.phase.as_known() == Some(&phase) => error.status,
                Some(_) => StageStatus::NotRun,
            };
            wire::PhaseResult { phase, status }
        }).collect();
        let report = wire::ValidationReport {
            schema: "AIC.ValidationReport/1".into(), symbol_ref: symbol,
            format_profile_ref: prepared.format_ref.clone(), semantic_profile_ref: prepared.semantic_ref.clone(),
            target_profile_ref: prepared.target_ref.clone(), phase_results,
            diagnostics: failure.iter().map(|e| e.diagnostic.clone()).collect(),
            validated_ir_ref: ir.clone(),
        };
        let report_ref = run.put_json(stage, "validation.json", &report)?;
        if let Some(error) = failure {
            return Err(error);
        }
        let module = outcome.expect("checked validation outcome");
        if run.intent_relations.iter().flat_map(|r| &r.symbol_ids_or_spans).any(|location| {
            matches!(location, wire::SymbolLocation::Id { id } if !id_resolves(&module, id))
        }) {
            return Err(Failure::reject(stage, "E_RESPONSE_FORMAT", "a declared symbol relationship refers to an undefined identity"));
        }
        if let Some((base, _)) = &prepared.edit_base {
            let contract = loaded.request.edit_contract.as_known().expect("validated edit contract");
            crate::edit::compare_preservation(base, &module, contract, prepared.operation).map_err(|error| {
                run.request_oracle.verdict = Verdict::Fail;
                run.request_oracle.assertions.push(assertion("edit_preservation", Verdict::Fail, "candidate exceeds the approved edit scope"));
                edit_failure(stage, error)
            })?;
            run.request_oracle.assertions.push(assertion("edit_preservation", Verdict::Pass, "candidate complies with the declared structural edit contract"));
        }
        if let Some(scope) = generated_scope {
            crate::edit::compare_preservation(&scope.base, &module, &scope.contract, Operation::Repair)
                .map_err(|error| edit_failure(stage, error))?;
        }
        let canonical = canonical_symbol(&prepared.format, &module)
            .map_err(|err| Failure::native(stage, err, candidate_ref.clone()))?;
        let normalized = run.put(stage, "symbol-canonical", registered.media_type, &canonical)?;
        let normalization_profile = run.put_json(stage, "normalization-profile.json", &json!({
            "schema":"AIC.NormalizationProfile/1", "id":registered.normalization_id, "version":"1",
            "losses":["comments","blank lines","whitespace","literal spelling"],
        }))?;
        let final_symbol = run.put_json(stage, "symbol-validated.json", &wire::SymbolArtifact {
            normalized_source: Some(normalized.clone()), normalization_profile: Some(normalization_profile),
            ..symbol_metadata
        })?;
        run.symbol_ref = final_symbol.clone();
        Ok(((module, ir.clone()), vec![report_ref, ir, normalized, final_symbol]))
    })?;
    let host = run.put_json(Stage::Build, "host-profile.json", &json!({
        "schema":"AIC.HostProfile/1", "id":"linux-x86_64-native", "version":"1",
        "os":std::env::consts::OS, "arch":std::env::consts::ARCH,
        "process_api":"Unix", "filesystem_semantics":"PROCESS_ATOMIC",
        "tool_locations":[prepared.assembler, prepared.linker.as_ref().unwrap_or(&prepared.assembler)],
        "available_enforcement":["DIRECT_CHILD"], "execution_capabilities":["NATIVE"],
    }))?;
    let (object, object_ref) = run.stage(Stage::Build, vec![ir_ref.clone()], |run| {
        let stage = Stage::Build;
        let build = driver::build_native(
            &module,
            "x86_64-linux-gnu",
            &prepared.assembler,
            run.store.dir(),
            run.native_limits(stage)?,
        )
        .map_err(|err| Failure::native(stage, err, ir_ref.clone()))?;
        let assembly_ref = run.put(stage, "output.s", "text/x-asm", &build.assembly)?;
        let object_ref = run.put(stage, "output.o", "application/x-elf", &build.object)?;
        run.put(
            stage,
            "assembler.stdout",
            "application/octet-stream",
            &build.stdout,
        )?;
        run.put(
            stage,
            "assembler.stderr",
            "application/octet-stream",
            &build.stderr,
        )?;
        let binary_sha = std::env::current_exe()
            .ok()
            .and_then(|p| artifacts::read_file(&p, 128 * 1024 * 1024).ok())
            .map(|bytes| artifacts::sha256(&bytes));
        let record = wire::BuildRecord {
            schema: "AIC.BuildRecord/1".into(),
            compiler_source_commit: WireValue::unknown("not embedded at construction"),
            dirty_diff_ref: ContentRef::not_created("construction diff was not embedded"),
            compiler_binary_sha256: binary_sha.map_or_else(
                || WireValue::unknown("running binary could not be read"),
                WireValue::known,
            ),
            build_toolchain: WireValue::unknown("construction toolchain was not embedded"),
            semantic_input_ref: ir_ref,
            validated_profile_refs: wire::ValidatedProfileRefs {
                format_profile_ref: prepared.format_ref.clone(),
                semantic_profile_ref: prepared.semantic_ref.clone(),
                target_profile_ref: prepared.target_ref.clone(),
            },
            host_profile_ref: host.clone(),
            tool_executable_path: build.assembler.path.display().to_string(),
            tool_version: WireValue::known(build.assembler.version),
            tool_sha256: WireValue::known(build.assembler.sha256),
            argv: build.argv,
            relevant_environment: WireValue::known(
                build
                    .environment
                    .into_iter()
                    .map(|(k, v)| (k, WireValue::known(v)))
                    .collect(),
            ),
            assembly_ref: assembly_ref.clone(),
            object_ref: object_ref.clone(),
            status: StageStatus::Pass,
            diagnostics: Vec::new(),
        };
        let record_ref = run.put_json(stage, "build.json", &record)?;
        run.build_ref = record_ref.clone();
        Ok((
            (build.object, object_ref.clone()),
            vec![assembly_ref, object_ref, record_ref],
        ))
    })?;
    run_native_observation(run, loaded, prepared, &module, &object, object_ref, host)
}

fn run_native_observation(
    run: &mut Run,
    loaded: &Loaded,
    prepared: &Prepared,
    module: &crate::Module,
    object: &[u8],
    object_ref: ContentRef,
    host: ContentRef,
) -> Result<OverallStatus, Failure> {
    let (Some(linker), Some(inputs)) = (&prepared.linker, &prepared.input_bank) else {
        return Ok(OverallStatus::CompiledUnverified);
    };
    let (link, binary_ref, linker_ref, link_inputs) = run.stage(Stage::Link, vec![object_ref.clone()], |run| {
        let stage = Stage::Link;
        let link = consumer::link_native(object, linker, run.store.dir(), run.native_limits(stage)?)
            .map_err(|err| Failure::native(stage, err, object_ref.clone()))?;
        if link.object_sha256 != artifacts::sha256(object) {
            return Err(Failure::new(stage, StageStatus::Fail, "E_ARTIFACT_HASH", DiagnosticClass::Output,
                "link operation did not consume the guarded object"));
        }
        let binary = run.put(stage, "consumer.elf", "application/x-elf", &link.binary)?;
        let harness = run.put(stage, "consumer.cpp", "text/x-c++", consumer::HARNESS_SOURCE)?;
        let probe = run.put(stage, "abi-probe.S", "text/x-asm", consumer::ABI_PROBE_SOURCE)?;
        run.put(stage, "link.stdout", "application/octet-stream", &link.stdout)?;
        run.put(stage, "link.stderr", "application/octet-stream", &link.stderr)?;
        let linker_info = run.put_json(stage, "link.json", &json!({
            "schema":"AIC.LinkRecord/1", "tool_executable_path":link.linker.path,
            "tool_version":link.linker.version, "tool_sha256":link.linker.sha256,
            "argv":link.argv, "relevant_environment":link.environment,
            "link_inputs":link.link_inputs.iter().map(|item| json!({"path":item.path,"sha256":item.sha256,
                "media_type":item.media_type,"size_bytes":Decimal(item.size_bytes as u64)})).collect::<Vec<_>>(),
            "consumer_binary_ref":binary, "object_ref":object_ref,
        }))?;
        let link_inputs = vec![object_ref.clone(), harness.clone(), probe.clone()];
        Ok(((link, binary.clone(), linker_info.clone(), link_inputs), vec![binary, harness, probe, linker_info]))
    })?;
    let (observed, observations_ref) = run.stage(
        Stage::Execute,
        vec![binary_ref.clone(), prepared.input_bank_ref.clone()],
        |run| {
            let stage = Stage::Execute;
            let result = consumer::execute_native(&link, inputs, run.native_limits(stage)?)
                .map_err(|err| Failure::native(stage, err, binary_ref.clone()))?;
            let stdout = run.put(
                stage,
                "consumer.stdout",
                "application/octet-stream",
                &result.stdout,
            )?;
            let stderr = run.put(
                stage,
                "consumer.stderr",
                "application/octet-stream",
                &result.stderr,
            )?;
            let observations = run.put_json(
                stage,
                "observed-outputs.json",
                &result
                    .observed
                    .iter()
                    .copied()
                    .map(Decimal)
                    .collect::<Vec<_>>(),
            )?;
            run.put_json(
                stage,
                "consumer-exit.json",
                &json!({
                    "termination_confirmed":result.termination_confirmed,
                    "observed_exit":format!("{:?}",result.exit),
                }),
            )?;
            let decoder = run.put_json(
                stage,
                "decoder.json",
                &json!({
                    "schema":"AIC.DecoderProfile/1","id":"u64-canonical-lines","version":"1",
                }),
            )?;
            let failure = result
                .diagnostic
                .map(|err| Failure::native(stage, err, binary_ref.clone()));
            let status = failure.as_ref().map_or(StageStatus::Pass, |e| e.status);
            let exit_kind = match result.exit {
                consumer::NativeExit::Success | consumer::NativeExit::NonZero => {
                    wire::ExitKind::Code
                }
                consumer::NativeExit::Signal | consumer::NativeExit::Trap => wire::ExitKind::Signal,
                consumer::NativeExit::Timeout => wire::ExitKind::Timeout,
                _ => wire::ExitKind::Unknown,
            };
            let abi = match result.abi {
                consumer::AbiObservation::Passed => Verdict::Pass,
                consumer::AbiObservation::RegisterOrStackFailure
                | consumer::AbiObservation::ControlStateFailure => Verdict::Fail,
                consumer::AbiObservation::NotEstablished => Verdict::NotRun,
            };
            let report = wire::ConsumerRecord {
                schema: "AIC.ConsumerRecord/1".into(),
                object_ref,
                linker_profile: linker_ref,
                link_inputs,
                link_argv: link.argv.clone(),
                consumer_binary_ref: binary_ref,
                execution_host: host,
                execution_mode: wire::ConsumerMode::Native,
                input_bank_ref: prepared.input_bank_ref.clone(),
                budget: run.execution.limits.stages[&stage].clone(),
                exit_kind,
                exit_code_or_signal: measured(
                    result
                        .exit_code_or_signal
                        .and_then(|n| u64::try_from(n).ok()),
                    "exit code or signal not established",
                ),
                stdout,
                stderr,
                decoded_observations: inputs
                    .iter()
                    .zip(&result.observed)
                    .map(|(&input, &output)| wire::ConsumerObservation {
                        input: Decimal(input),
                        output: Decimal(output),
                    })
                    .collect(),
                decoder_profile: decoder,
                abi_observations: vec![assertion(
                    "sysv_abi_probe",
                    abi,
                    "C++20 consumer and AMD64 probe",
                )],
                status,
            };
            let reference = run.put_json(stage, "consumer.json", &report)?;
            run.consumer_ref = reference.clone();
            if let Some(error) = failure {
                return Err(error);
            }
            Ok((
                (result.observed, observations.clone()),
                vec![reference, observations],
            ))
        },
    )?;
    run.stage(Stage::Oracle, vec![observations_ref.clone()], |run| {
        let status = evaluate_oracles(
            run,
            loaded,
            prepared,
            module,
            inputs,
            &observed,
            &observations_ref,
        )?;
        Ok((status, Vec::new()))
    })
}

fn validation_phase(code: &str) -> wire::ValidationPhase {
    use wire::ValidationPhase::*;
    match code {
        "E_ENCODING" => Encoding,
        "E_LIMIT" => Capacity,
        "E_TYPE" => Type,
        "E_CFG" => Cfg,
        "E_PHI" => Phi,
        "E_SSA" => Ssa,
        "E_TARGET" => Target,
        "E_LEX" => Lex,
        _ => Parse,
    }
}

fn edit_failure(stage: Stage, error: crate::edit::EditError) -> Failure {
    let status = match error.class {
        DiagnosticClass::Unsupported => StageStatus::Unsupported,
        DiagnosticClass::Conflict if stage == Stage::RequestCheck => StageStatus::Rejected,
        DiagnosticClass::Conflict => StageStatus::Fail,
        _ => StageStatus::Rejected,
    };
    let mut result = Failure::new(stage, status, error.code, error.class, error.message);
    if let Some(native) = error.native {
        result.diagnostic.native_code = WireValue::known(native.code.into());
    }
    if let Some(subject) = error.subject_id {
        result.diagnostic.subject_ids.push(subject);
    }
    if let Some(field) = error.field {
        result.diagnostic.repair_scope = WireValue::known(field);
    }
    result
}

fn diagnostic_span(
    bytes: &[u8],
    reference: &ContentRef,
    span: crate::Span,
) -> Option<wire::SourceSpan> {
    let line = span.line.checked_sub(1)?;
    let column = span.column.checked_sub(1)?;
    let prefix: usize = bytes
        .split_inclusive(|byte| *byte == b'\n')
        .take(line)
        .map(|line| line.len())
        .sum();
    let start = prefix.checked_add(column)?;
    if start > bytes.len() {
        return None;
    }
    Some(wire::SourceSpan {
        source_ref: reference.clone(),
        start_byte: Decimal(start as u64),
        end_byte: Decimal(start as u64),
        line: Decimal(span.line as u64),
        column: Decimal(span.column as u64),
        column_unit: wire::ColumnUnit::Utf8Byte,
    })
}

fn ir_snapshot(module: &crate::Module) -> Json {
    use crate::{InstructionKind::*, TerminatorKind::*};
    let blocks: Vec<_> = module.blocks.iter().map(|block| {
        let instructions: Vec<_> = block.instructions.iter().map(|op| {
            let kind = match &op.kind {
                Const(value) => json!({"kind":"CONST","value":Decimal(*value)}),
                Add { lhs, rhs } => json!({"kind":"ADD","lhs":lhs,"rhs":rhs}),
                Sub { lhs, rhs } => json!({"kind":"SUB","lhs":lhs,"rhs":rhs}),
                Eq { lhs, rhs } => json!({"kind":"EQ","lhs":lhs,"rhs":rhs}),
                Phi { incomings } => json!({"kind":"PHI","incomings":incomings.iter()
                    .map(|i| json!({"block":i.block,"value":i.value})).collect::<Vec<_>>()}),
            };
            json!({"id":op.id,"operation":kind})
        }).collect();
        let terminator = match &block.terminator.kind {
            Branch { target } => json!({"kind":"BR","target":target}),
            BranchIf { condition, if_true, if_false } =>
                json!({"kind":"BR_IF","condition":condition,"if_true":if_true,"if_false":if_false}),
            Return { value } => json!({"kind":"RETURN","value":value}),
        };
        json!({"id":block.id,"instructions":instructions,"terminator":terminator})
    }).collect();
    json!({"schema":"AIC.ValidatedIr/1","function":"aic_main","parameter":module.parameter,"blocks":blocks})
}

fn assertion(id: &str, verdict: Verdict, explanation: &str) -> wire::OracleAssertion {
    wire::OracleAssertion {
        assertion_id: id.into(),
        required: true,
        verdict,
        explanation: explanation.into(),
    }
}

fn compare_report(
    label: &str,
    source: ContentRef,
    method: &str,
    independence: &str,
    prepared: &Prepared,
    observed_ref: &ContentRef,
    expected_ref: ContentRef,
    verdict: Verdict,
) -> OracleReport {
    OracleReport {
        schema: "AIC.OracleReport/1".into(),
        oracle_id: label.into(),
        version: "1".into(),
        source_ref: source,
        method: WireValue::known(method.into()),
        independence: WireValue::known(independence.into()),
        domain: WireValue::known("declared finite input bank".into()),
        input_bank_ref: prepared.input_bank_ref.clone(),
        expected_ref,
        observed_ref: observed_ref.clone(),
        assertions: vec![assertion(
            "ordered_u64_outputs",
            verdict,
            "compare every declared input in order",
        )],
        verdict,
        limits: vec!["No statement about inputs outside this bank.".into()],
    }
}

fn evaluate_oracles(
    run: &mut Run,
    loaded: &Loaded,
    prepared: &Prepared,
    module: &crate::Module,
    inputs: &[u64],
    observed: &[u64],
    observed_ref: &ContentRef,
) -> Result<OverallStatus, Failure> {
    let stage = Stage::Oracle;
    let bounds = run.native_limits(stage)?;
    let started = Instant::now();
    let limit = run.execution.limits.stages[&stage]
        .max_steps
        .ok_or_else(|| {
            Failure::reject(
                stage,
                "E_REQUEST_SCHEMA",
                "reference execution requires max_steps",
            )
        })?;
    let per_case = limit.0 / inputs.len() as u64;
    let mut symbol_expected = Vec::with_capacity(inputs.len());
    let mut limited = per_case == 0;
    if !limited {
        for &input in inputs {
            if started.elapsed() >= bounds.wall {
                limited = true;
                break;
            }
            match crate::evaluate(module, input, per_case) {
                Ok(value) => symbol_expected.push(value),
                Err(crate::EvalError::FuelExhausted) => {
                    limited = true;
                    break;
                }
                Err(crate::EvalError::Invalid(err)) => {
                    return Err(Failure::native(stage, err, run.symbol_ref.clone()));
                }
            }
        }
    }
    let (reference, verdict) = if limited || started.elapsed() >= bounds.wall {
        (
            ContentRef::not_created("reference evaluation exhausted its finite allowance"),
            Verdict::Inconclusive,
        )
    } else {
        let reference = run.put_json(
            stage,
            "interpreter-expected.json",
            &symbol_expected
                .iter()
                .copied()
                .map(Decimal)
                .collect::<Vec<_>>(),
        )?;
        let verdict = if symbol_expected == observed {
            Verdict::Pass
        } else {
            Verdict::Fail
        };
        (reference, verdict)
    };
    run.symbol_oracle = compare_report(
        "symbol_semantics",
        run.symbol_ref.clone(),
        "AIC interpreter",
        "separate evaluator sharing parser, IR and validator; not independent of source semantics",
        prepared,
        observed_ref,
        reference,
        verdict,
    );
    if let Some((expected, expected_ref, plan_ref)) = &prepared.symbol_expected {
        let expected_verdict = if expected == observed {
            Verdict::Pass
        } else {
            Verdict::Fail
        };
        let combined = if verdict == Verdict::Fail || expected_verdict == Verdict::Fail {
            Verdict::Fail
        } else if verdict == Verdict::Pass {
            Verdict::Pass
        } else {
            Verdict::Inconclusive
        };
        run.symbol_oracle = compare_report(
            "symbol_semantics",
            plan_ref.clone(),
            "AIC interpreter and declared symbol observations",
            "interpreter shares parser, IR and validator; supplied expectations are recorded separately",
            prepared,
            observed_ref,
            expected_ref.clone(),
            combined,
        );
        run.symbol_oracle.assertions[0].verdict = expected_verdict;
        run.symbol_oracle.assertions.push(assertion(
            "interpreter_comparison",
            verdict,
            "compare the separately evaluated IR with native execution",
        ));
    }
    if let Some(expected) = &prepared.expected {
        let matches = expected == observed;
        let plan = prepared
            .request_oracle
            .as_ref()
            .expect("expected values require an oracle plan");
        let coverage = loaded.request.clauses.iter().all(|clause| {
            !clause.required
                || (run.intent_relations.iter().any(|relation| {
                    relation.clause_id == clause.clause_id
                        && relation.relation_status == wire::RelationStatus::Represented
                }) && plan
                    .assertions
                    .iter()
                    .any(|item| item.assertion_id == clause.clause_id && item.required)
                    && match clause.kind {
                        wire::ClauseKind::Goal | wire::ClauseKind::Constraint => true,
                        wire::ClauseKind::Preserve => {
                            run.request_oracle.assertions.iter().any(|item| {
                                item.assertion_id == "edit_preservation"
                                    && item.verdict == Verdict::Pass
                            })
                        }
                        _ => false,
                    })
        });
        let verdict = if !matches {
            Verdict::Fail
        } else if coverage
            && loaded
                .request
                .verification
                .input_domain
                .as_known()
                .is_some()
            && loaded.request.verification.unverified_conditions.is_empty()
        {
            Verdict::Pass
        } else {
            Verdict::Inconclusive
        };
        let structural = std::mem::take(&mut run.request_oracle.assertions);
        run.request_oracle = compare_report(
            "request_semantics",
            prepared.request_oracle_ref.clone(),
            "expected outputs supplied in the request oracle",
            "caller-supplied expectation, not obtained from the generated IR",
            prepared,
            observed_ref,
            prepared.expected_ref.clone(),
            verdict,
        );
        run.request_oracle.assertions[0].verdict = if matches {
            Verdict::Pass
        } else {
            Verdict::Fail
        };
        run.request_oracle.assertions.extend(structural);
        run.request_oracle.limits.push(
            "Clause-to-symbol correspondence and preservation require separate evidence.".into(),
        );
    } else {
        run.request_oracle.verdict = Verdict::Inconclusive;
        run.request_oracle.input_bank_ref = prepared.input_bank_ref.clone();
        run.request_oracle.observed_ref = observed_ref.clone();
        run.request_oracle
            .limits
            .push("No independent request expectation was provided.".into());
    }
    let symbol = run.symbol_oracle.clone();
    let request = run.request_oracle.clone();
    run.put_json(stage, "symbol-oracle.json", &symbol)?;
    run.put_json(stage, "request-oracle.json", &request)?;
    if symbol.verdict == Verdict::Fail || request.verdict == Verdict::Fail {
        return Err(Failure::new(
            stage,
            StageStatus::Fail,
            "E_ORACLE_MISMATCH",
            DiagnosticClass::Execution,
            "native outputs differ from a declared expectation",
        ));
    }
    if symbol.verdict == Verdict::Pass
        && request.verdict == Verdict::Pass
        && prepared.symbol_expected.is_some()
    {
        return Ok(OverallStatus::VerifiedWithinScope);
    }
    Err(Failure::new(
        stage,
        StageStatus::Inconclusive,
        if limited {
            "E_RESOURCE_LIMIT"
        } else {
            "E_ORACLE_UNAVAILABLE"
        },
        if limited {
            DiagnosticClass::Limit
        } else {
            DiagnosticClass::Inconclusive
        },
        "required oracle coverage was not established",
    ))
}

fn finish(
    command: Command,
    mut run: Run,
    request: RequestEnvelope,
    request_ref: ContentRef,
    outcome: Result<OverallStatus, Failure>,
) -> Invocation {
    let overall = outcome
        .as_ref()
        .map_or_else(Failure::overall, |value| *value);
    let diagnostics = outcome
        .err()
        .map(|e| vec![e.diagnostic])
        .unwrap_or_default();
    let commit_stage = Stage::ResultCommit;
    let commit_result = run.stage(commit_stage, vec![request_ref.clone()], |_run| {
        Ok(((), Vec::new()))
    });
    if let Err(err) = commit_result {
        return Invocation::failure(command, err);
    }
    if run.started_attempt {
        run.prior_attempts
            .push(run.attempt(request.operation, overall));
    }
    let attempts = std::mem::take(&mut run.prior_attempts);
    let unresolved_clauses = request
        .clauses
        .into_iter()
        .filter(|clause| {
            clause.required
                && (overall != OverallStatus::VerifiedWithinScope
                    || !run.intent_relations.iter().any(|relation| {
                        relation.clause_id == clause.clause_id
                            && relation.relation_status == wire::RelationStatus::Represented
                    }))
        })
        .map(|clause| clause.clause_id)
        .collect();
    let actions = if overall == OverallStatus::InterruptedUnknown {
        vec![
            wire::ResumeAction::InspectArtifacts,
            wire::ResumeAction::ReconcileExternalOutcome,
        ]
    } else {
        vec![wire::ResumeAction::InspectArtifacts]
    };
    let result = ResultEnvelope {
        schema: "AIC.Result/1".into(),
        task_id: request.task_id,
        request_revision: request.request_revision,
        run_id: run.store.run_id().into(),
        request_ref: request_ref.clone(),
        attempts,
        selected_attempt_id: if run.started_attempt {
            WireValue::known(run.attempt_id)
        } else {
            WireValue::not_applicable("no model attempt began")
        },
        stage_results: run.stages,
        selected_symbol_ref: run.symbol_ref,
        build_ref: run.build_ref,
        consumer_ref: run.consumer_ref,
        symbol_semantics: run.symbol_oracle,
        request_semantics: run.request_oracle,
        unresolved_clauses,
        artifacts: run.store.artifacts().to_vec(),
        limits_applied: WireValue::known(run.execution.limits),
        overall_status: overall,
        resume_condition: WireValue::known(wire::ResumeCondition {
            reason: if overall == OverallStatus::InterruptedUnknown {
                "reconcile the previous provider outcome before considering any new generation"
            } else {
                "inspect this immutable run and its available artifacts"
            }
            .into(),
            required_inputs: vec![request_ref],
            allowed_actions: actions,
        }),
        extensions: Default::default(),
    };
    let bytes = match serde_json::to_vec(&result) {
        Ok(bytes) => bytes,
        Err(_) => {
            return Invocation::failure(
                command,
                Failure::new(
                    commit_stage,
                    StageStatus::Fail,
                    "E_RESULT_COMMIT",
                    DiagnosticClass::Output,
                    "cannot encode result",
                ),
            );
        }
    };
    match run.store.commit(&bytes) {
        Ok(result) => Invocation {
            response: CommandResponse::new(command, result, overall, diagnostics),
            exit_code: overall.exit_code(),
        },
        Err(err) => Invocation::failure(command, Failure::artifact(commit_stage, err)),
    }
}

fn read_committed(path: &Path) -> Result<(Vec<u8>, ResultEnvelope), Failure> {
    if matches!(path.symlink_metadata(), Err(err) if err.kind() == std::io::ErrorKind::NotFound) {
        return Err(Failure::blocked(
            Stage::RequestCheck,
            "E_ARTIFACT_MISSING",
            "result does not exist",
        ));
    }
    let bytes = artifacts::read_result(path, MAX_RECORD_BYTES).map_err(|_| {
        Failure::new(
            Stage::RequestCheck,
            StageStatus::Fail,
            "E_ARTIFACT_HASH",
            DiagnosticClass::Output,
            "cannot read result and its matching committed manifest",
        )
    })?;
    let result = wire::decode_result(&bytes).map_err(|_| {
        Failure::new(
            Stage::RequestCheck,
            StageStatus::Fail,
            "E_REQUEST_SCHEMA",
            DiagnosticClass::Invalid,
            "committed result does not match the result wire contract",
        )
    })?;
    Ok((bytes, result))
}

pub fn inspect(path: &Path) -> Invocation {
    let (bytes, result) = match read_committed(path) {
        Ok(received) => received,
        Err(error) => return Invocation::failure(Command::Inspect, error),
    };
    let mut current_artifact_availability = Vec::new();
    let mut hash_findings = Vec::new();
    let limit = result
        .limits_applied
        .as_known()
        .map_or(MAX_RECORD_BYTES, |limits| limits.total_artifact_bytes.0);
    for reference in &result.artifacts {
        let finding = artifacts::inspect_ref(parent_dir(path), reference, limit);
        current_artifact_availability.push(finding.current);
        hash_findings.extend(finding.hash_finding);
    }
    let location = path
        .canonicalize()
        .unwrap_or_else(|_| path.to_owned())
        .display()
        .to_string();
    let reference = ContentRef::Present {
        artifact_id: format!("{}:result.json", result.run_id),
        size_bytes: Decimal(bytes.len() as u64),
        media_type: "application/json".into(),
        sha256: artifacts::sha256(&bytes),
        location,
    };
    let mut response = CommandResponse::new(
        Command::Inspect,
        reference,
        result.overall_status,
        Vec::new(),
    );
    response.inspection = Some(wire::InspectionRecord {
        original_status: result.overall_status,
        current_artifact_availability,
        hash_findings,
    });
    Invocation {
        response,
        exit_code: 0,
    }
}

pub fn verify(path: &Path, execution_profile: &Path) -> Invocation {
    saved_object::verify(path, execution_profile)
}
