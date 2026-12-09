//! Verify a committed run using its guarded object and a new execution profile.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde_json::json;

use crate::artifacts::{self, RunStore};
use crate::limits::{MAX_OBJECT_BYTES, MAX_SOURCE_BYTES};
use crate::wire::{
    self, Command, ConsumerMode, ContentRef, Decimal, DiagnosticClass, Durability,
    ExecutionProfile, FormatProfile, ModelProfile, Operation, OracleReport, ResultEnvelope, Stage,
    StageRecord, StageStatus, TargetProfile, Verdict, WireValue,
};

use super::{
    Failure, Invocation, Loaded, MAX_PROFILE_BYTES, MAX_RECORD_BYTES, Prepared, RegisteredFormat,
    Run, absent, assertion, bundle_ref, canonical_symbol, decode_profile, diagnostic_span,
    edit_failure, finish, id_resolves, ir_snapshot, is_present, object_json, parent_dir,
    parse_symbol, read_committed, registered_format, run_native_observation, same_content,
    tool_path, validation_phase,
};

static VERIFY_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const VERIFY_STAGES: [Stage; 6] = [
    Stage::RequestCheck,
    Stage::ParseValidate,
    Stage::Link,
    Stage::Execute,
    Stage::Oracle,
    Stage::ResultCommit,
];

struct Saved {
    prepared: Prepared,
    source: Vec<u8>,
    source_ref: ContentRef,
    normalized: Option<Vec<u8>>,
    ir: Vec<u8>,
    object: Vec<u8>,
    object_ref: ContentRef,
}

pub(super) fn verify(path: &Path, execution_profile: &Path) -> Invocation {
    let started = Instant::now();
    open_verify(path, execution_profile, started)
        .unwrap_or_else(|failure| Invocation::failure(Command::Verify, failure))
}

fn open_verify(path: &Path, profile_path: &Path, started: Instant) -> Result<Invocation, Failure> {
    let (prior_bytes, prior) = read_committed(path)?;
    let root = parent_dir(path)
        .canonicalize()
        .map_err(|_| missing("the saved result directory is unavailable"))?;
    let request_bytes = saved_bytes(&root, &prior, &prior.request_ref, MAX_RECORD_BYTES)?;
    let request = wire::decode_request(&request_bytes).map_err(|diagnostic| Failure {
        status: if diagnostic.class == DiagnosticClass::Unsupported {
            StageStatus::Unsupported
        } else {
            StageStatus::Rejected
        },
        diagnostic,
    })?;
    if request.task_id != prior.task_id || request.request_revision != prior.request_revision {
        return Err(mismatch(
            "saved request identity differs from the committed result",
        ));
    }
    let execution_bytes = artifacts::read_file(profile_path, MAX_PROFILE_BYTES)
        .map_err(|err| Failure::artifact(Stage::RequestCheck, err))?;
    let execution = wire::decode_execution_profile(&execution_bytes).map_err(|_| {
        Failure::reject(
            Stage::RequestCheck,
            "E_REQUEST_SCHEMA",
            "invalid verification execution profile",
        )
    })?;
    check_new_execution(&execution)?;
    let output_root = Path::new(&execution.allowed_output_root);
    let directory = output_root.join(verification_dir_name()?);
    let store = RunStore::create(
        output_root,
        &directory,
        execution.limits.total_artifact_bytes.0,
    )
    .map_err(|err| Failure::artifact(Stage::RequestCheck, err))?;
    let loaded = Loaded {
        request,
        request_bytes,
        root,
        execution,
        execution_bytes,
    };
    let mut run = Run::new(store, loaded.execution.clone(), started);
    let stage = Stage::RequestCheck;
    let request_ref = run.put(
        stage,
        "request.json",
        "application/json",
        &loaded.request_bytes,
    )?;
    let outcome = run
        .stage(stage, vec![request_ref.clone()], |run| {
            let started = Instant::now();
            let budget = run.native_limits(stage)?;
            let previous_result = run.put(
                stage,
                "previous-result.json",
                "application/json",
                &prior_bytes,
            )?;
            let profile = run.put(
                stage,
                "verification-execution-profile.json",
                "application/json",
                &loaded.execution_bytes,
            )?;
            let source_record = run.put_json(
                stage,
                "verification-source.json",
                &json!({
                    "source_run_id": prior.run_id,
                    "source_result_ref": previous_result,
                    "verification_execution_profile_ref": profile,
                }),
            )?;
            let saved = prepare_saved(run, &loaded, &prior)?;
            if started.elapsed() >= budget.wall {
                return Err(deadline(
                    stage,
                    "saved artifact preflight exceeded the declared deadline",
                ));
            }
            let outputs = vec![
                previous_result,
                profile,
                source_record,
                saved.object_ref.clone(),
            ];
            Ok((saved, outputs))
        })
        .and_then(|saved| {
            let module = validate_saved(&mut run, &loaded, &saved)?;
            let linker = saved
                .prepared
                .linker
                .as_ref()
                .expect("verified native plan has a linker");
            let host = run.put_json(
                Stage::Link,
                "host-profile.json",
                &json!({
                    "schema":"AIC.HostProfile/1", "id":"linux-x86_64-native", "version":"1",
                    "os":std::env::consts::OS, "arch":std::env::consts::ARCH,
                    "process_api":"Unix", "filesystem_semantics":"PROCESS_ATOMIC",
                    "tool_locations":[linker], "available_enforcement":["DIRECT_CHILD"],
                    "execution_capabilities":["NATIVE"],
                }),
            )?;
            run_native_observation(
                &mut run,
                &loaded,
                &saved.prepared,
                &module,
                &saved.object,
                saved.object_ref,
                host,
            )
        });
    Ok(finish(
        Command::Verify,
        run,
        loaded.request,
        request_ref,
        outcome,
    ))
}

fn verification_dir_name() -> Result<String, Failure> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
        Failure::blocked(
            Stage::RequestCheck,
            "E_ENFORCEMENT_UNAVAILABLE",
            "system time is unavailable",
        )
    })?;
    let sequence = VERIFY_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    Ok(format!(
        "verify-{:x}-{:x}-{sequence:x}",
        now.as_nanos(),
        std::process::id()
    ))
}

fn check_new_execution(profile: &ExecutionProfile) -> Result<(), Failure> {
    let stage = Stage::RequestCheck;
    if profile.version != "1" || profile.trust_scope != "TRUSTED_LOCAL_TOOLS" {
        return Err(Failure::unsupported(
            stage,
            "E_PROFILE_UNKNOWN",
            "unsupported verification profile or trust scope",
        ));
    }
    if !cfg!(all(target_os = "linux", target_arch = "x86_64"))
        || profile.consumer_mode != ConsumerMode::Native
        || profile.durability != Durability::ProcessAtomic
        || !profile.enforcement.is_empty()
    {
        return Err(Failure::blocked(
            stage,
            "E_ENFORCEMENT_UNAVAILABLE",
            "saved-object verification requires Linux x86-64, NATIVE and PROCESS_ATOMIC without additional controls",
        ));
    }
    if VERIFY_STAGES.iter().any(|stage| {
        !profile.allowed_stages.contains(stage) || !profile.limits.stages.contains_key(stage)
    }) {
        return Err(Failure::reject(
            stage,
            "E_ACTION_NOT_ALLOWED",
            "a verification stage is not allowed or lacks a finite limit",
        ));
    }
    if profile.limits.stages[&Stage::Oracle].max_steps.is_none() {
        return Err(Failure::reject(
            stage,
            "E_REQUEST_SCHEMA",
            "verification oracle requires a finite step budget",
        ));
    }
    Ok(())
}

fn mismatch(message: &str) -> Failure {
    Failure::new(
        Stage::RequestCheck,
        StageStatus::Rejected,
        "E_PROFILE_MISMATCH",
        DiagnosticClass::Conflict,
        message,
    )
}

fn missing(message: &str) -> Failure {
    Failure::blocked(Stage::RequestCheck, "E_ARTIFACT_MISSING", message)
}

fn passed_stage(result: &ResultEnvelope, kind: Stage) -> Result<&StageRecord, Failure> {
    let mut records = result
        .stage_results
        .iter()
        .filter(|record| record.stage == kind);
    let first = records
        .next()
        .ok_or_else(|| missing("required producer stage record is absent"))?;
    if records.next().is_some() || first.run_id != result.run_id {
        return Err(mismatch("producer stage identity is ambiguous"));
    }
    if first.status != StageStatus::Pass {
        return Err(missing(
            "saved result does not establish a completed producer stage",
        ));
    }
    Ok(first)
}

fn named<'a>(result: &'a ResultEnvelope, name: &str) -> Result<&'a ContentRef, Failure> {
    let mut matches = result
        .artifacts
        .iter()
        .filter(|entry| entry.present_location() == Some(name));
    let first = matches
        .next()
        .ok_or_else(|| missing("a required saved artifact slot is unavailable"))?;
    if matches.next().is_some() {
        return Err(mismatch("a required saved artifact slot is ambiguous"));
    }
    Ok(first)
}

fn saved_bytes(
    root: &Path,
    prior: &ResultEnvelope,
    reference: &ContentRef,
    limit: u64,
) -> Result<Vec<u8>, Failure> {
    if !is_present(reference) {
        return Err(missing(
            "a required saved artifact has no retrievable bytes",
        ));
    }
    if !prior.artifacts.contains(reference) {
        return Err(mismatch(
            "a saved record refers outside the committed artifact manifest",
        ));
    }
    bundle_ref(root, reference, limit)
}

fn copied(
    root: &Path,
    prior: &ResultEnvelope,
    slot: &str,
    expected: &ContentRef,
    limit: u64,
) -> Result<Vec<u8>, Failure> {
    if !is_present(expected) {
        return Err(missing(
            "the saved request did not bind a required input artifact",
        ));
    }
    let actual = named(prior, slot)?;
    if !same_content(actual, expected) {
        return Err(mismatch(
            "saved input bytes do not match their original reference",
        ));
    }
    saved_bytes(root, prior, actual, limit)
}

fn decode_saved<T: DeserializeOwned>(
    root: &Path,
    prior: &ResultEnvelope,
    reference: &ContentRef,
) -> Result<T, Failure> {
    decode_profile(&saved_bytes(root, prior, reference, MAX_RECORD_BYTES)?)
}

fn decode_bank(bytes: &[u8]) -> Result<Vec<u64>, Failure> {
    let values: Vec<Decimal> = decode_profile(bytes)?;
    Ok(values.into_iter().map(|value| value.0).collect())
}

fn producer_chain(
    root: &Path,
    prior: &ResultEnvelope,
    build: &wire::BuildRecord,
    symbol: &wire::SymbolArtifact,
) -> Result<(), Failure> {
    let parse = passed_stage(prior, Stage::ParseValidate)?;
    let assemble = passed_stage(prior, Stage::Build)?;
    let selected = prior
        .selected_attempt_id
        .as_known()
        .ok_or_else(|| missing("the saved run does not identify a selected producer attempt"))?;
    if parse.attempt_id.as_known() != Some(selected)
        || assemble.attempt_id.as_known() != Some(selected)
        || prior
            .attempts
            .iter()
            .filter(|attempt| &attempt.attempt_id == selected)
            .count()
            != 1
    {
        return Err(mismatch(
            "parse and build do not belong to one selected producer attempt",
        ));
    }
    let mut validation_slots = parse.output_refs.iter().filter(|reference| {
        reference.present_location().is_some_and(|location| {
            location == "validation.json" || location.ends_with("-validation.json")
        })
    });
    let validation_ref = validation_slots
        .next()
        .ok_or_else(|| missing("selected parser stage has no saved validation report"))?;
    if validation_slots.next().is_some() {
        return Err(mismatch(
            "selected parser stage has ambiguous validation reports",
        ));
    }
    let validation: wire::ValidationReport = decode_saved(root, prior, validation_ref)?;
    let unnormalized: wire::SymbolArtifact = decode_saved(root, prior, &validation.symbol_ref)?;
    let format = &build.validated_profile_refs;
    let symbol_selected = validation.symbol_ref == prior.selected_symbol_ref
        || parse.output_refs.contains(&prior.selected_symbol_ref);
    if build.schema != "AIC.BuildRecord/1"
        || build.status != StageStatus::Pass
        || symbol.schema != "AIC.SymbolArtifact/1"
        || unnormalized.schema != symbol.schema
        || unnormalized.raw_source != symbol.raw_source
        || unnormalized.format_id != symbol.format_id
        || unnormalized.format_version != symbol.format_version
        || unnormalized.semantic_profile != symbol.semantic_profile
        || unnormalized.edit_base != symbol.edit_base
        || unnormalized.intent_relation_ref != symbol.intent_relation_ref
        || validation.schema != "AIC.ValidationReport/1"
        || !validation.diagnostics.is_empty()
        || validation.phase_results.is_empty()
        || validation
            .phase_results
            .iter()
            .any(|phase| phase.status != StageStatus::Pass)
        || !symbol_selected
        || !parse.input_refs.contains(&validation.symbol_ref)
        || !parse.output_refs.contains(validation_ref)
        || !parse.output_refs.contains(&validation.validated_ir_ref)
        || !assemble.input_refs.contains(&validation.validated_ir_ref)
        || !assemble.output_refs.contains(&prior.build_ref)
        || !assemble.output_refs.contains(&build.object_ref)
        || validation.validated_ir_ref != build.semantic_input_ref
        || validation.format_profile_ref != format.format_profile_ref
        || validation.semantic_profile_ref != format.semantic_profile_ref
        || validation.target_profile_ref != format.target_profile_ref
        || symbol.semantic_profile != format.semantic_profile_ref
    {
        return Err(mismatch(
            "saved symbol, validation, build and object do not establish one producer chain",
        ));
    }
    Ok(())
}

fn check_saved_profiles(
    request: &wire::RequestEnvelope,
    refs: &wire::ValidatedProfileRefs,
    format: &FormatProfile,
    target: &TargetProfile,
    semantic_bytes: &[u8],
) -> Result<(), Failure> {
    let semantic = object_json(semantic_bytes)?;
    if !same_content(&request.format_profile, &refs.format_profile_ref)
        || !same_content(&request.target_profile, &refs.target_profile_ref)
        || !same_content(&format.semantic_profile, &refs.semantic_profile_ref)
        || !same_content(&target.semantic_profile, &refs.semantic_profile_ref)
        || registered_format(format).is_none()
        || semantic["schema"] != "AIC.SemanticProfile/1"
        || semantic["id"] != "AIC"
        || semantic["version"] != "0.2"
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
        return Err(mismatch(
            "saved profile does not match the request and adopted AIC/0.2 native target",
        ));
    }
    Ok(())
}

fn prepare_saved(run: &mut Run, loaded: &Loaded, prior: &ResultEnvelope) -> Result<Saved, Failure> {
    let stage = Stage::RequestCheck;
    let request = &loaded.request;
    let root = &loaded.root;
    if request
        .clauses
        .iter()
        .any(|clause| clause.required && clause.resolution != wire::Resolution::Resolved)
    {
        return Err(Failure::blocked(
            stage,
            "E_REQUIRED_UNRESOLVED",
            "a required request clause is unresolved",
        ));
    }
    let build_bytes = saved_bytes(root, prior, &prior.build_ref, MAX_RECORD_BYTES)?;
    let build: wire::BuildRecord = decode_profile(&build_bytes)?;
    let symbol: wire::SymbolArtifact = decode_saved(root, prior, &prior.selected_symbol_ref)?;
    producer_chain(root, prior, &build, &symbol)?;

    let object = saved_bytes(root, prior, &build.object_ref, MAX_OBJECT_BYTES as u64)?;
    let source = saved_bytes(root, prior, &symbol.raw_source, MAX_SOURCE_BYTES as u64)?;
    let ir = saved_bytes(root, prior, &build.semantic_input_ref, MAX_RECORD_BYTES)?;
    let formal = &build.validated_profile_refs;
    let format_bytes = saved_bytes(root, prior, &formal.format_profile_ref, MAX_PROFILE_BYTES)?;
    let target_bytes = saved_bytes(root, prior, &formal.target_profile_ref, MAX_PROFILE_BYTES)?;
    let semantic_bytes = saved_bytes(root, prior, &formal.semantic_profile_ref, MAX_PROFILE_BYTES)?;
    let format: FormatProfile = wire::decode_format_profile(&format_bytes)
        .map_err(|_| mismatch("invalid saved format profile"))?;
    let registered = registered_format(&format)
        .ok_or_else(|| mismatch("saved symbol codec is not registered"))?;
    if (symbol.format_id.as_str(), symbol.format_version.as_str())
        != (format.format_id.as_str(), format.version.as_str())
    {
        return Err(mismatch("saved symbol does not use its declared codec"));
    }
    for (name, reference, expected) in [
        ("format-schema", &format.schema_ref, registered.schema),
        ("format-parser", &format.parser_ref, registered.parser),
        (
            "format-canonicalizer",
            &format.canonicalizer_ref,
            registered.canonicalizer,
        ),
    ] {
        let bytes = copied(root, prior, name, reference, MAX_PROFILE_BYTES)?;
        if bytes != expected {
            return Err(mismatch("saved codec component changed"));
        }
        run.put(stage, name, "application/octet-stream", &bytes)?;
    }
    let target: TargetProfile = wire::decode_target_profile(&target_bytes)
        .map_err(|_| mismatch("invalid saved target profile"))?;
    check_saved_profiles(request, formal, &format, &target, &semantic_bytes)?;
    let execution = copied(
        root,
        prior,
        "execution-profile.json",
        &request.execution_profile,
        MAX_PROFILE_BYTES,
    )?;
    let original_execution = wire::decode_execution_profile(&execution)
        .map_err(|_| mismatch("invalid saved original execution profile"))?;
    check_saved_output_root(root, &original_execution)?;
    if loaded.execution.profile_id == original_execution.profile_id
        && loaded.execution.version == original_execution.version
        && loaded.execution_bytes != execution
    {
        return Err(mismatch(
            "execution profile reuses its original ID and version with different bytes",
        ));
    }

    let original_source = copied(
        root,
        prior,
        "original-request.txt",
        &request.original_request,
        MAX_RECORD_BYTES,
    )?;
    let original = std::str::from_utf8(&original_source).map_err(|_| {
        Failure::reject(stage, "E_REQUEST_SCHEMA", "saved request text is not UTF-8")
    })?;
    for span in [&request.subject.source_span, &request.goal.source_span]
        .into_iter()
        .chain(request.clauses.iter().map(|clause| &clause.source_span))
        .filter_map(WireValue::as_known)
    {
        if !span.valid_for(&request.original_request, original) {
            return Err(mismatch(
                "saved original request does not match its declared source span",
            ));
        }
    }
    let linker_bytes = copied(
        root,
        prior,
        "linker-profile.json",
        &target.linker_profile,
        MAX_PROFILE_BYTES,
    )?;
    let linker = tool_path(&linker_bytes, "AIC.LinkerProfile/1", &loaded.execution)?;
    let consumer_bytes = copied(
        root,
        prior,
        "consumer-profile.json",
        &target.consumer_profile,
        MAX_PROFILE_BYTES,
    )?;
    let consumer = object_json(&consumer_bytes)?;
    if consumer["schema"] != "AIC.ConsumerProfile/1"
        || consumer["id"] != "AIC_CPP20_ABI_PROBE"
        || consumer["version"] != "1"
    {
        return Err(mismatch(
            "saved consumer profile cannot select the baseline consumer",
        ));
    }
    let input_bytes = copied(
        root,
        prior,
        "input-bank.json",
        &request.verification.input_bank,
        MAX_PROFILE_BYTES,
    )?;
    let inputs = decode_bank(&input_bytes)?;
    let execute_limit = loaded.execution.limits.stages[&Stage::Execute]
        .max_output_bytes
        .0
        .min(loaded.execution.limits.total_artifact_bytes.0);
    if inputs.is_empty() {
        return Err(Failure::reject(
            stage,
            "E_REQUEST_SCHEMA",
            "saved input bank is empty",
        ));
    }
    if (inputs.len() as u64).saturating_mul(21) > execute_limit {
        return Err(Failure::resource(
            stage,
            "saved input bank cannot fit the verification consumer budget",
        ));
    }

    let original_ref = run.put(
        stage,
        "original-request.txt",
        "text/plain; charset=utf-8",
        &original_source,
    )?;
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
    let semantic_ref = run.put(
        stage,
        "semantic-profile.json",
        "application/json",
        &semantic_bytes,
    )?;
    run.put(
        stage,
        "execution-profile.json",
        "application/json",
        &execution,
    )?;
    run.put(
        stage,
        "linker-profile.json",
        "application/json",
        &linker_bytes,
    )?;
    run.put(
        stage,
        "consumer-profile.json",
        "application/json",
        &consumer_bytes,
    )?;
    let input_bank_ref = run.put(stage, "input-bank.json", "application/json", &input_bytes)?;
    let request_plan = load_saved_expectation(
        run,
        loaded,
        prior,
        &request.verification.request_oracle,
        inputs.len(),
        "request",
    )?;
    let (request_oracle, expected, expected_ref, request_oracle_ref) = match request_plan {
        Some((plan, values, expected, plan_ref)) => (Some(plan), Some(values), expected, plan_ref),
        None => (None, None, absent(), absent()),
    };
    let symbol_expected = load_saved_expectation(
        run,
        loaded,
        prior,
        &request.verification.symbol_oracle,
        inputs.len(),
        "symbol",
    )?
    .map(|(_, values, expected, plan_ref)| (values, expected, plan_ref));
    let edit_base = load_edit_base(run, loaded, prior, &symbol, &format, registered.media_type)?;

    // These are retained as profile provenance without contacting the model.
    let model_bytes = copied(
        root,
        prior,
        "model-profile.json",
        &request.model_profile,
        MAX_PROFILE_BYTES,
    )?;
    let model: ModelProfile = wire::decode_model_profile(&model_bytes)
        .map_err(|_| mismatch("invalid saved model profile"))?;
    let template_bytes = copied(
        root,
        prior,
        "prompt-card.txt",
        &model.template_ref,
        MAX_PROFILE_BYTES,
    )?;
    if model.credential_ref.as_known().map(String::as_str) != Some("OPENAI_API_KEY")
        || template_bytes != registered.card
    {
        return Err(mismatch(
            "saved model provenance does not match the registered credential reference and template",
        ));
    }
    let model_ref = run.put(
        stage,
        "model-profile.json",
        "application/json",
        &model_bytes,
    )?;
    let template_ref = run.put(
        stage,
        "prompt-card.txt",
        "text/plain; charset=utf-8",
        &template_bytes,
    )?;
    let source_ref = run.put(stage, registered.name, registered.media_type, &source)?;
    let object_ref = run.put(stage, "output.o", "application/x-elf", &object)?;
    let previous_build_ref = run.put(
        stage,
        "previous-build.json",
        "application/json",
        &build_bytes,
    )?;
    let relation_bytes = saved_bytes(root, prior, &symbol.intent_relation_ref, MAX_RECORD_BYTES)?;
    run.intent_relations = decode_profile(&relation_bytes)?;
    let relation = run.put(
        stage,
        "intent-relations.json",
        "application/json",
        &relation_bytes,
    )?;
    let (normalized, normalization_profile, normalized_ref) =
        copy_normalization(run, loaded, prior, &symbol, &registered)?;
    run.symbol_ref = run.put_json(
        stage,
        "symbol.json",
        &wire::SymbolArtifact {
            raw_source: source_ref.clone(),
            semantic_profile: semantic_ref.clone(),
            intent_relation_ref: relation,
            edit_base: edit_base.as_ref().map(|(_, reference)| reference.clone()),
            normalized_source: normalized_ref,
            normalization_profile,
            ..symbol
        },
    )?;
    run.put_json(
        stage,
        "verified-inputs.json",
        &json!({
            "source_run_id": prior.run_id,
            "source_symbol_ref": prior.selected_symbol_ref,
            "source_object_ref": build.object_ref,
            "preserved_build_record_ref": previous_build_ref,
            "symbol_ref": run.symbol_ref,
            "object_ref": object_ref,
        }),
    )?;
    let prepared = Prepared {
        original_ref,
        format,
        format_ref,
        target_ref,
        semantic_ref,
        model,
        model_ref,
        template_ref,
        operation: request.operation,
        edit_base,
        messages: Vec::new(),
        assembler: PathBuf::new(),
        linker: Some(linker),
        input_bank: Some(inputs),
        input_bank_ref,
        request_oracle,
        expected,
        expected_ref,
        request_oracle_ref,
        symbol_expected,
    };
    Ok(Saved {
        prepared,
        source,
        source_ref,
        normalized,
        ir,
        object,
        object_ref,
    })
}

type SavedExpectation = (OracleReport, Vec<u64>, ContentRef, ContentRef);

fn load_saved_expectation(
    run: &mut Run,
    loaded: &Loaded,
    prior: &ResultEnvelope,
    declared: &ContentRef,
    input_count: usize,
    role: &str,
) -> Result<Option<SavedExpectation>, Failure> {
    if matches!(declared, ContentRef::NotCreated { .. }) {
        return Ok(None);
    }
    let stage = Stage::RequestCheck;
    let plan_slot = format!("{role}-oracle-plan.json");
    let expected_slot = format!("{role}-expected.json");
    let plan_bytes = copied(&loaded.root, prior, &plan_slot, declared, MAX_PROFILE_BYTES)?;
    let plan: OracleReport = decode_profile(&plan_bytes)?;
    if plan.schema != "AIC.OracleReport/1"
        || plan.verdict != Verdict::NotRun
        || !same_content(
            &plan.input_bank_ref,
            &loaded.request.verification.input_bank,
        )
        || !plan
            .assertions
            .iter()
            .all(|assertion| assertion.verdict == Verdict::NotRun)
    {
        return Err(mismatch(
            "saved expectation is not an unexecuted oracle for this input bank",
        ));
    }
    let expected_bytes = copied(
        &loaded.root,
        prior,
        &expected_slot,
        &plan.expected_ref,
        MAX_PROFILE_BYTES,
    )?;
    let values = decode_bank(&expected_bytes)?;
    if input_count != values.len() {
        return Err(mismatch(
            "saved expected output count differs from the input bank",
        ));
    }
    let expected_ref = run.put(stage, &expected_slot, "application/json", &expected_bytes)?;
    let plan_ref = run.put(stage, &plan_slot, "application/json", &plan_bytes)?;
    Ok(Some((plan, values, expected_ref, plan_ref)))
}

fn load_edit_base(
    run: &mut Run,
    loaded: &Loaded,
    prior: &ResultEnvelope,
    symbol: &wire::SymbolArtifact,
    format: &FormatProfile,
    media_type: &str,
) -> Result<Option<(crate::Module, ContentRef)>, Failure> {
    let stage = Stage::RequestCheck;
    match (
        loaded.request.operation,
        loaded.request.edit_contract.as_known(),
        &symbol.edit_base,
    ) {
        (Operation::Generate, None, None) => Ok(None),
        (Operation::Edit | Operation::Repair, Some(contract), Some(base_ref)) => {
            if contract.base_version != format.version
                || !same_content(base_ref, &contract.base_symbol)
            {
                return Err(mismatch(
                    "saved symbol edit base does not match the original contract",
                ));
            }
            let bytes = saved_bytes(&loaded.root, prior, base_ref, MAX_SOURCE_BYTES as u64)?;
            let module = parse_symbol(format, &bytes)
                .map_err(|error| Failure::native(stage, error, absent()))?;
            crate::edit::validate_contract(&module, contract, loaded.request.operation)
                .map_err(|error| edit_failure(stage, error))?;
            let new_base = run.put(stage, "edit-base.raw", media_type, &bytes)?;
            Ok(Some((module, new_base)))
        }
        _ => Err(missing(
            "saved symbol does not bind the required original edit base",
        )),
    }
}

type CopiedNormalization = (Option<Vec<u8>>, Option<ContentRef>, Option<ContentRef>);

fn copy_normalization(
    run: &mut Run,
    loaded: &Loaded,
    prior: &ResultEnvelope,
    symbol: &wire::SymbolArtifact,
    format: &RegisteredFormat,
) -> Result<CopiedNormalization, Failure> {
    match (&symbol.normalized_source, &symbol.normalization_profile) {
        (None, None) => Ok((None, None, None)),
        (Some(source), Some(profile)) => {
            let bytes = saved_bytes(&loaded.root, prior, source, MAX_RECORD_BYTES)?;
            let profile_bytes = saved_bytes(&loaded.root, prior, profile, MAX_PROFILE_BYTES)?;
            let record = object_json(&profile_bytes)?;
            if record["schema"] != "AIC.NormalizationProfile/1"
                || record["id"] != format.normalization_id
                || record["version"] != "1"
            {
                return Err(mismatch("unsupported saved normalization profile"));
            }
            let stage = Stage::RequestCheck;
            let profile = run.put(
                stage,
                "normalization-profile.json",
                "application/json",
                &profile_bytes,
            )?;
            let reference = run.put(stage, "symbol-canonical", format.media_type, &bytes)?;
            Ok((Some(bytes), Some(profile), Some(reference)))
        }
        _ => Err(mismatch(
            "saved normalized symbol and its profile must be paired",
        )),
    }
}

fn validate_saved(run: &mut Run, loaded: &Loaded, saved: &Saved) -> Result<crate::Module, Failure> {
    let stage = Stage::ParseValidate;
    let symbol_ref = run.symbol_ref.clone();
    run.stage(stage, vec![symbol_ref.clone(), saved.source_ref.clone()], |run| {
        let limit = run.native_limits(stage)?;
        let started = Instant::now();
        let module = parse_symbol(&saved.prepared.format, &saved.source).and_then(|module| {
            crate::validate(&module)?;
            Ok(module)
        }).map_err(|error| {
            let phase = validation_phase(error.code);
            let span = error.span.and_then(|span| diagnostic_span(&saved.source, &saved.source_ref, span));
            let mut failure = Failure::native(stage, error, saved.source_ref.clone());
            failure.diagnostic.phase = WireValue::known(phase);
            if let Some(span) = span {
                failure.diagnostic.span = WireValue::known(span);
            }
            failure
        })?;
        let fresh_ir = serde_json::to_vec(&ir_snapshot(&module)).map_err(|_| {
            artifact_mismatch(stage, "could not encode the saved symbol's validated IR")
        })?;
        if saved.ir != fresh_ir {
            return Err(artifact_mismatch(stage, "saved symbol does not yield the exact IR bound to the stored object"));
        }
        if let Some(normalized) = &saved.normalized {
            let canonical = canonical_symbol(&saved.prepared.format, &module)
                .map_err(|error| Failure::native(stage, error, saved.source_ref.clone()))?;
            if canonical != *normalized {
                return Err(artifact_mismatch(stage, "saved normalized symbol does not match its raw bytes and profile"));
            }
        }
        if run.intent_relations.iter().flat_map(|r| &r.symbol_ids_or_spans).any(|location| {
            matches!(location, wire::SymbolLocation::Id { id } if !id_resolves(&module, id))
        }) {
            return Err(artifact_mismatch(stage, "saved intent relationship refers to an undefined identity"));
        }
        if let Some((base, _)) = &saved.prepared.edit_base {
            let contract = loaded.request.edit_contract.as_known().expect("validated saved edit contract");
            let checked = crate::edit::compare_preservation(base, &module, contract, loaded.request.operation);
            let verdict = if checked.is_ok() { Verdict::Pass } else { Verdict::Fail };
            run.request_oracle.assertions.push(assertion(
                "edit_preservation", verdict, "recheck the original structural edit contract",
            ));
            if let Err(error) = checked {
                run.request_oracle.verdict = Verdict::Fail;
                return Err(edit_failure(stage, error));
            }
        }
        if started.elapsed() >= limit.wall {
            return Err(deadline(stage, "saved symbol validation exceeded the declared deadline"));
        }
        let ir_ref = run.put(stage, "validated-ir.json", "application/json", &fresh_ir)?;
        let report = wire::ValidationReport {
            schema: "AIC.ValidationReport/1".into(),
            symbol_ref,
            format_profile_ref: saved.prepared.format_ref.clone(),
            semantic_profile_ref: saved.prepared.semantic_ref.clone(),
            target_profile_ref: saved.prepared.target_ref.clone(),
            phase_results: [
                wire::ValidationPhase::Encoding, wire::ValidationPhase::Lex, wire::ValidationPhase::Parse,
                wire::ValidationPhase::Capacity, wire::ValidationPhase::Type, wire::ValidationPhase::Cfg,
                wire::ValidationPhase::Ssa, wire::ValidationPhase::Phi, wire::ValidationPhase::Target,
            ].into_iter().map(|phase| wire::PhaseResult { phase, status: StageStatus::Pass }).collect(),
            diagnostics: Vec::new(),
            validated_ir_ref: ir_ref.clone(),
        };
        let report_ref = run.put_json(stage, "validation.json", &report)?;
        Ok((module, vec![ir_ref, report_ref]))
    })
}

fn artifact_mismatch(stage: Stage, message: &str) -> Failure {
    Failure::new(
        stage,
        StageStatus::Fail,
        "E_ARTIFACT_HASH",
        DiagnosticClass::Output,
        message,
    )
}

fn deadline(stage: Stage, message: &str) -> Failure {
    Failure::new(
        stage,
        StageStatus::Timeout,
        "E_DEADLINE",
        DiagnosticClass::Limit,
        message,
    )
}

fn check_saved_output_root(root: &Path, original: &ExecutionProfile) -> Result<(), Failure> {
    let original_root = Path::new(&original.allowed_output_root)
        .canonicalize()
        .map_err(|_| missing("the producer's authorized output root is unavailable"))?;
    if root == original_root
        || !root.starts_with(&original_root)
        || original.trust_scope != "TRUSTED_LOCAL_TOOLS"
        || original.durability != Durability::ProcessAtomic
    {
        return Err(mismatch(
            "saved result is outside its authorized local producer root",
        ));
    }
    let saved_directory = root
        .metadata()
        .map_err(|_| missing("the saved run directory is unavailable"))?;
    let process = std::fs::metadata("/proc/self")
        .map_err(|_| missing("cannot determine the owner of the verification process"))?;
    if saved_directory.uid() != process.uid() || saved_directory.permissions().mode() & 0o077 != 0 {
        return Err(mismatch(
            "saved run is not in an owner-private local directory",
        ));
    }
    Ok(())
}
