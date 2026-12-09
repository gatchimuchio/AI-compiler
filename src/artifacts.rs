//! R6 local artifacts: immutable bytes and one process-atomic commit marker.
//!
//! A run owns a new private directory. Readers must enter via the committed
//! manifest, rather than treating a partially written result as a completed run.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::wire::{
    ContentRef, Decimal, HashFinding, HashStatus, ResultEnvelope, WireValue, decode,
};

pub const RESULT_FILE: &str = "result.json";
pub const MANIFEST_FILE: &str = "manifest.json";
const STAGED_MANIFEST: &str = ".manifest.install";
const MANIFEST_SCHEMA: &str = "AIC.ResultManifest/1";
const JSON_MEDIA_TYPE: &str = "application/json";
static RUN_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactErrorKind {
    Missing,
    HashMismatch,
    Conflict,
    Limit,
    NotAllowed,
    Io,
}

#[derive(Debug)]
pub struct ArtifactError {
    pub kind: ArtifactErrorKind,
    pub message: String,
}

impl ArtifactError {
    fn new(kind: ArtifactErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self.kind {
            ArtifactErrorKind::Missing => "E_ARTIFACT_MISSING",
            ArtifactErrorKind::HashMismatch => "E_ARTIFACT_HASH",
            ArtifactErrorKind::Conflict => "E_ARTIFACT_CONFLICT",
            ArtifactErrorKind::Limit => "E_RESOURCE_LIMIT",
            ArtifactErrorKind::NotAllowed => "E_ACTION_NOT_ALLOWED",
            ArtifactErrorKind::Io => "E_RESULT_COMMIT",
        }
    }
}

impl fmt::Display for ArtifactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message)
    }
}

impl std::error::Error for ArtifactError {}

type Result<T> = std::result::Result<T, ArtifactError>;

#[derive(Debug)]
pub struct ArtifactFinding {
    pub current: ContentRef,
    pub hash_finding: Option<HashFinding>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: String,
    run_id: String,
    result: ContentRef,
    artifacts: Vec<ContentRef>,
}

pub struct RunStore {
    directory: PathBuf,
    device: u64,
    inode: u64,
    run_id: String,
    max_total_bytes: u64,
    stored_bytes: u64,
    artifacts: Vec<ContentRef>,
    last_event_seq: Option<u64>,
}

impl RunStore {
    /// Both the permitted root and the requested run directory's parent must
    /// already exist. The run directory itself must not exist.
    pub fn create(
        allowed_output_root: &Path,
        result_dir: &Path,
        max_total_bytes: u64,
    ) -> Result<Self> {
        if max_total_bytes == 0 {
            return Err(ArtifactError::new(
                ArtifactErrorKind::Limit,
                "zero total artifact budget",
            ));
        }
        let root = absolute_path(allowed_output_root)?;
        let directory = absolute_path(result_dir)?;
        if directory == root || !directory.starts_with(&root) {
            return Err(ArtifactError::new(
                ArtifactErrorKind::NotAllowed,
                "run directory must be a child of the permitted output root",
            ));
        }
        let relative = directory
            .strip_prefix(&root)
            .expect("verified output prefix");
        check_relative_path(relative)?;
        let parent = directory.parent().expect("verified child path");
        verify_directory(parent)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| {
            ArtifactError::new(
                ArtifactErrorKind::Io,
                "system time is before the Unix epoch",
            )
        })?;
        let sequence = RUN_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let run_id = format!(
            "run-{:x}-{:x}-{sequence:x}",
            now.as_nanos(),
            std::process::id()
        );
        DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|err| write_error("cannot create a new run directory", err))?;
        let metadata = verify_directory(&directory)?;
        if metadata.permissions().mode() & 0o077 != 0 {
            let cleanup = fs::remove_dir(&directory);
            let detail = match cleanup {
                Ok(()) => {
                    "the output filesystem did not enforce private run directory permissions".into()
                }
                Err(error) => format!(
                    "private mode unavailable and empty run directory remains at {}: {error}",
                    directory.display()
                ),
            };
            return Err(ArtifactError::new(ArtifactErrorKind::NotAllowed, detail));
        }
        Ok(Self {
            directory,
            device: metadata.dev(),
            inode: metadata.ino(),
            run_id,
            max_total_bytes,
            stored_bytes: 0,
            artifacts: Vec::new(),
            last_event_seq: None,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.directory
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn artifacts(&self) -> &[ContentRef] {
        &self.artifacts
    }

    pub fn put(&mut self, name: &str, media_type: &str, bytes: &[u8]) -> Result<ContentRef> {
        if name.len() > 64
            || name.is_empty()
            || !name.as_bytes()[0].is_ascii_alphanumeric()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            || matches!(name, RESULT_FILE | MANIFEST_FILE)
            || name.starts_with("event-")
            || media_type.trim().is_empty()
        {
            return Err(ArtifactError::new(
                ArtifactErrorKind::NotAllowed,
                "invalid artifact name or media type",
            ));
        }
        self.put_slot(name, media_type, bytes)
    }

    fn put_slot(&mut self, name: &str, media_type: &str, bytes: &[u8]) -> Result<ContentRef> {
        self.ensure_open()?;
        ensure_budget(self.stored_bytes, bytes.len() as u64, self.max_total_bytes)?;
        let reference = self.make_ref(name, media_type, bytes);
        self.write_verified(name, bytes, &reference)?;
        self.stored_bytes += bytes.len() as u64;
        self.artifacts.push(reference.clone());
        Ok(reference)
    }

    /// Each event occupies its own immutable slot so a reader never observes a
    /// previously hashed event file changing as subsequent events are appended.
    pub fn append_event(&mut self, sequence: u64, bytes: &[u8]) -> Result<ContentRef> {
        if self
            .last_event_seq
            .is_some_and(|previous| sequence <= previous)
        {
            return Err(ArtifactError::new(
                ArtifactErrorKind::Conflict,
                "event order must be strictly increasing",
            ));
        }
        let reference = self.put_slot(
            &format!("event-{sequence:020}.json"),
            JSON_MEDIA_TYPE,
            bytes,
        )?;
        self.last_event_seq = Some(sequence);
        Ok(reference)
    }

    /// Finalize the ResultEnvelope and publish its manifest with exclusive
    /// creation. A failed finish leaves a recognizable uncommitted directory.
    pub fn commit(&self, bytes: &[u8]) -> Result<ContentRef> {
        self.ensure_open()?;
        ensure_budget(self.stored_bytes, bytes.len() as u64, self.max_total_bytes)?;
        validate_result(bytes, &self.run_id, &self.artifacts)?;
        for reference in &self.artifacts {
            read_ref(&self.directory, reference, self.max_total_bytes)?;
        }

        let result_ref = self.make_ref(RESULT_FILE, JSON_MEDIA_TYPE, bytes);
        let manifest_bytes = serde_json::to_vec(&Manifest {
            schema: MANIFEST_SCHEMA.into(),
            run_id: self.run_id.clone(),
            result: result_ref.clone(),
            artifacts: self.artifacts.clone(),
        })
        .map_err(|_| ArtifactError::new(ArtifactErrorKind::Io, "cannot encode result manifest"))?;
        ensure_budget(
            self.stored_bytes + bytes.len() as u64,
            manifest_bytes.len() as u64,
            self.max_total_bytes,
        )?;
        let manifest_ref = self.make_ref(STAGED_MANIFEST, JSON_MEDIA_TYPE, &manifest_bytes);
        self.write_verified(RESULT_FILE, bytes, &result_ref)?;
        self.write_verified(STAGED_MANIFEST, &manifest_bytes, &manifest_ref)?;
        self.ensure_open()?;
        let staged = self.directory.join(STAGED_MANIFEST);
        // POSIX link creates the destination atomically and fails on EEXIST,
        // unlike a normal rename that can replace an existing committed file.
        fs::hard_link(&staged, self.directory.join(MANIFEST_FILE))
            .map_err(|err| write_error("cannot install the committed manifest", err))?;
        if let Err(error) = fs::remove_file(&staged) {
            eprintln!(
                "warning: committed manifest has a retained staging link at {}: {error}",
                staged.display()
            );
        }

        let absolute_location = self.directory.join(RESULT_FILE);
        let absolute_location = absolute_location
            .to_str()
            .expect("run directory UTF-8 checked at create");
        let mut result_ref = result_ref;
        if let ContentRef::Present { location, .. } = &mut result_ref {
            *location = absolute_location.to_owned();
        }
        Ok(result_ref)
    }

    fn ensure_open(&self) -> Result<()> {
        let metadata = verify_directory(&self.directory)?;
        if metadata.dev() != self.device
            || metadata.ino() != self.inode
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err(ArtifactError::new(
                ArtifactErrorKind::Conflict,
                "owned run directory changed",
            ));
        }
        match fs::symlink_metadata(self.directory.join(MANIFEST_FILE)) {
            Ok(_) => Err(ArtifactError::new(
                ArtifactErrorKind::Conflict,
                "run already has a committed manifest",
            )),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(write_error("cannot check manifest slot", err)),
        }
    }

    fn make_ref(&self, name: &str, media_type: &str, bytes: &[u8]) -> ContentRef {
        ContentRef::Present {
            artifact_id: format!("{}:{name}", self.run_id),
            media_type: media_type.to_owned(),
            size_bytes: Decimal(bytes.len() as u64),
            sha256: sha256(bytes),
            location: name.to_owned(),
        }
    }

    fn write_verified(&self, name: &str, bytes: &[u8], reference: &ContentRef) -> Result<()> {
        let path = self.directory.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|err| write_error("cannot create a new artifact", err))?;
        let write_result = file.write_all(bytes).and_then(|()| file.flush());
        drop(file);
        let result = write_result
            .map_err(|err| write_error("cannot write complete artifact bytes", err))
            .and_then(|()| read_ref(&self.directory, reference, self.max_total_bytes).map(|_| ()));
        if result.is_err() {
            if let Err(error) = fs::remove_file(&path) {
                eprintln!(
                    "warning: incomplete artifact remains at {}: {error}",
                    path.display()
                );
            }
        }
        result
    }
}

/// Read a CLI-selected path without following symlink components or reading
/// more than the caller's declared budget.
pub fn read_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let path = absolute_path(path)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if name.is_empty() || protected_name(name) {
        return Err(ArtifactError::new(
            ArtifactErrorKind::NotAllowed,
            "not a permitted input file",
        ));
    }
    let parent = path.parent().expect("verified file path");
    verify_directory(parent)?;
    read_bounded(&path, max_bytes, None)
}

/// Resolve a local immutable reference relative to the directory of its
/// enclosing bundle. A result from another bundle must be opened explicitly.
pub fn read_ref(bundle_root: &Path, reference: &ContentRef, max_bytes: u64) -> Result<Vec<u8>> {
    let ContentRef::Present {
        size_bytes,
        sha256: expected_hash,
        location,
        ..
    } = reference
    else {
        return Err(ArtifactError::new(
            ArtifactErrorKind::Missing,
            "artifact has no retrievable bytes",
        ));
    };
    let path = artifact_path(bundle_root, location)?;
    let bytes = read_bounded(&path, max_bytes, Some(size_bytes.0))?;
    if sha256(&bytes) != *expected_hash {
        return Err(ArtifactError::new(
            ArtifactErrorKind::HashMismatch,
            "artifact SHA-256 differs from its reference",
        ));
    }
    Ok(bytes)
}

/// Open a committed result only. The marker authenticates neither author nor
/// provenance; it establishes the local process-atomic publication boundary.
pub fn read_result(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let path = absolute_path(path)?;
    if path.file_name().is_none_or(|name| name != RESULT_FILE) {
        return Err(ArtifactError::new(
            ArtifactErrorKind::NotAllowed,
            "expected a result.json path in a committed run",
        ));
    }
    let directory = path.parent().expect("verified result path");
    verify_directory(directory)?;
    let result_metadata = fs::symlink_metadata(&path)
        .map_err(|error| read_error("cannot check requested result file", error))?;
    if !result_metadata.file_type().is_file() {
        return Err(ArtifactError::new(
            ArtifactErrorKind::NotAllowed,
            "result must be a regular non-symlink file",
        ));
    }
    let manifest_bytes = read_file(&directory.join(MANIFEST_FILE), max_bytes).map_err(|error| {
        if error.kind == ArtifactErrorKind::Missing {
            ArtifactError::new(ArtifactErrorKind::Io, "result has no committed manifest")
        } else {
            error
        }
    })?;
    let manifest: Manifest = decode(&manifest_bytes).map_err(|_| {
        ArtifactError::new(
            ArtifactErrorKind::HashMismatch,
            "committed manifest is not valid wire data",
        )
    })?;
    if manifest.schema != MANIFEST_SCHEMA
        || manifest.result.present_location() != Some(RESULT_FILE)
        || manifest.run_id.is_empty()
    {
        return Err(ArtifactError::new(
            ArtifactErrorKind::HashMismatch,
            "committed manifest has an unexpected schema or result slot",
        ));
    }
    let bytes = read_ref(directory, &manifest.result, max_bytes)?;
    validate_result(&bytes, &manifest.run_id, &manifest.artifacts).map_err(|_| {
        ArtifactError::new(
            ArtifactErrorKind::HashMismatch,
            "result does not agree with the committed manifest",
        )
    })?;
    Ok(bytes)
}

pub fn inspect_ref(bundle_root: &Path, reference: &ContentRef, max_bytes: u64) -> ArtifactFinding {
    let ContentRef::Present {
        artifact_id,
        media_type,
        size_bytes,
        sha256,
        location,
    } = reference
    else {
        let (status, expected, reason) = match reference {
            ContentRef::HashOnly { sha256, reason, .. } => (
                HashStatus::NotChecked,
                WireValue::known(sha256.clone()),
                reason.clone(),
            ),
            ContentRef::Missing { sha256, reason, .. } => {
                (HashStatus::Missing, sha256.clone(), reason.clone())
            }
            _ => {
                return ArtifactFinding {
                    current: reference.clone(),
                    hash_finding: None,
                };
            }
        };
        return ArtifactFinding {
            current: reference.clone(),
            hash_finding: reference.artifact_id().map(|id| HashFinding {
                artifact_id: id.to_owned(),
                status,
                expected_sha256: expected,
                observed_sha256: WireValue::not_applicable("reference has no retrievable bytes"),
                reason: WireValue::known(reason),
            }),
        };
    };
    let observed = artifact_path(bundle_root, location)
        .and_then(|path| read_bounded(&path, max_bytes, None))
        .map(|bytes| (bytes.len() as u64, crate::artifacts::sha256(&bytes)));
    let (status, observed_hash, reason) = match observed {
        Ok((size, observed_hash)) if size == size_bytes.0 && observed_hash == *sha256 => {
            return ArtifactFinding {
                current: reference.clone(),
                hash_finding: Some(HashFinding {
                    artifact_id: artifact_id.clone(),
                    status: HashStatus::Match,
                    expected_sha256: WireValue::known(sha256.clone()),
                    observed_sha256: WireValue::known(observed_hash),
                    reason: WireValue::not_applicable("recorded and current bytes match"),
                }),
            };
        }
        Ok((_, observed_hash)) => (
            HashStatus::Mismatch,
            WireValue::known(observed_hash),
            "current bytes differ from the recorded size or SHA-256".to_owned(),
        ),
        Err(error) => {
            let status = if error.kind == ArtifactErrorKind::Missing {
                HashStatus::Missing
            } else {
                HashStatus::NotChecked
            };
            (
                status,
                WireValue::unknown("could not read the recorded artifact"),
                error.message,
            )
        }
    };
    ArtifactFinding {
        current: ContentRef::Missing {
            artifact_id: artifact_id.clone(),
            reason: reason.clone(),
            sha256: WireValue::known(sha256.clone()),
            size_bytes: WireValue::known(*size_bytes),
            media_type: WireValue::known(media_type.clone()),
            last_location: WireValue::known(location.clone()),
        },
        hash_finding: Some(HashFinding {
            artifact_id: artifact_id.clone(),
            status,
            expected_sha256: WireValue::known(sha256.clone()),
            observed_sha256: observed_hash,
            reason: WireValue::known(reason),
        }),
    }
}

pub fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn validate_result(bytes: &[u8], run_id: &str, artifacts: &[ContentRef]) -> Result<()> {
    let result: ResultEnvelope = decode(bytes).map_err(|_| {
        ArtifactError::new(
            ArtifactErrorKind::Io,
            "cannot decode result envelope for commit",
        )
    })?;
    if result.schema != "AIC.Result/1"
        || result.run_id != run_id
        || result.artifacts.as_slice() != artifacts
    {
        return Err(ArtifactError::new(
            ArtifactErrorKind::Conflict,
            "result schema, run ID or artifact list does not match this run",
        ));
    }

    let index: BTreeMap<_, _> = artifacts
        .iter()
        .filter_map(|reference| reference.artifact_id().map(|id| (id, reference)))
        .collect();
    if index.len() != artifacts.len() {
        return Err(ArtifactError::new(
            ArtifactErrorKind::Conflict,
            "manifest has missing or duplicate artifact IDs",
        ));
    }
    let require_slot = |reference: &ContentRef| {
        if let ContentRef::Present { artifact_id, .. } = reference {
            if index.get(artifact_id.as_str()).copied() != Some(reference) {
                return Err(ArtifactError::new(
                    ArtifactErrorKind::Conflict,
                    "result refers to a present artifact outside its committed artifact list",
                ));
            }
        }
        Ok(())
    };
    for reference in [
        &result.request_ref,
        &result.selected_symbol_ref,
        &result.build_ref,
        &result.consumer_ref,
    ] {
        require_slot(reference)?;
    }
    for attempt in &result.attempts {
        require_slot(&attempt.generation_ref)?;
        require_slot(&attempt.original_edit_base)?;
        require_slot(&attempt.repair_candidate_ref)?;
    }
    for stage in result.stage_results.iter().chain(
        result
            .attempts
            .iter()
            .flat_map(|attempt| &attempt.stage_results),
    ) {
        for reference in stage.input_refs.iter().chain(&stage.output_refs) {
            require_slot(reference)?;
        }
        for diagnostic in &stage.diagnostics {
            require_slot(&diagnostic.source_ref)?;
            if let Some(span) = diagnostic.span.as_known() {
                require_slot(&span.source_ref)?;
            }
        }
    }
    for oracle in [&result.symbol_semantics, &result.request_semantics] {
        for reference in [
            &oracle.source_ref,
            &oracle.input_bank_ref,
            &oracle.expected_ref,
            &oracle.observed_ref,
        ] {
            require_slot(reference)?;
        }
    }
    if let Some(resume) = result.resume_condition.as_known() {
        for reference in &resume.required_inputs {
            require_slot(reference)?;
        }
    }
    Ok(())
}

fn ensure_budget(used: u64, additional: u64, limit: u64) -> Result<()> {
    if used
        .checked_add(additional)
        .is_none_or(|total| total > limit)
    {
        return Err(ArtifactError::new(
            ArtifactErrorKind::Limit,
            "run total artifact byte budget exceeded",
        ));
    }
    Ok(())
}

fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.as_os_str().is_empty()
        || path.to_str().is_none()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(ArtifactError::new(
            ArtifactErrorKind::NotAllowed,
            "invalid, non-UTF-8 or traversing filesystem path",
        ));
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|err| read_error("cannot resolve current working directory", err))?
            .join(path)
    };
    if absolute.to_str().is_none() {
        return Err(ArtifactError::new(
            ArtifactErrorKind::NotAllowed,
            "resolved path is not UTF-8",
        ));
    }
    // Normalize lexical '.' before comparisons, without traversing symlinks.
    Ok(absolute.components().collect())
}

fn check_relative_path(path: &Path) -> Result<()> {
    let raw = path.to_str().unwrap_or_default();
    if raw.is_empty() || raw.contains(['\\', ':', '\0']) || !path.components().all(|part| {
        matches!(part, Component::Normal(name) if name.to_str().is_some_and(|name| !protected_name(name)))
    }) {
        return Err(ArtifactError::new(ArtifactErrorKind::NotAllowed, "artifact location must be a safe bundle-relative path"));
    }
    Ok(())
}

fn protected_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == ".env"
        || name.starts_with(".env.")
        || matches!(name.as_str(), ".git" | ".ssh" | ".aws" | ".gnupg")
}

fn artifact_path(bundle_root: &Path, location: &str) -> Result<PathBuf> {
    let relative = Path::new(location);
    check_relative_path(relative)?;
    let path = absolute_path(bundle_root)?.join(relative);
    verify_directory(path.parent().expect("verified artifact path"))?;
    Ok(path)
}

fn verify_directory(path: &Path) -> Result<Metadata> {
    let mut prefix = PathBuf::new();
    let mut last = None;
    for part in path.components() {
        prefix.push(part);
        let metadata = fs::symlink_metadata(&prefix)
            .map_err(|err| read_error("cannot check directory", err))?;
        if !metadata.file_type().is_dir() {
            return Err(ArtifactError::new(
                ArtifactErrorKind::NotAllowed,
                "symlink or non-directory path component",
            ));
        }
        last = Some(metadata);
    }
    last.ok_or_else(|| ArtifactError::new(ArtifactErrorKind::NotAllowed, "missing directory path"))
}

fn read_bounded(path: &Path, max_bytes: u64, expected_bytes: Option<u64>) -> Result<Vec<u8>> {
    if expected_bytes.is_some_and(|size| size > max_bytes) {
        return Err(ArtifactError::new(
            ArtifactErrorKind::Limit,
            "declared artifact exceeds byte budget",
        ));
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|err| read_error("cannot inspect artifact", err))?;
    if !metadata.file_type().is_file() {
        return Err(ArtifactError::new(
            ArtifactErrorKind::NotAllowed,
            "artifact must be a regular non-symlink file",
        ));
    }
    check_size(metadata.len(), max_bytes, expected_bytes)?;
    let file = open_regular(path)?;
    let opened = file
        .metadata()
        .map_err(|err| read_error("cannot inspect open artifact", err))?;
    if !opened.is_file() || opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
        return Err(ArtifactError::new(
            ArtifactErrorKind::Conflict,
            "artifact changed during open",
        ));
    }
    check_size(opened.len(), max_bytes, expected_bytes)?;
    let mut bytes = Vec::new();
    file.take(expected_bytes.unwrap_or(max_bytes).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| read_error("cannot read artifact bytes", err))?;
    check_size(bytes.len() as u64, max_bytes, expected_bytes)?;
    Ok(bytes)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn open_regular(path: &Path) -> Result<File> {
    // Linux x86-64 O_NOFOLLOW and O_NONBLOCK. These protect the final path
    // component even if it is replaced after the metadata check.
    const O_NOFOLLOW: i32 = 0o400000;
    const O_NONBLOCK: i32 = 0o4000;
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|err| read_error("cannot open artifact", err))
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn open_regular(_path: &Path) -> Result<File> {
    Err(ArtifactError::new(
        ArtifactErrorKind::NotAllowed,
        "safe artifact open requires Linux x86-64",
    ))
}

fn check_size(size: u64, limit: u64, expected: Option<u64>) -> Result<()> {
    if expected.is_some_and(|expected| size != expected) {
        return Err(ArtifactError::new(
            ArtifactErrorKind::HashMismatch,
            "artifact byte size differs from its reference",
        ));
    }
    if size > limit {
        return Err(ArtifactError::new(
            ArtifactErrorKind::Limit,
            "artifact exceeds byte budget",
        ));
    }
    Ok(())
}

fn read_error(operation: &str, err: io::Error) -> ArtifactError {
    let kind = if err.kind() == io::ErrorKind::NotFound {
        ArtifactErrorKind::Missing
    } else {
        ArtifactErrorKind::Io
    };
    ArtifactError::new(kind, format!("{operation}: {err}"))
}

fn write_error(operation: &str, err: io::Error) -> ArtifactError {
    let kind = if err.kind() == io::ErrorKind::AlreadyExists {
        ArtifactErrorKind::Conflict
    } else {
        ArtifactErrorKind::Io
    };
    ArtifactError::new(kind, format!("{operation}: {err}"))
}
