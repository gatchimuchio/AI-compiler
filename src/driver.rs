use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::diagnostic::{Diagnostic, Result};
use crate::elf::verify_elf64_rel_x86_64_bytes;
use crate::ir::Module;
use crate::limits::{MAX_ASSEMBLER_RUNTIME_SECONDS, MAX_ASSEMBLER_STREAM_BYTES, MAX_OBJECT_BYTES};
use crate::parser::parse;
use crate::validate::validate;
use crate::x86_64::emit_validated_assembly;

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub(crate) struct TempDirectory(pub(crate) PathBuf);

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Compile with process-atomic publication under a single-writer assumption.
/// A change observed at the destination before rename prevents replacement.
pub fn compile_object(input: &[u8], target: &str, output: &Path) -> Result<()> {
    compile_object_with_assembler(input, target, output, OsStr::new("as"))
}

/// Limits applied to one native pipeline stage. File limits bound the bytes
/// accepted after reading, not the child process's temporary disk allocation.
#[derive(Clone, Copy, Debug)]
pub struct NativeLimits {
    pub wall: Duration,
    pub max_output_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct ToolIdentity {
    pub path: PathBuf,
    pub version: String,
    pub sha256: String,
}

#[derive(Debug)]
pub struct NativeBuild {
    pub assembly: Vec<u8>,
    pub object: Vec<u8>,
    pub assembler: ToolIdentity,
    pub argv: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Generate a native object inside the caller's run directory and retain the
/// exact input assembly and guarded object bytes from the same invocation.
pub fn build_native(
    module: &Module,
    target: &str,
    assembler: &Path,
    work_dir: &Path,
    limits: NativeLimits,
) -> Result<NativeBuild> {
    if target != "x86_64-linux-gnu" {
        return Err(Diagnostic::global("E_TARGET", "supported target is x86_64-linux-gnu"));
    }
    let mut stage = NativeStage::new(limits)?;
    let validated = validate(module)?;
    let assembly = emit_validated_assembly(module, &validated)?.into_bytes();
    stage.charge(assembly.len())?;

    let mut environment = native_environment();
    // GNU as does not spawn a separate tool from PATH.
    environment.remove("PATH");
    let assembler = stage.identify_tool(assembler, "GNU assembler", &environment)?;
    if !assembler.version.starts_with("GNU assembler") {
        return Err(Diagnostic::global("E_TOOL", "selected assembler does not identify itself as GNU assembler"));
    }
    let root = fs::canonicalize(work_dir)
        .map_err(|error| Diagnostic::global("E_OUTPUT", format!("could not resolve build directory: {error}")))?;
    let temporary = reserve_native_directory(&root)?;
    let assembly_path = temporary.0.join("input.s");
    let object_path = temporary.0.join("output.o");
    write_file(&assembly_path, &assembly)?;
    let args = assembler_arguments(&assembly_path, &object_path);
    let mut command = native_command(&assembler.path, &environment);
    command.current_dir(&temporary.0).args(args);
    let argv = command_argv(&command)?;
    let output = stage.run(
        &mut command,
        "GNU assembler",
        Stdio::null(),
        Some(MAX_ASSEMBLER_STREAM_BYTES),
    )?.completed("GNU assembler")?;
    stage.check_tool(&assembler)?;
    let object = read_elf_object(&object_path, stage.bytes_left().min(MAX_OBJECT_BYTES))?;
    stage.charge(object.len())?;
    Ok(NativeBuild {
        assembly,
        object,
        assembler,
        argv,
        environment,
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

fn assembler_arguments<'a>(assembly: &'a Path, object: &'a Path) -> [&'a OsStr; 5] {
    [OsStr::new("--64"), OsStr::new("-march=generic64"), OsStr::new("-o"), object.as_os_str(), assembly.as_os_str()]
}

fn compile_object_with_assembler(
    input: &[u8],
    target: &str,
    output: &Path,
    assembler: &OsStr,
) -> Result<()> {
    compile_object_with_assembler_runtime_limit(
        input,
        target,
        output,
        assembler,
        Duration::from_secs(MAX_ASSEMBLER_RUNTIME_SECONDS),
    )
}

fn compile_object_with_assembler_runtime_limit(
    input: &[u8],
    target: &str,
    output: &Path,
    assembler: &OsStr,
    runtime_limit: Duration,
) -> Result<()> {
    let module = parse(input)?;
    let validated = validate(&module)?;
    if target != "x86_64-linux-gnu" {
        return Err(Diagnostic::global(
            "E_TARGET",
            "supported target is x86_64-linux-gnu",
        ));
    }
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.is_dir() {
        return Err(Diagnostic::global(
            "E_OUTPUT",
            "output directory does not exist",
        ));
    }
    let expected_output = observe_output(output)?;
    verify_gnu_assembler(assembler, runtime_limit)?;
    let assembly = emit_validated_assembly(&module, &validated)?;
    let temporary = reserve_temp_directory(parent)?;
    let assembly_path = temporary.0.join("input.s");
    let object_path = temporary.0.join("output.o");
    write_file(&assembly_path, assembly.as_bytes())?;

    let result = run_bounded_tool(
        Command::new(assembler)
            .args(assembler_arguments(&assembly_path, &object_path)),
        "GNU assembler",
        MAX_ASSEMBLER_STREAM_BYTES,
        runtime_limit,
    )?;
    if !result.status.success() {
        let stderr = String::from_utf8_lossy(&result.stderr);
        let stderr = stderr.trim();
        let detail = if stderr.is_empty() {
            format!("GNU assembler exited with {}", result.status)
        } else {
            format!("GNU assembler exited with {}: {stderr}", result.status)
        };
        return Err(Diagnostic::global("E_TOOL", detail));
    }
    verify_elf64_rel_x86_64(&object_path)?;
    // The compatibility entry assumes a single writer. This check detects
    // changes we can observe before rename; it is not an atomic compare and
    // swap or protection against a writer acting after the observation.
    let current_output = observe_output(output).map_err(|error| {
        Diagnostic::global(
            "E_ARTIFACT_CONFLICT",
            format!("cannot confirm the expected output before replacement: {error}"),
        )
    })?;
    if current_output != expected_output {
        return Err(Diagnostic::global(
            "E_ARTIFACT_CONFLICT",
            "output changed during compilation; refusing replacement",
        ));
    }
    fs::rename(&object_path, output).map_err(|error| {
        Diagnostic::global(
            "E_OUTPUT",
            format!("could not atomically install output object: {error}"),
        )
    })?;
    Ok(())
}

#[derive(PartialEq, Eq)]
enum OutputVersion {
    Absent,
    Regular(String),
    Symlink(String),
}

fn observe_output(path: &Path) -> Result<OutputVersion> {
    let unavailable = |error| {
        Diagnostic::global("E_OUTPUT", format!("could not observe existing output: {error}"))
    };
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(OutputVersion::Absent),
        Err(error) => return Err(unavailable(error)),
    };
    let changed = || {
        Diagnostic::global("E_ARTIFACT_CONFLICT", "output changed while reading its expected version")
    };
    let version = if before.is_file() {
        if before.len() > MAX_OBJECT_BYTES as u64 {
            return Err(Diagnostic::global("E_OUTPUT", "existing output exceeds the object byte limit"));
        }
        let mut options = OpenOptions::new();
        options.read(true);
        // Avoid following a swapped symlink or waiting on a swapped FIFO
        // when opening the final path component on the adopted host.
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        options.custom_flags(0o400000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK
        let file = options.open(path).map_err(unavailable)?;
        let opened = file.metadata().map_err(unavailable)?;
        if !opened.is_file() || !same_output_observation(&before, &opened) {
            return Err(changed());
        }
        let mut bytes = Vec::new();
        file.take((MAX_OBJECT_BYTES + 1) as u64).read_to_end(&mut bytes).map_err(unavailable)?;
        if bytes.len() as u64 != before.len() {
            return Err(changed());
        }
        OutputVersion::Regular(sha256(&bytes))
    } else if before.file_type().is_symlink() {
        // rename replaces the symlink entry, so observe its link text and
        // never read or modify the referenced target.
        let target = fs::read_link(path).map_err(unavailable)?;
        OutputVersion::Symlink(sha256(target.as_os_str().as_encoded_bytes()))
    } else {
        return Err(Diagnostic::global("E_OUTPUT", "existing output is not a regular file or symlink"));
    };
    let after = fs::symlink_metadata(path).map_err(unavailable)?;
    if !same_output_observation(&before, &after) {
        return Err(changed());
    }
    Ok(version)
}

fn same_output_observation(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.mode() == after.mode()
        && before.len() == after.len()
        && before.mtime() == after.mtime()
        && before.mtime_nsec() == after.mtime_nsec()
        && before.ctime() == after.ctime()
        && before.ctime_nsec() == after.ctime_nsec()
}

fn verify_gnu_assembler(assembler: &OsStr, runtime_limit: Duration) -> Result<()> {
    let output = run_bounded_tool(
        Command::new(assembler).env("LC_ALL", "C").arg("--version"),
        "GNU assembler version query",
        MAX_ASSEMBLER_STREAM_BYTES,
        runtime_limit,
    )?;
    if !output.status.success() {
        return Err(Diagnostic::global(
            "E_TOOL",
            format!("GNU assembler version query exited with {}", output.status),
        ));
    }
    let banner = String::from_utf8_lossy(&output.stdout);
    if !banner
        .lines()
        .next()
        .is_some_and(|line| line.starts_with("GNU assembler"))
    {
        return Err(Diagnostic::global(
            "E_TOOL",
            "selected assembler does not identify itself as GNU assembler",
        ));
    }
    Ok(())
}

fn read_available(
    stream: &mut UnixStream,
    captured: &mut Vec<u8>,
    stream_name: &str,
    operation: &str,
    limit: usize,
    check_time: impl Fn() -> Result<()>,
) -> Result<bool> {
    loop {
        check_time()?;
        let remaining = limit
            .checked_add(1)
            .and_then(|bound| bound.checked_sub(captured.len()))
            .ok_or_else(|| {
                Diagnostic::global(
                    "E_LIMIT",
                    format!("{operation} {stream_name} exceeded the {limit}-byte capture limit"),
                )
            })?;
        if remaining == 0 {
            return Err(Diagnostic::global(
                "E_LIMIT",
                format!("{operation} {stream_name} exceeded the {limit}-byte capture limit"),
            ));
        }
        let mut chunk = [0u8; 4096];
        let read_limit = remaining.min(chunk.len());
        match stream.read(&mut chunk[..read_limit]) {
            Ok(0) => return Ok(true),
            Ok(count) => {
                let capture_count = count.min(limit.saturating_sub(captured.len()));
                captured.extend_from_slice(&chunk[..capture_count]);
                if capture_count < count {
                    return Err(Diagnostic::global(
                        "E_LIMIT",
                        format!(
                            "{operation} {stream_name} exceeded the {limit}-byte capture limit"
                        ),
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(Diagnostic::global(
                    "E_TOOL",
                    format!("could not read {operation} {stream_name}: {error}"),
                ));
            }
        }
    }
}

fn run_bounded_tool(
    command: &mut Command,
    operation: &str,
    stream_limit: usize,
    runtime_limit: Duration,
) -> Result<Output> {
    observe_tool(
        command,
        operation,
        Stdio::null(),
        stream_limit,
        None,
        runtime_limit,
        "E_TOOL",
    )?.into_output()
}

pub(crate) struct ProcessObservation {
    pub(crate) status: Option<ExitStatus>,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
    pub(crate) failure: Option<Diagnostic>,
    pub(crate) termination_confirmed: bool,
}

impl ProcessObservation {
    fn into_output(self) -> Result<Output> {
        if let Some(failure) = self.failure {
            return Err(failure);
        }
        let status = self.status.ok_or_else(|| Diagnostic::global("E_TOOL", "child status unavailable"))?;
        Ok(Output { status, stdout: self.stdout, stderr: self.stderr })
    }

    pub(crate) fn completed(self, operation: &str) -> Result<Output> {
        let output = self.into_output()?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr);
            return Err(Diagnostic::global("E_TOOL", format!("{operation} exited with {}: {}", output.status, detail.trim())));
        }
        Ok(output)
    }
}

fn observe_tool(
    command: &mut Command,
    operation: &str,
    stdin: Stdio,
    stream_limit: usize,
    combined_limit: Option<usize>,
    runtime_limit: Duration,
    timeout_code: &'static str,
) -> Result<ProcessObservation> {
    let (mut stdout, child_stdout) = UnixStream::pair().map_err(|error| {
        Diagnostic::global(
            "E_TOOL",
            format!("could not capture {operation} stdout: {error}"),
        )
    })?;
    let (mut stderr, child_stderr) = UnixStream::pair().map_err(|error| {
        Diagnostic::global(
            "E_TOOL",
            format!("could not capture {operation} stderr: {error}"),
        )
    })?;
    stdout.set_nonblocking(true).map_err(|error| {
        Diagnostic::global(
            "E_TOOL",
            format!("could not configure {operation} stdout: {error}"),
        )
    })?;
    stderr.set_nonblocking(true).map_err(|error| {
        Diagnostic::global(
            "E_TOOL",
            format!("could not configure {operation} stderr: {error}"),
        )
    })?;
    let stdout_fd: OwnedFd = child_stdout.into();
    let stderr_fd: OwnedFd = child_stderr.into();
    let mut child = command
        .stdin(stdin)
        .stdout(Stdio::from(stdout_fd))
        .stderr(Stdio::from(stderr_fd))
        .spawn()
        .map_err(|error| {
            Diagnostic::global("E_TOOL", format!("could not start {operation}: {error}"))
        })?;

    let started = Instant::now();
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let stream_cap = |other_size| {
        stream_limit.min(combined_limit.map_or(usize::MAX, |cap| cap.saturating_sub(other_size)))
    };
    let timeout = || {
        Diagnostic::global(
            timeout_code,
            format!(
                "{operation} exceeded the runtime limit ({} ms)",
                runtime_limit.as_millis()
            ),
        )
    };
    let check_time = || {
        // The legacy tool capture has a small per-stream cap and retains
        // its existing polling behavior. A run profile may have a larger
        // budget, so also check its deadline inside the drain.
        if combined_limit.is_some() && started.elapsed() >= runtime_limit {
            return Err(timeout());
        }
        Ok(())
    };
    let error = loop {
        if !stdout_eof {
            stdout_eof = match read_available(
                &mut stdout,
                &mut stdout_bytes,
                "stdout",
                operation,
                stream_cap(stderr_bytes.len()),
                check_time,
            ) {
                Ok(done) => done,
                Err(error) => break error,
            };
        }

        if !stderr_eof {
            stderr_eof = match read_available(
                &mut stderr,
                &mut stderr_bytes,
                "stderr",
                operation,
                stream_cap(stdout_bytes.len()),
                check_time,
            ) {
                Ok(done) => done,
                Err(error) => break error,
            };
        }

        let status = match child.try_wait() {
            Ok(status) => status,
            Err(error) => break Diagnostic::global("E_TOOL", format!("could not inspect {operation} status: {error}")),
        };
        if let Some(status) = status {
            // Read currently available bytes after exit; inherited descendant streams
            // are outside this direct-child lifecycle and are not awaited.
            let mut failure = None;
            if !stdout_eof {
                failure = read_available(
                    &mut stdout,
                    &mut stdout_bytes,
                    "stdout",
                    operation,
                    stream_cap(stderr_bytes.len()),
                    check_time,
                ).err();
            }
            if failure.is_none() && !stderr_eof {
                failure = read_available(
                    &mut stderr,
                    &mut stderr_bytes,
                    "stderr",
                    operation,
                    stream_cap(stdout_bytes.len()),
                    check_time,
                ).err();
            }
            return Ok(ProcessObservation {
                status: Some(status),
                stdout: stdout_bytes,
                stderr: stderr_bytes,
                failure,
                termination_confirmed: true,
            });
        }
        if started.elapsed() >= runtime_limit {
            break timeout();
        }
        thread::sleep(Duration::from_millis(2));
    };
    let _ = child.kill();
    let (status, failure) = match child.wait() {
        Ok(status) => (Some(status), error),
        Err(reap_error) => (None, Diagnostic::global(error.code, format!("{}; could not reap {operation}: {reap_error}", error.detail))),
    };
    // Keep the observed prefix even when the child is stopped or unavailable.
    // Direct-child termination does not assert termination of descendants.
    Ok(ProcessObservation {
        status,
        stdout: stdout_bytes,
        stderr: stderr_bytes,
        failure: Some(failure),
        termination_confirmed: status.is_some(),
    })
}

pub(crate) fn reserve_temp_directory(parent: &Path) -> Result<TempDirectory> {
    for _ in 0..100 {
        let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".aic-{}-{sequence}", std::process::id()));
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&path) {
            Ok(()) => return Ok(TempDirectory(path)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(Diagnostic::global(
                    "E_OUTPUT",
                    format!("could not create private temporary directory: {error}"),
                ));
            }
        }
    }
    Err(Diagnostic::global(
        "E_OUTPUT",
        "could not reserve a unique private temporary directory",
    ))
}

pub(crate) fn reserve_native_directory(parent: &Path) -> Result<TempDirectory> {
    let temporary = reserve_temp_directory(parent)?;
    let metadata = fs::symlink_metadata(&temporary.0).map_err(|error| {
        Diagnostic::global("E_OUTPUT", format!("could not inspect staging directory: {error}"))
    })?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(Diagnostic::global(
            "E_OUTPUT",
            "filesystem did not create a private 0700 staging directory",
        ));
    }
    Ok(temporary)
}

pub(crate) fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            Diagnostic::global(
                "E_OUTPUT",
                format!("could not write temporary assembly: {error}"),
            )
        })?;
    file.write_all(bytes).map_err(|error| {
        Diagnostic::global(
            "E_OUTPUT",
            format!("could not write temporary assembly: {error}"),
        )
    })
}

fn verify_elf64_rel_x86_64(path: &Path) -> Result<()> {
    read_elf_object(path, MAX_OBJECT_BYTES).map(drop)
}

fn read_elf_object(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let bytes = read_regular_bytes(path, limit, "assembler output")?;
    verify_elf64_rel_x86_64_bytes(&bytes)?;
    Ok(bytes)
}

pub(crate) fn read_regular_bytes(path: &Path, limit: usize, name: &str) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).map_err(|error| Diagnostic::global("E_OUTPUT", format!("could not inspect {name}: {error}")))?;
    if !metadata.file_type().is_file() {
        return Err(Diagnostic::global(
            "E_OUTPUT",
            format!("{name} is not a regular file"),
        ));
    }
    // Bound the observed bytes even if a regular file grows after inspection.
    // The verifier rejects the extra byte instead of accepting a truncated ELF.
    let bytes = fs::File::open(path)
        .and_then(|file| {
            let mut bytes = Vec::new();
            file.take((limit as u64).saturating_add(1))
                .read_to_end(&mut bytes)?;
            Ok(bytes)
        })
        .map_err(|error| {
            Diagnostic::global(
                "E_OUTPUT",
                format!("could not read {name}: {error}"),
            )
        })?;
    if bytes.len() > limit {
        return Err(Diagnostic::global("E_LIMIT", format!("{name} exceeds the {limit}-byte limit")));
    }
    Ok(bytes)
}

pub(crate) fn native_environment() -> BTreeMap<String, String> {
    [
        ("LC_ALL".into(), "C".into()),
        ("PATH".into(), "/usr/bin:/bin".into()),
    ].into()
}

pub(crate) fn native_command(
    path: &Path,
    environment: &BTreeMap<String, String>,
) -> Command {
    let mut command = Command::new(path);
    command.env_clear().envs(environment);
    command
}

pub(crate) fn command_argv(command: &Command) -> Result<Vec<String>> {
    std::iter::once(command.get_program())
        .chain(command.get_args())
        .map(|argument| {
            argument
                .to_str()
                .map(str::to_owned)
                .ok_or_else(|| Diagnostic::global("E_TOOL", "cannot record a non-UTF-8 tool argument"))
        })
        .collect()
}

/// Budget for retained streams and artifacts, plus the remaining time for
/// subprocess calls in this stage. It does not set a disk quota and controls
/// only the direct child. File reads, spawn and OS reap can outlast a deadline.
pub(crate) struct NativeStage {
    limits: NativeLimits,
    consumed: usize,
    started: Instant,
}

impl NativeStage {
    pub(crate) fn new(limits: NativeLimits) -> Result<Self> {
        if limits.wall.is_zero() || limits.max_output_bytes == 0 {
            return Err(Diagnostic::global("E_LIMIT", "native stage limits must be positive"));
        }
        Ok(Self { limits, consumed: 0, started: Instant::now() })
    }

    pub(crate) fn bytes_left(&self) -> usize {
        self.limits.max_output_bytes - self.consumed
    }

    pub(crate) fn charge(&mut self, amount: usize) -> Result<()> {
        if amount > self.bytes_left() {
            return Err(Diagnostic::global("E_LIMIT", "native stage output byte limit exceeded"));
        }
        self.consumed += amount;
        Ok(())
    }

    fn time_left(&self) -> Result<Duration> {
        self.limits.wall.checked_sub(self.started.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or_else(|| Diagnostic::global("E_TIMEOUT", "native stage deadline reached"))
    }

    pub(crate) fn run(
        &mut self,
        command: &mut Command,
        operation: &str,
        stdin: Stdio,
        per_stream_limit: Option<usize>,
    ) -> Result<ProcessObservation> {
        let bytes_left = self.bytes_left().min(usize::MAX - 1);
        let observation = observe_tool(
            command,
            operation,
            stdin,
            per_stream_limit.unwrap_or(bytes_left),
            Some(bytes_left),
            self.time_left()?,
            "E_TIMEOUT",
        )?;
        self.charge(observation.stdout.len())?;
        self.charge(observation.stderr.len())?;
        Ok(observation)
    }

    pub(crate) fn identify_tool(
        &mut self,
        requested: &Path,
        operation: &str,
        environment: &BTreeMap<String, String>,
    ) -> Result<ToolIdentity> {
        if !requested.is_absolute() {
            return Err(Diagnostic::global("E_TOOL_PATH", "expected an allowed absolute tool path"));
        }
        let path = fs::canonicalize(requested)
            .map_err(|error| Diagnostic::global("E_TOOL_PATH", format!("could not resolve {operation}: {error}")))?;
        if path.to_str().is_none() {
            return Err(Diagnostic::global("E_TOOL_PATH", "cannot record a non-UTF-8 tool path"));
        }
        let sha256 = self.hash_tool(&path)?;
        let mut command = native_command(&path, environment);
        command.arg("--version");
        let output = self.run(
            &mut command,
            &format!("{operation} version query"),
            Stdio::null(),
            Some(MAX_ASSEMBLER_STREAM_BYTES),
        )?.completed(operation)?;
        let version = std::str::from_utf8(&output.stdout).ok()
            .and_then(|text| text.lines().next())
            .filter(|line| !line.trim().is_empty())
            .ok_or_else(|| Diagnostic::global("E_TOOL", format!("{operation} has no identifiable version banner")))?
            .to_owned();
        let identity = ToolIdentity { path, version, sha256 };
        self.check_tool(&identity)?;
        Ok(identity)
    }

    pub(crate) fn check_tool(&self, identity: &ToolIdentity) -> Result<()> {
        if self.hash_tool(&identity.path)? != identity.sha256 {
            return Err(Diagnostic::global("E_TOOL_CHANGED", "tool identity changed during the stage"));
        }
        Ok(())
    }

    fn hash_tool(&self, path: &Path) -> Result<String> {
        const MAX_TOOL_BYTES: u64 = 128 * 1024 * 1024;
        let bad_read = |error| Diagnostic::global("E_TOOL_PATH", format!("could not read tool identity: {error}"));
        let metadata = fs::symlink_metadata(path).map_err(bad_read)?;
        if !metadata.file_type().is_file() {
            return Err(Diagnostic::global("E_TOOL_PATH", "tool is not a regular file"));
        }
        if metadata.len() == 0 || metadata.len() > MAX_TOOL_BYTES {
            return Err(Diagnostic::global("E_LIMIT", "tool identity exceeds the supported range"));
        }
        let mut file = fs::File::open(path).map_err(bad_read)?.take(MAX_TOOL_BYTES + 1);
        let mut count = 0;
        let mut hash = Sha256::new();
        let mut chunk = [0; 16384];
        loop {
            self.time_left()?;
            let size = file.read(&mut chunk).map_err(bad_read)?;
            if size == 0 {
                break;
            }
            count += size as u64;
            hash.update(&chunk[..size]);
        }
        if count > MAX_TOOL_BYTES {
            return Err(Diagnostic::global("E_LIMIT", "tool identity exceeds the supported range"));
        }
        Ok(format!("{:x}", hash.finalize()))
    }
}

pub(crate) fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Do not create executable fixtures while another fixture is spawning:
    // an inherited writable descriptor can transiently make exec fail ETXTBSY.
    static ASSEMBLER_FIXTURE: Mutex<()> = Mutex::new(());

    struct TemporaryDirectory(PathBuf);

    impl Drop for TemporaryDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn elf64_rel_header() -> [u8; 64] {
        let mut header = [0u8; 64];
        header[0..4].copy_from_slice(b"\x7fELF");
        header[4] = 2;
        header[5] = 1;
        header[6] = 1;
        header[16..18].copy_from_slice(&1u16.to_le_bytes());
        header[18..20].copy_from_slice(&62u16.to_le_bytes());
        header[20..24].copy_from_slice(&1u32.to_le_bytes());
        header[52..54].copy_from_slice(&64u16.to_le_bytes());
        header
    }

    #[test]
    fn rejects_header_only_elf_and_noncurrent_identification_version() {
        let mut header = elf64_rel_header();
        assert_eq!(
            verify_elf64_rel_x86_64_bytes(&header).unwrap_err().code,
            "E_OUTPUT"
        );

        header[6] = 0;
        assert_eq!(
            verify_elf64_rel_x86_64_bytes(&header).unwrap_err().code,
            "E_OUTPUT"
        );
    }

    #[test]
    fn rejects_unselected_targets_before_creating_artifacts() {
        let output = std::env::temp_dir().join(format!(
            "aic-invalid-target-{}-{}.o",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let error = compile_object(source, "aarch64-linux-gnu", &output).unwrap_err();
        assert_eq!(error.code, "E_TARGET");
        assert!(!output.exists());
    }

    #[test]
    fn malformed_input_preserves_existing_output() {
        let output = std::env::temp_dir().join(format!(
            "aic-preserve-{}-{}.o",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&output, b"previous artifact").unwrap();
        let error = compile_object(b"AIC 0.9\n", "x86_64-linux-gnu", &output).unwrap_err();
        assert_eq!(error.code, "E_VERSION");
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        fs::remove_file(output).unwrap();
    }

    #[test]
    fn temporary_directory_is_private_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;

        let parent = std::env::temp_dir().join(format!(
            "aic-temp-parent-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&parent).unwrap();
        let temporary = reserve_temp_directory(&parent).unwrap();
        let path = temporary.0.clone();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "private directory mode was {mode:o}");
        drop(temporary);
        assert!(!path.exists());
        fs::remove_dir(parent).unwrap();
    }

    #[test]
    fn rejects_non_gnu_assembler_and_preserves_existing_output() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();

        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-non-gnu-as-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let output = directory.0.join("preserved.o");
        fs::write(&output, b"previous artifact").unwrap();
        let assembler = directory.0.join("portable-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nprintf 'Portable assembler 1.0\\n'\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";

        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();

        assert_eq!(error.code, "E_TOOL");
        assert!(
            error
                .detail
                .contains("does not identify itself as GNU assembler"),
            "unexpected diagnostic: {error}"
        );
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
    }

    #[test]
    fn bounded_tool_capture_accepts_exact_limit_on_both_streams() {
        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let limit = MAX_ASSEMBLER_STREAM_BYTES.to_string();
        let runtime = Duration::from_secs(2);
        let mut stdout_command = Command::new("head");
        stdout_command.args(["-c", &limit, "/dev/zero"]);
        let stdout = run_bounded_tool(
            &mut stdout_command,
            "capture fixture",
            MAX_ASSEMBLER_STREAM_BYTES,
            runtime,
        )
        .unwrap();
        assert!(stdout.status.success());
        assert_eq!(stdout.stdout.len(), MAX_ASSEMBLER_STREAM_BYTES);
        assert!(stdout.stderr.is_empty());

        let mut stderr_command = Command::new("sh");
        stderr_command.args(["-c", &format!("exec head -c {limit} /dev/zero >&2")]);
        let stderr = run_bounded_tool(
            &mut stderr_command,
            "capture fixture",
            MAX_ASSEMBLER_STREAM_BYTES,
            runtime,
        )
        .unwrap();
        assert!(stderr.status.success());
        assert!(stderr.stdout.is_empty());
        assert_eq!(stderr.stderr.len(), MAX_ASSEMBLER_STREAM_BYTES);
    }

    #[test]
    fn bounded_tool_capture_drains_both_streams_without_deadlock() {
        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let limit = MAX_ASSEMBLER_STREAM_BYTES.to_string();
        let mut command = Command::new("sh");
        command.args([
            "-c",
            &format!("head -c {limit} /dev/zero & head -c {limit} /dev/zero >&2 & wait"),
        ]);
        let output = run_bounded_tool(
            &mut command,
            "simultaneous capture fixture",
            MAX_ASSEMBLER_STREAM_BYTES,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), MAX_ASSEMBLER_STREAM_BYTES);
        assert_eq!(output.stderr.len(), MAX_ASSEMBLER_STREAM_BYTES);
    }

    #[test]
    fn bounded_tool_capture_rejects_excess_on_both_streams() {
        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let limit = (MAX_ASSEMBLER_STREAM_BYTES + 1).to_string();
        let mut stdout_command = Command::new("head");
        stdout_command.args(["-c", &limit, "/dev/zero"]);
        let stdout = run_bounded_tool(
            &mut stdout_command,
            "capture fixture",
            MAX_ASSEMBLER_STREAM_BYTES,
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(stdout.code, "E_LIMIT");
        assert!(stdout.detail.contains("stdout"));

        let mut stderr_command = Command::new("sh");
        stderr_command.args(["-c", &format!("exec head -c {limit} /dev/zero >&2")]);
        let stderr = run_bounded_tool(
            &mut stderr_command,
            "capture fixture",
            MAX_ASSEMBLER_STREAM_BYTES,
            Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(stderr.code, "E_LIMIT");
        assert!(stderr.detail.contains("stderr"));
    }

    #[test]
    fn bounded_tool_runtime_limit_kills_and_reaps_the_child() {
        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let mut command = Command::new("sleep");
        command.arg("2");
        let error = run_bounded_tool(
            &mut command,
            "runtime fixture",
            MAX_ASSEMBLER_STREAM_BYTES,
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(error.code, "E_TOOL");
        assert!(error.detail.contains("runtime limit"));
    }

    #[test]
    fn assembler_capture_limits_preserve_output_and_clean_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-as-capture-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let output = directory.0.join("preserved.o");
        fs::write(&output, b"previous artifact").unwrap();
        let assembler = directory.0.join("capturing-as");
        let excessive_count = (MAX_ASSEMBLER_STREAM_BYTES + 1).to_string();
        let overflowing_query = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexec head -c {excessive_count} /dev/zero\nfi\nexit 0\n"
        );
        fs::write(&assembler, overflowing_query.as_bytes()).unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();
        assert_eq!(error.code, "E_LIMIT");
        assert!(error.detail.contains("stdout"));
        assert!(error.detail.contains("version query"));
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);

        let overflowing_assembly = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\nexec head -c {excessive_count} /dev/zero\n"
        );
        fs::write(&assembler, overflowing_assembly.as_bytes()).unwrap();
        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();
        assert_eq!(error.code, "E_LIMIT");
        assert!(error.detail.contains("stdout"));
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
    }

    #[test]
    fn assembler_runtime_limits_preserve_output_and_clean_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-as-runtime-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let output = directory.0.join("preserved.o");
        fs::write(&output, b"previous artifact").unwrap();
        let assembler = directory.0.join("sleeping-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nexec sleep 2\nfi\nexit 0\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let runtime_limit = Duration::from_millis(50);

        let error = compile_object_with_assembler_runtime_limit(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
            runtime_limit,
        )
        .unwrap_err();
        assert_eq!(error.code, "E_TOOL");
        assert!(error.detail.contains("version query"), "{error}");
        assert!(error.detail.contains("runtime limit"), "{error}");
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);

        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\nexec sleep 2\n",
        )
        .unwrap();
        let error = compile_object_with_assembler_runtime_limit(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
            runtime_limit,
        )
        .unwrap_err();
        assert_eq!(error.code, "E_TOOL");
        assert!(!error.detail.contains("version query"), "{error}");
        assert!(error.detail.contains("runtime limit"), "{error}");
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
    }

    #[test]
    fn assembler_failure_cleans_temporary_files_and_preserves_output() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();

        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-as-failure-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let output = directory.0.join("preserved.o");
        fs::write(&output, b"previous artifact").unwrap();
        let assembler = directory.0.join("failing-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\nprintf 'fixture assembler failure\\n' >&2\nexit 17\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";

        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();

        assert_eq!(error.code, "E_TOOL");
        assert!(error.detail.contains("fixture assembler failure"));
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 2);
    }

    #[test]
    fn invalid_elf_output_preserves_destination_and_cleans_temporary_files() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();

        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-invalid-elf-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let output = directory.0.join("preserved.o");
        fs::write(&output, b"previous artifact").unwrap();

        fs::write(directory.0.join("invalid-elf.o"), elf64_rel_header()).unwrap();

        let assembler = directory.0.join("invalid-elf-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\nif [ \"$1\" != \"--64\" ] || [ \"$2\" != \"-march=generic64\" ] || [ \"$3\" != \"-o\" ]; then\nprintf 'unexpected assembler arguments\\n' >&2\nexit 16\nfi\ncp \"${0%/*}/invalid-elf.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";

        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();

        assert_eq!(error.code, "E_OUTPUT", "unexpected diagnostic: {error}");
        assert!(error.detail.contains("section header"));
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 3);
    }

    #[test]
    fn unsupported_link_requirements_preserve_destination_and_clean_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-link-requirements-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let output = directory.0.join("preserved.o");
        fs::write(&output, b"previous artifact").unwrap();
        let assembler = directory.0.join("substituting-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\nif [ \"$1\" != \"--64\" ] || [ \"$2\" != \"-march=generic64\" ] || [ \"$3\" != \"-o\" ]; then\nexit 16\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let mut accepted = Vec::new();
        for (name, body, expected_inspection, expected_error) in [
            (
                "external call",
                "call fixture_external\nret\n",
                "R_X86_64_PLT32",
                "relocation sections are unsupported",
            ),
            (
                "local absolute address",
                ".Laic_local:\n.quad .Laic_local\nret\n",
                "R_X86_64_64",
                "relocation sections are unsupported",
            ),
            (
                "unused undefined symbol",
                "ret\n.globl fixture_external\n",
                "UND fixture_external",
                "undefined symbols are unsupported",
            ),
            (
                "common storage",
                "ret\n.comm fixture_common,8,8\n",
                "COM fixture_common",
                "common symbols are unsupported",
            ),
        ] {
            let assembly = format!(
                ".text\n.globl aic_main\n.type aic_main,@function\naic_main:\n{body}.size aic_main,.-aic_main\n.section .note.GNU-stack,\"\",@progbits\n"
            );
            let input = directory.0.join("fixture.s");
            let object = directory.0.join("fixture.o");
            fs::write(&input, assembly).unwrap();
            let assembled = Command::new("as")
                .args(["--64", "-march=generic64", "-o"])
                .arg(&object)
                .arg(&input)
                .output()
                .unwrap();
            assert!(assembled.status.success(), "{name}: {assembled:?}");
            let inspection = Command::new("readelf")
                .env("LC_ALL", "C")
                .args(["--wide", "--relocs", "--symbols"])
                .arg(&object)
                .output()
                .unwrap();
            assert!(inspection.status.success(), "{name}: {inspection:?}");
            let inspected = String::from_utf8(inspection.stdout).unwrap();
            assert!(
                inspected.contains(expected_inspection),
                "{name}: {inspected}"
            );

            match compile_object_with_assembler(
                source,
                "x86_64-linux-gnu",
                &output,
                assembler.as_os_str(),
            ) {
                Ok(()) => accepted.push(name),
                Err(error) => {
                    assert_eq!(error.code, "E_OUTPUT", "{name}: {error}");
                    assert!(error.detail.contains(expected_error), "{name}: {error}");
                    assert_eq!(fs::read(&output).unwrap(), b"previous artifact", "{name}");
                }
            }
            // Reset only the test's destination so all counterexamples can run.
            fs::write(&output, b"previous artifact").unwrap();
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 4, "{name}");
        }
        assert!(accepted.is_empty(), "unexpectedly installed: {accepted:?}");
    }

    #[test]
    fn unsupported_initialization_and_termination_arrays_preserve_output_and_clean_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-init-termination-arrays-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let input = directory.0.join("fixture.s");
        let fixture = directory.0.join("fixture.o");
        let output = directory.0.join("preserved.o");
        let assembler = directory.0.join("substituting-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let mut accepted = Vec::new();

        for (section, section_type) in [
            ("preinit_array", "@preinit_array"),
            ("init_array", "@init_array"),
            ("fini_array", "@fini_array"),
        ] {
            let assembly = format!(
                ".text\n.globl aic_main\n.type aic_main,@function\naic_main:\nret\n.size aic_main,.-aic_main\n.section .{section},\"aw\",{section_type}\n.p2align 3\n.quad 0\n.section .note.GNU-stack,\"\",@progbits\n"
            );
            fs::write(&input, assembly).unwrap();
            let assembled = Command::new("as")
                .args(["--64", "-march=generic64", "-o"])
                .arg(&fixture)
                .arg(&input)
                .output()
                .unwrap();
            assert!(assembled.status.success(), "{section}: {assembled:?}");

            let inspection = Command::new("readelf")
                .env("LC_ALL", "C")
                .args(["--wide", "--section-headers"])
                .arg(&fixture)
                .output()
                .unwrap();
            assert!(inspection.status.success(), "{section}: {inspection:?}");
            let inspected = String::from_utf8(inspection.stdout).unwrap();
            let section_type_name = section.to_ascii_uppercase();
            assert!(
                inspected.lines().any(|line| {
                    line.contains(&format!(".{section}")) && line.contains(&section_type_name)
                }),
                "{section}: {inspected}"
            );

            fs::write(&output, b"previous artifact").unwrap();
            match compile_object_with_assembler(
                source,
                "x86_64-linux-gnu",
                &output,
                assembler.as_os_str(),
            ) {
                Ok(()) => accepted.push(section),
                Err(error) => {
                    assert_eq!(error.code, "E_OUTPUT", "{section}: {error}");
                    assert!(error.detail.starts_with("unsupported assembler output:"));
                    assert!(
                        error
                            .detail
                            .contains("initialization and termination arrays are unsupported"),
                        "{section}: {error}"
                    );
                    assert_eq!(
                        fs::read(&output).unwrap(),
                        b"previous artifact",
                        "{section}"
                    );
                }
            }
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 4, "{section}");
        }
        assert!(accepted.is_empty(), "unexpectedly installed: {accepted:?}");
    }

    #[test]
    fn unsupported_thread_local_sections_preserve_output_and_clean_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-tls-sections-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let input = directory.0.join("fixture.s");
        let fixture = directory.0.join("fixture.o");
        let output = directory.0.join("preserved.o");
        let assembler = directory.0.join("substituting-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let mut accepted = Vec::new();

        for (section, section_type, directive, payload) in [
            ("tdata", "PROGBITS", "@progbits", ".quad 0"),
            ("tbss", "NOBITS", "@nobits", ".zero 8"),
        ] {
            let assembly = format!(
                ".text\n.globl aic_main\n.type aic_main,@function\naic_main:\nret\n.size aic_main,.-aic_main\n.section .{section},\"awT\",{directive}\n.p2align 3\n{payload}\n.section .note.GNU-stack,\"\",@progbits\n"
            );
            fs::write(&input, assembly).unwrap();
            let assembled = Command::new("as")
                .args(["--64", "-march=generic64", "-o"])
                .arg(&fixture)
                .arg(&input)
                .output()
                .unwrap();
            assert!(assembled.status.success(), "{section}: {assembled:?}");

            let inspection = Command::new("readelf")
                .env("LC_ALL", "C")
                .args(["--wide", "--section-headers"])
                .arg(&fixture)
                .output()
                .unwrap();
            assert!(inspection.status.success(), "{section}: {inspection:?}");
            let inspected = String::from_utf8(inspection.stdout).unwrap();
            assert!(
                inspected.lines().any(|line| {
                    line.contains(&format!(".{section}"))
                        && line.contains(section_type)
                        && line.split_whitespace().any(|field| field == "WAT")
                }),
                "{section}: {inspected}"
            );

            fs::write(&output, b"previous artifact").unwrap();
            match compile_object_with_assembler(
                source,
                "x86_64-linux-gnu",
                &output,
                assembler.as_os_str(),
            ) {
                Ok(()) => accepted.push(section),
                Err(error) => {
                    assert_eq!(error.code, "E_OUTPUT", "{section}: {error}");
                    assert!(error.detail.starts_with("unsupported assembler output:"));
                    assert!(
                        error.detail.contains("thread-local storage is unsupported"),
                        "{section}: {error}"
                    );
                    assert_eq!(
                        fs::read(&output).unwrap(),
                        b"previous artifact",
                        "{section}"
                    );
                }
            }
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 4, "{section}");
        }
        assert!(accepted.is_empty(), "unexpectedly installed: {accepted:?}");
    }

    #[test]
    fn unsupported_allocated_data_sections_preserve_output_and_clean_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-allocated-data-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let input = directory.0.join("fixture.s");
        let fixture = directory.0.join("fixture.o");
        let output = directory.0.join("preserved.o");
        let assembler = directory.0.join("substituting-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let mut accepted = Vec::new();

        for (section, section_type, flags, assembler_flags, directive, payload) in [
            (".data", "PROGBITS", "WA", "aw", "@progbits", ".quad 42"),
            (".rodata", "PROGBITS", "A", "a", "@progbits", ".quad 42"),
            (".bss", "NOBITS", "WA", "aw", "@nobits", ".zero 8"),
        ] {
            let assembly = format!(
                ".text\n.globl aic_main\n.type aic_main,@function\naic_main:\nret\n.size aic_main,.-aic_main\n.section {section},\"{assembler_flags}\",{directive}\n.p2align 3\n{payload}\n.section .note.GNU-stack,\"\",@progbits\n"
            );
            fs::write(&input, assembly).unwrap();
            let assembled = Command::new("as")
                .args(["--64", "-march=generic64", "-o"])
                .arg(&fixture)
                .arg(&input)
                .output()
                .unwrap();
            assert!(assembled.status.success(), "{section}: {assembled:?}");

            let inspection = Command::new("readelf")
                .env("LC_ALL", "C")
                .args(["--wide", "--section-headers"])
                .arg(&fixture)
                .output()
                .unwrap();
            assert!(inspection.status.success(), "{section}: {inspection:?}");
            let inspected = String::from_utf8(inspection.stdout).unwrap();
            let row = inspected
                .lines()
                .find(|line| line.split_whitespace().nth(2) == Some(section))
                .unwrap_or_else(|| panic!("{section}: {inspected}"));
            let columns: Vec<_> = row.split_whitespace().collect();
            assert_eq!(columns.get(3).copied(), Some(section_type), "{row}");
            assert_eq!(columns.get(6).copied(), Some("000008"), "{row}");
            assert_eq!(columns.get(8).copied(), Some(flags), "{row}");

            fs::write(&output, b"previous artifact").unwrap();
            match compile_object_with_assembler(
                source,
                "x86_64-linux-gnu",
                &output,
                assembler.as_os_str(),
            ) {
                Ok(()) => accepted.push(section),
                Err(error) => {
                    assert_eq!(error.code, "E_OUTPUT", "{section}: {error}");
                    assert!(error.detail.starts_with("unsupported assembler output:"));
                    assert!(
                        error
                            .detail
                            .contains("writable or non-code allocated sections are unsupported"),
                        "{section}: {error}"
                    );
                    assert_eq!(
                        fs::read(&output).unwrap(),
                        b"previous artifact",
                        "{section}"
                    );
                }
            }
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 4, "{section}");
        }
        assert!(accepted.is_empty(), "unexpectedly installed: {accepted:?}");
    }

    #[test]
    fn excluded_code_section_preserves_output_and_cleans_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-excluded-section-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let input = directory.0.join("fixture.s");
        let fixture = directory.0.join("fixture.o");
        let output = directory.0.join("preserved.o");
        let assembler = directory.0.join("substituting-as");
        fs::write(
            &input,
            ".section .text.aic_main,\"axe\",@progbits\n.globl aic_main\n.type aic_main,@function\naic_main:\nmovq %rdi,%rax\nret\n.size aic_main,.-aic_main\n.section .note.GNU-stack,\"\",@progbits\n",
        )
        .unwrap();
        let assembled = Command::new("as")
            .args(["--64", "-march=generic64", "-o"])
            .arg(&fixture)
            .arg(&input)
            .output()
            .unwrap();
        assert!(assembled.status.success(), "{assembled:?}");

        let inspection = Command::new("readelf")
            .env("LC_ALL", "C")
            .args(["--wide", "--section-headers"])
            .arg(&fixture)
            .output()
            .unwrap();
        assert!(inspection.status.success(), "{inspection:?}");
        let inspected = String::from_utf8(inspection.stdout).unwrap();
        let row = inspected
            .lines()
            .find(|line| line.split_whitespace().nth(2) == Some(".text.aic_main"))
            .unwrap_or_else(|| panic!("{inspected}"));
        let columns: Vec<_> = row.split_whitespace().collect();
        assert_eq!(columns.get(3).copied(), Some("PROGBITS"), "{row}");
        assert_eq!(columns.get(6).copied(), Some("000004"), "{row}");
        assert_eq!(columns.get(8).copied(), Some("AXE"), "{row}");

        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        fs::write(&output, b"previous artifact").unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();
        assert_eq!(error.code, "E_OUTPUT");
        assert!(error.detail.starts_with("unsupported assembler output:"));
        assert!(error.detail.contains("excluded sections are unsupported"));
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 4);
    }

    #[test]
    fn mergeable_code_section_preserves_output_and_cleans_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-mergeable-section-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let input = directory.0.join("fixture.s");
        let fixture = directory.0.join("fixture.o");
        let output = directory.0.join("preserved.o");
        let assembler = directory.0.join("substituting-as");
        fs::write(
            &input,
            ".section .text.aic_main,\"axM\",@progbits,1\n.globl aic_main\n.type aic_main,@function\naic_main:\nmovl $0x01010101,%eax\nret\n.size aic_main,.-aic_main\n.section .note.GNU-stack,\"\",@progbits\n",
        )
        .unwrap();
        let assembled = Command::new("as")
            .args(["--64", "-march=generic64", "-o"])
            .arg(&fixture)
            .arg(&input)
            .output()
            .unwrap();
        assert!(assembled.status.success(), "{assembled:?}");

        let inspection = Command::new("readelf")
            .env("LC_ALL", "C")
            .args(["--wide", "--section-headers"])
            .arg(&fixture)
            .output()
            .unwrap();
        assert!(inspection.status.success(), "{inspection:?}");
        let inspected = String::from_utf8(inspection.stdout).unwrap();
        let row = inspected
            .lines()
            .find(|line| line.split_whitespace().nth(2) == Some(".text.aic_main"))
            .unwrap_or_else(|| panic!("{inspected}"));
        let columns: Vec<_> = row.split_whitespace().collect();
        assert_eq!(columns.get(3).copied(), Some("PROGBITS"), "{row}");
        assert_eq!(columns.get(6).copied(), Some("000006"), "{row}");
        assert_eq!(columns.get(7).copied(), Some("01"), "{row}");
        assert_eq!(columns.get(8).copied(), Some("AXM"), "{row}");

        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        fs::write(&output, b"previous artifact").unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();
        assert_eq!(error.code, "E_OUTPUT");
        assert!(error.detail.starts_with("unsupported assembler output:"));
        assert!(error.detail.contains("mergeable sections are unsupported"));
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 4);
    }

    #[test]
    fn link_order_code_section_preserves_output_and_cleans_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-link-order-section-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let input = directory.0.join("fixture.s");
        let fixture = directory.0.join("fixture.o");
        let output = directory.0.join("preserved.o");
        let assembler = directory.0.join("substituting-as");
        fs::write(
            &input,
            ".section .text.anchor,\"ax\",@progbits\n.globl anchor\n.type anchor,@function\nanchor:\nret\n.size anchor,.-anchor\n.section .text.aic_main,\"axo\",@progbits,anchor\n.globl aic_main\n.type aic_main,@function\naic_main:\nmovq %rdi,%rax\nret\n.size aic_main,.-aic_main\n.section .note.GNU-stack,\"\",@progbits\n",
        )
        .unwrap();
        let assembled = Command::new("as")
            .args(["--64", "-march=generic64", "-o"])
            .arg(&fixture)
            .arg(&input)
            .output()
            .unwrap();
        assert!(assembled.status.success(), "{assembled:?}");

        let inspection = Command::new("readelf")
            .env("LC_ALL", "C")
            .args(["--wide", "--section-headers"])
            .arg(&fixture)
            .output()
            .unwrap();
        assert!(inspection.status.success(), "{inspection:?}");
        let inspected = String::from_utf8(inspection.stdout).unwrap();
        let row = inspected
            .lines()
            .find(|line| line.split_whitespace().nth(2) == Some(".text.aic_main"))
            .unwrap_or_else(|| panic!("{inspected}"));
        let columns: Vec<_> = row.split_whitespace().collect();
        assert_eq!(columns.get(3).copied(), Some("PROGBITS"), "{row}");
        assert_eq!(columns.get(6).copied(), Some("000004"), "{row}");
        assert_eq!(columns.get(8).copied(), Some("AXL"), "{row}");
        let anchor_row = inspected
            .lines()
            .find(|line| line.split_whitespace().nth(2) == Some(".text.anchor"))
            .unwrap_or_else(|| panic!("{inspected}"));
        let anchor_index = anchor_row
            .split_whitespace()
            .nth(1)
            .expect("section index")
            .trim_matches(['[', ']']);
        assert_eq!(columns.get(9).copied(), Some(anchor_index), "{row}");

        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        fs::write(&output, b"previous artifact").unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();
        assert_eq!(error.code, "E_OUTPUT");
        assert!(error.detail.starts_with("unsupported assembler output:"));
        assert!(error.detail.contains("link-order sections are unsupported"));
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 4);
    }

    #[test]
    fn executable_gnu_stack_note_preserves_output_and_normal_note_is_accepted() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-executable-gnu-stack-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let input = directory.0.join("fixture.s");
        let fixture = directory.0.join("fixture.o");
        let output = directory.0.join("preserved.o");
        let assembler = directory.0.join("substituting-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";

        for (name, note_flags, should_reject) in
            [("executable", "x", true), ("non-executable", "", false)]
        {
            fs::write(
                &input,
                format!(
                    ".text\n.globl aic_main\n.type aic_main,@function\naic_main:\nmovq %rdi,%rax\nret\n.size aic_main,.-aic_main\n.section .note.GNU-stack,\"{note_flags}\",@progbits\n"
                ),
            )
            .unwrap();
            let assembled = Command::new("as")
                .args(["--64", "-march=generic64", "-o"])
                .arg(&fixture)
                .arg(&input)
                .output()
                .unwrap();
            assert!(assembled.status.success(), "{name}: {assembled:?}");

            let inspection = Command::new("readelf")
                .env("LC_ALL", "C")
                .args(["--wide", "--section-headers"])
                .arg(&fixture)
                .output()
                .unwrap();
            assert!(inspection.status.success(), "{name}: {inspection:?}");
            let inspected = String::from_utf8(inspection.stdout).unwrap();
            let row = inspected
                .lines()
                .find(|line| line.split_whitespace().nth(2) == Some(".note.GNU-stack"))
                .unwrap_or_else(|| panic!("{name}: {inspected}"));
            let columns: Vec<_> = row.split_whitespace().collect();
            assert_eq!(columns.get(3).copied(), Some("PROGBITS"), "{row}");
            assert_eq!(columns.get(6).copied(), Some("000000"), "{row}");
            assert_eq!(row.contains(" X "), should_reject, "{row}");

            fs::write(&output, b"previous artifact").unwrap();
            let result = compile_object_with_assembler(
                source,
                "x86_64-linux-gnu",
                &output,
                assembler.as_os_str(),
            );
            if should_reject {
                let error = result.unwrap_err();
                assert_eq!(error.code, "E_OUTPUT", "{error}");
                assert!(error.detail.starts_with("unsupported assembler output:"));
                assert!(
                    error
                        .detail
                        .contains("executable GNU-stack sections are unsupported"),
                    "{error}"
                );
                assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
            } else {
                result.unwrap();
                assert_eq!(fs::read(&output).unwrap(), fs::read(&fixture).unwrap());
            }
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 4, "{name}");
        }
    }

    #[test]
    fn higher_x86_isa_requirement_preserves_output_and_baseline_remains_accepted() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-x86-isa-needed-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let input = directory.0.join("fixture.s");
        let fixture = directory.0.join("fixture.o");
        let linked = directory.0.join("linked");
        let output = directory.0.join("preserved.o");
        let assembler = directory.0.join("substituting-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";

        for (name, level, should_reject) in [("baseline", 1u32, false), ("v4", 8, true)] {
            fs::write(
                &input,
                format!(
                    ".section .note.gnu.property,\"\",@note\n.p2align 3\n.long 4\n.long 16\n.long 5\n.asciz \"GNU\"\n.p2align 3\n.long 0xc0008002\n.long 4\n.long {level}\n.long 0\n.text\n.globl aic_main\n.type aic_main,@function\naic_main:\nmovq %rdi,%rax\nret\n.size aic_main,.-aic_main\n.section .note.GNU-stack,\"\",@progbits\n"
                ),
            )
            .unwrap();
            let assembled = Command::new("as")
                .args(["--64", "-march=generic64", "-o"])
                .arg(&fixture)
                .arg(&input)
                .output()
                .unwrap();
            assert!(assembled.status.success(), "{name}: {assembled:?}");

            let inspection = Command::new("readelf")
                .env("LC_ALL", "C")
                .args(["--wide", "--notes"])
                .arg(&fixture)
                .output()
                .unwrap();
            assert!(inspection.status.success(), "{name}: {inspection:?}");
            let inspected = String::from_utf8(inspection.stdout).unwrap();
            assert!(inspected.contains("x86 ISA needed"), "{name}: {inspected}");
            if should_reject {
                assert!(inspected.contains("x86-64-v4"), "{name}: {inspected}");
            } else {
                assert!(inspected.contains("x86-64-baseline"), "{name}: {inspected}");
            }

            let linked_result = Command::new("ld")
                .args(["-e", "aic_main", "-o"])
                .arg(&linked)
                .arg(&fixture)
                .output()
                .unwrap();
            assert!(linked_result.status.success(), "{name}: {linked_result:?}");
            let linked_inspection = Command::new("readelf")
                .env("LC_ALL", "C")
                .args(["--wide", "--notes"])
                .arg(&linked)
                .output()
                .unwrap();
            assert!(
                linked_inspection.status.success(),
                "{name}: {linked_inspection:?}"
            );
            let linked_notes = String::from_utf8(linked_inspection.stdout).unwrap();
            assert!(
                linked_notes.contains("x86 ISA needed"),
                "{name}: {linked_notes}"
            );
            assert_eq!(
                linked_notes.contains("x86-64-v4"),
                should_reject,
                "{name}: {linked_notes}"
            );
            fs::remove_file(&linked).unwrap();

            fs::write(&output, b"previous artifact").unwrap();
            let result = compile_object_with_assembler(
                source,
                "x86_64-linux-gnu",
                &output,
                assembler.as_os_str(),
            );
            if should_reject {
                let error = result.unwrap_err();
                assert_eq!(error.code, "E_OUTPUT", "{error}");
                assert!(error.detail.starts_with("unsupported assembler output:"));
                assert!(
                    error
                        .detail
                        .contains("x86 ISA requirements exceed the adopted baseline"),
                    "{error}"
                );
                assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
            } else {
                result.unwrap();
                assert_eq!(fs::read(&output).unwrap(), fs::read(&fixture).unwrap());
            }
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 4, "{name}");
        }
    }

    #[test]
    fn unsupported_entry_and_program_headers_preserve_output_and_clean_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-object-profile-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let fixture = directory.0.join("fixture.o");
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        compile_object(source, "x86_64-linux-gnu", &fixture).unwrap();
        let original = fs::read(&fixture).unwrap();
        let assembler = directory.0.join("substituting-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let output = directory.0.join("preserved.o");
        let mut accepted = Vec::new();

        for (name, program_table, expected_detail) in [
            ("entry address", false, "entry points"),
            ("bounded PT_NULL table", true, "program headers"),
        ] {
            let mut bytes = original.clone();
            if program_table {
                let table_offset = bytes.len().next_multiple_of(8);
                bytes[32..40].copy_from_slice(&(table_offset as u64).to_le_bytes());
                bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
                bytes[56..58].copy_from_slice(&1u16.to_le_bytes());
                bytes.resize(table_offset + 56, 0); // One bounded PT_NULL entry.
            } else {
                bytes[24..32].copy_from_slice(&1u64.to_le_bytes());
            }
            fs::write(&fixture, &bytes).unwrap();
            let inspection = Command::new("readelf")
                .env("LC_ALL", "C")
                .args(["--wide", "--file-header", "--program-headers"])
                .arg(&fixture)
                .output()
                .unwrap();
            assert!(inspection.status.success(), "{name}: {inspection:?}");
            let inspected = String::from_utf8(inspection.stdout).unwrap();
            if program_table {
                assert!(
                    inspected
                        .lines()
                        .any(|line| line.trim_start().starts_with("NULL")),
                    "{name}: {inspected}"
                );
            } else {
                assert!(
                    inspected.lines().any(|line| line
                        .trim_start()
                        .strip_prefix("Entry point address:")
                        .is_some_and(|value| value.trim() == "0x1")),
                    "{name}: {inspected}"
                );
            }
            fs::write(&output, b"previous artifact").unwrap();
            match compile_object_with_assembler(
                source,
                "x86_64-linux-gnu",
                &output,
                assembler.as_os_str(),
            ) {
                Ok(()) => accepted.push(name),
                Err(error) => {
                    assert_eq!(error.code, "E_OUTPUT", "{name}: {error}");
                    assert!(error.detail.starts_with("unsupported assembler output:"));
                    assert!(error.detail.contains(expected_detail), "{name}: {error}");
                    assert_eq!(fs::read(&output).unwrap(), b"previous artifact", "{name}");
                }
            }
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 3, "{name}");
        }
        assert!(accepted.is_empty(), "unexpectedly installed: {accepted:?}");
    }

    #[test]
    fn misaligned_section_address_preserves_output_and_cleans_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-section-alignment-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let fixture = directory.0.join("fixture.o");
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        compile_object(source, "x86_64-linux-gnu", &fixture).unwrap();
        let mut bytes = fs::read(&fixture).unwrap();
        let section_offset = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
        let section_count = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
        let code_header = (0..section_count)
            .map(|index| section_offset + index * 64)
            .find(|offset| {
                let flags = u64::from_le_bytes(bytes[offset + 8..offset + 16].try_into().unwrap());
                flags & 6 == 6
            })
            .expect("GNU as output has an allocated executable section");
        bytes[code_header + 16..code_header + 24].copy_from_slice(&1u64.to_le_bytes());
        bytes[code_header + 48..code_header + 56].copy_from_slice(&8u64.to_le_bytes());
        fs::write(&fixture, &bytes).unwrap();

        let inspection = Command::new("readelf")
            .env("LC_ALL", "C")
            .args(["--wide", "--section-headers"])
            .arg(&fixture)
            .output()
            .unwrap();
        assert!(inspection.status.success(), "{inspection:?}");
        let inspected = String::from_utf8(inspection.stdout).unwrap();
        assert!(
            inspected.lines().any(|line| {
                line.contains(".text")
                    && line.contains("0000000000000001")
                    && line.trim_end().ends_with('8')
            }),
            "{inspected}"
        );

        let assembler = directory.0.join("substituting-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let output = directory.0.join("preserved.o");
        fs::write(&output, b"previous artifact").unwrap();

        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();
        assert_eq!(error.code, "E_OUTPUT", "{error}");
        assert!(error.detail.starts_with("invalid ELF64 object:"));
        assert!(
            error
                .detail
                .contains("section address violates its alignment")
        );
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 3);
    }

    #[test]
    fn comdat_section_group_preserves_output_and_cleans_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-section-group-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let assembly = directory.0.join("fixture.s");
        let fixture = directory.0.join("fixture.o");
        fs::write(
            &assembly,
            ".section .text.aic_main,\"axG\",@progbits,aic_main,comdat\n.globl aic_main\n.type aic_main,@function\naic_main:\n  movq %rdi,%rax\n  ret\n.size aic_main,.-aic_main\n.section .note.GNU-stack,\"\",@progbits\n",
        )
        .unwrap();
        let assembled = Command::new("as")
            .args(["--64", "-march=generic64", "-o"])
            .arg(&fixture)
            .arg(&assembly)
            .output()
            .unwrap();
        assert!(assembled.status.success(), "{assembled:?}");
        let inspection = Command::new("readelf")
            .env("LC_ALL", "C")
            .args([
                "--wide",
                "--section-headers",
                "--section-groups",
                "--symbols",
            ])
            .arg(&fixture)
            .output()
            .unwrap();
        assert!(inspection.status.success(), "{inspection:?}");
        let inspected = String::from_utf8(inspection.stdout).unwrap();
        assert!(inspected.contains("COMDAT group"), "{inspected}");
        assert!(inspected.contains(".text.aic_main"), "{inspected}");
        assert!(inspected.contains("aic_main"), "{inspected}");
        fs::remove_file(&assembly).unwrap();

        let assembler = directory.0.join("substituting-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let output = directory.0.join("preserved.o");
        fs::write(&output, b"previous artifact").unwrap();

        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();
        assert_eq!(error.code, "E_OUTPUT", "{error}");
        assert!(error.detail.starts_with("unsupported assembler output:"));
        assert!(error.detail.contains("section groups are unsupported"));
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 3);
    }

    #[test]
    fn object_byte_budget_preserves_destination_and_cleans_staging() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();
        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-object-budget-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let input = directory.0.join("fixture.s");
        let fixture = directory.0.join("fixture.o");
        fs::write(&input, b".text\n.globl aic_main\n.type aic_main,@function\naic_main:\nmovq %rdi,%rax\nret\n.size aic_main,.-aic_main\n.section .note.GNU-stack,\"\",@progbits\n").unwrap();
        let assembled = Command::new("as")
            .args(["--64", "-march=generic64", "-o"])
            .arg(&fixture)
            .arg(&input)
            .output()
            .unwrap();
        assert!(assembled.status.success(), "{assembled:?}");
        let assembler = directory.0.join("substituting-as");
        fs::write(&assembler, b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\nif [ \"$1\" != \"--64\" ] || [ \"$2\" != \"-march=generic64\" ] || [ \"$3\" != \"-o\" ]; then\nexit 16\nfi\ncp \"${0%/*}/fixture.o\" \"$4\"\n").unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let output = directory.0.join("preserved.o");
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";
        for size in [MAX_OBJECT_BYTES, MAX_OBJECT_BYTES + 1] {
            fs::OpenOptions::new()
                .write(true)
                .open(&fixture)
                .unwrap()
                .set_len(size as u64)
                .unwrap();
            fs::write(&output, b"previous artifact").unwrap();
            let result = compile_object_with_assembler(
                source,
                "x86_64-linux-gnu",
                &output,
                assembler.as_os_str(),
            );
            if size == MAX_OBJECT_BYTES {
                result.unwrap();
                assert_eq!(fs::metadata(&output).unwrap().len(), size as u64);
            } else {
                assert_eq!(result.err().map(|error| error.code), Some("E_LIMIT"));
                assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
            }
            assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 4);
        }
    }

    #[test]
    fn rejects_symlink_assembler_output_and_preserves_destination() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = ASSEMBLER_FIXTURE.lock().unwrap();

        let directory = TemporaryDirectory(std::env::temp_dir().join(format!(
            "aic-symlink-elf-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir(&directory.0).unwrap();
        let output = directory.0.join("preserved.o");
        fs::write(&output, b"previous artifact").unwrap();
        fs::write(
            directory.0.join("matching-elf-header.o"),
            elf64_rel_header(),
        )
        .unwrap();

        let assembler = directory.0.join("symlink-elf-as");
        fs::write(
            &assembler,
            b"#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\nprintf 'GNU assembler fixture\\n'\nexit 0\nfi\nln -s \"${0%/*}/matching-elf-header.o\" \"$4\"\n",
        )
        .unwrap();
        let mut permissions = fs::metadata(&assembler).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&assembler, permissions).unwrap();
        let source = b"AIC 0.2\nfn aic_main(%x: u64) -> u64 {\n^entry:\n ret.u64 %x\n}\n";

        let error = compile_object_with_assembler(
            source,
            "x86_64-linux-gnu",
            &output,
            assembler.as_os_str(),
        )
        .unwrap_err();

        assert_eq!(error.code, "E_OUTPUT", "unexpected diagnostic: {error}");
        assert!(error.detail.contains("regular file"));
        assert_eq!(fs::read(&output).unwrap(), b"previous artifact");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 3);
    }
}
