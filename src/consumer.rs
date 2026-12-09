//! Adopted Linux x86-64 C++20 consumer for guarded AIC compiler output.
//!
//! The caller must enforce the execution profile and object provenance. The
//! ET_REL guard checks producer compatibility; it is not a sandbox for
//! arbitrary machine code.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::diagnostic::{Diagnostic, Result};
use crate::driver::{
    NativeLimits, NativeStage, TempDirectory, ToolIdentity, command_argv, native_command,
    native_environment, read_regular_bytes, reserve_native_directory, sha256, write_file,
};
use crate::elf::verify_elf64_rel_x86_64_bytes;
use crate::wire::parse_decimal;

pub const HARNESS_SOURCE: &[u8] = include_bytes!("../tests/harness.cpp");
pub const ABI_PROBE_SOURCE: &[u8] = include_bytes!("../tests/abi_probe.S");

pub struct LinkInput {
    pub path: PathBuf,
    pub media_type: &'static str,
    pub size_bytes: usize,
    pub sha256: String,
}

pub struct NativeLink {
    pub object_sha256: String,
    pub linker: ToolIdentity,
    pub argv: Vec<String>,
    pub environment: BTreeMap<String, String>,
    pub link_inputs: Vec<LinkInput>,
    pub binary: Vec<u8>,
    pub binary_sha256: String,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    staging: TempDirectory,
    binary_path: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeExit {
    Success,
    NonZero,
    Signal,
    Trap,
    Timeout,
    OutputLimit,
    ProcessError,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbiObservation {
    Passed,
    RegisterOrStackFailure,
    ControlStateFailure,
    NotEstablished,
}

pub struct NativeExecution {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Canonical, complete prefix decoded from actual stdout; it is a
    /// successful observation bank only when there is no diagnostic.
    pub observed: Vec<u64>,
    pub exit: NativeExit,
    pub exit_code_or_signal: Option<i32>,
    pub termination_confirmed: bool,
    pub abi: AbiObservation,
    pub diagnostic: Option<Diagnostic>,
}

/// Link exactly the supplied object bytes into a private executable. The
/// linker path names the actual C++20 driver; its internal tool invocations
/// are outside the direct-child observation scope.
pub fn link_native(
    object: &[u8],
    linker: &Path,
    work_dir: &Path,
    limits: NativeLimits,
) -> Result<NativeLink> {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err(Diagnostic::global(
            "E_HOST",
            "native consumer requires Linux x86-64",
        ));
    }
    let mut stage = NativeStage::new(limits)?;
    verify_elf64_rel_x86_64_bytes(object)?;
    let root = fs::canonicalize(work_dir).map_err(|error| {
        Diagnostic::global(
            "E_OUTPUT",
            format!("could not resolve link directory: {error}"),
        )
    })?;
    let staging = reserve_native_directory(&root)?;
    let binary_path = staging.0.join("consumer");
    let object_sha256 = sha256(object);
    let mut link_inputs = Vec::new();
    for (name, media_type, bytes) in [
        ("consumer.cpp", "text/x-c++src", HARNESS_SOURCE),
        ("abi-probe.S", "text/x-asm", ABI_PROBE_SOURCE),
        ("program.o", "application/x-object", object),
    ] {
        stage.charge(bytes.len())?;
        let path = staging.0.join(name);
        write_file(&path, bytes)?;
        let input = LinkInput {
            path,
            media_type,
            size_bytes: bytes.len(),
            sha256: sha256(bytes),
        };
        link_inputs.push(input);
    }

    let mut environment = native_environment();
    let temp_dir = staging.0.to_str().ok_or_else(|| {
        Diagnostic::global("E_OUTPUT", "cannot record a non-UTF-8 temporary directory")
    })?;
    environment.insert("TMPDIR".into(), temp_dir.to_owned());
    let linker = stage.identify_tool(linker, "C++20 linker driver", &environment)?;
    for input in &link_inputs {
        check_link_input(input)?;
    }
    let mut command = native_command(&linker.path, &environment);
    command
        .current_dir(&staging.0)
        .args([
            "-std=c++20",
            "-O2",
            "-mno-red-zone",
            "-Wall",
            "-Wextra",
            "-Werror",
        ])
        .args(link_inputs.iter().map(|input| &input.path))
        .arg("-o")
        .arg(&binary_path);
    let argv = command_argv(&command)?;
    let output = stage
        .run(&mut command, "C++20 linker driver", Stdio::null(), None)?
        .completed("C++20 linker driver")?;
    stage.check_tool(&linker)?;
    for input in &link_inputs {
        check_link_input(input)?;
    }
    let binary = read_regular_bytes(&binary_path, stage.bytes_left(), "linked consumer")?;
    stage.charge(binary.len())?;
    if binary.is_empty() {
        return Err(Diagnostic::global("E_OUTPUT", "linked consumer is empty"));
    }
    let binary_sha256 = sha256(&binary);
    Ok(NativeLink {
        object_sha256,
        linker,
        argv,
        environment,
        link_inputs,
        binary,
        binary_sha256,
        stdout: output.stdout,
        stderr: output.stderr,
        staging,
        binary_path,
    })
}

fn check_link_input(input: &LinkInput) -> Result<()> {
    let bytes = read_regular_bytes(&input.path, input.size_bytes, "link input")?;
    if bytes.len() != input.size_bytes || sha256(&bytes) != input.sha256 {
        return Err(Diagnostic::global("E_ARTIFACT_HASH", "link input changed"));
    }
    Ok(())
}

/// Run the same linked image after rechecking its identity and that of the
/// object used to create it. Linux owns the direct child; the caller must
/// not present this as descendant containment or an isolation boundary.
pub fn execute_native(
    link: &NativeLink,
    inputs: &[u64],
    limits: NativeLimits,
) -> Result<NativeExecution> {
    if inputs.is_empty() {
        return Err(Diagnostic::global(
            "E_CONSUMER_INPUT",
            "native execution requires a nonempty input bank",
        ));
    }
    let mut stage = NativeStage::new(limits)?;
    let mut stdin = Vec::new();
    for input in inputs {
        let before = stdin.len();
        writeln!(&mut stdin, "{input}").map_err(|error| {
            Diagnostic::global(
                "E_CONSUMER_INPUT",
                format!("could not encode input: {error}"),
            )
        })?;
        stage.charge(stdin.len() - before)?;
    }
    let execution_dir = reserve_native_directory(&link.staging.0)?;
    let stdin_path = execution_dir.0.join("stdin.txt");
    write_file(&stdin_path, &stdin)?;
    let stdin_file = fs::File::open(&stdin_path).map_err(|error| {
        Diagnostic::global(
            "E_CONSUMER_INPUT",
            format!("could not open native input: {error}"),
        )
    })?;
    let object = link
        .link_inputs
        .get(2)
        .ok_or_else(|| Diagnostic::global("E_ARTIFACT_HASH", "linked object is unavailable"))?;
    check_link_input(object)?;
    if object.sha256 != link.object_sha256 {
        return Err(Diagnostic::global(
            "E_ARTIFACT_HASH",
            "linked object identity changed",
        ));
    }
    let binary = read_regular_bytes(&link.binary_path, link.binary.len(), "linked consumer")?;
    if binary.len() != link.binary.len() || sha256(&binary) != link.binary_sha256 {
        return Err(Diagnostic::global(
            "E_ARTIFACT_HASH",
            "linked consumer changed before execution",
        ));
    }
    let mut environment = native_environment();
    environment.remove("PATH");
    let mut command = native_command(&link.binary_path, &environment);
    command.current_dir(&execution_dir.0);
    let process = stage.run(
        &mut command,
        "native consumer",
        Stdio::from(stdin_file),
        None,
    )?;
    let signal = process.status.and_then(|status| status.signal());
    let code = process.status.and_then(|status| status.code());
    let exit = match process.failure.as_ref().map(|error| error.code) {
        Some("E_TIMEOUT") => NativeExit::Timeout,
        Some("E_LIMIT") => NativeExit::OutputLimit,
        Some(_) => NativeExit::ProcessError,
        None => match (code, signal) {
            (Some(0), _) => NativeExit::Success,
            (Some(_), _) => NativeExit::NonZero,
            (_, Some(5)) => NativeExit::Trap, // Linux SIGTRAP
            (_, Some(_)) => NativeExit::Signal,
            _ => NativeExit::ProcessError,
        },
    };
    let (observed, decode_error) = decode_prefix(&process.stdout, inputs.len());
    let abi = match (exit, code, decode_error.is_none()) {
        (NativeExit::Success, _, true) => AbiObservation::Passed,
        (NativeExit::NonZero, Some(2), _) => AbiObservation::RegisterOrStackFailure,
        (NativeExit::NonZero, Some(3), _) => AbiObservation::ControlStateFailure,
        _ => AbiObservation::NotEstablished,
    };
    let diagnostic = process.failure.or_else(|| match exit {
        NativeExit::Success => decode_error,
        _ => Some(Diagnostic::global(
            "E_CONSUMER_EXIT",
            format!("native consumer ended as {exit:?}"),
        )),
    });
    Ok(NativeExecution {
        stdout: process.stdout,
        stderr: process.stderr,
        observed,
        exit,
        exit_code_or_signal: signal.or(code),
        termination_confirmed: process.termination_confirmed,
        abi,
        diagnostic,
    })
}

fn decode_prefix(bytes: &[u8], count: usize) -> (Vec<u64>, Option<Diagnostic>) {
    let mut decoded = Vec::new();
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        if decoded.len() == count {
            return (
                decoded,
                Some(Diagnostic::global(
                    "E_CONSUMER_PROTOCOL",
                    "consumer returned extra output",
                )),
            );
        }
        let value = line
            .strip_suffix(b"\n")
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(parse_decimal);
        let Some(value) = value else {
            return (
                decoded,
                Some(Diagnostic::global(
                    "E_CONSUMER_PROTOCOL",
                    "consumer output is not canonical u64 followed by LF",
                )),
            );
        };
        decoded.push(value);
    }
    let diagnostic = (decoded.len() != count).then(|| {
        Diagnostic::global(
            "E_CONSUMER_PROTOCOL",
            format!("expected {count} values; received {}", decoded.len()),
        )
    });
    (decoded, diagnostic)
}
