use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use ai_compiler::Diagnostic;
use ai_compiler::driver::compile_object;
use ai_compiler::limits::MAX_SOURCE_BYTES;
use ai_compiler::runner::{Invocation, inspect, run_request, verify};
use ai_compiler::wire::Command;

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let mut args = env::args_os().skip(1);
    let Some(command) = args.next() else {
        print_usage();
        return 2;
    };
    let command = command.to_string_lossy();
    if command == "--help" || command == "-h" {
        print_usage();
        return 0;
    }
    if command == "--version" {
        println!("aic {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    let normal_command = match command.as_ref() {
        "run" => Some(Command::Run),
        "inspect" => Some(Command::Inspect),
        "verify" => Some(Command::Verify),
        _ => None,
    };
    if let Some(command) = normal_command {
        let invocation = match command {
            Command::Run => match paths(args, "--request", Some("--result-dir")) {
                Some((request, Some(result_dir))) => run_request(&request, &result_dir),
                _ => Invocation::usage(command, "expected --request and --result-dir"),
            },
            Command::Inspect => match paths(args, "--result", None) {
                Some((result, None)) => inspect(&result),
                _ => Invocation::usage(command, "expected --result"),
            },
            Command::Verify => match paths(args, "--result", Some("--execution-profile")) {
                Some((result, Some(profile))) => verify(&result, &profile),
                _ => Invocation::usage(command, "expected --result and --execution-profile"),
            },
        };
        for diagnostic in &invocation.response.diagnostics {
            eprintln!("error[{}]: {}", diagnostic.code, diagnostic.message);
        }
        println!(
            "{}",
            serde_json::to_string(&invocation.response).expect("valid response wire")
        );
        return invocation.exit_code;
    }
    if command != "compile" {
        eprintln!(
            "{}",
            Diagnostic::global("E_USAGE", "expected compile command")
        );
        print_usage();
        return 2;
    }

    let mut target: Option<String> = None;
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut options_enabled = true;
    while let Some(argument) = args.next() {
        if options_enabled && argument == "--" {
            options_enabled = false;
        } else if options_enabled && argument == "--target" {
            if target.is_some() {
                eprintln!(
                    "{}",
                    Diagnostic::global("E_USAGE", "--target may be specified only once")
                );
                return 2;
            }
            let Some(value) = args.next() else {
                eprintln!(
                    "{}",
                    Diagnostic::global("E_USAGE", "--target requires a value")
                );
                return 2;
            };
            target = Some(value.to_string_lossy().into_owned());
        } else if options_enabled && argument == "-o" {
            if output.is_some() {
                eprintln!(
                    "{}",
                    Diagnostic::global("E_USAGE", "-o may be specified only once")
                );
                return 2;
            }
            let Some(value) = args.next() else {
                eprintln!("{}", Diagnostic::global("E_USAGE", "-o requires a path"));
                return 2;
            };
            output = Some(PathBuf::from(value));
        } else if input.is_none() {
            if options_enabled
                && argument
                    .to_str()
                    .is_some_and(|argument| argument.starts_with('-'))
            {
                eprintln!(
                    "{}",
                    Diagnostic::global(
                        "E_USAGE",
                        "unknown option; use -- before an input path beginning with '-'"
                    )
                );
                return 2;
            }
            input = Some(PathBuf::from(argument));
        } else {
            eprintln!(
                "{}",
                Diagnostic::global("E_USAGE", "unexpected extra argument")
            );
            return 2;
        }
    }
    let (Some(target), Some(input_path), Some(output_path)) = (target, input, output) else {
        eprintln!(
            "{}",
            Diagnostic::global("E_USAGE", "target, input, and -o are required")
        );
        print_usage();
        return 2;
    };
    if same_path(&input_path, &output_path) {
        eprintln!(
            "{}",
            Diagnostic::global("E_OUTPUT", "input and output paths must differ")
        );
        return 2;
    }
    // Read one byte beyond the parser budget to distinguish exact-limit input.
    // Metadata lengths are insufficient for streams and files that grow.
    let source = match fs::File::open(&input_path).and_then(|file| {
        let mut source = Vec::new();
        file.take((MAX_SOURCE_BYTES + 1) as u64)
            .read_to_end(&mut source)?;
        Ok(source)
    }) {
        Ok(source) => source,
        Err(error) => {
            eprintln!(
                "{}",
                Diagnostic::global("E_INPUT", format!("could not read source: {error}"))
            );
            return 2;
        }
    };
    match compile_object(&source, &target, &output_path) {
        Ok(()) => {
            println!("wrote ELF64 ET_REL object for {target}");
            0
        }
        Err(error) => {
            eprintln!("{error}");
            2
        }
    }
}

fn paths(
    mut args: impl Iterator<Item = std::ffi::OsString>,
    first: &str,
    second: Option<&str>,
) -> Option<(PathBuf, Option<PathBuf>)> {
    let mut first_path = None;
    let mut second_path = None;
    while let Some(arg) = args.next() {
        let slot = if arg == first {
            &mut first_path
        } else if second.is_some_and(|name| arg == name) {
            &mut second_path
        } else {
            return None;
        };
        let path = args.next()?;
        if slot.is_some() || path.is_empty() || path.to_str().is_some_and(|s| s.starts_with("--")) {
            return None;
        }
        *slot = Some(PathBuf::from(path));
    }
    if second.is_some() != second_path.is_some() {
        return None;
    }
    Some((first_path?, second_path))
}

fn same_path(input: &Path, output: &Path) -> bool {
    if let (Ok(input), Ok(output)) = (fs::canonicalize(input), fs::canonicalize(output)) {
        return input == output;
    }
    let input = fs::canonicalize(input).unwrap_or_else(|_| absolute_path(input));
    let output = absolute_path(output);
    input == output
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_owned()
    } else {
        env::current_dir()
            .map(|current| current.join(path))
            .unwrap_or_else(|_| path.to_owned())
    }
}

fn print_usage() {
    println!("Usage: aic compile --target x86_64-linux-gnu INPUT -o OUTPUT");
    println!("       aic run --request REQUEST_JSON --result-dir DIRECTORY");
    println!("       aic inspect --result RESULT_JSON");
    println!("       aic verify --result RESULT_JSON --execution-profile PROFILE_JSON");
    println!("       aic --version");
}
