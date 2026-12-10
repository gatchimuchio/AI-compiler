"""Create a local AIC.Request/1 GENERATE bundle from a built Java compiler."""

import argparse
import hashlib
import json
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path


STAGES = (
    "REQUEST_CHECK", "MODEL", "EXTRACT", "INTENT_RELATION", "PARSE_VALIDATE",
    "BUILD", "LINK", "EXECUTE", "ORACLE", "RESULT_COMMIT",
)
NATIVE_STAGES = ("LINK", "EXECUTE", "ORACLE")
MAX_PROFILE_BYTES = 512 * 1024
MAX_REQUEST_BYTES = 4 * 1024 * 1024


def known(value):
    return {"state": "KNOWN", "value": value}


def unknown(reason):
    return {"state": "UNKNOWN", "reason": reason}


def not_applicable(reason):
    return {"state": "NOT_APPLICABLE", "reason": reason}


def not_created(reason):
    return {"availability": "NOT_CREATED", "reason": reason}


def json_bytes(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")


def unique_members(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise ValueError(f"duplicate JSON member {key}")
        record[key] = value
    return record


def bounded_read(path, limit):
    with path.open("rb") as source:
        value = source.read(limit + 1)
    if len(value) > limit:
        raise ValueError(f"{path} exceeds the {limit}-byte allowance")
    return value


def text(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a nonempty string")
    return value


def identifier(value, field):
    value = text(value, field)
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", value):
        raise ValueError(f"{field} must be an ASCII identifier")
    return value


def positive(value):
    if not re.fullmatch(r"[1-9][0-9]{0,18}", value) or int(value) > 2**63 - 1:
        raise argparse.ArgumentTypeError("a positive decimal integer within signed 64-bit range is required")
    return value


def u64_vector(value, field):
    if not isinstance(value, list) or not value:
        raise ValueError(f"{field} must be a nonempty array of u64 decimal strings")
    for item in value:
        if not isinstance(item, str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", item) or int(item) >= 2**64:
            raise ValueError(f"{field} contains a noncanonical u64 value")
    return value


def target_reference_snapshots(jar):
    name = "aic/target-reference-snapshots.json"
    entries = [entry for entry in jar.infolist() if entry.filename == name]
    if not entries:
        return []
    if len(entries) != 1:
        raise ValueError(f"duplicate packaged resource {name}")
    with jar.open(entries[0]) as source:
        content = source.read(MAX_PROFILE_BYTES + 1)
    if not content or len(content) > MAX_PROFILE_BYTES:
        raise ValueError(f"invalid packaged resource {name}")

    snapshots = json.loads(content.decode("utf-8"), object_pairs_hook=unique_members)
    if not isinstance(snapshots, list) or not snapshots:
        raise ValueError(f"{name} must contain a nonempty array")
    for snapshot in snapshots:
        if not isinstance(snapshot, dict) or set(snapshot) != {"url", "version", "retrieved_at", "sha256"}:
            raise ValueError(f"invalid snapshot fields in {name}")
        for field, item in snapshot.items():
            label = f"{name}.{field}"
            if not isinstance(item, dict):
                raise ValueError(f"invalid Value in {label}")
            state = item.get("state")
            if state == "KNOWN" and set(item) == {"state", "value"}:
                value = text(item["value"], label)
                if field == "sha256" and not re.fullmatch(r"[0-9a-f]{64}", value):
                    raise ValueError(f"{label} must be a lowercase SHA-256")
            elif state in ("UNKNOWN", "NOT_APPLICABLE") and set(item) == {"state", "reason"}:
                text(item["reason"], label)
            else:
                raise ValueError(f"invalid Value in {label}")
    return snapshots


def executable(path):
    actual = path.resolve(strict=True)
    if not actual.is_file() or not os.access(actual, os.X_OK):
        raise ValueError(f"{path} must resolve to an executable regular file")
    return str(actual)


class Bundle:
    def __init__(self):
        self.files = {}

    def add(self, name, content, media):
        if name in self.files:
            raise ValueError(f"duplicate bundle member {name}")
        self.files[name] = content
        return {
            "availability": "PRESENT", "artifact_id": name, "media_type": media,
            "size_bytes": str(len(content)), "sha256": hashlib.sha256(content).hexdigest(),
            "location": name,
        }

    def record(self, name, value):
        return self.add(name, json_bytes(value), "application/json")

    def packaged(self, jar, name, media):
        with jar.open("aic/" + name) as source:
            content = source.read(MAX_PROFILE_BYTES + 1)
        if not content or len(content) > MAX_PROFILE_BYTES:
            raise ValueError(f"invalid packaged resource {name}")
        return self.add(name, content, media)

    def write(self, directory, request):
        if directory.exists() or directory.is_symlink():
            raise ValueError("bundle directory must be new")
        request_bytes = json_bytes(request)
        if len(request_bytes) > MAX_REQUEST_BYTES:
            raise ValueError("request record exceeds the runtime allowance")
        directory.mkdir(mode=0o700)
        # The entry file is published last, after the other referenced files exist.
        for name, content in self.files.items():
            with (directory / name).open("xb") as file:
                file.write(content)
        with (directory / "request.json").open("xb") as file:
            file.write(request_bytes)


def interpretation(raw, original, entry, field):
    meaning = text(entry["meaning"], f"{field}.meaning")
    span = entry["span"]
    if span == "whole":
        start, end = 0, len(raw)
    elif isinstance(span, list) and len(span) == 2 and all(type(n) is int for n in span):
        start, end = span
    else:
        raise ValueError(f"{field}.span must be 'whole' or [start_byte,end_byte]")
    if not 0 <= start < end <= len(raw):
        raise ValueError(f"{field}.span is outside the request bytes")
    raw[:start].decode("utf-8", errors="strict")
    raw[start:end].decode("utf-8", errors="strict")
    last_newline = raw.rfind(b"\n", 0, start)
    return {
        "provenance": "EXPLICIT", "meaning": meaning, "evidence": not_applicable("explicit source span"),
        "source_span": known({
            "source_ref": original, "start_byte": str(start), "end_byte": str(end),
            "line": str(raw.count(b"\n", 0, start) + 1),
            "column": str(start - last_newline), "column_unit": "UTF8_BYTE",
        }),
    }


def oracle(bundle, role, values, bank, original, domain, method, assertions, structure=None):
    expected = bundle.record(role + "-expected.json", values)
    plan = {
        "schema": "AIC.OracleReport/1", "oracle_id": role, "version": "1",
        "source_ref": original, "method": known(method),
        "independence": known("expected values supplied independently of generated source and execution"),
        "domain": known(domain), "input_bank_ref": bank, "expected_ref": expected,
        "observed_ref": not_created("execution pending"),
        "assertions": [
            {"assertion_id": name, "required": True, "verdict": "NOT_RUN", "explanation": why}
            for name, why in assertions
        ],
        "verdict": "NOT_RUN", "limits": ["Only the supplied finite input bank is evaluated."],
    }
    if structure is not None:
        plan["structure"] = structure
    return bundle.record(role + "-oracle.json", plan)


def execution_limits(args, stages, calls):
    stage_limits = {
        name: {
            "wall_ms": args.wall_ms, "max_output_bytes": args.artifact_bytes,
            "max_total_artifact_bytes": args.artifact_bytes,
        }
        for name in stages
    }
    if "ORACLE" in stage_limits:
        stage_limits["ORACLE"]["max_steps"] = args.max_steps
    if "MODEL" in stage_limits:
        stage_limits["MODEL"].update(
            max_attempts="1", max_input_tokens=args.max_input_tokens, max_output_tokens=args.max_output_tokens,
        )
    return {
        "stages": stage_limits, "total_wall_ms": args.wall_ms, "total_model_calls": calls,
        "total_artifact_bytes": args.artifact_bytes,
    }


def execution_profile(args, profile_id, stages, tools, model, repair):
    return {
        "schema": "AIC.ExecutionProfile/1", "profile_id": profile_id, "version": "1",
        "allowed_stages": list(stages), "allowed_model": model, "allowed_tools": tools,
        "allowed_output_root": str(args.output_root.resolve(strict=True)), "trust_scope": "TRUSTED_LOCAL_TOOLS",
        "limits": execution_limits(args, stages, "2" if "MODEL" in stages else "0"),
        "enforcement": [], "consumer_mode": "NATIVE", "durability": "PROCESS_ATOMIC", "repair_policy": repair,
    }


def make_bundle(args):
    raw = bounded_read(args.request_text, MAX_REQUEST_BYTES)
    raw.decode("utf-8", errors="strict")
    spec = json.loads(bounded_read(args.spec, MAX_PROFILE_BYTES).decode("utf-8"), object_pairs_hook=unique_members)
    task = identifier(spec["task_id"], "task_id")
    revision = positive(spec["request_revision"])
    model_id = text(args.model, "--model")
    if not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,128}", model_id) or model_id.startswith("sk-"):
        raise ValueError("--model must be a model identifier, not an API credential")
    if int(args.max_output_tokens) < 16 or int(args.max_input_tokens) + int(args.max_output_tokens) > int(args.context_limit):
        raise ValueError("token reservations must fit the model context and allow at least 16 output tokens")
    if not args.output_root.is_dir():
        raise ValueError("--output-root must be an existing directory")
    if args.compile_only and (args.linker is not None or args.max_steps is not None):
        raise ValueError("--compile-only does not take --linker or --max-steps")
    if args.compile_only and "structure_checks" in spec.get("verification", {}):
        raise ValueError("structure_checks requires --native")

    bundle = Bundle()
    original = bundle.add("original-request.txt", raw, "text/plain; charset=utf-8")
    subject = interpretation(raw, original, spec["subject"], "subject")
    goal = interpretation(raw, original, spec["goal"], "goal")
    clauses = []
    seen = set()
    for entry in spec.get("clauses", []):
        identifier_value = identifier(entry["clause_id"], "clause_id")
        if identifier_value == "goal" or identifier_value in seen:
            raise ValueError("clause IDs must be unique and distinct from the goal assertion")
        seen.add(identifier_value)
        if entry["kind"] not in {"GOAL", "CONSTRAINT", "ASSUMPTION", "EXCLUSION", "PRESERVE"} or type(entry["required"]) is not bool:
            raise ValueError("invalid clause kind or required flag")
        clauses.append({
            **interpretation(raw, original, entry, identifier_value),
            "clause_id": identifier_value, "kind": entry["kind"], "required": entry["required"],
            "resolution": "RESOLVED",
        })

    with zipfile.ZipFile(args.jar) as jar:
        schema = bundle.packaged(jar, "baseline-schema.jsonl", "application/octet-stream")
        codec = bundle.packaged(jar, "CoreParse.java", "text/x-java; charset=utf-8")
        card = bundle.packaged(jar, "aic-0.2-card.txt", "text/plain; charset=utf-8")
        snapshots = target_reference_snapshots(jar)
    semantic = bundle.record("semantic-profile.json", {"schema": "AIC.SemanticProfile/1", "id": "AIC", "version": "0.2"})
    capabilities = ["GENERATE"]
    if args.structured:
        capabilities.append("STRUCTURED_RESPONSE")
    format_ref = bundle.record("format-profile.json", {
        "schema": "AIC.FormatProfile/1", "format_id": "AIC", "version": "0.2",
        "semantic_profile": semantic, "schema_ref": schema, "parser_ref": codec,
        "canonicalizer_ref": codec, "capabilities": ["GENERATE"], "prompt_card_ref": card,
        "extraction_rule": "SOURCE_AND_RELATIONS" if args.structured else "WHOLE_CONTENT",
        "compatibility": "AIC/0.2 registered baseline", "status": "BASELINE",
    })
    model_ref = bundle.record("model-profile.json", {
        "schema": "AIC.ModelProfile/1", "profile_id": "openai", "version": "1",
        "adapter_id": "openai-responses", "mode": "REAL_REMOTE",
        "connection": {"kind": "REMOTE", "provider_id": "openai", "endpoint": "https://api.openai.com/v1"},
        "model_id": model_id, "revision": unknown("provider revision was not supplied"),
        "weights_hash": unknown("provider weights were not supplied"), "template_ref": card,
        "template_parameters": {}, "sampling": [], "tokenizer": unknown("provider tokenizer was not supplied"),
        "context_limit": known(args.context_limit), "capabilities": capabilities,
        "credential_ref": known("OPENAI_API_KEY"),
    })
    assembler_path = executable(args.assembler)
    assembler = bundle.record("assembler-profile.json", {
        "schema": "AIC.AssemblerProfile/1", "id": "gnu-as", "version": "1", "executable_path": assembler_path,
    })
    unused = not_created("explicit compile-only selection")
    linker, consumer = unused, unused
    verification = {
        "case_id": not_applicable("ordinary user request"), "input_domain": not_applicable("compile-only"),
        "input_bank": unused, "symbol_oracle": unused, "request_oracle": unused, "unverified_conditions": [],
    }
    stages = tuple(stage for stage in STAGES if stage not in NATIVE_STAGES)
    tools = [assembler_path]
    if args.native:
        if args.linker is None or args.max_steps is None:
            raise ValueError("--native requires --linker and --max-steps")
        linker_path = executable(args.linker)
        tools.append(linker_path)
        stages = STAGES
        checks = spec["verification"]
        inputs = u64_vector(checks["input_bank"], "input_bank")
        symbols = u64_vector(checks["symbol_expected"], "symbol_expected")
        requests = u64_vector(checks["request_expected"], "request_expected")
        if len(inputs) != len(symbols) or len(inputs) != len(requests):
            raise ValueError("each expected vector must have one value for each input")
        if len(inputs) * 21 > int(args.artifact_bytes):
            raise ValueError("input bank exceeds the declared native output allowance")
        domain = text(checks["input_domain"], "input_domain")
        bank = bundle.record("input-bank.json", inputs)
        linker = bundle.record("linker-profile.json", {
            "schema": "AIC.LinkerProfile/1", "id": "cxx20", "version": "1", "executable_path": linker_path,
        })
        consumer = bundle.record("consumer-profile.json", {
            "schema": "AIC.ConsumerProfile/1", "id": "AIC_CPP20_ABI_PROBE", "version": "1",
        })
        request_assertions = [("goal", text(checks["goal_evidence"], "goal_evidence"))]
        request_assertions.extend(
            (clause["clause_id"], clause["meaning"]) for clause in clauses if clause["required"]
        )
        structure = None
        if "structure_checks" in checks:
            required_clauses = {clause["clause_id"]: clause for clause in clauses if clause["required"]}
            declared = checks["structure_checks"]
            if not isinstance(declared, list) or not declared:
                raise ValueError("structure_checks must be a nonempty array")
            kinds = {
                "DIRECT_CONDITIONAL_RETURN": ("argument_equals", "equal_result", "other_addend"),
                "COUNTER_ACCUMULATOR_LOOP": ("initial_count", "increment"),
            }
            bound = []
            seen_checks = set()
            for entry in declared:
                if not isinstance(entry, dict):
                    raise ValueError("each structure check must be an object")
                clause_id = identifier(entry.get("clause_id"), "structure check clause_id")
                clause = required_clauses.get(clause_id)
                if clause is None or clause_id in seen_checks:
                    raise ValueError("structure checks must bind distinct required clauses")
                if (clause_id in {"goal", "edit_preservation", "ordered_u64_outputs",
                                  "interpreter_comparison", "sysv_abi_probe"}
                        or clause["kind"] not in {"CONSTRAINT", "PRESERVE", "GOAL"}
                        or (clause["kind"] == "CONSTRAINT"
                            and re.fullmatch(r"capability:[a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*)*", clause["meaning"]))):
                    raise ValueError("structure check must bind an explicit structural clause")
                kind = text(entry.get("kind"), "structure check kind")
                fields = kinds.get(kind)
                if fields is None or entry.keys() != {"clause_id", "kind", *fields}:
                    raise ValueError("invalid structural check for generation")
                numbers = u64_vector([entry[field] for field in fields], "structure check")
                bound.append({"clause_id": clause_id, "kind": kind, "meaning": clause["meaning"],
                              **dict(zip(fields, numbers))})
                seen_checks.add(clause_id)
            structure = {"schema": "AIC.StructureExpectation/1", "task_id": task,
                         "request_revision": revision, "checks": bound}
        verification.update(
            input_bank=bank, input_domain=known(domain),
            symbol_oracle=oracle(bundle, "symbol", symbols, bank, original, domain,
                                 text(checks["symbol_method"], "symbol_method"),
                                 [("ordered_u64_outputs", "symbol expectations in input bank order")]),
            request_oracle=oracle(bundle, "request", requests, bank, original, domain,
                                  text(checks["request_method"], "request_method"), request_assertions, structure),
        )
    target = bundle.record("target-profile.json", {
        "schema": "AIC.TargetProfile/1", "id": "x86_64-linux-gnu", "version": "1",
        "semantic_profile": semantic, "isa": "x86-64", "floor": "baseline",
        "endianness": "little", "word_width": "64", "abi": "System V AMD64 LP64",
        "os_interface": "Linux userspace", "object_format": "ELF64 ET_REL",
        "symbol_contract": "aic_main(u64)->u64", "assembler_profile": assembler,
        "linker_profile": linker, "consumer_profile": consumer, "reference_snapshots": snapshots,
        "required_features": [], "status": "BASELINE",
    })
    repair = {
        "max_repair_attempts": "0", "allowed_failure_classes": [],
        "base_symbol_ref": not_created("generation only"), "preserved_clauses": [],
        "allowed_edit_scope": [], "model_profile": model_ref,
    }
    bundle_dir = args.bundle_dir
    policy = bundle.record("execution-profile.json", execution_profile(
        args, "openai-run", stages, tools, known("openai"), repair,
    ))
    if args.native:
        verify_repair = {**repair, "model_profile": not_created("verify has no model")}
        bundle.record("verify-execution-profile.json", execution_profile(
            args, "verify", ("REQUEST_CHECK", "PARSE_VALIDATE", *NATIVE_STAGES, "RESULT_COMMIT"),
            [linker_path], not_applicable("verify has no model"), verify_repair,
        ))
    bundle.write(bundle_dir, {
        "schema": "AIC.Request/1", "task_id": task, "request_revision": revision,
        "original_request": original,
        "origin": {
            "requester_id": unknown("not supplied"), "source_channel": "local-request-bundle",
            "captured_at": datetime.now(timezone.utc).isoformat(), "kind": "USER",
        },
        "subject": subject, "goal": goal, "clauses": clauses, "operation": "GENERATE",
        "edit_contract": not_applicable("generation does not have an edit base"),
        "target_profile": target, "format_profile": format_ref, "model_profile": model_ref,
        "execution_profile": policy, "verification": verification,
    })
    print(bundle_dir / "request.json")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("jar", "request-text", "spec", "bundle-dir", "output-root", "assembler"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--model", required=True)
    for option in ("context-limit", "max-input-tokens", "max-output-tokens", "wall-ms", "artifact-bytes"):
        parser.add_argument("--" + option, type=positive, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--compile-only", action="store_true")
    mode.add_argument("--native", action="store_true")
    parser.add_argument("--linker", type=Path)
    parser.add_argument("--max-steps", type=positive)
    parser.add_argument("--structured", action="store_true", help="declare support for structured model output")
    args = parser.parse_args()
    try:
        make_bundle(args)
    except (ValueError, TypeError, KeyError, OSError, zipfile.BadZipFile, argparse.ArgumentTypeError) as error:
        parser.exit(2, f"request bundle: {error}\n")


if __name__ == "__main__":
    main()
