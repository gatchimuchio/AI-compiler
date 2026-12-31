#!/usr/bin/env bash
set -euo pipefail

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
build_dir="$root/build"
java_sources="$root/src/main/java"
javac_command=javac
jar_command=jar
java_command=java
java_home=${JAVA_HOME:-}
if [[ -z "$java_home" ]] && ! command -v javac >/dev/null && [[ -x "$HOME/.local/opt/aic-jdk17/bin/javac" ]]; then
    java_home="$HOME/.local/opt/aic-jdk17"
fi
if [[ -n "$java_home" ]]; then
    javac_command="$java_home/bin/javac"
    jar_command="$java_home/bin/jar"
    java_command="$java_home/bin/java"
fi

git_at_root=(git -C "$root")
if ! "${git_at_root[@]}" rev-parse --git-dir >/dev/null 2>&1 &&
        command -v git.exe >/dev/null && command -v wslpath >/dev/null; then
    # WSL can build a Windows Git linked worktree whose gitdir uses a drive path.
    git_at_root=(git.exe -C "$(wslpath -w "$root")")
fi
build_inputs=(build.sh src/main src/build tests/harness.cpp tests/abi_probe.S
    docs/r6/02_AICompiler_R6_Design.jsonl docs/r7 docs/r8-design)

unknown_value() {
    printf '{"state":"UNKNOWN","reason":"%s"}' "$1"
}

known_string() {
    printf '{"state":"KNOWN","value":"%s"}' "$1"
}

tool_version() {
    local line
    if line=$("$1" "$2" 2>&1) && [[ "$line" =~ ^(javac|jar)\ [0-9][a-zA-Z0-9._+-]*$ ]]; then
        known_string "$line"
    else
        unknown_value "build tool version could not be recorded"
    fi
}

tool_path() {
    local path
    if path=$(command -v "$1") && path=$(realpath -e -- "$path") &&
            [[ "$path" =~ ^/[A-Za-z0-9_./+@:\ -]+$ ]]; then
        known_string "$path"
    else
        unknown_value "build tool path could not be recorded"
    fi
}

tool_fingerprint() {
    local path digest size
    if path=$(command -v "$1") && path=$(realpath -e -- "$path") &&
            digest=$(sha256sum -- "$path") && size=$(stat -Lc %s -- "$path") &&
            [[ "$digest" =~ ^[0-9a-f]{64}\  && "$size" =~ ^[0-9]+$ ]]; then
        digest=${digest%% *}
        printf '[%s,%s]' "$(known_string "$digest")" "$(known_string "$size")"
    else
        printf '[%s,%s]' "$(unknown_value "build tool digest unavailable")" "$(unknown_value "build tool extent unavailable")"
    fi
}

source_commit=$(unknown_value "build source is not a confirmed clean Git revision")
source_base=$(unknown_value "no Git revision was available")
source_dirty=$(unknown_value "build input status was not available")
git_identified=false
if revision=$("${git_at_root[@]}" rev-parse --verify HEAD 2>/dev/null) &&
        [[ "$revision" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
    source_base=$(known_string "$revision")
    if product_changes=$("${git_at_root[@]}" status --porcelain=v1 --untracked-files=all --ignored \
            -- "${build_inputs[@]}" 2>/dev/null); then
        git_identified=true
        if [[ -z "$product_changes" ]]; then
            source_commit="$source_base"
            source_dirty='{"state":"KNOWN","value":false}'
        else
            source_dirty='{"state":"KNOWN","value":true}'
        fi
    fi
fi

(
    cd -- "$root/docs/r7"
    sha256sum --strict --status -c SHA256SUMS
)
r7_manifest=$(sha256sum "$root/docs/r7/SHA256SUMS")
r7_manifest=${r7_manifest%% *}
javac_version=$(tool_version "$javac_command" -version)
jar_version=$(tool_version "$jar_command" --version)
javac_fingerprint=$(tool_fingerprint "$javac_command")
jar_fingerprint=$(tool_fingerprint "$jar_command")

mkdir -p -- "$build_dir"
# Keep the thousands of intermediate classes on the host's native temporary filesystem.
# The final JAR is copied to a private staging file in build_dir before publication.
stage=$(mktemp -d "${TMPDIR:-/tmp}/aic-classes.XXXXXXXX")
output_stage=""
trap 'rm -r -- "$stage"; if [[ -n "$output_stage" ]]; then rm -f -- "$output_stage"; fi' EXIT
classes="$stage/classes"
mkdir -- "$classes"
"$javac_command" --add-modules jdk.incubator.foreign --release 17 -encoding UTF-8 -d "$classes" \
    "$java_sources"/aic/*.java "$java_sources"/aic/internal/guard/*.java
build_tools="$stage/tools"
mkdir -- "$build_tools"
"$javac_command" --release 17 -encoding UTF-8 -cp "$classes" -d "$build_tools" "$root/src/build/java/aic/BuildR8Resources.java"
"$java_command" -cp "$classes:$build_tools" aic.BuildR8Resources "$root/docs/r8-design" "$classes/aic/r8"
resources="$root/src/main/resources/aic"
cp -- "$resources/aic-0.2-card.txt" "$resources/aic-j-0.2-candidate.1-card.txt" \
    "$resources/aic-j-0.2-candidate.1.schema.json" "$resources/target-reference-snapshots.json" "$classes/aic/"
cp -- "$root/tests/harness.cpp" "$root/tests/abi_probe.S" "$classes/aic/"
cp -- "$root/docs/r6/02_AICompiler_R6_Design.jsonl" "$classes/aic/baseline-schema.jsonl"
r6_schema=$(sha256sum "$classes/aic/baseline-schema.jsonl")
r6_schema=${r6_schema%% *}
if [[ "$r6_schema" != 27e59a9297b053a3a60eccbb65b8a7516f146580ddaad00c2d20fa68c0822191 ]]; then
    printf '%s\n' 'AIC/0.2 baseline schema does not match the registered resource.' >&2
    exit 1
fi
cp -- "$java_sources/aic/CoreParse.java" "$java_sources/aic/CoreCandidate.java" "$classes/aic/"
if "$git_identified" &&
        [[ "$revision" != "$("${git_at_root[@]}" rev-parse --verify HEAD)" ||
           "$product_changes" != "$("${git_at_root[@]}" status --porcelain=v1 --untracked-files=all --ignored -- "${build_inputs[@]}")" ]]; then
    printf '%s\n' 'Build input identity changed during packaging.' >&2
    exit 1
fi
if [[ "$javac_fingerprint" != "$(tool_fingerprint "$javac_command")" ||
      "$jar_fingerprint" != "$(tool_fingerprint "$jar_command")" ]]; then
    printf '%s\n' 'Build tool identity changed during compilation.' >&2
    exit 1
fi
printf '{"source_commit":%s,"source_base_commit":%s,"source_dirty":%s,"javac_version":%s,"jar_version":%s,"javac_path":%s,"jar_path":%s,"r6_schema_sha256":%s,"r7_manifest_sha256":%s,"java_release":"17","javac_fingerprint":%s,"jar_fingerprint":%s}\n' \
    "$source_commit" "$source_base" "$source_dirty" "$javac_version" "$jar_version" \
    "$(tool_path "$javac_command")" "$(tool_path "$jar_command")" \
    "$(known_string "$r6_schema")" "$(known_string "$r7_manifest")" \
    "$javac_fingerprint" "$jar_fingerprint" > "$classes/aic/java-build.json"
"$jar_command" --create --file "$stage/aic.jar" --main-class aic.Main -C "$classes" .
output_stage=$(mktemp "$build_dir/.aic-jar.XXXXXXXX")
cp -- "$stage/aic.jar" "$output_stage"
chmod 644 "$output_stage"
mv -fT -- "$output_stage" "$build_dir/aic.jar"
output_stage=""
printf '%s\n' "$build_dir/aic.jar"
