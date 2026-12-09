#!/usr/bin/env bash
set -euo pipefail

root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
build_dir="$root/build"
java_sources="$root/src/main/java"
javac_command=javac
jar_command=jar
java_home=${JAVA_HOME:-}
if [[ -z "$java_home" ]] && ! command -v javac >/dev/null && [[ -x "$HOME/.local/opt/aic-jdk17/bin/javac" ]]; then
    java_home="$HOME/.local/opt/aic-jdk17"
fi
if [[ -n "$java_home" ]]; then
    javac_command="$java_home/bin/javac"
    jar_command="$java_home/bin/jar"
fi

mkdir -p -- "$build_dir"
stage=$(mktemp -d "$build_dir/.aic-classes.XXXXXXXX")
trap 'rm -r -- "$stage"' EXIT
classes="$stage/classes"
mkdir -- "$classes"
"$javac_command" --release 17 -encoding UTF-8 -d "$classes" "$java_sources"/aic/*.java
resources="$root/src/main/resources/aic"
cp -- "$resources/aic-0.2-card.txt" "$resources/aic-j-0.2-candidate.1-card.txt" \
    "$resources/aic-j-0.2-candidate.1.schema.json" "$classes/aic/"
cp -- "$root/tests/harness.cpp" "$root/tests/abi_probe.S" "$classes/aic/"
cp -- "$root/docs/r6/02_AICompiler_R6_Design.jsonl" "$classes/aic/baseline-schema.jsonl"
cp -- "$java_sources/aic/CoreParse.java" "$java_sources/aic/CoreCandidate.java" "$classes/aic/"
"$jar_command" --create --file "$stage/aic.jar" --main-class aic.Main -C "$classes" .
mv -fT -- "$stage/aic.jar" "$build_dir/aic.jar"
printf '%s\n' "$build_dir/aic.jar"
