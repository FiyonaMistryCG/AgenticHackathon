#!/usr/bin/env sh
# APM_Installer for the Incident-to-Fix kit (Requirements 1.7-1.10).
#
#   1. `apm install` into the workspace (bare install when the workspace is this kit
#      checkout, otherwise `apm install <package>`; default package: this checkout).
#   2. `apm compile` when Claude Code is a target (always-on instructions -> AGENTS.md).
#   3. `i2f verify-install`: prints SUCCESS, or FAILED with name and path of every
#      declared artifact that is unavailable. The script exits with its exit code.
#
# No credentials are read, written or passed here. The MCP server registration uses
# ${I2F_HOME} / ${I2F_CONFIG} references that the harness resolves at runtime.
#
# Usage: ./install.sh [--workspace DIR] [--package REF] [--target copilot,claude,kiro]
#                     [--verify-only]
set -eu

KIT_HOME=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
MANIFEST="$KIT_HOME/apm.yml"
CATALOG="$KIT_HOME/catalog.yml"
WORKSPACE=$(pwd)
PACKAGE=""
TARGETS=""
VERIFY_ONLY=0

fail() {
    echo "FAILED: $1"
    exit "${2:-1}"
}

usage() {
    echo "usage: $0 [--workspace DIR] [--package REF] [--target LIST] [--verify-only]"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --workspace) [ "$#" -ge 2 ] || { usage; exit 2; }; WORKSPACE="$2"; shift 2 ;;
        --package)   [ "$#" -ge 2 ] || { usage; exit 2; }; PACKAGE="$2"; shift 2 ;;
        --target)    [ "$#" -ge 2 ] || { usage; exit 2; }
                     TARGETS="${TARGETS:+$TARGETS,}$2"; shift 2 ;;
        --verify-only) VERIFY_ONLY=1; shift ;;
        -h|--help)   usage; exit 0 ;;
        *)           usage; exit 2 ;;
    esac
done

[ -f "$MANIFEST" ] || fail "package manifest not found: '$MANIFEST'" 2
# verify-install reads the artifact list from catalog.yml next to apm.yml.
[ -f "$CATALOG" ] || fail "package catalog not found: '$CATALOG'" 2
[ -d "$WORKSPACE" ] || fail "workspace directory not found: '$WORKSPACE'" 2
WORKSPACE=$(CDPATH= cd -- "$WORKSPACE" && pwd)
TARGETS=$(printf '%s' "$TARGETS" | tr 'A-Z' 'a-z' | tr -d ' ')

command -v uv >/dev/null 2>&1 || fail "required command 'uv' was not found on PATH (see README prerequisites)" 2

cd -- "$WORKSPACE"

if [ "$VERIFY_ONLY" -eq 0 ]; then
    command -v apm >/dev/null 2>&1 || fail "required command 'apm' was not found on PATH (see README prerequisites)" 2
    set -- install
    if [ -n "$PACKAGE" ]; then
        set -- "$@" "$PACKAGE"
    elif [ "$KIT_HOME" != "$WORKSPACE" ]; then
        set -- "$@" "$KIT_HOME"
    fi
    if [ -n "$TARGETS" ]; then
        set -- "$@" --target "$TARGETS"
    fi
    echo "> apm $*"
    status=0
    apm "$@" || status=$?
    [ "$status" -eq 0 ] || fail "apm install exited with code $status; no verification was run" "$status"

    run_compile=0
    case ",$TARGETS," in *,claude,*) run_compile=1 ;; esac
    if [ -z "$TARGETS" ] && { [ -d "$WORKSPACE/.claude" ] || [ -f "$WORKSPACE/CLAUDE.md" ]; }; then
        run_compile=1
    fi
    if [ "$run_compile" -eq 1 ]; then
        echo "> apm compile"
        status=0
        apm compile || status=$?
        [ "$status" -eq 0 ] || fail "apm compile exited with code $status" "$status"
    fi
fi

set -- run --project "$KIT_HOME" i2f verify-install --manifest "$MANIFEST" --workspace "$WORKSPACE"
if [ -n "$TARGETS" ]; then
    OLD_IFS=$IFS
    IFS=,
    for t in $TARGETS; do
        [ -n "$t" ] && set -- "$@" --target "$t"
    done
    IFS=$OLD_IFS
fi
echo "> uv $*"
status=0
uv "$@" || status=$?
exit "$status"
