#!/usr/bin/env python3
"""i2f approval gate (PreToolUse): agents never publish, never mutate the DLQ and never
edit protected files. STANDARD LIBRARY ONLY.

Event JSON on stdin. Exit 0 = allow, exit 2 = block (reason on stderr, which the harness
shows to the agent). Blocked attempts are also appended to ``.i2f/harness-audit.jsonl``
(best effort) because PostToolUse never fires for a blocked call.

Why this exists
    The MCP server enforces approval (``run/approval.py``) and the hash-chained audit
    trail itself. An agent working in a plain harness without that server has neither, so
    this hook is the harness-level backstop.

Design decision: approvals are NOT file-based
    An agent that has write tools could create any "APPROVED" marker file itself, so a
    file can never prove a human said yes. That is why the server uses a loopback,
    one-time-code channel. This gate therefore never auto-allows a publishing action:
    the human publishes via ``i2f approve`` (governed mode) or runs the command
    themselves in their own terminal (hooks only gate agent tool calls).

Blocked (exit 2)
    * Publishing: ``git push`` (all forms, including ``--force`` and ``--dry-run``: a dry
      run still authenticates against the remote and the agent never needs it),
      ``git send-email``; ``git merge`` while the target is main/master (current branch,
      or a ``git checkout|switch main`` earlier in the same command; unknown branch =
      blocked; ``--abort``/``--quit`` allowed); ``gh``/``glab`` PR/MR, issue, release,
      repo, gist/snippet, workflow/CI mutations (only read verbs such as list/view/diff/
      checks/status/checkout pass) and ``gh api``/``glab api`` with a mutating method or
      fields; ``az repos``/``az pipelines``/``az boards`` anything but list/show/checkout;
      ``az devops invoke`` and ``az rest`` with POST/PUT/PATCH/DELETE; curl/wget/httpie/
      Invoke-RestMethod/Invoke-WebRequest with POST/PUT/PATCH/DELETE (explicit or implied
      by data flags) to GitHub, Azure DevOps, GitLab, Service Bus, or to a target that is
      not a literal URL (e.g. ``$uri``).
    * Destructive local git: ``git reset --hard``; ``git clean`` with force (unless -n).
    * Service Bus mutations: ``az servicebus ...`` unless the verb is list/show/exists;
      ``New|Set|Remove|Update|Clear|Receive|Complete|Send|...-AzServiceBus*`` cmdlets.
      DLQ inspection must be read-only (peek via the i2f tools).
    * Writes to protected paths: ``dataset/ground_truth/**``, ``runs/**/audit.jsonl``,
      ``.i2f/harness-audit.jsonl``, ``*.vault``, ``*.vault.json``, ``.i2f-vault/**``,
      ``.env*`` -- via file-write tools, shell redirection (``>``/``>>``) or a mutating
      shell verb (rm/mv/cp/tee/touch/sed -i/Set-Content/Out-File/Remove-Item/
      ``git checkout|restore|rm|mv`` ...). Copying *from* a protected path is also
      blocked (conservative). Reads are not gated here.
    * Unparseable event JSON, malformed tool arguments, undecodable -EncodedCommand or
      any internal error: blocked (fail closed). An event without tool arguments
      (irrelevant to this gate) is allowed.

Allowed: read-only git (status, log, diff, show, fetch, branch --list, worktree add,
commit and other local operations), ``dotnet build/test/restore``, writes elsewhere and
commands that merely mention these words (``git log --grep push``, ``echo "git push"``).

Parsing: commands are tokenised with shlex (quotes respected, backslashes kept literal
so Windows paths survive), split on ``&& || ; | &`` and newlines, with ``$(...)`` and
backtick substitutions, ``bash|sh -c``, ``pwsh|powershell -Command|-EncodedCommand``,
``cmd /c``, ``Invoke-Expression``, ``Start-Process``, ``sudo/env/xargs/wsl`` wrappers and
``git -C/-c`` global options analysed recursively.
Known limits: aliases (git/shell), scripts run from files, and interpreters writing
files (``python -c "open(...)"``) are not inspected.

Tool names (matcher in i2f-approval-gate.json)
    Claude Code: Bash, Write, Edit, MultiEdit, NotebookEdit.
    VS Code Copilot: run_in_terminal, create_file, replace_string_in_file,
        multi_replace_string_in_file, insert_edit_into_file, apply_patch,
        edit_notebook_file, create_directory, editFiles.
    Copilot CLI: bash, powershell, edit, create, write (args in ``toolArgs``).
    Kiro: execute_pwsh, execute_bash, shell, fs_write, fs_append, str_replace,
        delete_file, smart_relocate, semantic_rename, write.
    Any call carrying a ``command`` is analysed as shell; tools whose name looks like a
    write (write/edit/create/replace/append/insert/delete/remove/move/rename/relocate/
    patch/notebook/save) have their path arguments checked.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _i2f_hook_common as common  # noqa: E402

GUIDANCE = (
    "Agents never publish or mutate shared state directly. Keep the change as a local "
    "draft; a human publishes it via `i2f approve` (governed mode) or runs the command "
    "themselves."
)
MAX_DEPTH = 5

# ------------------------------------------------------------------ tokenising

_OPS = set("();<>|&")


def _tokens(cmd: str) -> list[str]:
    cmd = cmd.replace("\r\n", "\n").replace("\n", " ; ")
    for escape in ("", "\\"):
        try:
            lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            lex.commenters = ""
            lex.escape = escape
            return list(lex)
        except ValueError:
            continue
    # Unbalanced quotes: crude split that still isolates operators (conservative).
    return [t for t in re.split(r"\s+|(&&|\|\||[;|&()<>]+)", cmd.replace('"', " ").replace("'", " ")) if t]


def _is_op(tok: str) -> bool:
    return bool(tok) and all(c in _OPS for c in tok)


def _segments(tokens: list[str]) -> list[list[str]]:
    """Split on control operators; redirection operators stay inside their segment."""
    segs: list[list[str]] = [[]]
    for tok in tokens:
        if _is_op(tok) and ">" not in tok and "<" not in tok:
            segs.append([])
        else:
            segs[-1].append(tok)
    return [s for s in segs if s]


_SUBST = re.compile(r"\$\(([^()]*(?:\([^()]*\)[^()]*)*)\)|`([^`]+)`")


def _substitutions(text: str) -> list[str]:
    return [m.group(1) or m.group(2) for m in _SUBST.finditer(text) if (m.group(1) or m.group(2))]


def _verb(word: str) -> str:
    base = re.split(r"[\\/]", word)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com", ".ps1"):
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def _positionals(words: list[str], stop_at_option: bool = True) -> list[str]:
    out = []
    for w in words:
        if w.startswith("-"):
            if stop_at_option:
                break
            continue
        out.append(w)
    return out


def _split_eq(word: str) -> list[str]:
    return [word, word.split("=", 1)[1]] if "=" in word else [word]


# ------------------------------------------------------------------ context


class Ctx:
    def __init__(self, cwd: str | None) -> None:
        self.cwd = cwd
        self.switched_branch: str | None = None

    def protected(self, word: str) -> str | None:
        for part in _split_eq(word):
            reason = common.protected_reason(part, self.cwd)
            if reason:
                return reason
        return None


def _current_branch(repo_dir: str | None, ctx: Ctx) -> str | None:
    target = repo_dir or ctx.cwd or os.getcwd()
    if repo_dir and ctx.cwd and not os.path.isabs(repo_dir):
        target = os.path.join(ctx.cwd, repo_dir)
    try:
        proc = subprocess.run(
            ["git", "-C", target, "symbolic-ref", "--short", "-q", "HEAD"],
            capture_output=True, timeout=3, env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"},
        )
    except (OSError, subprocess.SubprocessError):
        return None
    name = proc.stdout.decode("utf-8", "replace").strip()
    return name if proc.returncode == 0 and name else None


# ------------------------------------------------------------------ analysers

_WRAPPERS = {"sudo", "doas", "env", "time", "nohup", "command", "builtin", "exec", "nice",
             "wsl", "xargs", "stdbuf", "timeout", "caffeinate"}
_WRAPPER_VALUE_OPTS = {"-u", "-g", "-i", "-n", "-l", "-p", "-d", "-e", "-s", "-c", "-I", "-L", "-P",
                       "-E", "-k", "--user", "--distribution", "-o", "--exec"}
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "ash"}
_PWSH = {"pwsh", "powershell"}
_FILE_MUTATORS = {
    "rm", "rmdir", "del", "erase", "rd", "unlink", "shred", "mv", "move", "ren", "rename",
    "cp", "copy", "xcopy", "robocopy", "install", "tee", "tee-object", "touch", "truncate",
    "dd", "ln", "chmod", "chown", "set-content", "sc", "add-content", "ac", "out-file",
    "clear-content", "clc", "remove-item", "ri", "move-item", "mi", "copy-item", "cpi",
    "rename-item", "rni", "new-item", "ni", "mkdir", "md", "set-itemproperty", "sp",
    "clear-item", "cli", "export-csv", "export-clixml",
}
_SED_LIKE = {"sed", "perl", "gsed"}

_HTTP_VERBS = {"curl", "wget", "invoke-restmethod", "irm", "invoke-webrequest", "iwr",
               "http", "https", "xh", "httpie"}
_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_API_HOSTS = re.compile(
    r"(?i)(?:^|[/@.])(?:api\.github\.com|uploads\.github\.com|[\w.-]*github[\w.-]*/api/|"
    r"dev\.azure\.com|[\w-]+\.visualstudio\.com|vssps\.|gitlab\.[\w.-]+|[\w.-]+/api/v4/|"
    r"[\w-]+\.servicebus\.windows\.net|management\.azure\.com/.*microsoft\.servicebus)"
)
_URLISH = re.compile(r"(?i)^(?:https?://|[\w-]+(?:\.[\w-]+)+(?::\d+)?/)")

_AZ_READ = {"list", "show", "exists", "checkout", "list-keys", "check-name-availability"}
_AZ_GUARDED = {"repos", "pipelines", "boards", "servicebus"}
_AZ_SERVICEBUS_READ = {"list", "show", "exists", "check-name-availability"}
_AZ_SB_CMDLET = re.compile(
    r"^(?:new|set|remove|update|clear|receive|complete|send|stop|start|disable|enable|"
    r"move|reset|invoke|add)-azservicebus", re.I)

_GH_READ = {
    "pr": {"list", "view", "diff", "checks", "status", "checkout", "co"},
    "issue": {"list", "view", "status"},
    "release": {"list", "view", "download"},
    "repo": {"view", "list", "clone", "set-default"},
    "gist": {"list", "view", "clone"},
    "workflow": {"list", "view"},
    "run": {"list", "view", "watch", "download"},
    "secret": {"list"},
    "variable": {"list", "get"},
    "label": {"list"},
}
_GLAB_READ = {
    "mr": {"list", "view", "diff", "checkout", "issues"},
    "issue": {"list", "view"},
    "release": {"list", "view", "download"},
    "repo": {"view", "list", "clone"},
    "snippet": {"list", "view"},
    "ci": {"list", "view", "status", "trace", "get", "lint"},
    "pipeline": {"list", "view", "status", "ci"},
    "variable": {"list", "get"},
}


def analyse_command(cmd: str, ctx: Ctx, depth: int = 0) -> str | None:
    """Return a block reason for shell text ``cmd`` or ``None`` to allow."""
    if depth > MAX_DEPTH:
        return "command nesting is too deep to analyse (fail closed)"
    if not cmd or not cmd.strip():
        return None
    for seg in _segments(_tokens(cmd)):
        reason = _analyse_segment(seg, ctx, depth)
        if reason:
            return reason
    for inner in _substitutions(cmd):
        reason = analyse_command(inner, ctx, depth + 1)
        if reason:
            return reason
    return None


def _strip_wrappers(words: list[str]) -> list[str]:
    changed = True
    while words and changed:
        changed = False
        while words and _ASSIGN.match(words[0]):
            words, changed = words[1:], True
        if words and _verb(words[0]) in _WRAPPERS:
            words, changed = words[1:], True
            while words and (words[0].startswith("-") or _ASSIGN.match(words[0])):
                opt = words[0]
                words = words[1:]
                if opt in _WRAPPER_VALUE_OPTS and words:
                    words = words[1:]
            # `timeout 10 cmd`
            if words and re.fullmatch(r"\d+[smhd]?", words[0]):
                words = words[1:]
    return words


def _analyse_segment(tokens: list[str], ctx: Ctx, depth: int) -> str | None:
    words: list[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if _is_op(tok):
            target = tokens[i + 1] if i + 1 < len(tokens) else ""
            if ">" in tok and not (tok.endswith("&") and target.isdigit()):
                reason = ctx.protected(target)
                if reason:
                    return f"shell redirection writes to {reason}"
            i += 2
            continue
        words.append(tok)
        i += 1
    words = _strip_wrappers(words)
    if not words:
        return None
    if words[0] == "&" or words[0] == ".":  # PowerShell call/dot-source operator
        words = words[1:]
        if not words:
            return None
    verb = _verb(words[0])
    args = words[1:]

    if verb in _SHELLS:
        return _analyse_posix_shell(args, ctx, depth)
    if verb in _PWSH:
        return _analyse_pwsh(args, ctx, depth)
    if verb == "cmd":
        for j, a in enumerate(args):
            if a.lower() in ("/c", "/k", "/r"):
                return analyse_command(" ".join(args[j + 1:]), ctx, depth + 1)
        return None
    if verb in ("iex", "invoke-expression"):
        rest = [a for a in args if a.lower() not in ("-command", "-c")]
        return analyse_command(" ".join(rest), ctx, depth + 1)
    if verb in ("start-process", "saps", "start"):
        rest = [a for a in args if not a.startswith("-") and not a.startswith("/")]
        rest = [p for a in rest for p in a.split(",")]
        return analyse_command(" ".join(rest), ctx, depth + 1) if rest else None
    if verb == "git":
        return _analyse_git(args, ctx)
    if verb == "gh":
        return _analyse_forge(args, _GH_READ, "gh")
    if verb == "glab":
        return _analyse_forge(args, _GLAB_READ, "glab")
    if verb == "az":
        return _analyse_az(args)
    if _AZ_SB_CMDLET.match(verb):
        return f"`{words[0]}` mutates Azure Service Bus; DLQ inspection must be read-only"
    if verb in _HTTP_VERBS:
        reason = _analyse_http(verb, args)
        if reason:
            return reason
        for j, a in enumerate(args):
            if (a in ("-o", "-O", "--output", "--output-document") or a.lower() == "-outfile") and j + 1 < len(args):
                r = ctx.protected(args[j + 1])
                if r:
                    return f"`{verb}` would write to {r}"
        return None
    if verb in _FILE_MUTATORS or (verb in _SED_LIKE and any(a.startswith("-i") or a == "--in-place" for a in args)):
        for a in args:
            reason = ctx.protected(a)
            if reason:
                return f"`{verb}` would modify {reason}"
    return None


def _analyse_posix_shell(args: list[str], ctx: Ctx, depth: int) -> str | None:
    for j, a in enumerate(args):
        if a.startswith("-") and not a.startswith("--") and "c" in a[1:]:
            return analyse_command(args[j + 1] if j + 1 < len(args) else "", ctx, depth + 1)
    return None  # running a script file: not inspected


def _analyse_pwsh(args: list[str], ctx: Ctx, depth: int) -> str | None:
    value_opts = {"-executionpolicy", "-ep", "-ex", "-workingdirectory", "-wd", "-configurationname",
                  "-inputformat", "-outputformat", "-of", "-if", "-windowstyle", "-w", "-version", "-v"}
    j = 0
    while j < len(args):
        a = args[j].lower()
        if a.startswith(("-e", "/e")) and "-encodedcommand".startswith(a.replace("/", "-")) and len(a) >= 2 \
                and a not in ("-ex", "-ep", "-executionpolicy"):
            if j + 1 >= len(args):
                return "cannot decode -EncodedCommand (fail closed)"
            try:
                decoded = base64.b64decode(args[j + 1], validate=True).decode("utf-16-le")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                return "cannot decode -EncodedCommand (fail closed)"
            return analyse_command(decoded, ctx, depth + 1)
        if a.startswith(("-c", "/c")) and "-command".startswith(a.replace("/", "-")) and len(a) >= 2:
            return analyse_command(" ".join(args[j + 1:]), ctx, depth + 1)
        if a in ("-file", "-f"):
            return None  # script file: not inspected
        if a in value_opts:
            j += 2
            continue
        if a.startswith("-"):
            j += 1
            continue
        return analyse_command(" ".join(args[j:]), ctx, depth + 1)  # implicit -Command
    return None


_GIT_VALUE_OPTS = {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}


def _analyse_git(args: list[str], ctx: Ctx) -> str | None:
    repo_dir: str | None = None
    j = 0
    while j < len(args) and args[j].startswith("-"):
        if args[j] in _GIT_VALUE_OPTS:
            if args[j] == "-C" and j + 1 < len(args):
                repo_dir = args[j + 1]
            j += 2
        else:
            j += 1
    if j >= len(args):
        return None
    sub, rest = args[j].lower(), args[j + 1:]

    if sub == "push":
        return "`git push` publishes commits (dry runs and force pushes included)"
    if sub == "send-email":
        return "`git send-email` publishes patches"
    if sub in ("checkout", "switch"):
        for r in rest:
            reason = ctx.protected(r)
            if reason:
                return f"`git {sub}` would overwrite {reason}"
        branch = next((r for r in rest if not r.startswith("-")), None)
        if branch:
            ctx.switched_branch = branch
        return None
    if sub == "merge":
        if any(r in ("--abort", "--quit") for r in rest):
            return None
        target = ctx.switched_branch or _current_branch(repo_dir, ctx)
        if target is None:
            return "`git merge` target branch could not be determined (fail closed)"
        if target.lower() in ("main", "master"):
            return f"`git merge` into {target} publishes to the protected branch"
        return None
    if sub == "reset" and "--hard" in rest:
        return "`git reset --hard` discards work irreversibly"
    if sub == "clean":
        forced = any(r == "--force" or (re.fullmatch(r"-[A-Za-z]+", r) and "f" in r) for r in rest)
        dry = any(r in ("-n", "--dry-run") or (re.fullmatch(r"-[A-Za-z]+", r) and "n" in r) for r in rest)
        if forced and not dry:
            return "`git clean` with --force deletes untracked files irreversibly"
        return None
    if sub in ("restore", "rm", "mv", "apply", "am", "stash"):
        for r in rest:
            reason = ctx.protected(r)
            if reason:
                return f"`git {sub}` would modify {reason}"
    return None


def _forge_api(args: list[str], name: str) -> str | None:
    method = None
    has_fields = False
    for j, a in enumerate(args):
        low = a.lower()
        if low in ("-x", "--method") and j + 1 < len(args):
            method = args[j + 1].upper()
        elif low.startswith("--method="):
            method = a.split("=", 1)[1].upper()
        elif re.fullmatch(r"-X[A-Za-z]+", a):
            method = a[2:].upper()
        elif low in ("-f", "--field", "--raw-field", "--input") or low.startswith(("--field=", "--raw-field=", "--input=")):
            has_fields = True
    if method in _MUTATING_METHODS or (method is None and has_fields):
        return f"`{name} api` with a mutating request writes to the forge"
    return None


def _analyse_forge(args: list[str], read_map: dict[str, set[str]], name: str) -> str | None:
    pos = []
    j = 0
    while j < len(args) and len(pos) < 2:
        a = args[j]
        if a in ("-R", "--repo"):
            j += 2
            continue
        if a.startswith("-"):
            if pos:
                break
            j += 1
            continue
        pos.append(a.lower())
        j += 1
    if not pos:
        return None
    group = pos[0]
    if group == "api":
        return _forge_api(args, name)
    if group in read_map:
        action = pos[1] if len(pos) > 1 else ""
        if action and action not in read_map[group]:
            return f"`{name} {group} {action}` publishes or mutates remote state"
    return None


def _analyse_az(args: list[str]) -> str | None:
    path = [a.lower() for a in _positionals(args)]
    if not path:
        return None
    group = path[0]

    def opt(*names: str) -> str | None:
        for j, a in enumerate(args):
            low = a.lower()
            for n in names:
                if low == n and j + 1 < len(args):
                    return args[j + 1]
                if low.startswith(n + "="):
                    return a.split("=", 1)[1]
        return None

    if group == "servicebus":
        if any(v not in _AZ_SERVICEBUS_READ for v in path[-1:]) or len(path) == 1:
            return (f"`az {' '.join(path)}` mutates Azure Service Bus; DLQ inspection must be "
                    "read-only (receive/complete/delete/purge/resubmit are never allowed)")
        return None
    if group in _AZ_GUARDED:
        if len(path) == 1 or path[-1] not in _AZ_READ:
            return f"`az {' '.join(path)}` publishes or mutates Azure DevOps state"
        return None
    if group == "devops" and len(path) > 1 and path[1] == "invoke":
        method = (opt("--http-method") or "GET").upper()
        if method in _MUTATING_METHODS:
            return f"`az devops invoke --http-method {method}` writes to Azure DevOps"
    if group == "rest":
        method = (opt("--method", "-m") or "GET").upper()
        if method in _MUTATING_METHODS:
            return f"`az rest --method {method}` mutates remote state"
    return None


def _analyse_http(verb: str, args: list[str]) -> str | None:
    method: str | None = None
    implied = False
    urls: list[str] = []
    variable_target = False
    is_ps = verb in ("invoke-restmethod", "irm", "invoke-webrequest", "iwr")
    j = 0
    while j < len(args):
        a = args[j]
        low = a.lower()
        nxt = args[j + 1] if j + 1 < len(args) else ""
        if is_ps:
            name, _, inline = low.partition(":")
            if len(name) >= 3 and "-method".startswith(name):
                method = (inline or nxt).upper()
                j += 1 if inline else 2
                continue
            if len(name) >= 2 and "-uri".startswith(name) or name == "-url":
                target = a.partition(":")[2] if inline else nxt
                urls.append(target)
                j += 1 if inline else 2
                continue
        else:
            if a in ("-X", "--request") or low == "--method":
                method = nxt.upper()
                j += 2
                continue
            if re.fullmatch(r"-X[A-Za-z]+", a):
                method = a[2:].upper()
            elif low.startswith(("--request=", "--method=")):
                method = a.split("=", 1)[1].upper()
            elif (a in ("-d", "-F", "-T")
                  or (verb == "curl" and re.fullmatch(r"-[a-zA-Z]*[dFT]", a))
                  or low.startswith(("--data", "--json", "--form", "--post-", "--body-", "--upload-file"))):
                implied = True  # data/upload flags make curl/wget send POST/PUT
        if verb in ("http", "https", "xh", "httpie") and a.upper() in _MUTATING_METHODS and method is None:
            method = a.upper()
        if _URLISH.match(a.strip("'\"")):
            urls.append(a)
        elif not a.startswith("-") and a.startswith("$"):
            variable_target = True
        j += 1
    if method is None and implied:
        method = "POST"
    if method not in _MUTATING_METHODS:
        return None
    if any(_API_HOSTS.search(u) for u in urls):
        return f"`{verb}` {method} to a forge/Service Bus API publishes or mutates remote state"
    if not urls or variable_target or any("$" in u for u in urls):
        return f"`{verb}` {method} to a target that is not a literal URL cannot be verified (fail closed)"
    return None


# ------------------------------------------------------------------ file tools

_WRITE_TOOL = re.compile(r"(?i)(write|edit|create|replace|append|insert|delete|remove|move|rename|relocate|"
                         r"patch|notebook|save)")
_PATH_KEYS = {"file_path", "filepath", "path", "paths", "targetfile", "target_file", "sourcepath",
              "destinationpath", "destination", "source", "notebook_path", "notebookpath", "filename",
              "file", "files", "dirpath", "dir_path", "directory", "target", "new_path", "old_path",
              "uri", "files_to_edit"}
_PATCH_HEADER = re.compile(
    r"(?m)^(?:\*\*\* (?:Add|Update|Delete) File:|\*\*\* Move to:|\+\+\+|---)[ \t]+(?:[ab]/)?(\S[^\r\n]*?)[ \t]*$")


def _collect_paths(value: Any, out: list[str], depth: int = 0, key: str = "") -> None:
    if depth > 6:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            _collect_paths(v, out, depth + 1, str(k).lower())
    elif isinstance(value, list):
        for v in value:
            _collect_paths(v, out, depth + 1, key)
    elif isinstance(value, str):
        if key in _PATH_KEYS:
            out.append(value)
        if "\n" in value and ("*** " in value or "+++ " in value):
            out.extend(m.group(1) for m in _PATCH_HEADER.finditer(value))


def _commands(ti: dict[str, Any]) -> Iterable[str]:
    for key in ("command", "commands", "cmd", "script", "commandLine", "command_line"):
        value = ti.get(key)
        if isinstance(value, str):
            yield value
        elif isinstance(value, list):
            if all(isinstance(v, str) for v in value):
                if key == "command" and len(value) > 1:
                    yield shlex.join(value)
                else:
                    yield from value


def evaluate(event: dict[str, Any]) -> str | None:
    """Block reason for a PreToolUse event, or ``None`` to allow. May raise EventError."""
    ti = common.tool_input(event)
    if ti is None:
        return None
    name = common.tool_name(event)
    cwd = event.get("cwd") if isinstance(event.get("cwd"), str) else None
    if isinstance(ti.get("cwd"), str):
        cwd = ti["cwd"] if os.path.isabs(ti["cwd"]) or not cwd else os.path.join(cwd, ti["cwd"])
    ctx = Ctx(cwd)
    for cmd in _commands(ti):
        reason = analyse_command(cmd, ctx)
        if reason:
            return reason
    if _WRITE_TOOL.search(name):
        paths: list[str] = []
        _collect_paths(ti, paths)
        for p in paths:
            reason = common.protected_reason(p, cwd)
            if reason:
                return f"`{name}` would write to {reason}"
    return None


def _audit_block(event: dict[str, Any], reason: str) -> None:
    try:
        ti = common.tool_input(event) or {}
    except common.EventError:
        ti = {}
    try:
        common.append_entry(
            common.workspace_root(event), "tool_blocked", "i2f-approval-gate",
            {
                "event": common.event_name(event, "PreToolUse"),
                "tool": common.mask_summary(common.tool_name(event), 80),
                "input_sha256": common.digest_value(ti),
                "summary": common.mask_summary(reason),
            },
        )
    except Exception as exc:  # noqa: BLE001 - auditing never changes the decision
        sys.stderr.write(f"i2f-approval-gate: audit append failed ({type(exc).__name__})\n")


def main() -> int:
    try:
        event = common.read_event()
        reason = evaluate(event)
    except common.EventError as exc:
        sys.stderr.write(f"i2f-approval-gate: blocked (fail closed): {exc}.\n")
        return common.EXIT_BLOCK
    except Exception as exc:  # noqa: BLE001 - fail closed
        sys.stderr.write(f"i2f-approval-gate: blocked (fail closed): internal error ({type(exc).__name__}).\n")
        return common.EXIT_BLOCK
    if reason is None:
        return common.EXIT_ALLOW
    _audit_block(event, reason)
    sys.stderr.write(f"i2f-approval-gate: blocked: {common.mask_summary(reason, 300)}. {GUIDANCE}\n")
    return common.EXIT_BLOCK


if __name__ == "__main__":
    sys.exit(main())
