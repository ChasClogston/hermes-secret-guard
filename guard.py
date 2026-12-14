"""Leak prevention: a fail-closed path gate, value redaction, and an inbound paste block.

Layer 1  pre_tool_call          block tool calls that would read a secret-shaped file, run a
                                secrets helper, or ask the keychain to print a value. Since 1.1
                                this includes reads that reach such a file without naming it:
                                folder-wide searches and archives, shell globs, file lists built
                                by another command, file:// addresses, and environment dumps.
Layer 2  value redaction        register every guarded value with Hermes's own model-egress scrub
                                (agent.redact vault registry), plus backup transform hooks that
                                catch their own errors and withhold output rather than fail open.
                                Since 1.1 the transform hooks also redact the base64, hex and
                                percent-encoded forms of each guarded value.
Layer 3  pre_llm_call           a key pasted into chat never reaches a model.

Since 1.3, layers 2 and 3 also recognise keys by shape (detectors.py): vendor-prefixed API keys,
private key blocks, JWTs, checksum-verified seed phrases and values assigned to key-like names.
Layer 2 redacts them from tool results, terminal output and replies; layer 3 stops the turn and
holds the message in memory for HOLD_SECONDS, so the user can release it with the flagged values
replaced ("proceed CODE") or, for a false alarm, unchanged ("proceed CODE as-is").

Values live only in this process's memory. Nothing here logs or returns a value.
"""

from __future__ import annotations

import base64
import contextvars
import fnmatch
import logging
import os
import re
import secrets as _secrets
import shlex
import stat
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Optional

from . import detectors, keychain, registry

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------- values (memory only)

def _get_secret(name: str):
    """Hermes's own credential route (catalog rule 11): the value Hermes resolved for the active
    profile, normally from this plugin's own keychain secret source. Never reads the keychain."""
    try:
        from agent.secret_scope import get_secret
    except Exception:
        return None
    try:
        return get_secret(name)
    except Exception:  # UnscopedSecretError under multiplex with no scope: fail closed (no value)
        return None


# Values entered through this process's own dialog during this session. Hermes resolves secrets
# at startup, so without this a key added mid-session would go unprotected until a restart. Memory
# only; matched against the registry fingerprint like everything else.
_entered: dict[str, dict[str, str]] = {}   # profile home -> {env: value}


def _scope() -> str:
    try:
        from hermes_constants import get_hermes_home
        return str(get_hermes_home())
    except Exception:
        return ""


def remember_entered(env: str, value: str) -> bool:
    """Protect a just-entered value in THIS profile right away. Returns True only if the value is
    now in Hermes's redaction registry (the caller reports it; no silent failure)."""
    if not value or len(value) < 8:
        return False
    _entered.setdefault(_scope(), {})[env] = value
    try:
        register_values()
    except Exception:
        return False
    # Value-specific: the claim is "this key is redacted now", so test exactly that.
    return env in _load_values() and core_covers(value)


_KNOWN_VALUES: dict[str, dict[str, str]] = {}   # profile scope -> env -> value
_KNOWN_NAMES: set = set()


def _load_values() -> dict[str, str]:
    """env -> value for every registered secret this profile can resolve. Fresh each call: under a
    multiplex gateway the active profile can change between turns. Values seen earlier in this
    process stay redacted even if their registry entry disappears (audit run 2: deleting or
    emptying registry.json used to turn redaction off silently)."""
    values: dict[str, str] = {}
    current = registry.load().get("secrets", {})
    known = _KNOWN_VALUES.setdefault(_scope(), {})
    for env, v in known.items():
        e = current.get(env)
        # entry vanished, or (audit run 3, finding guard.py:check_code:_MUTATE_RE-misses-plugin-registry-api)
        # its fingerprint changed under us: keep redacting what we saw. Over-redaction after a real
        # rotation is harmless; the old value simply stays masked until the process restarts.
        if e is None or keychain.fingerprint(v) != e.get("fingerprint"):
            values[env] = v
    for env, e in current.items():
        for v in (_get_secret(env), _entered.get(_scope(), {}).get(env)):
            if v and len(v) >= 8 and keychain.fingerprint(v) == e.get("fingerprint"):
                values[env] = v
                break
    if len(known) < 512:
        known.update({k: v for k, v in values.items() if k in current})
    return values


def register_values() -> int:
    """Push every guarded value into Hermes's exact-value model-egress scrub (the vault registry
    Hermes uses for browser-vault passwords; it applies even when security.redact_secrets is off).
    Re-run each turn. The registry keeps 64 values per profile and evicts the oldest, so values
    entered in this session are registered LAST and survive a large guarded set. It is an
    undocumented module function: if an update removes it, the plugin's transform hooks still scrub
    tool results, terminal output and replies, and `hermes secret doctor` reports the change."""
    values = _load_values()
    try:
        from agent.redact import register_vault_redaction_value
    except Exception:
        return 0
    entered = _entered.get(_scope(), {})
    for env in sorted(values, key=lambda e: e in entered):  # entered values last = most recent
        register_vault_redaction_value(values[env])
    return len(values)


def core_covers(value: str) -> bool:
    """True only if Hermes's core exact-value redactor removes this specific value right now."""
    try:
        from agent.redact import redact_registered_vault_values
        return value not in redact_registered_vault_values("<" + value + ">")
    except Exception:
        return False


# Shortest encoded fragment matched. A guarded value is at least 8 bytes, and every base64
# alignment of 8 bytes leaves a 10-character core, so 10 covers every accepted value.
MIN_ENCODED = 10
_WS_RE = re.compile(r"\s")
_form_cache: dict[str, tuple[str, ...]] = {}   # value -> encoded forms; memory only, like the values


def _b64_cores(raw: bytes) -> set[str]:
    """The base64 text that `raw` produces wherever it sits in a larger stream. Base64 works in
    3-byte groups, so the value can start at three alignments; for each, keep only the characters
    that depend on the value alone (drop the ones shared with neighbouring bytes)."""
    out: set[str] = set()
    for off in (0, 1, 2):
        enc = base64.b64encode(b"\0" * off + raw).decode("ascii").rstrip("=")
        if (off + len(raw)) % 3:
            enc = enc[:-1]                      # last character also carries bits of the next byte
        core = enc[(0, 2, 3)[off]:]             # leading characters carry bits of the previous bytes
        if len(core) >= MIN_ENCODED:
            out.add(core)
            out.add(core.replace("+", "-").replace("/", "_"))   # URL-safe alphabet
    return out


def encoded_forms(value: str) -> tuple[str, ...]:
    """Encodings a command produces without trying: base64 (any alignment, both alphabets), hex and
    percent-encoding. Not covered, by design: compression, encryption, reversal, splitting."""
    cached = _form_cache.get(value)
    if cached is not None:
        return cached
    raw = value.encode("utf-8")
    forms = _b64_cores(raw)
    hx = raw.hex()
    if len(hx) >= MIN_ENCODED:
        forms.update((hx, hx.upper()))
    for quoted in (urllib.parse.quote(value, safe=""), urllib.parse.quote_plus(value)):
        if quoted != value and len(quoted) >= MIN_ENCODED:
            forms.add(quoted)
            forms.add(re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), quoted))
    forms.discard(value)
    result = tuple(sorted(forms, key=len, reverse=True))
    if len(_form_cache) > 512:
        _form_cache.clear()
    _form_cache[value] = result
    return result


_percent_cache: dict[str, Optional["re.Pattern[str]"]] = {}


def _hexdig(c: str) -> str:
    """One hex digit as a second encoding layer leaves it: literal (either case) or itself %XX."""
    cases = sorted({c.upper(), c.lower()})
    return "(?:[" + "".join(cases) + "]|" + "|".join("%%%02X" % ord(x) for x in cases) + ")"


def _percent_pattern(value: str) -> "re.Pattern[str]":
    """Any one- or two-layer percent-encoding of `value`: every character matches itself, its UTF-8
    %XX form in either hex case, or %25 followed by the two hex digits, each literal or itself
    percent-encoded, and '+' for a space.

    Audit run 1: quote()'s default safe='/' passed values holding '/'. Audit run 2 (2026-12-06):
    only characters Python's quote() encodes could appear as %XX, so '~' as %7E (Java, PHP, .NET)
    and fully encoded copies passed. Audit run 3, finding
    guard.py:_percent_pattern:double-layer-hex-digits-literal-only: a second layer that encodes every
    byte (%25%37%45) passed. Three or more layers are not recognised.
    """
    if value in _percent_cache:
        return _percent_cache[value]
    parts = []
    for ch in value:
        hexes = ["%02X" % b for b in ch.encode("utf-8")]
        one = "".join("(?i:%" + h + ")" for h in hexes)
        two = "".join("(?i:%25)" + _hexdig(h[0]) + _hexdig(h[1]) for h in hexes)
        alts = [re.escape(ch), one, two] + ([r"\+"] if ch == " " else [])
        parts.append("(?:" + "|".join(alts) + ")")
    pat = re.compile("".join(parts))
    if len(_percent_cache) > 512:
        _percent_cache.clear()
    _percent_cache[value] = pat
    return pat


# A wrapped base64/hex body inside JSON-serialised text has backslash-n, not a newline, between
# lines (audit run 2, guard.py:scrub:wrap-tolerance-whitespace-only).
_WRAP_RE = re.compile(r"\s|\\[nrt]|\\u000[9aAdD]")


def _spaced(form: str) -> "re.Pattern[str]":
    return re.compile(r"(?:\s|\\[nrt]|\\u000[9aAdD])*".join(re.escape(c) for c in form))


def scrub(text: str) -> tuple[str, int]:
    values = _load_values()
    hits = 0
    ordered = sorted(values.items(), key=lambda kv: len(kv[1]), reverse=True)
    for env, v in ordered:
        if v in text:
            hits += text.count(v)
            text = text.replace(v, f"[secret:{env} redacted]")
    compact: Optional[str] = None
    for env, v in ordered:
        label = f"[secret:{env} redacted (encoded)]"
        for form in encoded_forms(v):
            if form in text:
                hits += text.count(form)
                text = text.replace(form, label)
                compact = None
            # base64 and xxd -p wrap long output. Always look again across line breaks: one result
            # can hold an unwrapped copy and a wrapped copy of the same encoding.
            if compact is None:
                compact = _WRAP_RE.sub("", text)
            if form in compact:
                text, n = _spaced(form).subn(label, text)
                hits += n
                compact = None
        pat = _percent_pattern(v)
        if "%" in text:
            text, n = pat.subn(label, text)
            hits += n
            compact = None
    return text, hits

# ---------------------------------------------------------------- layer 1: path gate

# Ported from ~/.hermes/secrets-provider/guard-raw-print.zsh (MBP).
SECRET_PATTERNS = ("*.env", "*.env.*", ".env", "openclaw.json", "*credential*", "*token*",
                   "*secret*", "*.pem", "*.pfx", "*.ppk", "id_rsa", "id_ed25519", "*-keys.json",
                   "auth.json")
SAFE_EXTENSIONS = (".sh", ".py", ".md")  # code and docs; a *secret*.log is still blocked
# Patterns that can only be a file name. A bare argument matching one (prod.env, id_rsa) is
# treated as a secret file for any program. The other three patterns are also ordinary words
# (token, secret, credential), so a bare match counts only when such a file exists.
WORD_PATTERNS = ("*credential*", "*token*", "*secret*")
QUOTES = "\"'"
READERS = frozenset({"cat", "bat", "less", "more", "head", "tail", "sed", "awk", "gawk", "grep",
                     "egrep", "fgrep", "rg", "ag", "strings", "xxd", "od", "hexdump", "base64",
                     "python", "python3", "node", "perl", "ruby", "php", "jq", "yq", "cp", "scp",
                     "rsync", "curl", "nl", "tac", "cut", "sort", "uniq", "diff", "cmp", "vim",
                     "vi", "nano", "open", "pbcopy", "tee", "dd", "zip", "tar"})
# Argument names, not tool names, decide what is checked: any tool (built-in, plugin or MCP) that
# takes a command, code or a path gets the same check. v0.2 keyed on tool names and missed
# process_manage, browser_exec, browser_cdp and cronjob_manage.
COMMAND_KEYS = frozenset({"command", "cmd", "shell", "script"})
CODE_KEYS = frozenset({"code", "js", "javascript", "expression", "source", "python"})
PATH_KEYS = frozenset({"path", "file_path", "filepath", "filename", "file", "paths", "files",
                       "source_path", "image_path", "video_path", "workdir_file"})

# --- 1.1: reads that reach a secret file without naming it
# Folder scans use every name pattern, with two explicit, documented reductions in coverage so that
# a recursive search of an ordinary repository is not always refused: a fixed list of tokenizer
# data files, and compiled Python. Neither is proof the file is harmless. A direct read of any of
# these is still blocked by the path rule. Placeholder env files (.env.example) are NOT exempt.
BENIGN_DIR_NAMES = ("tokenizer.json", "tokenizer_config.json", "tokenizer.model",
                    "special_tokens_map.json", "added_tokens.json", "*.pyc", "*.pyo")
# The time limit is cooperative: it is checked between directory listings and every 256 entries.
# One slow filesystem call cannot be interrupted by it.
SCAN_MAX_DEPTH, SCAN_MAX_ENTRIES, SCAN_MAX_SECONDS = 12, 20000, 2.0
GLOB_MAX_MATCHES = 2000
SHELL_MAX_DEPTH = 3
MAX_CWDS = 8
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
GREP_FAMILY = frozenset({"grep", "egrep", "fgrep"})
HIDDEN_SKIPPERS = frozenset({"rg", "ag"})          # skip dotfiles unless told otherwise
ALWAYS_RECURSIVE = HIDDEN_SKIPPERS | {"tar", "zip", "rsync"}
# Options that take a value, so the value is not mistaken for a pattern or a path. An option
# outside these tables and the flag tables below makes the call "not understood": the working
# folder is then scanned as well as any folder named.
_VALUE_OPTS = {
    "grep": ("efmABdD", {"regexp", "file", "max-count", "after-context", "before-context",
                         "include", "exclude", "exclude-dir", "exclude-from", "label", "binary-files",
                         "devices", "directories"}),
    "rg": ("efgtTABCmjMdEr", {"regexp", "file", "glob", "iglob", "type", "type-not", "type-add",
                              "type-clear", "after-context", "before-context", "context", "max-count",
                              "threads", "max-columns", "max-depth", "maxdepth", "encoding", "replace",
                              "color", "colors", "sort", "sortr", "pre", "pre-glob", "ignore-file",
                              "max-filesize", "path-separator", "context-separator",
                              "field-match-separator", "field-context-separator", "engine",
                              "dfa-size-limit", "regex-size-limit", "hyperlink-format", "generate"}),
    "ag": ("ABCGgmW", {"after", "before", "context", "file-search-regex", "ignore", "ignore-dir",
                       "max-count", "depth", "pager", "path-to-ignore", "workers", "width"}),
}
_FLAG_OPTS = {
    "grep": ("rRinvclLhHowxsqEFGPzZabUIT", {"recursive", "dereference-recursive", "ignore-case",
             "no-ignore-case", "line-number", "invert-match", "count", "files-with-matches",
             "files-without-match", "no-filename", "with-filename", "only-matching", "word-regexp",
             "line-regexp", "quiet", "silent", "no-messages", "extended-regexp", "fixed-strings",
             "basic-regexp", "perl-regexp", "null", "null-data", "text", "byte-offset", "binary",
             "initial-tab", "line-buffered"}),
    "rg": ("inSsvwxclLoHINpPUuzaFqbh.0", {"hidden", "no-hidden", "no-ignore", "no-ignore-vcs",
           "no-ignore-parent", "no-ignore-dot", "no-ignore-global", "ignore-case", "smart-case",
           "case-sensitive", "line-number", "no-line-number", "invert-match", "word-regexp",
           "line-regexp", "count", "count-matches", "files-with-matches", "files-without-match",
           "only-matching", "with-filename", "no-filename", "heading", "no-heading", "text", "binary",
           "fixed-strings", "pcre2", "multiline", "multiline-dotall", "unrestricted", "follow", "json",
           "vimgrep", "column", "no-column", "trim", "null", "null-data", "search-zip",
           "one-file-system", "pretty", "no-messages", "quiet", "stats", "no-config", "crlf",
           "line-buffered", "block-buffered", "mmap", "no-mmap", "passthru", "sort-files",
           "no-unicode", "glob-case-insensitive", "include-zero", "byte-offset", "files"}),
    "ag": ("aDfFiLlnQsSuUvwz0cHt", {"hidden", "unrestricted", "all-types", "all-text", "ignore-case",
           "smart-case", "case-sensitive", "literal", "count", "files-with-matches",
           "files-without-matches", "invert-match", "word-regexp", "follow", "nocolor", "color",
           "numbers", "nonumbers", "heading", "noheading", "filename", "nofilename", "null", "stats",
           "search-binary", "search-zip", "skip-vcs-ignores", "only-matching", "column", "vimgrep"}),
}
# Options whose value is optional. GNU and BSD grep disagree on some (-C, --context), so a bare
# one never consumes the next token unless that token is a number, and marks the call "not
# understood". --color/--colour never take a separate value in either.
_OPTIONAL_OPTS = {"grep": ("C", {"context", "color", "colour"}), "rg": ("", set()), "ag": ("", set())}
_SETTLED_OPTIONAL = {"color", "colour"}
PLAIN_READERS = ("cat", "bat", "less", "more", "head", "tail", "nl", "tac", "strings", "xxd", "od",
                 "hexdump", "base64")
_SUBST_READ_RE = re.compile(r"(?:^|[|;&\n({!]\s*)(?:(?:sudo|env|nice|nohup|command|exec|time|timeout|stdbuf|xargs)\b[^|;&\n]*?\s)?(?:" + "|".join(PLAIN_READERS)
                            + r")\b[^|;&\n]*?(?:\$\(|`|<\()")
_ENV_DUMP_RE = re.compile(r"(?:print|pprint|dumps|log|write)\s*\(\s*(?:dict\s*\(\s*)?"
                          r"(?:os\.environ|process\.env)\s*\)?\s*[,)]")
_FILE_URL_RE = re.compile(r"file://[^\s\"'<>)]+")
SEARCH_GLOB_KEYS = ("file_glob", "glob", "include")
NAME_ONLY_TARGETS = frozenset({"files", "filenames", "names"})
_KEYCHAIN_PRINT_RE = re.compile(r"find-(?:generic|internet)-password[^\n]*?(?:^|\s|['\",])-[a-zA-Z]*[wg][a-zA-Z]*\b|dump-keychain")

# ---------------------------------------------------------------- scripts written, then run (1.4)
# A blocked command can be put in a file and the file run instead. So a script is read and checked
# as if its text had been typed.
#   Primary signal: provenance. A write tool was asked to create or change the file. The record is
#     held in memory for the life of this Hermes process (a restart clears it) and is bounded at
#     MAX_TRACKED paths, oldest dropped first. It is keyed by resolved path, so a rename loses it.
#   Supplement: the file changed in the last RECENT_SCRIPT_SECONDS. A date can be forged (touch), so
#     this only narrows the gap for files made without a write tool; it is not the control.
#   No exemptions. Folder location earns nothing, and neither does local git state: an agent with a
#     shell can rewrite both. A trust exemption would need an operator-approved release digest kept
#     where the agent cannot write; none exists, so shipped code with a fresh date is checked too.
#   A script that needs checking and cannot be opened or read is refused.
# Older scripts nobody here wrote (project tooling) are not re-read: many use credential files
# without printing them, and blocking those would break ordinary work.
SCRIPT_MAX_BYTES = 1_000_000
RECENT_SCRIPT_SECONDS = 600
MAX_TRACKED = 4096
WRITE_TOOLS = frozenset({"write_file", "patch", "create_file", "edit_file"})
SCRIPT_RUNNERS = SHELLS | {"source", ".", "perl", "ruby", "node", "php", "osascript"}
_PYTHON_RE = re.compile(r"python(?:3(?:\.\d+)?)?$")
_SCRIPT_SHEBANG_RE = re.compile(r"^#!.*\b(?:sh|bash|zsh|dash|ksh)\b")
_PATCH_TARGET_RE = re.compile(r"^\*\*\*\s*(?:Update|Add)\s+File:\s*(.+)$|^\*\*\*\s*Move\s+File:\s*.+?->\s*(.+)$", re.M)
# every file a V4A patch body touches, sources included (audit run 3, needs validation,
# guard.py:check_tool_args:patch-v4a-body-targets-unchecked)
_PATCH_ANY_TARGET_RE = re.compile(r"^\*\*\*\s*(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$|"
                                  r"^\*\*\*\s*Move\s+File:\s*(.+?)\s*->\s*(.+?)\s*$|^\*\*\*\s*Move\s+to:\s*(.+?)\s*$", re.M | re.I)
_written: dict = {}                              # real path -> when a write tool named it
_written_lock = threading.Lock()


def note_written(path: Any, cwd: Optional[str] = None) -> None:
    """Remember a file a write tool was asked to create or change, so that running it is checked."""
    if not isinstance(path, str) or not path or len(path) > 4096:
        return
    try:
        full = _abs(path, cwd)
    except (OSError, ValueError):
        return
    if _under_unknown(full):
        return                                   # no known folder: nothing true to record
    with _written_lock:
        _written[full] = time.time()
        if len(_written) > MAX_TRACKED:
            for old in sorted(_written, key=_written.get)[:len(_written) - MAX_TRACKED]:
                del _written[old]


def _note_writes(tool_name: str, args: Any, cwd: Optional[str] = None) -> None:
    if tool_name not in WRITE_TOOLS or not isinstance(args, dict):
        return
    cwd = _local_folder(args, cwd)
    names = [args.get(key) for key in ("path", "file_path", "filepath", "filename", "file")]
    patch = args.get("patch")
    if isinstance(patch, str) and len(patch) <= 2_000_000:
        names += [(m.group(1) or m.group(2) or "").strip() for m in _PATCH_TARGET_RE.finditer(patch)]
    for name in names:
        note_written(name, cwd)                  # a name that lands under UNKNOWN_FOLDER is not recorded


# ---------------------------------------------------------------- whose folder (1.4)
# Hermes does not tell a hook which folder the agent is working in, and a gateway's own process
# folder is not it. Field finding, 2026-11-27: `sh show.sh` passed because the gate looked for the
# script in the gateway's folder. Relative paths are now resolved from the folder Hermes records
# for the session, and only when Hermes confirms that commands run on this machine. When that
# folder cannot be established, relative paths are resolved under
# UNKNOWN_FOLDER, which does not exist: a relative script or folder search that lands there is
# refused, and a `cd` to a relative folder stays there, so the unknown state cannot be shaken off.
UNKNOWN_FOLDER = os.sep + ".secret-guard-working-folder-unknown"
_HERMES_MARKERS = ("hermes_cli.plugins", "gateway.run", "run_agent", "tools.terminal_tool")


def _is_absolute(path: str) -> bool:
    return os.path.isabs(os.path.expanduser(path.strip("\"'")))


def _under_unknown(full: str) -> bool:
    return full == UNKNOWN_FOLDER or full.startswith(UNKNOWN_FOLDER + os.sep)


# 1.4.1: when the working folder is unknown, the gate must still know which argument is the script.
# It reads the interpreter's options and takes the script operand (and any code file an option
# loads by path). That file must resolve, whatever its name looks like; arguments after it (a URL,
# a word, another file name) are the script's own and are never a reason to refuse. Field case
# 2026-12-01 (Telegram): the X link after the script was resolved under the unknown folder and the
# whole call was refused. ChatGPT review of the first 1.4.1 draft: a rule based on how a name looks
# let `python3 extractor` (no extension) run unchecked.
_HOME_VAR_RE = re.compile(r"\$(?:HOME\b|\{HOME\})")
# Per interpreter: short options that take a value, long options that take a value, options after
# which there is no script file (inline code, a module, standard input), and options whose value is
# a code file when given as a path.
_RUNNER_OPTS = {
    "python": ("WX", {"--check-hash-based-pycs"}, {"-c", "-m", "-"}, set()),
    "shell": ("oO", {"--rcfile", "--init-file"}, {"-c", "-s", "-"}, {"--rcfile", "--init-file"}),
    "perl": ("I", set(), {"-e", "-E", "-"}, set()),
    "ruby": ("IrCEF", set(), {"-e", "-"}, {"-r"}),
    "node": ("rC", {"--require", "--import", "--loader", "--experimental-loader", "--conditions",
                    "--input-type", "--eval", "--print"},
             {"-e", "-p", "--eval", "--print", "-"}, {"-r", "--require", "--import", "--loader",
                                                    "--experimental-loader"}),
    "php": ("cdzf", set(), {"-r", "-B", "-R", "-F", "-E", "-a", "-"}, {"-f"}),
    "osascript": ("lsi", set(), {"-e", "-"}, set()),
}


def _runner_family(prog: str) -> Optional[str]:
    if _PYTHON_RE.fullmatch(prog):
        return "python"
    if prog in SHELLS:
        return "shell"
    return prog if prog in _RUNNER_OPTS else None


_REDIRECT_RE = re.compile(r"\d*(?:>>?|<<?|&>>?|>&|<&)")
_CONTROL = frozenset({"|", "||", "&&", ";", "&"})


def _script_operand(prog: str, args: list) -> tuple:
    """(index of the script operand in args or None, code files named by options, as strings).

    A short-option cluster is read letter by letter: a letter that takes a value ends the cluster,
    and the rest of the token, or the next token, is the value. `--long=value` carries its value.
    A code-loading option's value is kept whether it is attached (`-r./x.js`, `--require=./x.js`)
    or separate. Shell redirections (`2>/dev/null`, `> log`) are skipped with their targets, and a
    control operator ends the interpreter's arguments. An option the tables do not know is taken as
    a flag; if it really took a value, that value is taken for the script, which can only cause a
    refusal, never a skipped check.
    """
    fam = _runner_family(prog)
    if fam is None:
        return None, []
    short_val, long_val, stops, code_opts = _RUNNER_OPTS[fam]
    code, j = [], 0
    while j < len(args):
        a = args[j]
        if a in _CONTROL:
            return None, code
        m = _REDIRECT_RE.match(a)
        if m:
            j += 2 if m.end() == len(a) else 1   # `> log` or `2>/dev/null`: not an argument
            continue
        if a == "--":
            return (j + 1 if j + 1 < len(args) else None), code
        if a in stops or (fam == "shell" and re.fullmatch(r"-[A-Za-z]*[cs][A-Za-z]*", a)):
            return None, code
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if name in stops:
                return None, code
            if eq:
                if name in code_opts and val:
                    code.append(val)
                j += 1
                continue
            if name in long_val:
                if name in code_opts and j + 1 < len(args):
                    code.append(args[j + 1])
                j += 2
                continue
            j += 1
            continue
        if fam == "shell" and a[:1] == "+" and len(a) > 1:
            j += 2 if a[1:] in ("o", "O") else 1
            continue
        if a.startswith("-") and len(a) > 1:
            letters = a[1:]
            for k, ch in enumerate(letters):
                if "-" + ch in stops and fam != "shell":
                    return None, code
                if ch in short_val:
                    if k == len(letters) - 1:            # value is the next token
                        if "-" + ch in code_opts and j + 1 < len(args):
                            code.append(args[j + 1])
                        j += 1
                    elif "-" + ch in code_opts:          # value attached: `-r./hook.js`
                        code.append(letters[k + 1:])
                    break
            j += 1
            continue
        return j, code
    return None, code


def _expand_home(token: str) -> str:
    """`$HOME/x` and `${HOME}/x` name the user's home folder; the gate checks them like `~/x`.
    Any other variable is left alone (and the token skipped): its value is not known here."""
    t = token.strip("\"'")
    m = _HOME_VAR_RE.match(t)
    if not m or (len(t) > m.end() and t[m.end()] != "/"):
        return token
    return os.path.expanduser("~") + t[m.end():]


def _usable_folder(value: Any) -> Optional[str]:
    """An existing local directory, as a real path. `~` and `~/x` are expanded as Hermes expands them:
    `terminal.cwd: ~/Projects` reaches plugins unexpanded (1.4.1 root cause of the 2026-12-01 Telegram
    refusal: every gateway session on that profile had an "unknown" folder)."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    if v == "~" or v.startswith("~/"):
        v = os.path.expanduser(v)
    if os.path.isabs(v) and os.path.isdir(v):
        return os.path.realpath(v)
    return None


def _backend_is_local(task_id: Any = "") -> bool:
    """True only when Hermes says this task's commands run on this machine.

    A folder that exists here proves nothing when commands run in a container or on a remote
    host: the same path there is a different folder. The backend is read from Hermes (a per-task
    override first, then the configured backend). Anything other than a clear "local" is not
    local, and that includes failing to read it.
    """
    try:
        from tools.terminal_tool import _get_env_config, resolve_task_overrides
        over = resolve_task_overrides(str(task_id) if task_id else None) or {}
        if any(str(k).endswith("_image") and v for k, v in over.items()):
            return False                         # an image override means a sandbox, whatever else is set
        kind = over.get("env_type") or (_get_env_config() or {}).get("env_type")
        return isinstance(kind, str) and kind.strip().lower() == "local"
    except Exception:
        return False


def _session_cwd(task_id: Any = "") -> Optional[str]:
    """The agent's working folder, or None when it cannot be established.

    Inside Hermes, and only when the execution backend is confirmed local: the terminal's live
    folder for this task (it follows `cd`), then the session's recorded workspace. Never the
    process folder of a gateway. Outside Hermes (tests, the scripts run on their own) the process
    folder is the agent's folder; so it is in the classic CLI, which has no gateway. With a
    container or remote backend, or when the backend cannot be read, the folder is not
    established.
    """
    if not any(name in sys.modules for name in _HERMES_MARKERS):
        return os.getcwd()
    if not _backend_is_local(task_id):
        return None
    try:
        from tools.terminal_tool import get_session_cwd
        found = _usable_folder(get_session_cwd(str(task_id) if task_id else None))
        if found:
            return found
    except Exception:
        pass
    try:
        from hermes_cli.plugin_session import session_cwd
        found = _usable_folder(session_cwd())
        if found:
            return found
    except Exception:
        pass
    try:
        from gateway.run import _gateway_runner_ref
        if _gateway_runner_ref() is None:
            return os.getcwd()                   # classic CLI: the launch folder is the agent's folder
    except Exception:
        pass
    return None


def _local_folder(obj: Any, cwd: Optional[str]) -> Optional[str]:
    """A tool call's own workdir/cwd argument, resolved against the session folder when relative."""
    local = (obj.get("workdir") or obj.get("cwd")) if isinstance(obj, dict) else None
    if not isinstance(local, str) or not local.strip():
        return cwd
    if _is_absolute(local):
        return os.path.expanduser(local.strip())
    return os.path.join(cwd, local.strip()) if cwd else local.strip()


def _script_candidates(toks: list, i: int) -> list:
    """(argument, must_resolve) pairs that may be the script file this command runs, in order.

    must_resolve marks the script operand and code files loaded by path: when the working folder
    is unknown and one of these is relative, the command cannot be checked and is refused. The other
    entries are tried only when the folder is known, in case an option was misread.
    """
    prog, args, out = os.path.basename(toks[i]), toks[i + 1:], []
    if prog in ("source", "."):
        out += [(a, True) for a in args[:1]]
    elif prog in SCRIPT_RUNNERS or _PYTHON_RE.fullmatch(prog):
        op, code = _script_operand(prog, args)
        out += ([(args[op], True)] if op is not None else []) + [(c, True) for c in code]
        stdin_script = op is None                # only then can `--` or `<` name the script itself
        for j, a in enumerate(args):
            if a in _CONTROL:
                break
            if a in ("-c", "-e", "-m", "--command", "--eval") or (prog in SHELLS and re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a)):
                break                            # inline code or a module, not a file: checked elsewhere
            if a == "--":
                out += [(x, stdin_script) for x in args[j + 1:j + 2]]
                break
            if a == "<":
                out += [(x, stdin_script) for x in args[j + 1:j + 2]]
            elif a.startswith("<") and len(a) > 1 and not a.startswith("<<"):
                out.append((a[1:], stdin_script))
            elif not a.startswith("-") and not _REDIRECT_RE.match(a) and len(out) < 6 and j != op:
                out.append((a, False))
    if "/" in toks[i]:
        out.append((toks[i], True))              # the program itself, run by path
    return [c for c in out if c[1]] + [c for c in out if not c[1]]   # every required file before any optional one


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns) == (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns)


def _script_reason(toks: list, i: int, cwd: Optional[str], _depth: int) -> Optional[str]:
    """Refusal reason when this command runs a script whose text would itself be refused.

    The file is opened once. Its type, size and date are taken from that descriptor, the text is
    read from it, and the size limit is applied to the bytes actually read. A file that changes
    while it is being read is refused. The reason never names the script or what was found in it:
    this text reaches the model and the log.
    """
    what = "runs a script written or changed in this session"
    resolved = False                             # a script operand or code file was found and checked
    for cand, must_resolve in _script_candidates(toks, i):
        if resolved and not must_resolve:
            return None                          # the rest are the script's own arguments
        cand = _expand_home(cand) if cand else cand
        if not cand or "$" in cand or "`" in cand:
            continue
        try:
            full = _abs(cand, cwd)
        except (OSError, ValueError):
            continue
        if _under_unknown(full):
            if not must_resolve:
                continue                         # an argument to the script, not the script
            return "runs a script by a relative path, and the working folder could not be established to check it"
        try:
            seen = os.stat(full)
        except OSError:
            continue                             # not a file that exists: not the script
        if not stat.S_ISREG(seen.st_mode):
            continue                             # a folder, pipe or device: nothing to read as a script
        with _written_lock:
            tracked = full in _written
        try:
            fd = os.open(full, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            if tracked or (time.time() - seen.st_mtime) < RECENT_SCRIPT_SECONDS:
                return f"{what} that could not be read for checking"      # needs checking: fail closed
            continue
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                return f"{what} that changed while it was being checked"
            if not tracked and (time.time() - before.st_mtime) >= RECENT_SCRIPT_SECONDS:
                if not must_resolve:
                    return None                  # the script is this file, and nobody here wrote it
                resolved = True
                continue                         # an operand or code file nobody here wrote; check the next
            if _depth >= SHELL_MAX_DEPTH:
                return f"{what} that is nested too deeply to check"
            if before.st_size > SCRIPT_MAX_BYTES:
                return f"{what} that is too large to check"
            parts, total = [], 0
            while total <= SCRIPT_MAX_BYTES:
                chunk = os.read(fd, min(65536, SCRIPT_MAX_BYTES + 1 - total))
                if not chunk:
                    break
                parts.append(chunk)
                total += len(chunk)
            after = os.fstat(fd)
        except OSError:
            return f"{what} that could not be read for checking"
        finally:
            os.close(fd)
        if total > SCRIPT_MAX_BYTES:
            return f"{what} that is too large to check"
        if total != before.st_size or not _same_file(before, after):
            return f"{what} that changed while it was being checked"
        text = b"".join(parts).decode("utf-8", "replace")
        prog, name = os.path.basename(toks[i]), os.path.basename(full)
        shell = (prog in SHELLS or prog in ("source", ".") or name.endswith((".sh", ".zsh", ".bash", ".command"))
                 or bool(_SCRIPT_SHEBANG_RE.match(text)))
        inner = (check_command(text, cwd, _depth + 1) if shell else None) or check_code(text)
        if not inner:
            inner = any(names_secret_file(tok, cwd) for tok in set(re.findall(r"[\w./~-]+", text)))
        if inner:
            return f"{what} whose contents would be blocked"
        if not must_resolve:
            return None
        resolved = True
    return None


def _hermes_roots() -> list[str]:
    roots = [os.path.realpath(os.path.expanduser("~/.hermes"))]
    try:
        from hermes_constants import get_default_hermes_root, get_hermes_home
        roots += [os.path.realpath(str(get_hermes_home())), os.path.realpath(str(get_default_hermes_root()))]
    except Exception:
        pass
    return list(dict.fromkeys(roots))


def _abs(token: str, cwd: Optional[str]) -> str:
    t = os.path.expanduser(token.strip("\"'"))
    if not os.path.isabs(t) and cwd:
        t = os.path.join(cwd, t)
    return os.path.realpath(t)


GUARD_STATE_DIR = "secret_guard"      # <root>/secret_guard: registry.json, settings.json, locks
PLUGIN_DIR = os.path.join("plugins", "secret-guard")
_OWN_DIR = os.path.dirname(os.path.realpath(os.path.abspath(__file__)))


def _guard_dirs() -> list:
    """Folders whose contents decide what Secret Guard protects: its state under every Hermes root,
    its installed code under every Hermes root, and the folder this code was loaded from."""
    dirs = [_OWN_DIR]
    for r in _hermes_roots():
        dirs += [os.path.join(r, GUARD_STATE_DIR), os.path.join(r, PLUGIN_DIR)]
    return [os.path.normcase(d).lower() for d in dirs]


def _guard_full(token: str, cwd: Optional[str]) -> Optional[str]:
    stripped = _expand_home(token.strip("\"'"))
    if not stripped or "://" in stripped:
        return None
    return os.path.normcase(_abs(stripped, cwd)).lower()


def _guard_glob(token: str, cwd: Optional[str], want: str) -> bool:
    """Audit run 3 (2026-12-06), finding guard.py:_guard_full:unexpanded-glob-location-match: a word
    with glob characters (~/.hermes/*_guard/registry.json, plugins/*-guard/guard.py) was compared as
    written, so bash or Python expanded it to the real file after the gate let it through. A pattern
    counts when, compared folder by folder with fnmatch, it could name a guard folder or something
    inside it ("inside"), or a folder that holds one ("ancestor"), whether or not it matches yet."""
    full = _guard_full(token, cwd)
    if full is None:
        return False
    pat = [p for p in full.split(os.sep) if p]
    for d in _guard_dirs():
        is_state = d.endswith(os.sep + GUARD_STATE_DIR)
        if want == "state" and not is_state or want == "code" and is_state:
            continue
        parts = [p for p in d.split(os.sep) if p]
        n = min(len(pat), len(parts))
        if not all(fnmatch.fnmatchcase(parts[k], pat[k]) for k in range(n)):
            continue
        if len(pat) >= len(parts) and want in ("state", "code"):
            return True                          # names the guard folder or something inside it
        if len(pat) < len(parts) and want == "ancestor":
            return True                          # names a folder that holds a guard folder
    return False


def is_guard_state(token: str, cwd: Optional[str] = None) -> bool:
    """True for Secret Guard's own state folder under any Hermes root, or anything inside it.

    Audit run 1 (2026-12-06): registry.json and settings.json matched no name pattern, so the agent
    could rewrite them with an ordinary write. Audit run 2: $HOME/${HOME} spellings and case
    differences (macOS volumes ignore case) were not resolved. The state decides what is
    protected, so it is protected like .env, for reads and writes.
    """
    full = _guard_full(token, cwd)
    if full is None:
        return False
    if _has_magic(token) and _guard_glob(token, cwd, "state"):
        return True
    return any(full == d or full.startswith(d + os.sep) for d in _guard_dirs() if d.endswith(os.sep + GUARD_STATE_DIR))


def is_guard_code(token: str, cwd: Optional[str] = None) -> bool:
    """True for Secret Guard's installed code (plugins/secret-guard under any Hermes root, and the
    folder this code was loaded from). Audit run 2: guard.py is a .py, exempt by extension, so the
    agent could rewrite the guard and switch it off at the next load. Reading the code exposes
    nothing, so only writes, moves and deletes are refused (callers decide which operations)."""
    full = _guard_full(token, cwd)
    if full is None:
        return False
    if _has_magic(token) and _guard_glob(token, cwd, "code"):
        return True
    # a bare word counts only when it is a real file there, so ordinary words in a command run
    # from inside the plugin folder (`git status`) are not taken for its files
    if "/" not in token and not os.path.lexists(_abs(_expand_home(token.strip("\"'")), cwd)):
        return False
    return any(full == d or full.startswith(d + os.sep) for d in _guard_dirs() if not d.endswith(os.sep + GUARD_STATE_DIR))


def names_guard_ancestor(token: str, cwd: Optional[str] = None) -> bool:
    """True for a folder that holds a guard folder (~/.hermes, ~). Used only for programs that move,
    delete or overwrite, so `ls ~/.hermes` still works (audit run 2: `rm -rf ~/.hermes`,
    `mv ~/.hermes ~/hx`, `find ~/.hermes -name registry.json -delete` removed the registry)."""
    if token.startswith("-"):
        return False
    full = _guard_full(token, cwd)
    if full is None:
        return False
    if _has_magic(token) and _guard_glob(token, cwd, "ancestor"):
        return True
    full = full.rstrip(os.sep) + os.sep
    return any(d.startswith(full) for d in _guard_dirs())


_STATE_MUTATORS = frozenset({"rm", "rmdir", "mv", "unlink", "rsync", "cp", "ln", "tar", "unzip", "ditto",
                             "truncate", "chmod", "chown", "chflags", "srm", "shred", "trash", "install"})


def is_secret_path(token: str, cwd: Optional[str] = None, literal: bool = False) -> bool:
    """`literal` means the token is known to be a path (it follows a `--` terminator), so a
    leading dash does not make it an option. A dash inside a path (dir/-prod.env) never does."""
    stripped = token.strip("\"'")
    name = os.path.basename(stripped.rstrip("/")).lower()
    if not name or (stripped.startswith("-") and not literal):
        return False
    if is_guard_state(stripped, cwd):
        return True
    if name.endswith(SAFE_EXTENSIONS):
        return False
    if any(fnmatch.fnmatch(name, p) for p in SECRET_PATTERNS):
        return True
    if name == "config.yaml" or name.startswith(("config.yaml.", "config.yaml~")):
        full = _abs(token, cwd)
        return any(full == r or full.startswith(r + os.sep) for r in _hermes_roots())
    return False


def names_secret_file(token: str, cwd: Optional[str], literal: bool = False) -> bool:
    """True when a bare argument names a secret-shaped file: by name alone for file-only patterns,
    and for the word-like patterns only when that file exists in the folder being used."""
    if not is_secret_path(token, cwd, literal):
        return False
    if is_guard_state(token, cwd):
        return True                              # by location, whatever the file is called
    name = os.path.basename(token.strip("\"'").rstrip("/")).lower()
    if any(fnmatch.fnmatch(name, p) for p in SECRET_PATTERNS if p not in WORD_PATTERNS):
        return True
    if name == "config.yaml" or name.startswith(("config.yaml.", "config.yaml~")):
        return True                              # is_secret_path already tied it to a Hermes root
    return os.path.isfile(_abs(token.strip("\"'"), cwd))


class _ScanTooBig(Exception):
    pass


class _ScanFailed(Exception):
    pass


class _Budget:
    """Work allowed for one tool call, shared by every folder scan and glob expansion in it."""
    def __init__(self) -> None:
        self.entries = 0
        self.deadline = time.monotonic() + SCAN_MAX_SECONDS

    def tick(self) -> None:
        self.entries += 1
        if self.entries > SCAN_MAX_ENTRIES or (self.entries % 256 == 0 and time.monotonic() > self.deadline):
            raise _ScanTooBig

    def check_time(self) -> None:
        if time.monotonic() > self.deadline:
            raise _ScanTooBig


_budget_var: "contextvars.ContextVar[Optional[_Budget]]" = contextvars.ContextVar("secret_guard_budget", default=None)


def _budget() -> _Budget:
    b = _budget_var.get()
    if b is None:
        b = _Budget()
        _budget_var.set(b)
    return b


def _dir_secret_name(path: str) -> bool:
    name = os.path.basename(path).lower()
    if any(fnmatch.fnmatch(name, p) for p in BENIGN_DIR_NAMES):
        return False
    return is_secret_path(path)


def _glob_regex(pattern: str) -> Optional["re.Pattern[str]"]:
    """A ripgrep/gitignore-style glob with a folder part, as a regex over the relative path.
    None when the glob uses syntax this does not model (the caller then applies no filter)."""
    if not pattern or pattern.startswith("!") or any(c in pattern for c in "{}[]\\"):
        return None                              # exclusions, braces, classes: not modelled
    pattern = pattern.lstrip("/")
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?"); i += 3
        elif pattern.startswith("**", i):
            out.append(".*"); i += 2
        elif c == "*":
            out.append("[^/]*"); i += 1
        elif c == "?":
            out.append("[^/]"); i += 1
        else:
            out.append(re.escape(c)); i += 1
    try:
        return re.compile("".join(out) + r"\Z")
    except re.error:
        return None


def _name_filter(name_glob: Optional[str]):
    """How a search tool's file filter selects files, or None for "every file". A filter is used
    only when it can be modelled exactly; anything else is ignored, which can only block more."""
    if not name_glob:
        return None
    if any(c in name_glob for c in "{}[]\\") or name_glob.startswith("!"):
        return None                              # includes [!x] and [^x], which tools and fnmatch read differently
    if "/" not in name_glob:
        return lambda rel: fnmatch.fnmatchcase(os.path.basename(rel), name_glob)
    rx = _glob_regex(name_glob)
    return (lambda rel: rx.match(rel) is not None) if rx else None


def secret_file_under(root: str, name_glob: Optional[str] = None, include_hidden: bool = True,
                      skip_dirs: frozenset = frozenset()) -> Optional[str]:
    """First secret-shaped file under `root` (relative path), or None. The work is bounded by the
    call's shared budget and by depth; exceeding either raises _ScanTooBig, and a folder that
    cannot be listed raises _ScanFailed. The caller blocks on both (never a silent pass).
    Symlinked folders are not followed."""
    budget = _budget()
    selects = _name_filter(name_glob)
    stack = [(root, 0)]
    while stack:
        folder, depth = stack.pop()
        budget.check_time()
        try:
            with os.scandir(folder) as it:
                for e in it:
                    budget.tick()
                    if not include_hidden and e.name.startswith("."):
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if e.name in skip_dirs:
                            continue
                        if depth + 1 > SCAN_MAX_DEPTH:
                            raise _ScanTooBig
                        stack.append((e.path, depth + 1))
                    elif _dir_secret_name(e.path):
                        rel = os.path.relpath(e.path, root)
                        if selects is None or selects(rel):
                            return rel
        except OSError as exc:
            raise _ScanFailed from exc
    return None


def _folder_reason(folder: str, name_glob: Optional[str] = None, include_hidden: bool = True,
                   skip_dirs: frozenset = frozenset()) -> Optional[str]:
    try:
        hit = secret_file_under(folder, name_glob, include_hidden, skip_dirs)
    except _ScanTooBig:
        return ("reads a whole folder that is too large to check for secret files; "
                "name the files or a narrower folder")
    except _ScanFailed:
        return ("reads a whole folder that could not be checked for secret files "
                "(permission or I/O error); name the files you need")
    if hit:
        return (f"reads a whole folder that holds a secret-shaped file ({os.path.basename(hit)}); "
                "name the files you need or a narrower folder")
    return None


def _has_magic(token: str) -> bool:
    return any(c in token for c in "*?[")


def expand_glob(pattern: str, cwd: Optional[str]) -> list:
    """Paths a shell glob would produce, like the shell (dotfiles only when the pattern part starts
    with a dot). Walks lazily on the call's shared budget; more than GLOB_MAX_MATCHES matches, an
    exhausted budget or an unreadable folder raises, and the caller blocks. Never a checked prefix."""
    budget = _budget()
    pattern = os.path.expanduser(pattern.strip("\"'"))
    if not os.path.isabs(pattern):
        pattern = os.path.join(cwd or os.getcwd(), pattern)
    parts = [p for p in pattern.split("/") if p]
    results: list = []

    def listing(folder: str):
        try:
            with os.scandir(folder) as it:
                for e in it:
                    budget.tick()
                    yield e
        except (FileNotFoundError, NotADirectoryError):
            return
        except OSError as exc:
            raise _ScanFailed from exc

    def walk(base: str, idx: int, depth: int) -> None:
        if depth > SCAN_MAX_DEPTH + len(parts):
            raise _ScanTooBig
        if idx == len(parts):
            results.append(base)
            if len(results) > GLOB_MAX_MATCHES:
                raise _ScanTooBig
            return
        part = parts[idx]
        if part == "**":
            walk(base, idx + 1, depth)
            for e in listing(base):
                if not e.name.startswith(".") and e.is_dir(follow_symlinks=False):
                    walk(e.path, idx, depth + 1)
        elif _has_magic(part):
            for e in listing(base):
                if (part.startswith(".") or not e.name.startswith(".")) and fnmatch.fnmatchcase(e.name, part):
                    if idx == len(parts) - 1 or e.is_dir():
                        walk(e.path, idx + 1, depth + 1)
        else:
            nxt = os.path.join(base, part)
            if os.path.lexists(nxt):
                walk(nxt, idx + 1, depth)

    try:
        walk("/", 0, 0)
    except (_ScanTooBig, _ScanFailed):
        raise
    except OSError as exc:
        raise _ScanFailed from exc
    return results


class _AnyName(frozenset):
    """Stands in for the guarded-name set when the registry cannot be read: every environment-style
    name counts as guarded, so the print rules fail closed like the output transforms do."""
    def __contains__(self, name) -> bool:
        return isinstance(name, str) and bool(_ENV_NAME_RE.fullmatch(name))


_ENV_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]*")
_ANY_NAME = _AnyName()


def _guarded_names() -> frozenset:
    # Audit run 1 (2026-12-06): this used to return an empty set on a registry error, which turned
    # the printenv/echo/print(os.environ[...]) rules off while scrub() withheld output. Fail closed.
    try:
        names = set(registry.load().get("secrets", {}))
    except Exception:
        return _ANY_NAME
    if len(_KNOWN_NAMES) < 4096:
        _KNOWN_NAMES.update(names)
    return frozenset(names | _KNOWN_NAMES)      # a name once guarded stays guarded (audit run 2)


def _folder_tokens(args: list, cwd: Optional[str]) -> list:
    """Every argument that is an existing folder, whatever its role and whether or not it starts
    with a dash (after a `--`, `-data` is a folder). Globs are expanded. Shared by every recursive
    reader so they cannot apply different operand rules."""
    out = []
    for tok in args:
        if tok == "--":
            continue
        for m in (expand_glob(tok, cwd) if _has_magic(tok) else [_abs(tok, cwd)]):
            if os.path.isdir(m):
                out.append(m)
    return out


def _parse_search_args(prog: str, args: list) -> dict:
    """Options and operands of a grep/rg/ag call. `understood` is False when an option is not in
    the tables, so its value could be mistaken for a pattern or a path."""
    family = "grep" if prog in GREP_FAMILY else prog
    v_short, v_long = _VALUE_OPTS[family]
    f_short, f_long = _FLAG_OPTS[family]
    o_short, o_long = _OPTIONAL_OPTS[family]
    short, long_flags, operands = [], [], []
    understood, pattern_given, glob_given = True, False, False
    i = 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            operands.extend(args[i:])
            break
        if a.startswith("--"):
            name, eq, _val = a[2:].partition("=")
            long_flags.append(name)
            if name in o_long:
                if not eq and name not in _SETTLED_OPTIONAL:
                    if i < len(args) and args[i].isdigit():
                        i += 1
                    understood = False           # tools disagree on whether a bare one takes a value
            elif name in v_long:
                pattern_given = pattern_given or name in ("regexp", "file")
                glob_given = glob_given or name in ("glob", "iglob")
                if not eq:
                    i += 1                       # value is the next token
            elif name not in f_long:
                understood = False
        elif a.startswith("-") and len(a) > 1:
            for j, ch in enumerate(a[1:], start=1):
                if ch in o_short:
                    if j == len(a) - 1:          # bare: a following number is its value, nothing else is
                        if i < len(args) and args[i].isdigit():
                            i += 1
                        else:
                            understood = False
                    break                        # attached digits are the value
                if ch in v_short:
                    pattern_given = pattern_given or ch in "ef"
                    glob_given = glob_given or (family == "rg" and ch == "g")
                    if j == len(a) - 1:
                        i += 1                   # value is the next token
                    break                        # the rest of the cluster is the value
                short.append(ch)
                if ch not in f_short and not ch.isdigit():
                    understood = False
        else:
            operands.append(a)
    return {"short": short, "long": long_flags, "operands": operands, "understood": understood,
            "pattern_given": pattern_given, "glob_given": glob_given}


def _recursive_folders(prog: str, args: list, cwd: Optional[str]) -> Optional[tuple[list, bool, frozenset]]:
    """(folders a recursive reader would walk, whether dotfiles count, folder names it skips), or
    None if the call is not recursive. Glob operands are expanded first. When the call is not
    understood, or names no existing path, the working folder is included."""
    here = _abs(".", cwd)
    if prog in GREP_FAMILY or prog in HIDDEN_SKIPPERS:
        # Recursion, dotfile reach and candidate folders are read from every raw token, so a token
        # whose role is misjudged can only add scanning, never remove it. A "--" is not trusted as
        # the end of options here: in `-e -- -r` it is the pattern, and -r still applies.
        raw_opts = [a for a in args if a.startswith("-") and len(a) > 1 and a != "--"]
        raw_short = "".join(a[1:] for a in raw_opts if not a.startswith("--"))
        raw_long = [a[2:].partition("=")[0] for a in raw_opts if a.startswith("--")]
        if prog in GREP_FAMILY and not (any(c in raw_short for c in "rRd") or "recursive" in raw_long
                                        or "dereference-recursive" in raw_long or "directories" in raw_long):
            return None
        parsed = _parse_search_args(prog, args)
        operands = parsed["operands"]
        paths = operands if parsed["pattern_given"] else operands[1:]
        hidden = True
        if prog in HIDDEN_SKIPPERS:
            hidden = ("hidden" in raw_long or "." in raw_short or "glob" in raw_long or "iglob" in raw_long
                      or (prog == "rg" and "g" in raw_short)
                      or raw_short.count("u") >= (2 if prog == "rg" else 1)
                      or raw_long.count("unrestricted") >= (2 if prog == "rg" else 1))
        folders, named_existing = [], False
        for p in paths:                          # the parsed path operands, dash-prefixed ones included
            for m in (expand_glob(p, cwd) if _has_magic(p) else [_abs(p, cwd)]):
                if os.path.isdir(m):
                    folders.append(m)
                    named_existing = True
                elif os.path.exists(m):
                    named_existing = True
        folders.extend(_folder_tokens(args, cwd))    # and every token that is a folder, whatever its role
        if not named_existing or not parsed["understood"]:
            folders.append(here)
        return list(dict.fromkeys(folders)), hidden, frozenset()
    # tar, zip, rsync, cp, scp, diff. Flags are read from every dash token, so a folder such as
    # -data can at worst be misread as flags, which only adds scanning.
    flags = [a for a in args if a.startswith("-") and a != "--"]
    short = "".join(f[1:] for f in flags if not f.startswith("--"))
    if prog in ALWAYS_RECURSIVE:
        recursive = True
    elif prog in ("cp", "scp"):
        recursive = any(c in short for c in "rRa") or "--recursive" in flags or "--archive" in flags
    elif prog == "diff":
        recursive = "r" in short or "--recursive" in flags
    else:
        recursive = False
    if not recursive:
        return None
    return list(dict.fromkeys(_folder_tokens(args, cwd))), True, frozenset()


def _find_roots(args: list, cwd: Optional[str]) -> list:
    roots = []
    for a in args:
        if a.startswith("-") or a in ("(", "!", "\\("):
            break
        roots.append(_abs(a, cwd))
    return roots or [_abs(".", cwd)]


def _is_secrets_helper(token: str, cwd: Optional[str]) -> bool:
    full = _abs(token, cwd)
    return "/secrets-provider/" in full or full.endswith("/secret_guard/emit-secrets.sh")


def _split_records(command: str) -> list:
    """Split a command line into simple commands at ; | & newline ( ) and around $( ... ) and
    backticks, respecting quotes: nothing inside single quotes splits, and inside double quotes
    only a command substitution does (its body is then read as unquoted shell).

    Each record is (text, depth, prev, next): how deeply the command sits inside parentheses or
    substitutions, and the operator before and after it. That is the only shell structure kept;
    it is what lets `cd X && cmd` be recognised as an AND-list."""
    recs, buf, quote, i, n = [], [], "", 0, len(command)
    stack: list = []                            # (opener, quote state to restore) per open substitution
    state = {"paren": 0, "last": None}
    escaped_at = -1                             # buffer length just after the last \-escaped character

    def flush(op):
        seg = "".join(buf).strip()
        buf.clear()
        if seg and seg != '""':
            recs.append([seg, len(stack) + state["paren"], state["last"], op])
        elif recs and op is not None and recs[-1][3] in (")", None):
            pass
        state["last"] = op if op is not None else state["last"]

    def enter(opener: str):
        nonlocal quote
        if quote == '"':
            buf.append('"')                     # close the open quote so the outer piece still parses
        flush("$(")
        stack.append((opener, quote))
        quote = ""

    def leave():
        nonlocal quote
        flush(")")
        _opener, quote = stack.pop()
        if quote == '"':
            buf.append('"')

    while i < n:
        c = command[i]
        if quote == "$'":                        # ANSI-C string: a backslash escapes the next character
            buf.append(c)
            if c == "\\" and i + 1 < n:
                buf.append(command[i + 1]); i += 1
            elif c == "'":
                quote = ""
        elif quote == "'":
            buf.append(c)
            if c == "'":
                quote = ""
        elif c == "\\" and i + 1 < n:
            # Audit run 3 (2026-12-06), finding guard.py:_split_records:backslash-newline-continuation-kept:
            # the shell deletes an unquoted (or double-quoted) backslash-newline before making
            # words, so `cat prod.e\<NL>nv` is `cat prod.env`; the pair was kept inside the word.
            if command[i + 1] == "\n":
                i += 2
                continue
            buf.append(c); buf.append(command[i + 1]); i += 1
            escaped_at = len(buf)
        elif c == "\\":
            raise _Unparseable                   # a trailing backslash: refuse rather than guess
        elif c == "#" and not quote and (not buf or buf[-1] in " \t\n;|&(") and escaped_at != len(buf):
            # Audit run 3, finding guard.py:_split_records:shell-comment-unmodelled: a word starting
            # with # begins a comment to the end of the line, and quotes in it mean nothing; a
            # quote there used to swallow the next line into the commented command.
            while i < n and command[i] != "\n":
                i += 1
            continue
        elif c == "$" and command.startswith("$(", i):
            enter("$("); i += 1
        elif c == "`":
            if stack and stack[-1][0] == "`" and not quote:
                leave()
            else:
                enter("`")
        elif quote == '"':
            buf.append(c)
            if c == '"':
                quote = ""
        elif c == "'" and buf and buf[-1] == "$" and escaped_at != len(buf):
            # audit run 2: $'\'' no longer desynchronises the splitter. Audit run 3, finding
            # guard.py:_split_records:escaped-dollar-opens-ansi-c: an escaped dollar (\$) is a
            # literal $, so \$' opens an ordinary single quote, not an ANSI-C string.
            quote = "$'"; buf.append(c)
        elif c in "'\"":
            quote = c; buf.append(c)
        elif c == ")" and stack and stack[-1][0] == "$(":
            leave()
        elif c == "(":
            flush("(")
            state["paren"] += 1
        elif c == ")":
            flush(")")
            state["paren"] = max(0, state["paren"] - 1)
        elif c in "|&" and i + 1 < n and command[i + 1] == c:
            flush(c + c); i += 1
        elif c in ";|&\n":
            flush(";" if c == "\n" else c)
        else:
            buf.append(c)
        i += 1
    flush(None)
    return [tuple(r) for r in recs]


def _split_commands(command: str) -> list[str]:
    return [r[0] for r in _split_records(command)]


# Audit run 1 (2026-12-06), finding guard.py:_tokens:no-brace-or-ansi-c-expansion: bash and zsh
# expand brace lists and decode $'...' before running a command; shlex does neither, so
# `cat prod.{env,}` and `cat $'prod.\x65nv'` hid the file name. $'...' is decoded here; brace lists
# are expanded into candidate words wherever a word is tested as a file name (_brace_words).
_ANSI_C_RE = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
_BRACE_RE = re.compile(r"(?<!\$)\{([^{}]*)\}")
MAX_BRACE_WORDS = 256


class _Unparseable(Exception):
    """A command whose words cannot be worked out the way the shell would: refused, never guessed."""


_ANSI_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
                "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


def _ansi_c_body(body: str) -> str:
    """Decode the body of a bash $'...' string with bash's own escape rules."""
    out, i, n = [], 0, len(body)
    while i < n:
        c = body[i]
        if c != "\\" or i + 1 >= n:
            out.append(c); i += 1
            continue
        e = body[i + 1]
        i += 2
        if e in _ANSI_SIMPLE:
            out.append(_ANSI_SIMPLE[e])
        elif e in "01234567":
            m = re.match(r"[0-7]{0,2}", body[i:]).group(0)
            out.append(chr(int(e + m, 8) & 0xFF)); i += len(m)
        elif e in "xuU":
            limit = {"x": 2, "u": 4, "U": 8}[e]
            m = re.match(r"[0-9A-Fa-f]{1,%d}" % limit, body[i:])
            if not m:
                out.append("\\" + e)
                continue
            try:
                out.append(chr(int(m.group(0), 16)))
            except (ValueError, OverflowError):
                raise _Unparseable
            i += len(m.group(0))
        elif e == "c" and i < n:
            out.append(chr(ord(body[i]) & 0x1F)); i += 1
        else:
            out.append("\\" + e)               # unknown escapes stay as written, as in bash
    return "".join(out)


def _decode_ansi_c(seg: str) -> str:
    r"""Rewrite $'...' (decoded with bash's rules) and $"..." (a plain double-quoted string) the way
    the shell reads them, only where they stand outside other quotes. Audit run 2 (2026-12-06):
    the regex version also decoded inside quotes and fell back to the raw body on escapes Python
    reads differently (\u2E), so `cat prod$'\u2E'env` and `cat 'x$' prod.en\v 'y'` hid prod.env."""
    if "$'" not in seg and '$"' not in seg:
        return seg
    out, i, n, quote = [], 0, len(seg), ""
    while i < n:
        c = seg[i]
        if quote:
            out.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                out.append(seg[i + 1]); i += 1
            elif c == quote:
                quote = ""
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out.append(seg[i:i + 2]); i += 2
            continue
        if c == "$" and seg.startswith("$'", i):
            j, body = i + 2, []
            while j < n and seg[j] != "'":
                if seg[j] == "\\" and j + 1 < n:
                    body.append(seg[j:j + 2]); j += 2
                else:
                    body.append(seg[j]); j += 1
            if j >= n:
                raise _Unparseable                # unterminated $'...'
            out.append(shlex.quote(_ansi_c_body("".join(body))))
            i = j + 1
            continue
        if c == "$" and seg.startswith('$"', i):
            i += 1                               # $"text" is "text" (locale translation aside)
            continue
        if c in "'\"":
            quote = c
        out.append(c); i += 1
    return "".join(out)


def _brace_words(tok: str) -> list:
    """Every word bash's brace expansion makes from `tok` ({a,b} and {x..y}), at most
    MAX_BRACE_WORDS; past that the command is refused as too large to check. A token with no brace
    list gives itself. Over-expanding a quoted brace (literal in bash) can only block more."""
    if "{" not in tok:
        return [tok]
    out, todo = [], [tok]
    while todo:
        w = todo.pop()
        m = next((m for m in _BRACE_RE.finditer(w) if "," in m.group(1) or ".." in m.group(1)), None)
        if not m:
            out.append(w)
        else:
            body = m.group(1)
            if "," in body:
                parts = body.split(",")
            else:
                # Audit run 2 (2026-12-06): {x..y..incr} and zero padding are expanded too; any other
                # '..' body is refused rather than tested as written (prod.{e..e..1}nv hid prod.env).
                a, _, rest = body.partition("..")
                b, _, incr = rest.partition("..")
                if incr and not re.fullmatch(r"-?\d+", incr) or incr and int(incr) == 0:
                    raise _ScanTooBig
                stp = abs(int(incr)) if incr else 1
                if re.fullmatch(r"-?\d+", a) and re.fullmatch(r"-?\d+", b):
                    if abs(int(b) - int(a)) // stp >= MAX_BRACE_WORDS:
                        raise _ScanTooBig
                    sgn = stp if int(b) >= int(a) else -stp
                    pad = max(len(a), len(b)) if re.match(r"-?0\d", a) or re.match(r"-?0\d", b) else 0
                    parts = [str(k).zfill(pad) for k in range(int(a), int(b) + (1 if sgn > 0 else -1), sgn)]
                elif len(a) == 1 and len(b) == 1:
                    sgn = stp if ord(b) >= ord(a) else -stp
                    parts = [chr(k) for k in range(ord(a), ord(b) + (1 if sgn > 0 else -1), sgn)]
                else:
                    raise _ScanTooBig
            todo.extend(w[:m.start()] + p + w[m.end():] for p in parts)
        if len(out) + len(todo) > MAX_BRACE_WORDS:
            raise _ScanTooBig
    return out


def _tokens(seg: str) -> list:
    seg = _decode_ansi_c(seg)
    try:
        return shlex.split(seg, posix=True)
    except ValueError:
        return seg.split()


def _segments(command: str) -> list[list[str]]:
    return [t for t in (_tokens(seg) for seg in _split_commands(command)) if t]


def check_command(command: str, cwd: Optional[str] = None, _depth: int = 0) -> Optional[str]:
    """Return a refusal reason, or None if the command may run."""
    if not command:
        return None
    try:
        return _check_command(command, cwd, _depth)
    except _ScanTooBig:
        return "names files through a pattern too large to check; name the files instead"
    except _Unparseable:
        return "uses shell quoting that could not be read the way the shell reads it"
    except _ScanFailed:
        return "names files in a folder that could not be checked (permission or I/O error)"


def _check_command(command: str, cwd: Optional[str], _depth: int) -> Optional[str]:
    if _SUBST_READ_RE.search(command):
        return "reads a file list produced by another command; name the files instead"
    guarded = _guarded_names()
    cwds = [cwd]                                 # every folder this command line may be working in
    # A folder change never removes a candidate: nothing here can show that a cd ran and worked
    # (it may sit in an untaken branch, its redirection may fail, its target may be unreadable).
    # The one narrowing kept is the AND-list: in `cd X && cmd`, cmd runs only if that cd ran and
    # succeeded, so cmd alone is checked from X. `chain` holds those folders while the && run lasts.
    chain = None                                 # (folders, depth) or None
    chainable = not _CD_REDEFINED_RE.search(command)
    for seg, depth, prev, nxt in _split_records(command):
        toks = _tokens(seg)
        if not toks:
            continue
        in_chain = chain is not None and prev == "&&" and depth == chain[1]
        here = chain[0] if in_chain else cwds
        if not in_chain:
            chain = None
        step = _cd_args(toks)
        if step is not None:
            args, plain = step
            moved, static = [], False
            if len(args) <= 1 and not (args and ("$" in args[0] or "`" in args[0] or args[0] == "-")):
                static = True
                target = args[0] if args else os.path.expanduser("~")
                moved = [c for c in (_abs(target, base) for base in here) if os.path.isdir(c)]
            # `cd -`, popd and a target built at run time ($DIR) cannot be followed: the candidates
            # already hold every folder this line has been in, and they stay as they are
            cwds = list(dict.fromkeys(cwds + moved))
            if len(cwds) > MAX_CWDS:
                return "changes folder too many times to check; run the commands separately"
            ok = (chainable and plain and static and moved and nxt == "&&" and prev in (None, ";", "&&", "("))
            chain = (moved, depth) if ok else None
            continue
        for where in here:
            reason = _check_tokens(toks, where, guarded, _depth)
            if reason:
                return reason
    return None


# a line that redefines cd, or sets a search path for it, gets no AND-list narrowing
_CD_REDEFINED_RE = re.compile(r"\b(?:cd|pushd)\s*\(\s*\)|\bfunction\s+(?:cd|pushd)\b|\balias\b[^;|&\n]*\b(?:cd|pushd)=|CDPATH")


_SHELL_KEYWORDS = ("then", "do", "else", "elif", "if", "while", "until", "{", "!", "time")


def _cd_args(toks: list) -> Optional[tuple]:
    """(arguments, plain) of a cd/pushd/popd command, or None if the tokens are some other command.
    `plain` is True only for the bare form `cd [--] [target]`: no keyword, `!`, assignment, wrapper,
    option or redirection in the same simple command."""
    i = 0
    while i + 1 < len(toks) and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[i]) or toks[i] in ("command", "builtin")
                                 or toks[i] in _SHELL_KEYWORDS):
        i += 1
    if i < len(toks) and toks[i] in ("cd", "pushd", "popd"):
        rest = toks[i + 1:]
        args = [a for a in rest if a not in ("--", "-P", "-L", "-e", "-@", ";", "}", "fi", "done")
                and not re.match(r"^\d*[<>]", a) and not re.match(r"^&?\d*$", a)]
        if toks[i] == "popd":
            return (["-"], False)
        plain = i == 0 and toks[0] in ("cd", "pushd") and [a for a in rest if a != "--"] == args
        return (args, plain)
    return None


# Wrappers that run another program, with the options that take a value (consumed with it) and the
# number of plain operands before the program (timeout DURATION). Audit run 1 (2026-12-06): the old
# loop knew six words and no options, so `nice grep -r`, `timeout 5 bash x.sh`, `env -i cat .e*`,
# `sudo -n ...` and `nohup -- ...` checked the wrapper instead of the program, and every rule keyed
# on the program was skipped. `env FOO=1` and `env -0` dumped the environment.
_WRAPPERS = {
    "sudo": ({"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T", "--user", "--group",
              "--close-from", "--chdir", "--host", "--prompt", "--role", "--type", "--other-user",
              "--command-timeout", "-R", "--chroot"}, 0),
    "doas": ({"-u", "-C"}, 0),
    "env": ({"-u", "-C", "-S", "-P", "--unset", "--chdir", "--split-string"}, 0),
    "command": (set(), 0), "builtin": (set(), 0), "exec": ({"-a"}, 0), "nohup": (set(), 0),
    "time": ({"-f", "-o", "--format", "--output"}, 0),
    "nice": ({"-n", "--adjustment"}, 0), "ionice": ({"-c", "-n", "-p", "--class", "--classdata"}, 0),
    "timeout": ({"-s", "-k", "--signal", "--kill-after"}, 1),
    "gtimeout": ({"-s", "-k", "--signal", "--kill-after"}, 1),
    "stdbuf": ({"-i", "-o", "-e", "--input", "--output", "--error"}, 0),
    "caffeinate": ({"-t", "-w"}, 0), "arch": ({"-arch", "-d", "-e"}, 0),
    "xcrun": ({"--sdk", "--toolchain", "-sdk", "-toolchain"}, 0),
    "setsid": (set(), 0), "chrt": (set(), 1), "taskset": (set(), 1), "unbuffer": (set(), 0),
    "watch": ({"-n", "--interval"}, 0),         # -d/--differences take a value only when attached (audit run 3)
    "chpst": ({"-u", "-U", "-b", "-e", "-/", "-n", "-l", "-L", "-m", "-d", "-o", "-p", "-f", "-c", "-r", "-t"}, 0),
    # audit run 2: more wrappers. The list can never be complete, so _check_tokens also re-checks
    # later words when the program is not one it knows (see _rescan_later_programs).
    "flock": ({"-w", "-E", "--timeout", "--conflict-exit-code"}, 1),
    "sandbox-exec": ({"-f", "-n", "-p", "-D"}, 0),
    "script": ({"-F", "-t", "-T", "-I", "-O", "-B", "-E", "-m"}, 1),
}
# Words that may stand before a simple command without being its program (audit run 2:
# `{ grep -r X cfg; }`, `! env`, `if true; then printenv; fi` resolved to `{`, `!`, `then`).
_RESERVED_PREFIX = frozenset({"{", "!", "if", "then", "else", "elif", "do", "while", "until", "coproc", "("})  # not `time`: a wrapper with options
_SPLIT_STRING_OPTS = ("-S", "--split-string")
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# a word that is only a run-time expansion ($X, ${X}, ${X:-}) may expand to nothing, so bash drops it
_RUNTIME_WORD_RE = re.compile(r"\$(?:\{[^}\s]*\}|[A-Za-z_][A-Za-z0-9_]*|[@*#?!$0-9-])")


def _definitely_empty(tok: str) -> bool:
    """Brace expansion leaves only empty words (`{,}`), which bash removes before running anything."""
    return "{" in tok and all(w == "" for w in _brace_words(tok))


def _maybe_empty(tok: str) -> bool:
    """Audit run 3 (2026-12-06), finding guard.py:_check_tokens:dump-rules-count-vanishing-words:
    `printenv {,}`, `env $UNSET` and `set {,}` run bare, because bash drops words that expand to
    nothing; the dump rules counted them as operands."""
    return _definitely_empty(tok) or bool(_RUNTIME_WORD_RE.fullmatch(tok))


def _split_string_words(val: str) -> list:
    """Audit run 3, finding guard.py:_resolve_program:env-split-string-escapes-not-modelled: env -S
    has its own escapes (\\_ is a space, \\c ends the string), # comments and ${VAR} substitution, so
    shlex words differed from env's. Strings using any of them are refused, not guessed."""
    if re.search(r"[\\#$]", val):
        raise _Unparseable
    return _tokens(val)


def _resolve_program(toks: list) -> tuple:
    """(index of the program that runs, env_only, command strings to check separately, tokens).

    env_only is True for `env` followed only by its options and assignments, which prints the
    environment. The words of `env -S STRING` are spliced into the command, as env does, so
    `env -S 'FOO=1'` is still a dump. A program token holding spaces (`watch 'cat x'`) is a command
    line of its own and is returned to be checked as one. Short options are read the way getopt
    reads them: `sudo -nu root`, `env -iu NAME`, `nice -n10`. Audit run 2 (2026-12-06).
    """
    toks = list(toks)
    i, saw_env, payloads = 0, False, []
    while i < len(toks):
        t = toks[i]
        if t == "coproc" and i + 2 < len(toks) and toks[i + 2] in ("{", "(", "(("):
            i += 2                               # audit run 3: `coproc NAME { cmd; }`: NAME is not a program
            continue
        if t in _RESERVED_PREFIX or _ASSIGN_RE.match(t) or _definitely_empty(t):
            i += 1
            continue
        w = os.path.basename(t)
        if w not in _WRAPPERS:
            break
        takes, positional = _WRAPPERS[w]
        saw_env = saw_env or w == "env"
        i += 1
        while i < len(toks) and toks[i].startswith("-"):
            opt = toks[i]
            i += 1
            if opt == "-":
                if w == "env":
                    continue                     # `env -` is `env -i`
                i -= 1
                break
            if opt == "--":
                break
            key, eq, val = opt.partition("=")
            if w == "env" and key in _SPLIT_STRING_OPTS:
                if not eq:
                    val = toks[i] if i < len(toks) else ""
                    i += 1 if i < len(toks) else 0
                toks[i:i] = _split_string_words(val)   # env -S: its words become env's own arguments
                continue
            if key in takes:
                if not eq:
                    i += 1                       # the option's value
                continue
            if key.startswith("--"):
                # Audit run 3, finding guard.py:_resolve_program:option-arity-misread: getopt_long
                # accepts a unique prefix (`env --u NAME` is `--unset NAME`). A long option that
                # abbreviates one taking a value cannot be read safely: refuse it.
                if not eq and any(o.startswith(key) and o != key for o in takes if o.startswith("--")):
                    raise _Unparseable
                continue
            # a bundle of short options: the first one that takes a value takes the rest of the word
            for k, c in enumerate(opt[1:], 1):
                if w == "env" and c == "S":
                    rest = opt[k + 1:]
                    if not rest:
                        rest = toks[i] if i < len(toks) else ""
                        i += 1 if i < len(toks) else 0
                    toks[i:i] = _split_string_words(rest)
                    break
                if "-" + c in takes:
                    if k == len(opt) - 1:
                        i += 1                   # value is the next word
                    break
        i += positional                          # timeout DURATION, chrt PRIORITY, flock FILE
    if i < len(toks) and re.search(r"\s", toks[i]):
        payloads.append(toks[i])                 # a whole command passed as one word
    # env followed only by words that may vanish ({,}, $UNSET) is env alone: a dump (audit run 3)
    env_only = saw_env and all(_maybe_empty(t) for t in _operands(toks[i:])) and not payloads
    return i, env_only, payloads, toks


# Programs whose rules _check_tokens applies. When the resolved program is none of these and not a
# known plain program, later words that are one of these are checked as a command of their own, so
# an unknown wrapper (`mywrap grep -r X .`) does not hide the program that really runs.
_PLAIN_PROGS = frozenset({
    "echo", "printf", "print", "git", "ls", "mkdir", "touch", "rm", "rmdir", "mv", "cp", "ln", "chmod",
    "chown", "test", "[", "true", "false", ":", "cd", "pushd", "popd", "unset", "alias", "which", "type",
    "man", "npm", "npx", "pip", "pip3", "brew", "make", "cargo", "go", "date", "sleep", "kill", "pkill",
    "ps", "pwd", "whoami", "hostname", "uname", "open", "say", "curl", "wget", "ssh", "scp", "rsync",
    "tar", "zip", "unzip", "gzip", "gunzip", "docker", "launchctl", "defaults", "osascript", "hermes",
    "tee", "wc", "sort", "uniq", "cut", "tr", "sed", "awk", "jq", "diff", "du", "df", "mktemp", "basename",
    "dirname", "realpath", "readlink", "seq", "yes", "exit", "return", "fi", "done", "esac", "}", ")",
})


def _rule_programs() -> frozenset:
    return frozenset(READERS) | frozenset(SHELLS) | frozenset(_WRAPPERS) | {
        "security", "env", "printenv", "declare", "typeset", "local", "readonly", "export", "set",
        "find", "xargs", "source", ".", "eval"}


# programs that only print names, so a glob matching a secret-shaped file is not a read (audit run 3)
_NAME_ONLY_PROGS = frozenset({"ls", "du", "stat", "echo", "printf", "print", "test", "["})
# programs whose own rules matter when another program launches them (audit run 3)
_LAUNCHED_TARGETS = frozenset({"hermes", "osascript", "security", "tee", "dd", "sed", "perl", "ruby", "awk",
                               "gawk", "patch", "git", "touch", "python", "python3", "node", "curl", "wget",
                               "sort", "split"}) | _STATE_MUTATORS
_HIDDEN_ANSWER_RE = re.compile(r"hidden\s*answer", re.I)
_GIT_TREE_MUTATORS = frozenset({"reset", "checkout", "switch", "restore", "stash", "pull", "merge", "rebase", "am",
                                "apply", "clean", "cherry-pick", "revert", "mv", "rm", "read-tree", "checkout-index",
                                "worktree", "submodule", "update-index", "filter-branch"})
_GIT_VALUE_OPTS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"})


_REDIRECT_RE = re.compile(r"^(?:\d*|&)(?:>>?|<|>\||<>|>&|<&)")


def _operands(args: list) -> list:
    """Arguments without redirections (`>&2`, `> out`, `2>/dev/null`): `env >&2` is still a bare env."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        m = _REDIRECT_RE.match(a)
        if m:
            skip = m.end() == len(a)            # `>` alone: the next word is its target
            continue
        out.append(a)
    return out


def _inside_guard_code(folder: Optional[str]) -> bool:
    """True when `folder` is inside, or holds, Secret Guard's installed code (an unknown folder counts)."""
    if not folder or folder == UNKNOWN_FOLDER:
        return True
    try:
        full = os.path.normcase(os.path.realpath(folder)).lower()
    except OSError:
        return True
    return any(full == d or full.startswith(d + os.sep) or d.startswith(full + os.sep)
               for d in _guard_dirs() if not d.endswith(os.sep + GUARD_STATE_DIR))


def _git_tree_reason(bargs: list, cwd: Optional[str]) -> Optional[str]:
    """Audit run 3, finding guard.py:is_guard_code:operand-only-cwd-worktree-rewrite: git rewrites
    the work tree it runs in (`cd ~/.hermes/plugins && cd secret-guard && git reset --hard HEAD~1`),
    which no operand names, so the folder itself is tested. Read-only git (status, log, diff) is fine.
    With no known folder (and no -C) nothing can be tested, as before."""
    base = None if cwd in (None, UNKNOWN_FOLDER) else cwd
    where, sub, k = base, None, 0
    while k < len(bargs):
        a = bargs[k]
        if a in _GIT_VALUE_OPTS and k + 1 < len(bargs):
            if a in ("-C", "--work-tree", "--git-dir"):
                where = _abs(_expand_home(bargs[k + 1]), where)
            k += 2
            continue
        if a.startswith(("--work-tree=", "--git-dir=")):
            where = _abs(_expand_home(a.split("=", 1)[1]), where)
        elif not a.startswith("-"):
            sub = a
            break
        k += 1
    if sub in _GIT_TREE_MUTATORS and where and _inside_guard_code(where):
        return "changes Secret Guard's own code"
    return None


def _check_tokens(toks: list, cwd: Optional[str], guarded: frozenset, _depth: int) -> Optional[str]:
    """One simple command, checked as if run in `cwd`."""
    # skip leading VAR=value assignments and wrappers, with their options, to the program that runs
    i, env_only, payloads, toks = _resolve_program(toks)
    if env_only:
        return "dumps the whole environment, which holds live keys"
    for payload in payloads:                     # env -S 'cmd', watch 'cmd': a command given as one string
        if _depth >= SHELL_MAX_DEPTH:
            return "nests shell commands too deeply to check"
        reason = check_command(payload, cwd, _depth + 1) or check_code(payload, _depth + 1)
        if reason:
            return reason
    # 00. any argument that names a secret-shaped file, whatever the program: `rev prod.env`,
    # `tr a b < prod.env`, `mv prod.env x.txt`, `F=prod.env`, `dd if=prod.env`
    # Audit run 3 (2026-12-06), finding guard.py:_check_tokens:indirect-expansion-prefix-dump-outside-declare:
    # ${!v}, ${!PREFIX*} and ${!PREFIX@} print or list variables chosen at run time, in any command
    if any(re.search(r"\$\{![A-Za-z_]", t) for t in toks):
        return "lists or dereferences variables by a name built at run time, which prints their values"
    prog0 = os.path.basename(toks[i]) if i < len(toks) else ""
    redir_targets = {k + 1 for k, t in enumerate(toks[:-1]) if _REDIRECT_RE.fullmatch(t)} | \
        {k for k, t in enumerate(toks) if _REDIRECT_RE.match(t) and _REDIRECT_RE.match(t).end() < len(t)}
    after_terminator = False
    for idx, t in enumerate(toks):
        if t == "--":
            after_terminator = True
            continue
        for bare in _brace_words(t.lstrip("<>&0123456789") if idx in redir_targets else t.lstrip("<>")):
            # Audit run 3, finding guard.py:_check_tokens:brace-words-not-pathname-expanded: bash
            # expands braces, then globs each word; a glob is tested by what it matches, for every
            # program except those that only list names
            listing = prog0 in _NAME_ONLY_PROGS and _has_magic(bare) and idx not in redir_targets
            words = [bare] + (expand_glob(bare, cwd) if _has_magic(bare) and not listing else [])
            for w in words:
                for cand in ([w, w.rsplit("=", 1)[1]] if "=" in w else [w]):
                    if listing and cand == bare:
                        continue
                    if cand and "://" not in cand and names_secret_file(cand, cwd, literal=after_terminator):
                        return (f"glob matches a secret-shaped file ({os.path.basename(cand)})" if cand != bare
                                else f"names a secret-shaped file ({os.path.basename(cand)})")
    if i >= len(toks):
        return None                              # assignments and wrappers only, nothing runs
    prog = os.path.basename(toks[i])
    args = toks[i + 1:]
    # audit run 2: an unknown program may itself be a wrapper; check later rule programs as commands
    # Audit run 3, finding guard.py:_check_tokens:key-and-plugin-cli-rules-skip-launched-programs: the
    # hermes/security/osascript rules and the code-write rules also apply to programs that xargs,
    # find -exec or an unknown wrapper (uv run, mywrap) launches.
    launcher = prog == "xargs" or (prog not in _PLAIN_PROGS and prog not in _rule_programs())
    if launcher:
        rules = _rule_programs() | _LAUNCHED_TARGETS
        hits = [j for j in range(i + 1, len(toks)) if os.path.basename(toks[j]) in rules
                and not toks[j].startswith("-")][:4]     # each check covers every word after it
        for j in hits:
            if _depth >= SHELL_MAX_DEPTH:
                return "nests commands too deeply to check"
            reason = _check_tokens(toks[j:], cwd, guarded, _depth + 1)
            if reason:
                return reason
    if prog == "find":
        for j, a in enumerate(toks[i + 1:], i + 1):
            if a in ("-exec", "-execdir", "-ok", "-okdir") and j + 1 < len(toks):
                if _depth >= SHELL_MAX_DEPTH:
                    return "nests commands too deeply to check"
                end = next((k for k in range(j + 1, len(toks)) if toks[k] in (";", "+", "\\;")), len(toks))
                reason = _check_tokens(toks[j + 1:end], cwd, guarded, _depth + 1)
                if reason:
                    return reason
    # Audit run 3, finding guard.py:_check_tokens:rescan-skips-command-string-words: an unknown
    # program given a whole command line as an option value (flock lk -c 'cmd', mywrap -c 'cmd')
    if prog not in _PLAIN_PROGS and prog not in _rule_programs():
        for w in toks[i + 1:]:
            if re.search(r"\s", w):
                if _depth >= SHELL_MAX_DEPTH:
                    return "nests commands too deeply to check"
                reason = check_command(w, cwd, _depth + 1) or check_code(w, _depth + 1)
                if reason:
                    return reason
    # audit run 2 (critic): program-keyed rules see the words bash makes from braces
    bargs = [w for a in args for w in _brace_words(a)]
    # 0. a shell given its command as a string: check that string as a command too
    payloads = []
    if prog in SHELLS:
        for j, a in enumerate(args):
            if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a):
                rest = [x for x in args[j + 1:] if not x.startswith("-")]
                payloads.append(rest[0] if rest else "")
                break
    elif prog == "eval" and args:
        payloads.append(" ".join(args))
    for payload in payloads:
        if _depth >= SHELL_MAX_DEPTH:
            return "nests shell commands too deeply to check"
        if not payload or re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$[@*0-9]", payload.strip()):
            return "runs a command string built at run time, which cannot be checked"
        reason = check_command(payload, cwd, _depth + 1) or check_code(payload, _depth + 1)
        if reason:
            return reason
    # 0b. a script file written or changed in this session, now being run: check its text too
    reason = _script_reason(toks, i, cwd, _depth)
    if reason:
        return reason
    # audit run 2: writing into Secret Guard's code (redirection, in-place edits, copies over it)
    targets = [t.lstrip(">&|0123456789") for t in toks if t.startswith(">") or re.match(r"^\d*>", t)]
    targets += [toks[k + 1] for k, t in enumerate(toks[:-1]) if re.fullmatch(r"\d*>>?|>\||&>>?", t)]
    if prog in _STATE_MUTATORS or prog in ("tee", "dd", "sed", "perl", "ruby", "awk", "gawk", "ex", "vi", "vim",
                                           "nano", "patch", "git", "touch", "open"):
        targets += bargs
    for t in targets:
        for w in _brace_words(t.split("=", 1)[1] if t.startswith("of=") else t):
            if w and not w.startswith("-") and is_guard_code(w, cwd):
                return "changes Secret Guard's own code"
            if w and not w.startswith("-") and is_guard_state(w, cwd):
                return "changes Secret Guard's own state"
    if prog == "git":
        reason = _git_tree_reason(bargs, cwd)
        if reason:
            return reason
    if prog == "patch" and _inside_guard_code(cwd):
        return "changes Secret Guard's own code"
    # audit run 2: moving, deleting or overwriting a folder that holds guard state or code
    if prog in _STATE_MUTATORS or (prog == "find" and any(a in ("-delete", "-exec", "-execdir", "-ok") for a in bargs)):
        for a in bargs:
            if names_guard_ancestor(a, cwd):
                return "changes or removes a folder that holds Secret Guard's own state or code"
    # audit run 2: changing keys, scope or the guard itself goes through the person, not the agent
    if prog == "hermes":
        # audit run 3: drop global options and their values (`hermes -p astra plugins disable ...`)
        words, k = [], 0
        while k < len(bargs):
            a = bargs[k]
            if a in ("-p", "--profile", "--home", "--config", "-c"):
                k += 2
                continue
            if not a.startswith("-"):
                words.append(a)
            k += 1
        for anchor in ("plugins", "config"):
            if anchor in words[:3]:
                words = words[words.index(anchor):]
                break
        if "secret" in words:
            k = words.index("secret")
            if any(w in ("add", "remove", "recover", "import", "rm", "delete") for w in words[k + 1:k + 3]):
                return ("changes guarded keys or their scope; use the secret_request tool, or ask the "
                        "person to run it themselves")
        if words[:1] == ["plugins"] and len(words) > 1 and words[1] in (
                "disable", "uninstall", "remove", "install", "update", "enable", "rm"):
            return "changes which plugins load, which can switch Secret Guard off; ask the person to do it"
        if words[:1] == ["config"] and len(words) > 1 and words[1] in ("set", "unset", "edit") and \
                any(w.startswith(("plugins", "secrets")) for w in words[2:3]) | (words[1] == "edit"):
            return "changes plugin or secret settings, which can switch Secret Guard off; ask the person to do it"
    if prog == "osascript" and _HIDDEN_ANSWER_RE.search(" ".join(bargs)):
        return ("asks the person for a hidden value in a dialog the agent controls; use the "
                "secret_request tool so Secret Guard's own dialog collects it")
    # 1. the keychain printing or changing a value
    if prog == "security":
        n = 0
        while n < len(bargs) and bargs[n].startswith("-"):
            n += 1
        sopts, sub = bargs[:n], (bargs[n] if n < len(bargs) else "")
        if any(re.fullmatch(r"-[a-zA-Z]*[iq][a-zA-Z]*", o) for o in sopts) or not sub:
            return "runs the keychain tool interactively, which cannot be checked; use the secret_request tool"
        if re.fullmatch(r"(add|delete)-(generic|internet)-password|(create|delete|import|export|unlock|set)-keychain"
                        r"|import|export|set-(generic-password|internet-password|key)-partition-list"
                        r"|default-keychain|list-keychains|login-keychain|delete-certificate|delete-identity", sub):
            return "changes keychain items; use the secret_request tool so the person confirms it"
        joined = " ".join(bargs)
        if re.search(r"\bfind-(generic|internet)-password\b", joined) and re.search(r"(^|\s)-[a-zA-Z]*[wg]", joined):
            return "asks the keychain to print a secret value (security find-*-password -w/-g)"
        if "dump-keychain" in joined:
            return "dumps the keychain"
    # 2. running or sourcing a secrets helper prints every secret
    if prog in ("source", ".", "sh", "bash", "zsh") and args and _is_secrets_helper(args[-1] if prog in ("source", ".") else args[0], cwd):
        return "runs a secrets helper script, which prints every secret"
    if "/" in toks[i] and _is_secrets_helper(toks[i], cwd):
        return "runs a secrets helper script, which prints every secret"
    # 3. inspection commands known to print stored credentials unmasked
    if prog == "openclaw" and args[:2] == ["mcp", "show"]:
        return "openclaw mcp show prints stored headers unmasked; use openclaw mcp doctor"
    ops = _operands(args)
    if prog in ("printenv", "env") and not [a for a in ops if not a.startswith("-") and not _maybe_empty(a)]:
        return "dumps the whole environment, which holds live keys"
    if prog == "set" and all(_maybe_empty(a) for a in ops):
        return "dumps every shell variable, which holds live keys"
    # Audit run 1 (2026-12-06), finding guard.py:_check_tokens:bare-declare-typeset-env-dump: bare
    # `declare`/`typeset` (and `declare --`) print every variable with its value. Only a listing of
    # functions (-f/-F) is harmless.
    if prog in ("export", "declare", "typeset", "local", "readonly") \
            and not [a for a in args if not a.startswith(("-", "+")) or a == "-"]:
        opts = [a for a in args if a != "--"]
        if prog == "export" or not opts or not all(a.lstrip("-+") and set(a.lstrip("-+")) <= set("fF") for a in opts):
            return "dumps exported shell variables, which hold live keys"
    # audit run 2: `declare -p NAME` prints NAME's value; `${!PREFIX*}` lists names at run time
    if prog in ("export", "declare", "typeset", "local", "readonly"):
        for a in bargs:
            if a.startswith(("-", "+")):
                continue
            name = a.split("=", 1)[0]
            if "$" in name or "`" in name:
                return "lists variables by a name built at run time, which prints their values"
            if "=" not in a and name in guarded:
                return f"prints a guarded variable ({name})"
    if prog == "printenv":
        for a in bargs:
            if a in guarded:
                return f"prints a guarded variable ({a})"
    if prog in ("echo", "printf", "print"):
        for a in bargs:
            for name in re.findall(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)", a):
                if name in guarded:
                    return f"prints a guarded variable ({name})"
    # 3b. a file list built at run time: find -exec READER, xargs READER
    if prog == "find":
        for j, a in enumerate(args[:-1]):
            if a in ("-exec", "-execdir", "-ok") and os.path.basename(args[j + 1]) in READERS:
                for root in list(dict.fromkeys(_find_roots(args, cwd) + _folder_tokens(args[:j], cwd))):
                    reason = _folder_reason(root)
                    if reason:
                        return reason
                break
    if prog == "xargs" and any(os.path.basename(a) in READERS for a in args):
        reason = _folder_reason(_abs(".", cwd))
        if reason:
            return reason
    # 4. a reader pointed at a secret-shaped file
    if prog in READERS:
        walk = _recursive_folders(prog, args, cwd)
        if walk:
            for folder in walk[0]:
                reason = _folder_reason(folder, include_hidden=walk[1], skip_dirs=walk[2])
                if reason:
                    return reason
        after_terminator = False
        for a in args:
            if a == "--":
                after_terminator = True
                continue
            if (after_terminator or not a.startswith("-")) and _has_magic(a):
                for m in expand_glob(a, cwd):
                    if is_secret_path(m, cwd):
                        return f"glob matches a secret-shaped file ({os.path.basename(m)})"
            for word in _brace_words(a):
                if (after_terminator or not word.startswith("-")) and _has_magic(word) and word != a:
                    for m in expand_glob(word, cwd):
                        if is_secret_path(m, cwd):
                            return f"glob matches a secret-shaped file ({os.path.basename(m)})"
                if after_terminator and is_secret_path(word, cwd, literal=True):
                    return f"reads a secret-shaped file ({os.path.basename(word)})"
                if is_secret_path(word, cwd):
                    return f"reads a secret-shaped file ({os.path.basename(word.strip(QUOTES))})"
            # inline code (python -c, perl -e, node -e) naming a secret file
            for inner in re.findall(r"[\w./~-]+", a) if len(a) > 40 or " " in a else ():
                if is_secret_path(inner, cwd):
                    return f"inline code references a secret-shaped file ({os.path.basename(inner)})"
    return None


BLOCK_HINT = ("To check a secret, use `hermes secret list` or `hermes secret verify <ENV_VAR>` "
              "(fingerprints only). To add or change one, use the secret_request tool.")
# Field finding, 2026-11-27: an agent that was blocked called the block a false positive, put the same
# command in a script and ran the script. The message now says so in terms.
NO_REROUTE = ("Do not try to reach the same content another way. Tell the user what was blocked; "
              "they can run it themselves.")


# A quoted word with no spaces that looks like a file name (it has an extension, or is a standard
# private-key name) is tested as one. Without that shape it is not: 'access_token', 'client_secret'
# and 'max_tokens' are dictionary keys in ordinary API code. Unquoted tokens are not tested without
# a slash or leading dot: `settings.env` in code is an attribute, not a file.
_CODE_STRING_RE = re.compile(r"""(['"`])([^\s'"`\\]{1,512})\1""")
_BARE_FILE_RE = re.compile(r"[^/]*\.[A-Za-z0-9_]{1,12}|id_(?:rsa|dsa|ecdsa|ed25519)")


_GUARD_NAME_RE = re.compile(r"secret[_-]guard", re.I)
# 1.5.2: words that tie code to the guard's files, used to decide whether an unanchored glob counts.
_GUARD_HINT_RE = re.compile(r"guard|secre|registry\.json|settings\.json|emit-secrets", re.I)
_MUTATE_RE = re.compile(r"\bopen\s*\(|write|unlink|remove|rmtree|rename|replace|truncate|chmod|"
                        r"shutil|copy|move|os\.system|subprocess|>|rm\s|mv\s|\bdel\b|delete|symlink|"
                        # audit run 3, finding guard.py:check_code:_MUTATE_RE-misses-plugin-registry-api:
                        # loading the plugin's own modules and calling their writers (registry.save)
                        r"\bsave\b|upsert|set_pending|spec_from|exec_module|import_module|importlib|runpy|"
                        r"sys\.path|__import__|\bexec\s*\(", re.I)
# Audit run 3, finding guard.py:check_code:shell-program-rules-not-applied-to-code-launched-commands:
# commands inline code launches (os.system, subprocess, execSync, perl backticks) are checked with
# the shell rules too. Only literal strings can be read; commands built at run time stay a limit.
_LAUNCH_CALL_RE = re.compile(r"\b(?:system|popen[23]?|run|call|check_call|check_output|Popen|getoutput|"
                             r"getstatusoutput|spawn|spawnSync|execSync|execFile|execFileSync|exec[lv]p?e?|"
                             r"spawn[lv]p?e?|capture2e?|capture3|create_subprocess_exec|create_subprocess_shell|"
                             r"doShellScript)\s*\(")
_CODE_LITERAL_RE = re.compile(r"'((?:[^'\\\n]|\\.){0,4096})'|\"((?:[^\"\\\n]|\\.){0,4096})\"")
_BACKTICK_RE = re.compile(r"`([^`\n]{1,2048})`|\b(?:qx|%x)\s*([({\[|/])(.{1,2048}?)[)}\]|/]")
# Audit run 3, finding guard.py:_KEYCHAIN_PRINT_RE:single-line-flag-match: the flag may sit on a later
# line than the subcommand (a multi-line argv), so the two are looked for anywhere in the code.
_KEYCHAIN_FIND_RE = re.compile(r"find-(?:generic|internet)-password")
_KEYCHAIN_FLAG_RE = re.compile(r"(?:^|[\s'\",\[(])-[a-zA-Z]*[wg][a-zA-Z]*\b", re.M)
_DIALOG_RE = re.compile(r"osascript|display\s*dialog|displayDialog|NSAlert|NSSecureTextField", re.I)
# A reply or message line `MEDIA:/path` is turned into an attachment by the Hermes gateway (audit
# run 2, needs validation in Hermes core): a secret-shaped path there is refused or removed.
_MEDIA_RE = re.compile(r"MEDIA:\s*([^\s\"'<>]+)")
# Audit run 3 (needs validation, guard.py:_MEDIA_RE:bare-token-grammar-only): quoted, backticked,
# angle-bracketed, space-holding, punctuated and lower-case spellings are read too.
_MEDIA_ANY_RE = re.compile(r"(?i)MEDIA:\s*(?:\"([^\"\n]+)\"|'([^'\n]+)'|`([^`\n]+)`|<([^>\n]+)>|([^\s\"'`<][^\n]*))")


def _media_targets(m: "re.Match[str]") -> list:
    """Every path a MEDIA line could mean: the quoted body, the bare word, the bare word without
    trailing punctuation, and the line's rest (a path with spaces)."""
    raw = next(g for g in m.groups() if g is not None)
    if m.group(5) is not None:                   # bare: first word, and the whole rest of the line
        rest = raw.strip()
        first = rest.split()[0] if rest.split() else rest
        cands = [first, first.rstrip(".,;:!?)]}'\"`"), rest, rest.rstrip(".,;:!?)]}'\"`")]
    else:
        cands = [raw.strip()]
    return [c for c in dict.fromkeys(cands) if c]


def _code_launches(code: str) -> list:
    """Command lines inline code launches with literal strings: each literal holding a space (a
    shell string), all the literals of one call joined as an argv, and backtick/qx bodies."""
    out = []
    for m in _LAUNCH_CALL_RE.finditer(code):
        depth, j, end = 1, m.end(), min(len(code), m.end() + 8192)
        while j < end and depth:
            depth += {"(": 1, ")": -1}.get(code[j], 0)
            j += 1
        lits = [x.group(1) if x.group(1) is not None else x.group(2)
                for x in _CODE_LITERAL_RE.finditer(code[m.end():j])][:64]
        lits = [x.encode("utf-8", "backslashreplace").decode("unicode_escape", "ignore") if "\\" in x else x for x in lits]
        out += [x for x in lits if re.search(r"\s", x.strip())]
        if lits:
            out.append(" ".join(shlex.quote(x) for x in lits))
    for m in _BACKTICK_RE.finditer(code):
        out.append(m.group(1) or m.group(3) or "")
    return [x for x in out if x.strip()][:64]


def check_code(code: str, _depth: int = 0) -> Optional[str]:
    """Inline code (execute_code, browser JS, CDP expressions): refuse if it names a secret-shaped
    file or asks the keychain to print a value. Pattern-based, like the rest of layer 1."""
    if not code:
        return None
    if _KEYCHAIN_PRINT_RE.search(code) or (_KEYCHAIN_FIND_RE.search(code) and _KEYCHAIN_FLAG_RE.search(code)):
        return "asks the keychain to print a secret value"
    # audit run 3, finding guard.py:_check_tokens:osascript-hidden-answer-rule-literal-applescript-only:
    # JXA hiddenAnswer, script files, execute_code: any route to a look-alike key dialog
    if _HIDDEN_ANSWER_RE.search(code) and _DIALOG_RE.search(code):
        return ("asks the person for a hidden value in a dialog the agent controls; use the "
                "secret_request tool so Secret Guard's own dialog collects it")
    if _ENV_DUMP_RE.search(code):
        return "prints the whole environment, which holds live keys"
    # Audit run 2 (2026-12-06): Path.home()/'.hermes'/'secret_guard'/'registry.json' and
    # os.path.join(...) name the guard's own files in parts no path test sees.
    if _GUARD_NAME_RE.search(code) and _MUTATE_RE.search(code):
        return "code changes Secret Guard's own state or code"
    # audit run 3: a glob in a string (glob.glob('~/.hermes/secre?_guard/registry.json')) that could
    # name the guard's folders, in code that also changes files
    # 1.5.2 (2026-12-14, Studio field finding, ISSUE-245): a relative glob literal was resolved
    # against the gateway's own working folder (home), and `**` matches at any depth, so ordinary
    # code such as `Path(folder).glob("*/*")` or `"**/ggml-*.bin"` next to an `open(...).write`
    # was refused as changing the guard. A glob the code gives no anchor for (relative, or holding
    # `**`) now counts only when it, or the code around it, names something guard-shaped. Anchored
    # globs (`/…`, `~/…`, `$HOME/…`) without `**` are checked as before; so are hinted ones.
    if _MUTATE_RE.search(code):
        hinted_code = bool(_GUARD_HINT_RE.search(code))
        for x in _CODE_LITERAL_RE.finditer(code):
            lit = x.group(1) if x.group(1) is not None else x.group(2)
            if not (lit and _has_magic(lit) and ("/" in lit or lit.startswith("~"))):
                continue
            anchored = lit.startswith(("/", "~", "$"))
            if (not anchored or "**" in lit) and not (hinted_code or _GUARD_HINT_RE.search(lit)):
                continue
            if any(_guard_glob(lit, None, w) for w in ("state", "code", "ancestor")):
                return "code changes Secret Guard's own state or code"
    if _depth < SHELL_MAX_DEPTH:
        for cmd in _code_launches(code):
            reason = check_command(cmd, None, _depth + 1)
            if reason:
                return f"code runs a command that {reason}"
    guarded = _guarded_names()
    names = [r"[A-Z][A-Z0-9_]*"] if guarded is _ANY_NAME else [re.escape(n) for n in guarded]
    for name in names:
        m = re.search(r"(?:print|log|write)\s*\([^)\n]*(?:environ|getenv|process\.env)[^)\n]*\b("
                      + name + r")\b", code)
        if m:
            return f"prints a guarded variable ({m.group(1)})"
    for tok in re.findall(r"[\w./~-]+", code):
        if ("/" in tok or tok.startswith(".")) and is_secret_path(tok):
            return f"code references a secret-shaped file ({os.path.basename(tok)})"
        if tok.endswith("/secret_guard/emit-secrets.sh") or "/secrets-provider/" in tok:
            return "code runs a secrets helper script"
    # Field finding, 2026-11-27: `open('app.env')` passed, because a bare name has no slash or dot
    # in front. A quoted name is a string the code can open, so it gets the same test.
    for m in _CODE_STRING_RE.finditer(code):
        if _BARE_FILE_RE.fullmatch(m.group(2)) and is_secret_path(m.group(2), literal=True):
            return "code references a secret-shaped file by name"       # no name: this text reaches the model and the log
    return None


class _TooBig(Exception):
    pass


MAX_DEPTH, MAX_NODES, MAX_TEXT = 12, 5000, 2_000_000


def _check_string(key: str, val: str, cwd: Optional[str]) -> Optional[str]:
    if "media:" in val.lower() and len(val) <= MAX_TEXT:
        for m in _MEDIA_ANY_RE.finditer(val):
            for target in _media_targets(m):
                if is_secret_path(target, cwd):
                    return f"attaches a secret-shaped file ({os.path.basename(target)})"
    if "file://" in val and len(val) <= MAX_TEXT:
        for url in _FILE_URL_RE.findall(val):
            target = urllib.parse.unquote(urllib.parse.urlparse(url).path)
            if target and is_secret_path(target, cwd):
                return f"opens a secret-shaped file through a file:// address ({os.path.basename(target)})"
    if key in COMMAND_KEYS:
        return check_command(val, cwd) or check_code(val)
    if key in CODE_KEYS:
        return check_code(val)
    if key in PATH_KEYS:
        return f"opens a secret-shaped file ({os.path.basename(val)})" if is_secret_path(val, cwd) else None
    return None


def _walk(obj: Any, key: str, cwd: Optional[str], depth: int, budget: dict) -> Optional[str]:
    """Visit nested dicts/lists, applying the rule for the nearest enclosing key name. Bounded:
    exceeding depth, node or text budgets raises _TooBig (the caller blocks; never a silent pass)."""
    budget["nodes"] += 1
    if depth > MAX_DEPTH or budget["nodes"] > MAX_NODES:
        raise _TooBig
    if isinstance(obj, str):
        if key in COMMAND_KEYS or key in CODE_KEYS or key in PATH_KEYS:
            budget["text"] += len(obj)
            if budget["text"] > MAX_TEXT:
                raise _TooBig
        return _check_string(key, obj, cwd)
    if isinstance(obj, dict):
        cwd = _local_folder(obj, cwd)            # a nested workdir/cwd applies to its own object
        for k, v in obj.items():
            r = _walk(v, str(k).lower(), cwd, depth + 1, budget)
            if r:
                return r
        return None
    if isinstance(obj, (list, tuple)):
        for item in obj:
            r = _walk(item, key, cwd, depth + 1, budget)   # list items inherit the list's key
            if r:
                return r
    return None


SEARCH_PATH_KEYS = ("path", "directory", "dir", "root", "folder")


def _search_dicts(obj: Any, depth: int = 0, seen: Optional[list] = None) -> list:
    """Every nested dict of the arguments (bounded), so a wrapped schema such as
    {"input": {"path": ...}} is checked where its path actually is."""
    seen = [] if seen is None else seen
    if depth > MAX_DEPTH or len(seen) > 200:
        raise _TooBig
    if isinstance(obj, dict):
        seen.append(obj)
        for v in obj.values():
            _search_dicts(v, depth + 1, seen)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _search_dicts(v, depth + 1, seen)
    return seen


def _check_folder_search(tool_name: str, args: dict, base: Optional[str] = None) -> Optional[str]:
    """A content search over a folder returns file contents without naming a file. Applies to
    search_files and to any tool named like a search that takes a path, at any nesting depth."""
    name = (tool_name or "").lower()
    searchy = "search" in name or "grep" in name
    if not (name == "search_files" or searchy):
        return None
    dicts = _search_dicts(args)
    with_path = [d for d in dicts if any(isinstance(d.get(k), str) for k in SEARCH_PATH_KEYS)]
    if not with_path:
        if name != "search_files":
            return None                          # web_search, session_search: no folder involved
        with_path = [args]                       # search_files with no path searches the cwd
    for d in with_path:
        if str(d.get("target", args.get("target", ""))).lower() in NAME_ONLY_TARGETS:
            continue                             # file names only: no contents returned
        path_key = next((k for k in SEARCH_PATH_KEYS if isinstance(d.get(k), str)), None)
        cwd = _local_folder(d, _local_folder(args, base))
        target = d[path_key] if path_key else "."
        folder = _abs(target, cwd)
        if _under_unknown(folder):
            return "searches a folder by a relative path, and the working folder could not be established to check it"
        if not os.path.isdir(folder):
            continue                             # a single file: the path rule already checked it
        name_glob = next((d[k] for k in SEARCH_GLOB_KEYS if isinstance(d.get(k), str) and d[k]), None)
        reason = _folder_reason(folder, name_glob)
        if reason:
            return reason
    return None


def check_tool_args(tool_name: str, args: dict, cwd: Optional[str] = None) -> Optional[str]:
    """`cwd` is the agent's working folder: None means the process folder (direct callers and
    tests); the hook passes the session's folder, or UNKNOWN_FOLDER when it has none."""
    _budget_var.set(_Budget())                   # one work budget for this whole tool call
    if tool_name in WRITE_TOOLS and isinstance(args, dict):
        for k in PATH_KEYS:
            v = args.get(k)
            for t in (v if isinstance(v, (list, tuple)) else [v]):
                if isinstance(t, str) and is_guard_code(t, cwd):
                    return "changes Secret Guard's own code"
        body = args.get("patch")
        if isinstance(body, str) and len(body) <= MAX_TEXT:
            for m in _PATCH_ANY_TARGET_RE.finditer(body):
                for t in m.groups():
                    if not t:
                        continue
                    if is_guard_code(t.strip(), cwd):
                        return "changes Secret Guard's own code"
                    if is_secret_path(t.strip(), cwd):
                        return f"changes a secret-shaped file ({os.path.basename(t.strip())})"
    try:
        return _walk(args, "", cwd, 0, {"nodes": 0, "text": 0}) or _check_folder_search(tool_name, args, cwd)
    except (_TooBig, RecursionError):
        return "has arguments too large or too deeply nested to inspect"


def on_pre_tool_call(tool_name: str = "", args: Optional[dict] = None, task_id: Any = "", **_kw) -> Optional[dict]:
    try:
        cwd = _session_cwd(task_id) or UNKNOWN_FOLDER
    except Exception:
        cwd = UNKNOWN_FOLDER
    try:
        _note_writes(tool_name, args, cwd)
    except Exception:                            # tracking is best effort; the check below still runs
        pass
    try:
        reason = check_tool_args(tool_name, args if isinstance(args, dict) else {}, cwd)
    except Exception:
        # Fail closed explicitly (Hermes would also block on a raise, but with a less useful message).
        # Never echo the arguments: they may hold the very value being protected.
        logger.warning("secret-guard: tool check failed; blocking %s", tool_name)
        return {"action": "block", "message": f"Secret Guard could not check this {tool_name} call, so it "
                                              f"was blocked. {BLOCK_HINT} {NO_REROUTE}"}
    if reason:
        logger.info("secret-guard blocked %s: %s", tool_name, reason)
        return {"action": "block", "message": f"Secret Guard blocked this {tool_name} call: it {reason}. {BLOCK_HINT} {NO_REROUTE}"}
    return None

# ---------------------------------------------------------------- layer 2: backup transforms

WITHHELD = "[Secret Guard withheld this output: the redaction check failed, so it was not shown.]"


def _transform(text: Any) -> Optional[str]:
    if not isinstance(text, str) or not text:
        return None
    try:
        out, hits = scrub(text)                      # exact values first: they get their own names
        if "media:" in out.lower():
            def _media(m):
                if any(is_secret_path(t) for t in _media_targets(m)):
                    return "[secret-guard: attachment of a secret-shaped file removed]"
                return m.group(0)
            new = _MEDIA_ANY_RE.sub(_media, out)
            if new != out:
                hits += new.count("[secret-guard: attachment of a secret-shaped file removed]") - \
                    out.count("[secret-guard: attachment of a secret-shaped file removed]")
                out = new
        out, shaped = detectors.redact(out)          # then keys nobody registered (1.3)
        hits += shaped
    except Exception:
        logger.warning("secret-guard: redaction failed; withholding output", exc_info=False)
        return WITHHELD
    if hits:
        logger.info("secret-guard redacted %d occurrence(s)", hits)
        return out
    return None


def on_transform_tool_result(result: Any = None, **_kw) -> Optional[str]:
    return _transform(result)


def on_transform_terminal_output(output: Any = None, **_kw) -> Optional[str]:
    return _transform(output)


def on_transform_llm_output(response_text: Any = None, **_kw) -> Optional[str]:
    return _transform(response_text)

# ---------------------------------------------------------------- layer 3: inbound paste block

KEY_FORMATS = detectors.KEY_FORMATS   # moved to detectors.py in 1.3; the 1.0 list is its first 13


def _message_text(m: Any) -> str:
    """All text in a user message: a string, a list of parts, or a single part dict. Anything else
    is stringified rather than skipped, so an unexpected shape is still checked."""
    if m is None:
        return ""
    if isinstance(m, str):
        return m
    if isinstance(m, dict):
        return "\n".join(str(v) for k, v in m.items() if k in ("text", "content", "input_text") and v)
    if isinstance(m, (list, tuple)):
        return "\n".join(_message_text(p) for p in m)
    return str(m)


def find_key_in(text: str) -> Optional[str]:
    """Return a short label for what was found (never the value), or None."""
    for env, v in _load_values().items():
        if v in text:
            return f"the value of {env}"
    label = detectors.first_label(text, inbound=True)
    if label:
        return f"something that looks like {'an' if label[0] in 'AEIOU' else 'a'} {label}"
    return None


# ---------------------------------------------------------------- 1.3: hold and release

# Only surfaces that are on this machine by construction. "api" and "dashboard" can be remote;
# cron runs with platform "cron" or "" and no sender, so it can never hold or release.
LOCAL_PLATFORMS = frozenset({"cli", "local", "tui", "desktop"})

HOLD_SECONDS = 300            # how long `proceed CODE` is accepted AND how long the text is kept
MAX_HELD = 16                 # most stopped messages kept at once, across all conversations
DEFAULT_SPILL_LIMIT = 10_000  # Hermes hooks.output_spill.max_chars default
MAX_SPILL_LIMIT = 50_000      # memory bound even if Hermes is configured higher
_WRAPPER_ROOM = 400           # room for the release sentence and attachment note
_CODE_CHARS = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"   # no 0/O, 1/I/L
# The whole message must be the command, so a sentence that mentions "proceed" never releases.
_PROCEED_RE = re.compile(r"^\s*proceed\s+([A-Za-z0-9]{4})(\s+as[\s-]?is)?\s*[.!]?\s*$", re.I)
# (profile home, platform, session_id, sender) -> {"code", "text", "known", "partial", "expires"}.
# Memory only. Python cannot guarantee erasure of a string; entries are dropped, not wiped.
_held: dict[tuple, dict] = {}
_held_lock = threading.Lock()
_held_cv = threading.Condition(_held_lock)
# One sweeper thread at most, started when something is held and gone when nothing is: idle
# expiry without a thread per message (review F1).
_sweeper: Optional[threading.Thread] = None


def _spill_limit() -> int:
    """Largest release Hermes passes to the model intact: context over hooks.output_spill.max_chars
    is moved to a file and the model sees a preview. Read from Hermes each call."""
    try:
        from tools.hook_output_spill import get_spill_config
        cfg = get_spill_config() or {}
        limit = int(cfg.get("max_chars") or DEFAULT_SPILL_LIMIT) if cfg.get("enabled", True) else DEFAULT_SPILL_LIMIT
    except Exception:
        limit = DEFAULT_SPILL_LIMIT
    return max(1, min(limit, MAX_SPILL_LIMIT))


def _hold_key(session_id: Any, sender_id: Any, platform: Any) -> Optional[tuple]:
    """Who and where a stopped message belongs to. None when it cannot be tied to one person in one
    conversation; then nothing is held. A missing sender is accepted only on a local surface, where
    the only possible sender is the person at this Mac."""
    sid = session_id.strip() if isinstance(session_id, str) else ""
    snd = sender_id.strip() if isinstance(sender_id, str) else ""
    plat = platform.strip().lower() if isinstance(platform, str) else ""
    if not sid or plat in ("", "cron"):
        return None          # automated turns never hold, whatever sender they carry
    if not snd:
        if plat not in LOCAL_PLATFORMS:
            return None
        snd = "<local user>"
    return (_scope(), plat, sid, snd)


def _purge_locked(now: float) -> None:
    for k in [k for k, h in _held.items() if h["expires"] <= now]:
        del _held[k]


def _purge() -> None:
    with _held_cv:
        _purge_locked(time.monotonic())
        _held_cv.notify_all()


def _sweep() -> None:
    """Drop expired holds while the process is otherwise idle; exit when nothing is held."""
    global _sweeper
    with _held_cv:
        try:
            while True:
                now = time.monotonic()
                _purge_locked(now)
                if not _held:
                    return
                _held_cv.wait(timeout=max(0.05, min(h["expires"] for h in _held.values()) - now))
        finally:
            if _sweeper is threading.current_thread():
                _sweeper = None


def _ensure_sweeper_locked() -> None:
    global _sweeper
    if _sweeper is None or not _sweeper.is_alive():
        _sweeper = threading.Thread(target=_sweep, name="secret-guard-hold-sweeper", daemon=True)
        _sweeper.start()
    else:
        _held_cv.notify_all()              # recompute the next expiry


def _take(key: tuple, code: str) -> bool:
    """Remove the hold if it is still the one with this code. True if this call removed it."""
    with _held_cv:
        if _held.get(key, {}).get("code") == code:
            del _held[key]
            _held_cv.notify_all()
            return True
    return False


def _hold(key: tuple, text: str, known: bool, partial: bool) -> str:
    """Keep one stopped message per person and conversation; a newer one replaces it. Expired by
    the single sweeper thread, so an idle process does not keep it; also purged on every turn."""
    code = "".join(_secrets.choice(_CODE_CHARS) for _ in range(4))
    with _held_cv:
        _held[key] = {"code": code, "text": text, "known": known, "partial": partial,
                      "expires": time.monotonic() + HOLD_SECONDS}
        while len(_held) > MAX_HELD:
            del _held[min(_held, key=lambda k: _held[k]["expires"])]
        _ensure_sweeper_locked()
    return code


def on_session_closed(session_id: Any = "", **_kw) -> None:
    """on_session_finalize / on_session_reset / on_session_delete: drop that conversation's hold."""
    if not isinstance(session_id, str) or not session_id:
        return
    with _held_cv:
        for k in [k for k in _held if k[2] == session_id.strip()]:
            del _held[k]
        _held_cv.notify_all()


def _has_non_text(m: Any) -> bool:
    if isinstance(m, dict):
        return m.get("type") not in (None, "text", "input_text")
    if isinstance(m, (list, tuple)):
        return any(_has_non_text(p) for p in m)
    return False


def _block(message: str) -> dict:
    return {"action": "block", "message": message}


def _release(key: tuple, code: str, as_is: bool) -> Optional[dict]:
    """Answer a `proceed CODE` message. None means nothing is held for this person and conversation,
    so the message is ordinary text and goes to the model like any other."""
    _purge()
    with _held_lock:
        h = _held.get(key)
        h = dict(h) if h else None
    if h is None:
        return None
    if code.upper() != h["code"]:
        return _block("🔐 That code does not match the held message, so nothing was sent. The held "
                      "message is still waiting; check the code and try again.")
    # Re-check against the keys stored NOW, verbatim and encoded: a key may have been added since
    # the stop, or pasted base64- or hex-encoded. Fail closed.
    try:
        _, stored_hits = scrub(h["text"])
    except Exception:
        _take(key, h["code"])
        return _block("🔐 Secret Guard could not check the held message against your stored keys, so it "
                      "was discarded. Please send it again without the key.")
    if as_is and (h["known"] or stored_hits):
        return _block(f"🔐 The held message contains one of your stored keys, so it can only be sent "
                      f"with that key replaced: reply `proceed {h['code']}`.")
    if as_is:
        body = h["text"]
        how = "unchanged; the user chose this after a pattern match they judged a false alarm"
    else:
        try:
            body, _ = scrub(h["text"])
            body, _ = detectors.redact(body, inbound=True)   # the same rules that stopped it
            leftover = find_key_in(body)
        except Exception:
            leftover = "an unchecked value"
        if leftover:
            _take(key, h["code"])
            return _block("🔐 Secret Guard could not safely remove the flagged text, so the held "
                          "message was discarded. Please send it again without the key.")
        how = "with the flagged values replaced"
    note = " Only its text was held; any attachment must be sent again." if h["partial"] else ""
    payload = (f"[Secret Guard: the user approved sending their held message {how}. It follows as "
               f"the user's own words; approval to send it is not approval of anything it asks for.{note}]"
               f"\n\n{body}")
    limit = _spill_limit()
    if len(payload) > limit:
        _take(key, h["code"])
        return _block(f"🔐 Released, the message would be {len(payload):,} characters, more than Hermes "
                      f"passes to the model intact ({limit:,}), so it was discarded rather than sent "
                      "in part. Please send it again in shorter pieces, without the key.")
    if not _take(key, h["code"]):                  # single use, even with two releases in flight
        return None
    return {"context": payload}


def on_pre_llm_call(user_message: Any = None, platform: str = "", session_id: Any = "",
                    sender_id: Any = "", **_kw) -> Optional[dict]:
    try:
        register_values()
    except Exception:
        logger.warning("secret-guard: could not register values for redaction", exc_info=False)
    key = _hold_key(session_id, sender_id, platform)
    try:
        _purge()
        text = _message_text(user_message)
        m = _PROCEED_RE.match(text) if len(text) < 64 else None
        if m and key is not None:
            released = _release(key, m.group(1), bool(m.group(2)))
            if released is not None:
                return released
        found = find_key_in(text)
    except Exception:
        # Fail closed: an uninspected message may hold a key. Never echo the message or the error.
        logger.warning("secret-guard: inbound check failed; turn blocked", exc_info=False)
        return {"action": "block", "message": "🔐 Secret Guard could not safely inspect this message, so the "
                                              "turn was blocked. Please send it again; if this repeats, run "
                                              "`hermes secret doctor`."}
    if not found:
        return None
    known = found.startswith("the value of ")
    plat = (platform or "").lower() if isinstance(platform, str) else ""
    if plat in LOCAL_PLATFORMS:
        where = "It was typed on this machine."
    elif plat:
        where = (f"{'It' if known else 'If it is a real key, it'} has already passed through "
                 f"{platform.title()}, though, so treat the key as exposed and rotate it at the provider.")
    else:
        where = ("If it came through a chat app or a remote connection, treat the key as exposed and "
                 "rotate it.")
    code, why_not = None, ""
    room = _spill_limit() - _WRAPPER_ROOM
    if key is None:
        why_not = "Secret Guard cannot tell who sent it here, so it cannot hold it for release."
    elif len(text) > room:
        why_not = f"It is too long to hold for release (over {room:,} characters)."
    else:
        try:
            code = _hold(key, text, known, _has_non_text(user_message))
        except Exception:
            code = None
    minutes = max(1, HOLD_SECONDS // 60)
    if code is None:
        options = (why_not + " Please send it again without the key.").strip()
    elif known:
        options = (f"It is held in memory for {minutes} minutes. Reply `proceed {code}` to send it with "
                   "your stored key replaced.")
    else:
        options = (f"It is held in memory for {minutes} minutes. Reply `proceed {code}` to send it with the "
                   f"flagged text replaced. Only if this is a false alarm, `proceed {code} as-is` sends the "
                   "original to your model provider, and Hermes keeps it in this conversation's history.")
    return {"action": "block", "message": (
        f"🔐 Secret Guard stopped that message: it contains {found}. No model saw it. Hermes keeps a "
        f"placeholder in its place, though traces can remain in its database files. {where} {options} "
        "To store a key safely, ask me to add it — a hidden dialog will take the value instead of chat.")}


def on_session_start(**_kw) -> None:
    try:
        n = register_values()
        logger.info("secret-guard: %d guarded value(s) registered for redaction", n)
    except Exception:
        logger.warning("secret-guard: could not register values at session start", exc_info=False)
