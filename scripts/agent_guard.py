#!/usr/bin/env python3
"""Org AI agent guard (Claude Code PreToolUse hook), 7.0 positive model.

Two review rounds proved that "deny what looks dangerous" can never be complete, so 7.0 turns it around:

1. One normalizer runs before every decision. It lexes the command the way the shell would (quotes, $'..',
   backslash and backtick escapes, line continuations, bounded brace expansion, ~ and ~user, $HOME, $env:X,
   ${X:-y}, $PWD, [Environment]::GetFolderPath), tracks the working folder across cd, pushd, Set-Location and
   git -C, and resolves every path to an absolute, collapsed path (linear time).
2. A shell command is ALLOWED only when every statement is a known command from a catalogue of everyday
   development commands (git, ls, cat, grep, find without -exec, python/node/npm/pip on project files, build
   and test tools), every path it names resolves inside the project or a temp folder, and no unmodelled
   shell feature is present (functions, aliases, eval, $(...), process substitution, encoded commands, an
   interpreter fed from a pipe or here-doc, a file written and run in the same command). Anything else is
   the "unknown" class: "ask" with the literal command in owner mode, "deny" in managed mode.
3. Hard denies stay hard in both modes: reading secrets, writing the agent's own config, hooks, the org
   runtime and its update keys, the scanner tools folder, the policy and audit files, shell and Python
   startup files (.pth, sitecustomize), .git/config and .git/hooks, writing into the home folder itself or a
   folder above a protected one, and download-or-decode piped into an interpreter.
4. File tools (Read, Write, Edit, ...), MCP tools and every other tool: every string argument that looks like
   a path or file URL is normalized and judged; protected targets are denied, writes outside the project ask.
5. The guard keeps its own deadline (2 s): if analysis takes longer it answers unknown (ask or deny).

Exit 2 blocks the call and shows stderr to the agent. "ask" is returned as PreToolUse JSON. Fails closed.
Policy modes (config/guard-policy.json next to this runtime, see load_policy): "owner" or "managed".
"""
from __future__ import annotations
import fnmatch, hashlib, json, os, re, shutil, stat, sys, tempfile, time
from pathlib import Path, PurePath
from urllib.parse import unquote

MAX_COMMAND = 20_000
DEADLINE_SECONDS = 2.0
MAX_PATH_CHECKS = 400
MAX_BRACE_RESULTS = 64
MAX_DEPTH = 3
SAFE_ENV = re.compile(r"^\.env\.(example|sample|template|dist)$", re.I)
ENV_FILE = re.compile(r"^\.env([._-].*)?$", re.I)
CODE_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".php", ".java", ".kt", ".cs", ".rs", ".swift", ".vue")
KEY_NAMES = {".git-credentials", ".netrc", ".pgpass", "auth.json", "credentials.json", ".credentials.json", "service-account.json",
             ".envrc", "application_default_credentials.json"}
KEY_PREFIX = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")      # id_ed25519_work too; .pub is public
KEY_SUFFIX = (".key", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".ppk")
SECRET_SAMPLES = (".env", ".env.local", ".env.production", ".envrc", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
                  "credentials", ".git-credentials", ".netrc", ".pgpass", "credentials.json", ".credentials.json",
                  "service-account.json", "application_default_credentials.json")
GLOB_CHARS = re.compile(r"[*?\[]")
ASK_FILES = {".npmrc", ".pypirc", ".yarnrc.yml"}
ASK_IN_DIR = {(".docker", "config.json"), (".kube", "config"), ("gh", "hosts.yml"), (".azure", "accesstokens.json")}
STARTUP_NAMES = {".bashrc", ".zshrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zshenv", ".zprofile",
                 ".zlogin", ".zlogout", ".kshrc", ".mkshrc", ".cshrc", ".tcshrc", ".login", ".xprofile",
                 "microsoft.powershell_profile.ps1", "profile.ps1",
                 "microsoft.powershellise_profile.ps1", "microsoft.vscode_profile.ps1"}
MD = re.compile(r"\.(md|mdx)$", re.I)
APP_FOLDER = "orgaisecureappsec"
# The per-user scanner tools folder of the 7.0 engines (scripts/engines/_base.py tools_root on the v7-engines
# branch): %LOCALAPPDATA%\NexaForgeTools on Windows, $XDG_DATA_HOME or ~/.local/share/nexaforge-tools elsewhere,
# or NEXAFORGE_TOOLS_DIR. Whoever can write there can swap a scanner for one that always passes: write is a hard
# deny in both modes, reading is allowed.
TOOLS_FOLDER_NAMES = ("nexaforgetools", "nexaforge-tools")
TOOLS_DIR_ENV = "NEXAFORGE_TOOLS_DIR"
USER_SEG = r"[^/\\\"'\n|&;<>]+"
SYS_DRIVE = r"(?:[a-z]:|/mnt/[a-z]|/[a-z](?=[/\\])|\$env:systemdrive|\$\{env:systemdrive\}|%systemdrive%)?"
USER_HOME = (r"(?:~[\w.-]{0,64}|\$home|\$\{home[^}]{0,40}\}|\$env:userprofile|\$\{env:userprofile\}|\$env:home|\$\{env:home\}"
             r"|\$\{?userprofile\}?|%userprofile(?::[^%\s]{0,40})?%|%homepath%|\$env:homedrive\$env:homepath|%homedrive%%homepath%"
             r"|(?:\$env:|%)(?:local)?appdata%?[/\\]+\.\.[/\\]+\.\."
             r"|" + SYS_DRIVE + r"[/\\]+(?:users|documents and settings)[/\\]+" + USER_SEG +
             r"|/home/[^/\s\"']+|/root(?=[/\\]|$)|/var/root(?=[/\\]|$)"
             r"|(?:[/\\]{2}|unc[/\\]+)[^/\\\s\"']+[/\\]+[a-z]\$[/\\]+users[/\\]+" + USER_SEG + r")")
CLAUDE_DIR = r"(?:\.claude(?![\w-])|claude~\d)"
_TOOLS_RX = r"|nexaforgetools|nexaforge-tools(?![\w-])|nexafo~\d"
PROTECTED = re.compile(USER_HOME + r"[/\\]+" + CLAUDE_DIR + r"|managed-settings\.json|allowed_signers|orgaisecureappsec"
                       r"|orgais~\d|orgai[*?]|site-packages[/\\]+[^\s\"']*\.pth\b|(?<![\w-])sitecustomize\.py|(?<![\w-])usercustomize\.py"
                       r"|\bpy\.ini\b|(?<![\w-])guard-policy\.json|(?<![\w-])guard-audit\.jsonl|(?<![\w-])shield-audit\.jsonl"
                       r"|(?<![\w-])mcp-lock\.json" + _TOOLS_RX +
                       r"|(?<![\w.-])\.git[/\\]+(?:config|hooks)(?![\w.-])", re.I)
HOME_PROTECTED = re.compile(USER_HOME + r"[/\\]+" + CLAUDE_DIR + r"|managed-settings\.json|orgaisecureappsec|orgais~\d|orgai[*?]"
                            + _TOOLS_RX, re.I)
REL_CLAUDE = re.compile(r"(?:^|[\s\"'=(/\\])(?:\.[/\\])?" + CLAUDE_DIR, re.I)
GLOB_SECRET = re.compile(r"(^|[\s/\\'\"=({,])\.e(n(v)?)?[*?\[{]|\{[^}\s]{0,200}\.env\b|\.\{[^}\s]{0,200}env\b|\.ssh[/\\][*?\[{]", re.I)
DASHES = dict.fromkeys(map(ord, "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe63\uff0d"), "-")


class GuardTimeout(Exception):
    pass


class TooComplex(Exception):
    pass


_DEADLINE = [float("inf")]


def tick():
    if time.monotonic() > _DEADLINE[0]:
        raise GuardTimeout()


def squeeze(s: str) -> str:
    """Runs of path separators to at most two, so every regex below sees short runs (linear time; H4)."""
    return re.sub(r"[/\\]{3,}", lambda m: m.group(0)[:2], s)


# ------------------------------------------------------------------------------------------- name helpers

def canon_path(p: str) -> str:
    """\\\\?\\C:\\x -> C:\\x and \\\\host\\c$\\x -> c:\\x, file:// URLs to paths."""
    s = re.sub(r"^[/\\]{2}[?.][/\\](unc[/\\])?", lambda m: "\\\\" if m.group(1) else "", str(p), flags=re.I)
    if re.match(r"file:", s, re.I):
        s = unquote(re.sub(r"^file:(?://localhost(?=/))?/{0,3}", "", s, flags=re.I))
        if not re.match(r"[a-z]:", s, re.I) and not s.startswith("/"):
            s = "/" + s
    return re.sub(r"^[/\\]{2}[^/\\]+[/\\]+([a-z])\$(?=[/\\]|$)", r"\1:", s, flags=re.I)


def _collapse_token(t: str) -> str:
    out: list[str] = []
    for i, seg in enumerate(re.split(r"[/\\]+", t)):
        if seg == "." and i:
            continue
        if seg == ".." and out and out[-1] not in ("", "..", "~"):
            out.pop()
            continue
        out.append(seg)
    return "/".join(out)


def collapse(s: str) -> str:
    """Drop /./ and dir/../ in each token (display aid and text checks). Linear time."""
    s = squeeze(s)
    return "".join(p if not ("." in p and ("/" in p or "\\" in p)) else _collapse_token(p)
                   for p in re.split(r"([\s\"'=]+)", s))


def cmd_name(w: str) -> str:
    n = PurePath(w.replace("\\", "/")).name.lower()
    return re.sub(r"\.(exe|cmd|bat|com)$", "", n)


def clean_name(p: str) -> str:
    base = PurePath(str(p).replace("\\", "/")).name if str(p) else ""
    base = base.split(":", 1)[0]
    return base.rstrip(". ")


def glob_target(seg: str, names) -> str | None:
    if not GLOB_CHARS.search(seg) or len(seg) > 255:
        return None
    literal = re.sub(r"\[[^\]]*\]|[*?]", "", seg)
    if len(literal) < 2 or re.fullmatch(r"\*+\.[\w-]+", seg):
        return None
    low = seg.lower().replace("[^", "[!")
    return next((n for n in names if fnmatch.fnmatchcase(n, low)), None)


def is_secret_path(p: str) -> bool:
    base = clean_name(p)
    if not base:
        return False
    low = base.lower()
    if SAFE_ENV.match(base) or low.endswith(CODE_EXT):
        return False
    if re.fullmatch(r"(env\w{0,4}|id_\w{0,4}|git-cr|creden|servic|accoun)~\d+(\.\w{1,3})?", low):
        return True
    if ENV_FILE.match(base) or (low.endswith(".env") and len(low) > 4 and not low.endswith(("process.env", "meta.env"))):
        return True
    if low in KEY_NAMES or low.endswith(KEY_SUFFIX) or (low.startswith(KEY_PREFIX) and not low.endswith(".pub")):
        return True
    if glob_target(base, SECRET_SAMPLES):
        return True
    return low == "credentials"          # the AWS shared credentials file, wherever it was copied to


def is_ask_path(p: str) -> bool:
    parts = [x.lower() for x in PurePath(str(p).replace("\\", "/")).parts]
    if not parts:
        return False
    return clean_name(p).lower() in ASK_FILES or (len(parts) >= 2 and (parts[-2], parts[-1]) in ASK_IN_DIR)


def rel_in_project(p: str, project: str) -> str | None:
    abs_p = os.path.normcase(os.path.abspath(os.path.join(project, str(p))))
    root = os.path.normcase(os.path.abspath(project))
    try:
        rel = os.path.relpath(abs_p, root)
    except ValueError:
        return None
    if rel == ".." or rel.startswith(".." + os.sep) or os.path.isabs(rel):
        return None
    return rel.replace(os.sep, "/")


def startup_file(token: str) -> bool:
    parts = [x.lower() for x in re.split(r"[/\\]+", token) if x]
    if not parts:
        return False
    name = clean_name(parts[-1]).lower()
    return name in STARTUP_NAMES or (name.endswith(".fish") and "fish" in parts[-3:-1])


def config_forces_push(key: str, value: str | None) -> bool:
    k = key.strip("\"'").lower()
    if not re.fullmatch(r"remote\..+\.(push|mirror)", k):
        return False
    v = (value or "").strip("\"'").lower()
    if k.endswith(".mirror"):
        return value is None or v in ("", "true", "yes", "on", "1")
    return v.startswith(("+", ":"))


def long_opt(a: str, *full: str) -> bool:
    base = a.split("=", 1)[0]
    return len(base) >= 4 and base.startswith("--") and any(f.startswith(base) for f in full)


# ------------------------------------------------------------------------------------------- environment

def _env(name: str):
    if os.name == "nt":
        up = name.upper()
        for k, v in os.environ.items():
            if k.upper() == up:
                return v
        return None
    return os.environ.get(name)


def home_dir() -> str:
    return os.path.expanduser("~")


def _drive_of(p: str) -> str:
    m = re.match(r"([a-zA-Z]):", p or "")
    return m.group(1).lower() + ":" if m else ""


SHORT83 = re.compile(r"^([^~/]{1,6})~\d{1,3}(?:\.[^.]{0,3})?$")


def split_norm(s: str, cwd: str | None, extra_drive: str = "") -> str | None:
    """An absolute, collapsed path with "/" separators, or None when it cannot be resolved (drive-relative
    C:x, a relative path with no known folder). Linear time."""
    s = canon_path(s)
    s = re.sub(r"^(?:microsoft\.powershell\.core\\)?filesystem::", "", s, flags=re.I)
    s = s.replace("\\", "/")
    if not s:
        return None
    if os.name == "nt":
        m = re.match(r"^/(?:cygdrive/|mnt/)?([a-zA-Z])(?=/|$)", s)
        if m:
            s = m.group(1) + ":" + s[m.end():]
    if re.match(r"^[a-zA-Z]:", s):
        if len(s) > 2 and s[2] != "/":
            return None                                   # C:foo is relative to C:'s own current folder
        root, rest = s[:2].lower(), s[2:]
    elif s.startswith("//"):
        m = re.match(r"//([^/]+)", s)
        root, rest = "//" + (m.group(1) if m else ""), s[m.end():] if m else ""
    elif s.startswith("/"):
        root = (extra_drive or _drive_of(cwd or "") or ("c:" if os.name == "nt" else "")) if os.name == "nt" else ""
        rest = s
    else:
        if not cwd:
            return None
        base = cwd.replace("\\", "/")
        return split_norm(base.rstrip("/") + "/" + s, None) if base else None
    out: list[str] = []
    for seg in rest.split("/"):
        if not seg:
            continue
        if os.name == "nt" and seg not in (".", ".."):
            seg = seg.rstrip(". ") or "."
        if seg == ".":
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    return root + "/" + "/".join(out) if out else root + "/"


def segs_of(p: str) -> list[str]:
    root, _, rest = p.partition("/")
    return [root.lower()] + [x.lower() for x in rest.split("/") if x]


def seg_match(p: str, t: str) -> bool:
    if os.name == "nt":
        p = p.split(":", 1)[0] if p and not re.fullmatch(r"[a-z]:", p) else p
    if p == t:
        return True
    m = SHORT83.match(p)
    if m and fnmatch.fnmatchcase(t, "*" + m.group(1).replace("[", "[[]") + "*"):
        return True
    if GLOB_CHARS.search(p) and len(p) <= 255:
        return fnmatch.fnmatchcase(t, p.replace("[^", "[!"))
    return False


def relation(psegs: list[str], tsegs: list[str]) -> str | None:
    """'inside' when path P (glob segments allowed) can be T or lie inside it, 'ancestor' when P can be a
    folder above T, else None."""
    for i, t in enumerate(tsegs):
        if i >= len(psegs):
            return "ancestor"
        p = psegs[i]
        if p == "**":
            return "inside"
        if not seg_match(p, t):
            return None
    return "inside"


def could_be_dotdot(seg: str) -> bool:
    if len(seg) > 255:
        return seg.startswith((".", "["))                  # no real name is that long; treat it as "could be"
    return bool(GLOB_CHARS.search(seg)) and (seg.startswith(".") or seg.startswith("[")) and \
        fnmatch.fnmatchcase("..", seg.replace("[^", "[!"))


# .security/shield-audit.jsonl (output secret shield log) and .security/mcp-lock.json (approved MCP tool manifest)
# are protected like guard-audit.jsonl: the agent could otherwise erase the audit or approve a changed MCP tool.
SECURITY_DIR = ".security"
FOLDER_REMOVERS = {"rm", "rmdir", "rd", "del", "erase", "remove-item", "ri", "mv", "move", "move-item", "mi", "rename-item",
                   "ren", "rni", "unlink", "shred", "trash", "srm"}
PROTECTED_NAMES = {APP_FOLDER, "managed-settings.json", "allowed_signers", "guard-policy.json", "guard-audit.jsonl",
                   "shield-audit.jsonl", "mcp-lock.json", "sitecustomize.py", "usercustomize.py", "sitecustomize", "usercustomize", "py.ini", *TOOLS_FOLDER_NAMES}
SECRET_DIR_SAFE = re.compile(r"^(?:.+\.pub|known_hosts(?:\.old)?|config|authorized_keys)$")


class GuardEnv:
    """Home, project roots and protected targets for one decision."""

    def __init__(self, event: dict):
        self.owner = False          # set by _check: the two false-positive fixes below apply to owner mode only
        self.home = split_norm(home_dir(), None) or "/"
        self.home_drive = _drive_of(self.home)
        h = self.home.rstrip("/")
        local = _env("LOCALAPPDATA") or (h + "/AppData/Local")
        roaming = _env("APPDATA") or (h + "/AppData/Roaming")
        xdg = _env("XDG_DATA_HOME") or (h + "/.local/share")
        progs = [x for x in {_env("ProgramFiles"), _env("ProgramW6432"), _env("ProgramData"), "C:/Program Files"} if x]
        secret_dirs = [h + "/.ssh", h + "/.aws", h + "/.gnupg", h + "/.config/gcloud", h + "/.password-store"]
        targets = [h + "/.claude", h + "/.claude.json", h + "/.codex", h + "/.cursor", h + "/.gitconfig", h + "/.config/git",
                   h + "/.config/autostart", h + "/Library/LaunchAgents", h + "/.config/systemd/user",
                   roaming + "/Microsoft/Windows/Start Menu/Programs/Startup",
                   local + "/" + "OrgAISecureAppSec", local + "/NexaForgeTools", xdg + "/nexaforge-tools",
                   h + "/.local/share/nexaforge-tools", h + "/.local/share/OrgAISecureAppSec",
                   "/etc/claude-code", "/Library/Application Support/ClaudeCode"] + secret_dirs
        targets += [p + "/ClaudeCode" for p in progs] + [p + "/OrgAISecureAppSec" for p in progs]
        for var in ("CLAUDE_CONFIG_DIR", TOOLS_DIR_ENV):
            v = _env(var)
            if v and len(v) < 1024:
                targets.append(v)
        self.targets = []
        for t in targets:
            n = split_norm(t, None)
            if n:
                self.targets.append(segs_of(n))
        self.secret_dirs = [segs_of(split_norm(t, None) or "/") for t in secret_dirs]
        self.claude_cfg = [segs_of(split_norm(h + "/.claude", None) or "/")]
        cfg = _env("CLAUDE_CONFIG_DIR")
        if cfg and split_norm(cfg, None):
            self.claude_cfg.append(segs_of(split_norm(cfg, None)))
        cwd = event.get("cwd") if isinstance(event.get("cwd"), str) and event.get("cwd") else os.getcwd()
        self.cwd = split_norm(os.path.abspath(cwd), None)
        project = os.environ.get("CLAUDE_PROJECT_DIR") or ""
        cands = [project, cwd, tempfile.gettempdir(), _env("TEMP"), _env("TMP"), _env("TMPDIR"), "/tmp", "/var/tmp", "/private/tmp"]
        self.roots: list[str] = []
        for c in cands:
            if not c or not isinstance(c, str) or len(c) > 2048:
                continue
            for form in {c, os.path.realpath(c)}:
                n = split_norm(os.path.abspath(form), None)
                if n and self.root_ok(n) and n.lower() not in self.roots:
                    self.roots.append(n.lower())
        self.npaths = 0
        self.ws: list[str] = []
        self.remote_names: set = set()
        if self.owner_policy():
            for w in policy_list("workspace_roots", 8):
                n = split_norm(os.path.abspath(w), None) if os.path.isabs(w) else None
                if n and self.root_ok(n) and ws_ok(n) and n.lower() not in self.ws:
                    self.ws.append(n.lower())
            self.remote_names = {x for x in policy_list("remote_wrappers", 8) if re.fullmatch(r"[A-Za-z][\w.-]{0,30}", x)}

    def owner_policy(self) -> bool:
        try:
            return load_policy()[0] == "owner"
        except Exception:
            return False

    def in_workspace(self, p: str) -> bool:
        lp = p.lower().rstrip("/")
        return any(lp == r.rstrip("/") or lp.startswith(r.rstrip("/") + "/") for r in self.ws)

    def readable(self, p: str, role: str) -> bool:
        """Inside the project, or (for a read or a listing) inside a workspace folder the owner listed in the policy."""
        return self.inside_roots(p) or (role in ("read", "meta") and self.in_workspace(p))

    def root_ok(self, n: str) -> bool:
        s = segs_of(n)
        if len([x for x in s[1:] if x]) == 0:
            return False                                       # a drive root or /
        for t in self.targets:
            if relation(s, t):                                  # inside or above a protected place
                return False
        return relation(s, segs_of(self.home)) != "ancestor" and s != segs_of(self.home)

    def inside_roots(self, p: str) -> bool:
        lp = p.lower().rstrip("/")
        return any(lp == r.rstrip("/") or lp.startswith(r.rstrip("/") + "/") for r in self.roots)


WS_BAD = re.compile(r"(?i)/appdata/|/library/(?:application support|keychains|cookies|safari)|/\.(?:gemini|mozilla|thunderbird|"
                    r"password-store|gnome-keyring|kde|var)(?:/|$)|/\.config/(?:google-chrome|chromium|brave|microsoft-edge|"
                    r"BraveSoftware|Mozilla|1Password)|/\.local/share/(?:keyrings|Trash)|^/(?:etc|var|usr|proc|sys|boot|dev|root|bin|sbin|lib)"
                    r"(?:/|$)|^[a-z]:/(?:windows|program files|programdata|users/public|users/default)(?:/|$)")


def ws_ok(n: str) -> bool:
    """A workspace folder is an ordinary place for code: not the app-data, browser, key or system folders. Applied when the
    folder is added (guard_switch.py) and again when the guard reads the policy."""
    return not WS_BAD.search(n.replace("\\", "/") + "/")


def _opts_ok(words: list, allowed: set) -> bool:
    """Every option word is on the list (the name before any =); values and positional words are not options. An option that
    takes a value is followed by it, which is then a plain word."""
    for x in words:
        if x.startswith("-") and x != "-":
            key = x.split("=", 1)[0].lower()
            if key not in allowed and not (re.fullmatch(r"-\d+", x)):
                return False
    return True


def policy_list(key: str, limit: int = 8) -> list:
    """A short list of strings from the owner's policy file (never from the project). Empty when the file is not a valid
    owner policy."""
    try:
        p = policy_path()
        st = os.lstat(p)
        if not _plain_file(st) or st.st_size > POLICY_MAX:
            return []
        data = json.loads(p.read_bytes().decode("utf-8-sig"), object_pairs_hook=_no_dupes)
        v = data.get(key) if isinstance(data, dict) else None
        if not isinstance(v, list):
            return []
        return [x for x in v if isinstance(x, str) and 0 < len(x) < 1024][:limit]
    except Exception:
        return []


def protected_hit(env: GuardEnv, segs: list[str], git: bool = False) -> str | None:
    """'inside' or 'ancestor' (of a protected place), or 'name' for a protected file or folder name anywhere."""
    best = None
    for t in env.targets:
        r = relation(segs, t)
        if r == "inside":
            return "inside"
        best = best or r
    for s in segs[1:]:
        if s in PROTECTED_NAMES and not (git and s == "allowed_signers"):
            return "name"
        m = SHORT83.match(s)
        if m and any(fnmatch.fnmatchcase(n, m.group(1) + "*") for n in (APP_FOLDER, "nexaforgetools")):
            return "name"
        names = [n for n in PROTECTED_NAMES if not (git and n == "allowed_signers")]
        if GLOB_CHARS.search(s) and glob_target(s, names):
            return "name"
    return best


def secret_hit(env: GuardEnv, p: str, segs: list[str]) -> str | None:
    """'secret' (deny to read), 'ask' (tool credential file) or None."""
    if is_secret_path(p):
        return "secret"
    for t in env.secret_dirs:
        if relation(segs, t) == "inside":
            last = segs[-1] if len(segs) > len(t) else ""
            if last and not GLOB_CHARS.search(last) and SECRET_DIR_SAFE.match(last):
                return None
            return "secret"
    if is_ask_path(p):
        return "ask"
    return None


def git_internal(segs: list[str]) -> bool:
    for i, s in enumerate(segs):
        if seg_match(s, ".git") and not GLOB_CHARS.search(s) or s == ".git":
            nxt = segs[i + 1] if i + 1 < len(segs) else None
            if nxt is None or nxt in ("config", "hooks") or (GLOB_CHARS.search(nxt) and (seg_match(nxt, "config") or seg_match(nxt, "hooks"))):
                return True
    return False


# Project files that an agent, an editor or a build tool runs or obeys the next time it starts: hooks and permissions
# (.claude/settings*.json), MCP servers (.mcp.json and the same file of other agents), editor tasks. A write there is
# asked about, because what it starts later is never shown to the guard (V73-04).
NEXT_RUN_DIRS = {".claude": ("settings.json", "settings.local.json", "hooks"), ".cursor": ("mcp.json", "hooks.json", "hooks"),
                 ".gemini": ("settings.json",), ".codex": ("config.toml", "hooks.json"), ".vscode": ("tasks.json", "mcp.json"),
                 ".devcontainer": ("devcontainer.json",), ".idea": ("runconfigurations",), ".husky": None}
NEXT_RUN_ROOT = (".mcp.json", ".envrc", ".devcontainer.json")
R_NEXTRUN = "this file is run or obeyed when an agent, editor or shell next starts here (hooks, permissions, MCP servers, tasks); approve only if you asked for it."


def next_run_file(segs: list[str]) -> bool:
    def dot(seg, name):       # a pattern matches a dot name only when it starts with a dot itself (as in a shell)
        return seg == name or (seg.startswith(".") and bool(GLOB_CHARS.search(seg)) and seg_match(seg, name))

    def any_name(seg, name):
        return seg == name or (bool(GLOB_CHARS.search(seg)) and seg_match(seg, name))
    # Windows opens "settings.json::$DATA", "settings.json." and "settings.json " as settings.json
    low = [(x.split(":", 1)[0] if i else x).rstrip(". ").lower() or x.lower() for i, x in enumerate(segs)]
    if not low:
        return False
    last = low[-1]
    if any(dot(last, n) for n in NEXT_RUN_ROOT):
        return True
    for i, x in enumerate(low[:-1]):
        for d, names in NEXT_RUN_DIRS.items():
            if dot(x, d):
                nxt = low[i + 1]
                if names is None or any(any_name(nxt, n) for n in names):
                    return True
    return any(dot(last, d) for d in NEXT_RUN_DIRS)           # the folder itself: rm -r .claude, mv x .husky


FIND_NARROW = {"-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-wholename", "-iwholename", "-newer", "-mtime", "-mmin",
               "-size", "-empty", "-user", "-perm", "-lname", "-samefile", "-inum"}
TREE_REMOVERS = {"rm", "rmdir", "rd", "del", "erase", "remove-item", "ri", "shred", "unlink"}
# Options of push, fetch and pull whose value is the next word. --signed and --recurse-submodules take theirs after "="
# only, so they are not here: listing them hid the address that followed (R9-1).
GIT_REMOTE_VALUE_OPTS = {"-o", "--push-option", "--receive-pack", "--exec", "--upload-pack", "--depth", "--deepen", "--shallow-since",
                         "--shallow-exclude", "-j", "--jobs", "--refmap", "--negotiation-tip", "--server-option", "-s", "--strategy",
                         "-X", "--strategy-option", "--filter"}
GIT_REMOTE_KEY = re.compile(r"^(?:remote\..+\.(?:url|pushurl)|branch\..+\.(?:remote|pushremote)|remote\.pushdefault)$", re.I)


def git_remote_address(sub: str, texts: list[str]):
    """The word of a git push, fetch, pull or ls-remote that names a server or folder directly instead of a remote of
    this repository, or None. `git push https://host/x`, `git push host:x`, `git fetch ../other` (V73-05)."""
    pos, k = [], 0
    while k < len(texts):
        t = texts[k]
        base = t.split("=", 1)[0]
        if len(base) >= 4 and "--repo".startswith(base):          # git takes any unique prefix: --rep, --repo
            return t if "=" in t else (texts[k + 1] if k + 1 < len(texts) else t)
        if t in GIT_REMOTE_VALUE_OPTS:
            k += 2
            continue
        if t.startswith("-") and len(t) > 1:
            k += 1
            continue
        pos.append(t)
        k += 1
    for n, t in enumerate(pos):
        left, colon, right = t.partition(":")
        if "://" in t or re.match(r"^(?:[./~\\]|[A-Za-z]:[/\\]|file:|\$)", t) or re.match(r"^[^/:@]+@[^/:]+:", t):
            return t
        if n == 0 and (colon or "/" in t or "\\" in t):
            return t
        # host:path further along: only when the left side reads as a host name (a dot and a letters-only last label),
        # so a refspec such as release-1.2:main or v1.0:v1.0 is not taken for one (R9-14)
        if colon and right and left != right and re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}", left) \
                and not right.startswith("refs/"):
            return t
    return None


def python_startup(env: GuardEnv, p: str, segs: list[str]) -> bool:
    last = segs[-1] if segs else ""
    if last.endswith(".pth") and (any(s in ("site-packages", "dist-packages") for s in segs) or not env.inside_roots(p)):
        return True
    if last == "pyvenv.cfg" and not env.inside_roots(p):
        return True
    return any(s in ("sitecustomize", "usercustomize", "sitecustomize.py", "usercustomize.py") for s in segs[1:])


URL_RE = re.compile(r"^[a-z][a-z0-9+.-]{1,20}://", re.I)
NULL_DEVS = {"/dev/null", "nul", "$null", "/dev/stdout", "/dev/stderr", "/dev/stdin", "/dev/tty", "-", "con", "nul:"}
PS_PROVIDER = re.compile(r"^(?!filesystem::)(?:[a-z][\w.]+):", re.I)


def path_shaped(s: str) -> bool:
    if not s or "\n" in s or len(s) > 4096:
        return False
    if URL_RE.match(s) and not s.lower().startswith("file:"):
        return False
    if re.match(r"(?:file:|~|\.|/|\\|[a-z]:[/\\]|\$|%[\w()]+%)", s, re.I):
        return True
    return ("/" in s or "\\" in s) and not re.search(r"\s", s)


# ------------------------------------------------------------------------------------------- text expansion

GETFOLDER = {"userprofile": "~", "applicationdata": "$APPDATA", "localapplicationdata": "$LOCALAPPDATA", "personal": "~/Documents",
             "mydocuments": "~/Documents", "desktop": "~/Desktop", "desktopdirectory": "~/Desktop",
             "startup": "$APPDATA/Microsoft/Windows/Start Menu/Programs/Startup", "programfiles": "$ProgramFiles",
             "commonapplicationdata": "$ProgramData"}
_GETFOLDER_RX = re.compile(r"\$?\(?\s*\[\s*(?:system\.)?environment\s*\]::getfolderpath\(\s*['\"]?(?:\[\s*(?:system\.)?environment\+specialfolder\s*\]::)?"
                           r"(\w+)['\"]?\s*\)\s*\)?", re.I)
_VAR_RX = re.compile(r"\$\{env:(\w+)\}|\$env:(\w+)|\$\{(\w+)(?:[:]?[-=?+][^}]{0,200})?\}|\$(\w+)|%(\w+)%", re.I)


def var_value(name: str, cwd: str | None) -> str | None:
    n = name.lower()
    if n == "pwd":
        return cwd
    if n == "home":
        return _env("HOME") or home_dir()
    if n == "null":
        return "$null"
    if n == "profile":
        return home_dir() + "/Documents/PowerShell/Microsoft.PowerShell_profile.ps1"
    v = _env(name)
    if v is not None:
        return v
    h = home_dir()
    return {"userprofile": h, "tmp": tempfile.gettempdir(), "temp": tempfile.gettempdir(), "tmpdir": tempfile.gettempdir(),
            "localappdata": h + "/AppData/Local", "appdata": h + "/AppData/Roaming", "homedrive": _drive_of(h).upper() or None,
            "homepath": re.sub(r"^[a-zA-Z]:", "", h), "claude_config_dir": h + "/.claude",
            "xdg_data_home": h + "/.local/share", "xdg_config_home": h + "/.config"}.get(n)


def expand_text(s: str, cwd: str | None) -> list[str]:
    """Literal text and the expanded form (~, ~user, $HOME, $env:X, ${X}, %X%, GetFolderPath) of one token."""
    out = [s]
    e = _GETFOLDER_RX.sub(lambda m: GETFOLDER.get(m.group(1).lower(), m.group(0)), s)

    def rv(m):
        name = next(g for g in m.groups() if g)
        v = var_value(name, cwd)
        return v if v is not None else m.group(0)
    e = _VAR_RX.sub(rv, e)
    if e.startswith("~"):
        m = re.match(r"~([\w.-]{0,64})(?=[/\\]|$)", e)
        if m:
            user = m.group(1)
            base = home_dir() if not user else os.path.join(os.path.dirname(home_dir()), user)
            e = base + e[m.end():]
    if e != s:
        out.append(e)
    return out


def brace_text(tok: str, limit: int = MAX_BRACE_RESULTS) -> list[str]:
    """Bash brace expansion of plain text (mention scans), bounded; the token itself when it does not apply."""
    if "{" not in tok or len(tok) > 2000:
        return [tok]
    try:
        res = brace_expand(list(tok), limit)
    except TooComplex:
        return [tok]
    return ["".join(x if isinstance(x, str) else x[1] for x in r) for r in res][:limit] or [tok]


def brace_expand(el: list, limit: int = MAX_BRACE_RESULTS, depth: int = 0) -> list[list]:
    """el: plain str chars (syntax) and tuples (quoted/markers). Leftmost-first, bounded results and depth."""
    tick()
    if depth > 8:
        raise TooComplex()
    stack: list[list] = []
    for i, c in enumerate(el):
        if c == "{":
            stack.append([i, []])
        elif c == "," and stack:
            stack[-1][1].append(i)
        elif c == "}" and stack:
            o, commas = stack.pop()
            inner = el[o + 1:i]
            alts = None
            if commas:
                cuts = [o] + commas + [i]
                alts = [el[cuts[k] + 1:cuts[k + 1]] for k in range(len(cuts) - 1)]
            elif all(isinstance(x, str) for x in inner):
                m = re.fullmatch(r"(-?\d{1,6})\.\.(-?\d{1,6})|([a-zA-Z])\.\.([a-zA-Z])", "".join(inner))
                if m:
                    a, b = (int(m.group(1)), int(m.group(2))) if m.group(1) else (ord(m.group(3)), ord(m.group(4)))
                    if abs(b - a) >= limit:
                        raise TooComplex()
                    step = 1 if b >= a else -1
                    alts = [list(str(v) if m.group(1) else chr(v)) for v in range(a, b + step, step)]
            if alts is None:
                continue
            out: list[list] = []
            for alt in alts:
                for r in brace_expand(el[:o] + alt + el[i + 1:], limit, depth + 1):
                    out.append(r)
                    if len(out) > limit:
                        raise TooComplex()
            return out
    return [el]


# ------------------------------------------------------------------------------------------- shell lexer

class Lexer:
    """Tokens: ['w', elems, start, end] words, ['op', text, start, end], ['feat', name, start, end].
    Word elements: a 1-char str is an unquoted char (glob and brace syntax), ('q', c) a quoted or escaped char,
    ('b', c) a bash backslash escape (both readings are judged), ('v', name, default) a variable, ('t', user) a
    tilde, ('u', why) something unknowable such as $(...)."""

    def __init__(self, s: str, dialect: str):
        self.s, self.d, self.n = s, dialect, len(s)
        self.toks: list = []
        self.cur: list | None = None
        self.cs = 0
        self.pending_hd: list = []
        self.expect_delim: list | None = None
        self.bodies: dict = {}

    def feat(self, name, i):
        self.toks.append(["feat", name, i, i + 1])

    def add(self, el, i):
        if self.cur is None:
            self.cur, self.cs = [], i
        self.cur.append(el)

    def flush(self, i):
        if self.cur is not None:
            tok = ["w", self.cur, self.cs, i]
            self.toks.append(tok)
            if self.expect_delim is not None:
                quoted = any(not isinstance(e, str) for e in self.cur)
                text = "".join(e if isinstance(e, str) else (e[1] if e[0] in ("q", "b") else "") for e in self.cur)
                self.pending_hd.append((text, self.expect_delim[1], quoted, self.expect_delim[0]))
                self.expect_delim = None
            self.cur = None

    def skip_group(self, i, open_c="(", close_c=")", heredoc=False):
        """Index after the matching close, honouring quotes; linear. heredoc: a here-document inside the group is skipped
        as text (git commit -m "$(cat <<'EOF' ... don't ... EOF)")."""
        depth, s, n = 0, self.s, self.n
        while i < n:
            if i % 2048 == 0:
                tick()
            c = s[i]
            if heredoc and c == "<" and s.startswith("<<", i) and not s.startswith("<<<", i):
                m = re.match(r"<<(-?)[ \t]*(?:'([^'\n]{1,64})'|\"([^\"\n]{1,64})\"|\\?([A-Za-z_]\w{0,63}))", s[i:i + 100])
                if m:
                    delim = m.group(2) or m.group(3) or m.group(4)
                    nl = s.find("\n", i + m.end())
                    if nl >= 0:
                        pos = nl + 1
                        while pos <= n:
                            e = s.find("\n", pos)
                            line = s[pos:] if e < 0 else s[pos:e]
                            if (line.lstrip("\t") if m.group(1) else line) == delim:
                                i = pos + len(line)
                                break
                            if e < 0:
                                pos = n + 1
                                break
                            pos = e + 1
                        else:
                            i = n
                        if pos > n:
                            return n                       # a here-document with no end
                        continue
            if c == "\\" and self.d == "bash":
                i += 2
                continue
            if c == "'":
                j = s.find("'", i + 1)
                i = n if j < 0 else j + 1
                continue
            if c == '"':
                j = i + 1
                while j < n and s[j] != '"':
                    j += 2 if s[j] in "\\`" else 1
                i = j + 1
                continue
            if c == open_c:
                depth += 1
            elif c == close_c:
                depth -= 1
                if depth == 0:
                    return i + 1
            i += 1
        return n

    def read_heredocs(self, i):
        s, n = self.s, self.n
        for delim, strip, quoted, op_tok in self.pending_hd:
            body = []
            while i < n:
                j = s.find("\n", i)
                line = s[i:] if j < 0 else s[i:j]
                i = n if j < 0 else j + 1
                if (line.lstrip("\t") if strip else line) == delim:
                    break
                body.append(line)
            text = "\n".join(body)
            op_tok.append(text)
            if not quoted and re.search(r"\$\(|`|\$\{", text):
                self.toks.append(["feat", "cmdsubst", op_tok[2], op_tok[3]])
        self.pending_hd = []
        return i

    def dollar(self, i, in_dq=False):
        s, n = self.s, self.n
        nxt = s[i + 1] if i + 1 < n else ""
        if self.d == "bash" and nxt == "'" and not in_dq:
            j, out = i + 2, []
            while j < n and s[j] != "'":
                c = s[j]
                if c == "\\" and j + 1 < n:
                    e = s[j + 1]
                    m = re.match(r"x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3})", s[j + 1:j + 10])
                    if m:
                        code = int(m.group(1) or m.group(2) or m.group(3) or "0", 16) if not m.group(4) else int(m.group(4), 8)
                        out.append(chr(min(code, 0x10FFFF)))
                        j += 1 + m.end()
                        continue
                    out.append({"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v"}.get(e, e))
                    j += 2
                    continue
                out.append(c)
                j += 1
            for c in out:
                self.add(("q", c), i)
            return j + 1
        if nxt == "(":
            if s[i + 2:i + 3] != "(":
                end = self.skip_group(i + 1, heredoc=True)
                if end <= n and end - 1 > i + 1 and s[end - 1] == ")" and end - i - 3 <= SUBST_MAX:
                    # 7.2: the body is kept, so the shell checks the inner command itself (Shell.stage_subst)
                    self.add(("u", "command substitution", s[i + 2:end - 1]), i)
                    return end
            self.feat("arith" if s[i + 2:i + 3] == "(" else "cmdsubst", i)
            self.add(("u", "command substitution"), i)
            return self.skip_group(i + 1)
        if nxt == "[" and self.d == "bash":
            self.feat("arith", i)
            self.add(("u", "arithmetic"), i)
            return self.skip_group(i + 1, "[", "]")
        if nxt == "{":
            j = s.find("}", i + 2)
            if j < 0 or j - i > 300:
                self.add(("u", "variable"), i)
                return n if j < 0 else j + 1
            inner = s[i + 2:j]
            if "$(" in inner or "`" in inner or re.search(r"@[Pp]$", inner) or inner.startswith("!") or "[" in inner \
                    or re.match(r"\w+:(?![-=?+])", inner):
                # also ${x@P} (prompt expansion), ${!x} (indirection) and a subscript: bash evaluates text there
                self.feat("cmdsubst", i)            # a command inside a parameter default or pattern: not followed
                self.add(("u", "command substitution"), i)
                return j + 1
            m = re.fullmatch(r"(?:env:)?(\w+)(?:(:?[-=?+])(.*))?", inner, re.I | re.S)
            if not m:
                self.add(("u", "variable expansion"), i)
            else:
                name, op, dflt = m.group(1), m.group(2), m.group(3)
                if inner.lower().startswith("env:"):
                    name = "env:" + name
                self.add(("v", name, dflt if op and op.lstrip(":") in ("-", "=") else None, bool(op and op.lstrip(":") == "+")), i)
            return j + 1
        if self.d == "ps":
            m = re.match(r"\$(env|global|script|local|private|using|variable):(\w+)", s[i:i + 300], re.I)
            if m:
                self.add(("v", ("env:" if m.group(1).lower() == "env" else "ps:") + m.group(2), None, False), i)
                return i + m.end()
        m = re.match(r"\$([A-Za-z_]\w*)", s[i:i + 300])
        if m:
            self.add(("v", m.group(1), None, False), i)
            return i + m.end()
        if nxt and (nxt.isdigit() or nxt in "@*#?$!-_"):
            self.add(("u", "positional or special variable"), i)
            return i + 2
        self.add("$" if not in_dq else ("q", "$"), i)
        return i + 1

    def run(self):
        s, n, d = self.s, self.n, self.d
        i = 0
        while i < n:
            if i % 1024 == 0:
                tick()
            c = s[i]
            if c in " \t\r\f\v\u00a0":
                self.flush(i)
                i += 1
                continue
            if c == "\n":
                self.flush(i)
                self.toks.append(["op", "\n", i, i + 1])
                i += 1
                if self.pending_hd:
                    i = self.read_heredocs(i)
                continue
            if c == "\\" and i + 1 < n and s[i + 1] == "\n":
                i += 2
                continue
            if c == "\\" and d == "bash":
                if i + 1 < n:
                    self.add(("b", s[i + 1]), i)
                i += 2
                continue
            if c == "`" and d == "ps":
                if i + 1 < n and s[i + 1] in "\r\n":
                    i += 2 if s[i + 1] == "\n" else 3
                    continue
                if i + 1 < n:
                    self.add(("q", s[i + 1]), i)
                i += 2
                continue
            if c == "`" and d == "bash":
                self.feat("cmdsubst", i)
                self.add(("u", "command substitution"), i)
                j = i + 1
                while j < n and s[j] != "`":
                    j += 2 if s[j] == "\\" else 1
                i = j + 1
                continue
            if c == "'":
                j = i + 1
                while True:
                    k = s.find("'", j)
                    if k < 0:
                        self.feat("unterminated quote", i)
                        k = n
                    for ch in s[j:k]:
                        self.add(("q", ch), i)
                    if d == "ps" and k + 1 < n and s[k + 1] == "'":
                        self.add(("q", "'"), i)
                        j = k + 2
                        continue
                    break
                if self.cur is None:
                    self.add(("q", ""), i)
                i = k + 1
                continue
            if c == '"':
                i = self.dq(i + 1)
                continue
            if d == "ps" and c == "@" and i + 1 < n and s[i + 1] in "'\"" and (i + 2 >= n or s[i + 2] in "\r\n"):
                q = s[i + 1]
                end = s.find("\n" + q + "@", i + 2)
                body = s[i + 3:end if end >= 0 else n]
                for ch in body:
                    self.add(("q", ch), i)
                if q == '"' and re.search(r"\$\(", body):
                    self.feat("cmdsubst", i)
                i = n if end < 0 else end + 3
                continue
            if d == "ps" and c == "@" and i + 1 < n and s[i + 1] in "({":
                self.feat("powershell expression", i)
                self.add(("u", "powershell expression"), i)
                i = self.skip_group(i + 1, s[i + 1], ")" if s[i + 1] == "(" else "}")
                continue
            if c == "(" and d == "ps" and self.cur is None:
                end = self.skip_group(i)
                if end <= n and end - i > 2 and s[end - 1] == ")" and end - i - 2 <= SUBST_MAX:
                    self.add(("u", "command substitution", s[i + 1:end - 1]), i)
                    i = end
                    continue
                if end >= n:
                    # no closing parenthesis: the rest is one unknown, which also keeps the lexer linear
                    self.feat("unbalanced parenthesis", i)
                    self.add(("u", "powershell expression"), i)
                    i = n
                    continue
            if c == "$":
                i = self.dollar(i)
                continue
            if c == "~" and (self.cur is None or (d == "bash" and self.cur and self.cur[-1] in ("=", ":"))):
                m = re.match(r"~([\w.-]{0,64})", s[i:i + 70])
                user = m.group(1)
                after = s[i + m.end():i + m.end() + 1]
                if after in ("", "/", "\\", " ", "\t", "\n", ";", "|", "&", ")", ":", "'", '"'):
                    self.add(("t", user), i)
                    i += m.end()
                    continue
                self.add("~", i)
                i += 1
                continue
            if c == "#" and self.cur is None:
                if d == "ps" and i > 0 and s[i - 1] == "<":
                    pass
                j = s.find("\n", i)
                i = n if j < 0 else j
                continue
            if d == "ps" and c == "<" and i + 1 < n and s[i + 1] == "#":
                self.flush(i)
                j = s.find("#>", i + 2)
                i = n if j < 0 else j + 2
                continue
            # operators
            if c in "|&;<>()" or (d == "ps" and c in "{}"):
                i = self.op(i)
                continue
            self.add(c, i)
            i += 1
        self.flush(n)
        return self.toks

    def dq(self, i):
        s, n, d = self.s, self.n, self.d
        start = i - 1
        if self.cur is None:
            self.add(("q", ""), start)
        while i < n:
            c = s[i]
            if c == '"':
                if d == "ps" and i + 1 < n and s[i + 1] == '"':
                    self.add(("q", '"'), start)
                    i += 2
                    continue
                return i + 1
            if d == "bash" and c == "\\" and i + 1 < n:
                e = s[i + 1]
                if e == "\n":
                    i += 2
                    continue
                if e in '$`"\\':
                    self.add(("q", e), start)
                else:
                    self.add(("q", "\\"), start)
                    self.add(("q", e), start)
                i += 2
                continue
            if d == "ps" and c == "`" and i + 1 < n:
                e = s[i + 1]
                self.add(("q", {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "a": "\a", "b": "\b", "e": "\x1b",
                                "f": "\f", "v": "\v"}.get(e, e)), start)
                i += 2
                continue
            if c == "`" and d == "bash":
                self.feat("cmdsubst", i)
                self.add(("u", "command substitution"), start)
                j = i + 1
                while j < n and s[j] != "`":
                    j += 2 if s[j] == "\\" else 1
                i = j + 1
                continue
            if c == "$":
                i = self.dollar(i, in_dq=True)
                continue
            self.add(("q", c), start)
            i += 1
        self.feat("unterminated quote", start)
        return n

    def op(self, i):
        s, n, d = self.s, self.n, self.d
        c = s[i]
        two, three = s[i:i + 2], s[i:i + 3]
        # a word of digits (or * in PowerShell) right before a redirect is its file descriptor
        if c in "<>" and self.cur is not None and all(isinstance(e, str) and (e.isdigit() or (d == "ps" and e == "*")) for e in self.cur):
            self.cur = None
        self.flush(i)
        if c == "|":
            if two == "||":
                return self._op("||", i, 2)
            return self._op("|", i, 2 if two == "|&" else 1)
        if c == "&":
            if two == "&&":
                return self._op("&&", i, 2)
            if two == "&>":
                return self._op(">>" if three == "&>>" else ">", i, 3 if three == "&>>" else 2)
            return self._op("call" if d == "ps" else "&", i, 1)
        if c == ";":
            return self._op(";", i, 2 if two == ";;" else 1)
        if c == "<":
            if three == "<<<":
                return self._op("<<<", i, 3)
            if two == "<<" and d == "bash":
                strip = three == "<<-"
                tok = ["op", "<<", i, i + (3 if strip else 2)]
                self.toks.append(tok)
                self.expect_delim = [tok, strip]
                return i + (3 if strip else 2)
            if two == "<(":
                self.feat("process substitution", i)
                end = self.skip_group(i + 1)
                self.toks.append(["w", [("u", "process substitution")], i, end])
                return end
            if two in ("<&", "<>"):
                return self._op("<&" if two == "<&" else "<>", i, 2)
            return self._op("<", i, 1)
        if c == ">":
            if two == ">(":
                self.feat("process substitution", i)
                end = self.skip_group(i + 1)
                self.toks.append(["w", [("u", "process substitution")], i, end])
                return end
            if two == ">&" and re.match(r">&\s*(\d+|-)(?![\w#])", s[i:i + 12]):
                m = re.match(r">&\s*(\d+|-)", s[i:i + 12])
                return i + m.end()                                  # 2>&1: no file
            if two == ">>":
                return self._op(">>", i, 2)
            if two in (">|", ">&"):
                return self._op(">", i, 2)
            return self._op(">", i, 1)
        if c in "()":
            return self._op(c, i, 1)
        return self._op(c, i, 1)                                        # { } in PowerShell

    def _op(self, text, i, ln):
        self.toks.append(["op", text, i, i + ln])
        return i + ln


# ------------------------------------------------------------------------------------------- parser

REDIR_OPS = {">", ">>", "<", "<>", "<&"}
SEP_OPS = {"\n", ";", "&&", "||", "&"}


class Stage:
    __slots__ = ("words", "redirs", "feats", "sub", "heredoc", "herestring", "call", "name", "stdin_code", "feed",
                 "modelled", "start", "end")

    def __init__(self):
        self.words, self.redirs, self.feats = [], [], []
        self.sub = self.heredoc = self.herestring = self.name = None
        self.call = self.stdin_code = self.feed = False
        self.modelled = True
        self.start = self.end = None


def parse(toks: list, dialect: str) -> list[list[Stage]]:
    stmts: list[list[Stage]] = []
    pipe: list[Stage] = []
    st = Stage()
    pending = None
    i, n = 0, len(toks)

    def span(t):
        st.start = t[2] if st.start is None else st.start
        st.end = t[3]

    def end_stage():
        nonlocal st
        if st.words or st.redirs or st.sub is not None or st.feats or st.heredoc is not None:
            pipe.append(st)
        st = Stage()

    def end_stmt():
        nonlocal pipe
        end_stage()
        if pipe:
            stmts.append(pipe)
        pipe = []

    while i < n:
        t = toks[i]
        k = t[0]
        if k == "feat":
            st.feats.append(t[1])
            span(t)
        elif k == "w":
            span(t)
            if pending is not None:
                if pending[0] == "<<":
                    st.heredoc = pending[1]
                elif pending[0] == "<<<":
                    st.herestring = t[1]
                else:
                    st.redirs.append((pending[0], t[1]))
                pending = None
            else:
                st.words.append(t[1])
        else:
            op = t[1]
            span(t)
            if pending is not None:
                st.feats.append("redirect without a target")
                pending = None
            if op in SEP_OPS:
                end_stmt()
            elif op == "|":
                end_stage()
            elif op in REDIR_OPS:
                pending = (op,)
            elif op == "<<":
                pending = ("<<", t[4] if len(t) > 4 else "")
            elif op == "<<<":
                pending = ("<<<",)
            elif op == "(":
                if not st.words and not st.redirs and st.sub is None and dialect == "bash":
                    depth, j = 1, i + 1
                    while j < n and depth:
                        if toks[j][0] == "op" and toks[j][1] == "(":
                            depth += 1
                        elif toks[j][0] == "op" and toks[j][1] == ")":
                            depth -= 1
                        j += 1
                    st.sub = toks[i + 1:j - 1]
                    i = j
                    continue
                st.feats.append("function definition or expression" if st.words else "parenthesised expression")
            elif op == ")":
                st.feats.append("unbalanced parenthesis")
            elif op in ("{", "}"):
                st.feats.append("script block")
            elif op == "call":
                if st.words:
                    st.feats.append("call operator")
                else:
                    st.call = True
            else:
                st.feats.append("unknown operator " + op)
        i += 1
    if pending is not None:
        st.feats.append("redirect without a target")
    end_stmt()
    return stmts


# ------------------------------------------------------------------------------------------- catalogue

SAFE_ENV_NAMES = {"ci", "node_env", "debug", "port", "host", "force_color", "no_color", "term", "lang", "tz", "pythonunbuffered",
                  "pythondontwritebytecode", "pythonioencoding", "pythonutf8", "pythonhashseed", "rust_backtrace", "rust_log",
                  "cgo_enabled", "goos", "goarch", "node_no_warnings", "log_level", "loglevel", "verbose", "env", "app_env",
                  "flask_env", "flask_debug", "database_url", "testing", "columns", "lines", "headless", "no_update_notifier",
                  "disable_telemetry", "next_telemetry_disabled", "pytest_timeout", "timeout", "user", "username", "x"}
SAFE_ENV_RX = re.compile(r"^(?:lc_\w+|(?:vite|react_app|next_public|nuxt_public|app|test|my)_\w+)$")
SINK_NAMES = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "csh", "tcsh", "python", "python3", "py", "pythonw",
              "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "pwsh", "powershell", "cmd", "lua", "tclsh", "osascript",
              "rscript", "irb", "jshell", "iex", "invoke-expression", "source", ".", "eval", "awk", "gawk", "mawk", "busybox"}
DOWNLOAD_NAMES = {"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "http", "https", "xh", "httpie", "aria2c",
                  "fetch", "lwp-request", "get", "certutil", "bitsadmin", "start-bitstransfer"}
SHELL_NAMES = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash"}
PY_RX = re.compile(r"^(?:python(?:\d+(?:\.\d+)?)?|pythonw|py|pypy\d*)$")
WRAPPER_NAMES = {"nohup", "time", "exec", "builtin", "nice", "timeout", "stdbuf", "ionice", "chronic", "unbuffer", "setsid"}
PRIV_NAMES = {"sudo", "doas", "su", "runuser", "runas", "gsudo"}
NPX_KNOWN = {"tsc", "jest", "vitest", "eslint", "prettier", "playwright", "next", "vite", "ts-node", "tsx", "mocha", "nodemon",
             "webpack", "rollup", "esbuild", "turbo", "nx", "prisma", "drizzle-kit", "cypress", "storybook", "astro", "nuxi",
             "svelte-kit", "expo", "tailwindcss", "postcss", "stylelint", "lint-staged", "husky", "concurrently", "rimraf",
             "cross-env", "serve", "http-server", "vue-tsc", "biome", "@biomejs/biome", "knip", "depcheck", "ava", "c8", "nyc",
             "typeorm", "sequelize", "knex", "wrangler", "netlify", "vercel", "lerna", "changeset", "@changesets/cli", "jsdoc",
             "typedoc", "openapi-typescript", "ng", "react-scripts", "electron", "electron-builder", "pm2", "ts-jest", "semantic-release"}
GIT_READ_SUBS = {"status", "log", "diff", "show", "blame", "rev-parse", "ls-files", "grep", "describe", "shortlog", "cat-file",
                 "reflog", "ls-remote", "ls-tree", "rev-list", "show-ref", "for-each-ref", "check-ignore", "count-objects",
                 "fsck", "version", "help", "whatchanged", "name-rev", "merge-base", "diff-tree", "diff-index", "diff-files",
                 "var", "check-attr", "range-diff", "verify-commit", "verify-tag", ""}
GIT_WRITE_SUBS = {"add", "commit", "push", "pull", "fetch", "checkout", "switch", "restore", "branch", "merge", "rebase", "stash",
                  "tag", "remote", "clone", "init", "mv", "rm", "reset", "cherry-pick", "revert", "worktree", "submodule", "clean",
                  "apply", "am", "bisect", "notes", "archive", "format-patch", "gc", "prune", "sparse-checkout", "maintenance",
                  "update-index", "symbolic-ref", "config", "mergetool-no", "pack-refs", "repack", "rerere", "restore", "update-ref"}
GIT_VALUE_OPTS = {"-m", "--message", "-b", "-B", "--author", "--date", "-n", "--max-count", "--grep", "-S", "-G", "--format",
                  "--pretty", "--since", "--until", "--after", "--before", "--depth", "--branch", "--onto", "-X", "-s", "--strategy",
                  "--strategy-option", "--set-upstream-to", "-u", "--upstream", "--abbrev", "-U", "--unified", "--committer",
                  "--shallow-since", "--origin", "-o", "--output", "--prefix", "--remote", "--sort", "--points-at", "--contains",
                  "--merged", "--no-merged", "--exclude", "--jobs", "-j", "--reference", "--recurse-submodules", "--cleanup",
                  "--trailer", "--signoff-no", "-C", "-c", "-F", "--file", "-t", "--template", "--pathspec-from-file", "--diff-filter"}
GIT_PATH_VALUE = {"-o": "write", "--output": "write", "-F": "read", "--file": "read", "-t": "read", "--template": "read",
                  "--reference": "read", "--pathspec-from-file": "read", "-C": "read"}
# git's empty tree (SHA-1 and SHA-256 repositories), 7 or more leading characters: git diff <empty tree> HEAD dumps the tree
EMPTY_TREE = re.compile(r"^(?:" + "|".join(f"{h[:n]}" for h in ("4b825dc642cb6eb9a060e54bf8d69288fbee4904",
                                                                "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321")
                                            for n in range(7, len(h) + 1)) + r")(?![0-9a-f])", re.I)
GIT_EXEC_KEY = re.compile(r"^(?:core\.(?:fsmonitor|hookspath|sshcommand|pager|editor|askpass|gitproxy|alternaterefscommand|worktree|attributesfile|excludesfile)"
                          r"|.*\.(?:textconv|command|driver|cmd|program|helper|clean|smudge|process|receivepack|uploadpack|proxy)"
                          r"|diff\.external|sequence\.editor|pager\..*|alias\..*|uploadpack\..*|receive\..*|includeif\..*|include\..*"
                          r"|credential\..*|credential|gpg\..*|protocol\..*|http\..*|url\..*|safe\..*|transfer\..*|init\.templatedir)$", re.I)
GIT_SAFE_KEY = re.compile(r"^(?:user\.(?:name|email|signingkey|useconfigonly)|core\.(?:autocrlf|eol|filemode|ignorecase|safecrlf|longpaths|symlinks"
                          r"|whitespace|quotepath|precomposeunicode|compression|bare)|pull\.(?:rebase|ff)|push\.(?:default|autosetupremote|followtags)"
                          r"|init\.defaultbranch|branch\..+\.(?:remote|merge|rebase|description)|branch\.autosetup\w+|remote\..+\.(?:url|fetch|pushurl|prune|tagopt)"
                          r"|fetch\.prune\w*|merge\.(?:ff|conflictstyle)|rebase\.(?:autostash|autosquash)|color\..+|commit\.(?:gpgsign|verbose)"
                          r"|tag\.(?:gpgsign|sort)|diff\.(?:renames|algorithm|colormoved|mnemonicprefix)|log\..+|status\..+|rerere\.enabled"
                          r"|advice\..+|column\..+|help\.autocorrect|i18n\..+)$", re.I)
GH_SAFE = {"pr": None, "issue": None, "run": None, "workflow": None, "release": {"list", "view", "download"}, "auth": {"status"},
           "status": None, "search": None, "browse": None, "label": {"list"}, "cache": {"list"}, "gist": {"list", "view"},
           "ruleset": {"list", "view", "check"}, "secret": {"list"}, "variable": {"list"}, "extension": {"list"},
           "repo": {"view", "clone", "create", "list", "fork", "set-default"}, "api": None, "help": None, "version": None,
           "--version": None, "project": {"list", "view"}, "codespace": {"list"}}
NPM_SUBS = {"run", "run-script", "rum", "urn", "test", "t", "tst", "start", "stop", "restart", "build", "ci", "install", "i", "in",
            "isntall", "add", "uninstall", "remove", "rm", "un", "r", "ls", "list", "ll", "la", "outdated", "audit", "view", "v",
            "info", "show", "why", "explain", "pack", "version", "init", "create", "exec", "x", "dlx", "publish", "dedupe", "ddp",
            "prune", "rebuild", "rb", "update", "up", "upgrade", "fund", "doctor", "prefix", "root", "bin", "help", "-v", "--version",
            "search", "s", "find", "cache", "pkg", "query", "sbom", "licenses", "outdated", "lint", "dev", "format", "typecheck",
            "preview", "store", "config", "get", "workspaces", "workspace", "w", "env", "-h", "--help", "help-search", "docs", "repo"}
PIP_SUBS = {"install", "uninstall", "list", "show", "freeze", "check", "download", "wheel", "index", "inspect", "hash", "debug",
            "--version", "-v", "-V", "help", "cache", "lock"}
GENERIC_TOOLS = {"cargo", "go", "dotnet", "mvn", "mvnw", "gradle", "gradlew", "cmake", "ctest", "ninja", "meson", "tsc", "eslint",
                 "prettier", "ruff", "black", "mypy", "pyright", "pytest", "py.test", "flake8", "pylint", "isort", "bandit", "coverage",
                 "tox", "nox", "jest", "vitest", "mocha", "ava", "playwright", "cypress", "phpunit", "pest", "rails", "rake", "rspec",
                 "pre-commit", "hatch", "pdm", "flit", "javac", "java", "kotlinc", "gcc", "g++", "cc", "c++", "clang", "clang++",
                 "rustc", "rustfmt", "rustup", "swift", "swiftc", "dart", "flutter", "node-gyp", "vite", "next", "nuxt", "webpack",
                 "rollup", "esbuild", "turbo", "nx", "lerna", "alembic", "django-admin", "uvicorn", "gunicorn", "flask", "hugo",
                 "jekyll", "mkdocs", "sphinx-build", "doxygen", "clippy-driver", "golangci-lint", "gofmt", "goimports", "staticcheck",
                 "shellcheck", "hadolint", "yamllint", "markdownlint", "actionlint", "biome", "stylelint", "vue-tsc", "jshint", "tslint",
                 "ts-node", "tsx", "nodemon", "pnpx-no", "storybook", "astro", "deno-no", "bundler-no", "composer", "poetry", "uv",
                 "pipenv", "bundle", "gem", "virtualenv", "conda-no", "terraform", "helm-no", "make", "gmake", "nmake", "msbuild",
                 "xcodebuild", "swiftlint", "ktlint", "detekt", "sbt", "lein", "mix", "elixir", "erl", "rebar3", "stack", "cabal",
                 "ghc", "zig", "nim", "crystal", "dune", "opam-no", "php-cs-fixer", "phpstan", "psalm", "rubocop", "standardrb",
                 "codespell", "typos", "gitleaks", "semgrep", "trivy", "osv-scanner", "pip-audit", "safety", "npm-check-updates", "ncu"}
TF_SAFE = {"init", "plan", "validate", "fmt", "show", "output", "providers", "version", "graph", "console-no", "state-no", "workspace"}

# Readers: arguments are files that are only read.
READER = {"cat", "tac", "head", "tail", "less", "more", "wc", "nl", "cut", "paste", "join", "fold", "fmt", "rev", "column", "strings",
          "od", "hexdump", "md5sum", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "cksum", "b2sum", "shasum",
          "diff", "cmp", "comm", "bat", "batcat", "file", "stat", "du", "df", "realpath", "readlink", "type", "get-content", "gc",
          "get-filehash", "jq", "yq", "xxd", "base64", "base32", "sort", "uniq", "tree", "ls", "dir", "vdir", "get-childitem", "gci",
          "test-path", "get-item", "gi", "resolve-path", "rvpa", "get-itemproperty", "split-path", "grep", "egrep", "fgrep", "rg",
          "ag", "ack", "select-string", "sls", "find", "fd", "sed", "awk", "gawk", "mawk", "iconv", "dos2unix-no", "unix2dos-no",
          "csvlook-no", "sqlite3-no", "tsort", "pr", "expand", "unexpand", "look", "zcat", "zless", "bzcat", "xzcat"}
META_CMDS = {"ls", "dir", "vdir", "get-childitem", "gci", "test-path", "stat", "du", "df", "realpath", "readlink", "file", "tree",
             "get-item", "gi", "resolve-path", "rvpa", "split-path", "find", "fd"}
NONPATH_CMDS = {"echo", "printf", "true", "false", ":", "pwd", "date", "whoami", "hostname", "uname", "id", "nproc", "which", "where",
                "sleep", "wait", "clear", "cls", "seq", "expr", "tr", "basename", "dirname", "write-output", "write-host",
                "measure-object", "measure", "select-object", "select", "sort-object", "format-table", "ft", "format-list", "fl",
                "out-string", "out-host", "out-null", "convertfrom-json", "convertto-json", "get-date", "start-sleep", "get-command",
                "gcm", "get-location", "gl", "get-process", "gps", "join-path", "where-object", "?", "get-unique", "group-object", "compare-object",
                "exit", "return", "test", "[", "[[", "set", "export", "unset", "local", "declare-no", "typeset-no", "readonly-no",
                "shift", "getopts", "read", "printenv", "env-print", "locale", "tty", "arch", "uptime", "free", "ps", "top-no",
                "get-psdrive", "get-host", "get-culture", "get-variable-no", "write-verbose", "write-debug", "write-warning",
                "write-error", "get-executionpolicy", "help", "nvm-no", "node-version-no", "history-no", "hash",
                "jobs", "fg-no", "bg-no", "disown-no", "umask-no", "ulimit-no", "cal", "factor", "yes-no", "bc", "dc-no", "numfmt",
                "base", "lsb_release", "sw_vers", "ver", "systeminfo-no", "tasklist", "get-ciminstance-no", "tput"}
WRITER = {"touch", "mkdir", "md", "rmdir", "rd", "rm", "del", "erase", "remove-item", "ri", "cp", "copy", "copy-item", "cpi", "mv",
          "move", "move-item", "mi", "rename-item", "ren", "rni", "ln", "new-item", "ni", "set-content", "sc", "add-content", "ac",
          "out-file", "clear-content", "clc", "tee", "tee-object", "chmod", "install", "truncate", "dd", "patch", "tar", "bsdtar",
          "zip", "unzip", "gzip", "gunzip", "xz", "unxz", "bzip2", "bunzip2", "zstd", "unzstd", "7z", "7za", "expand-archive",
          "compress-archive", "mktemp", "split", "csplit", "shred-no", "sponge"}
DOWNLOADER_CMDS = {"curl", "wget", "invoke-webrequest", "iwr", "invoke-restmethod", "irm"}
CD_NAMES = {"cd", "chdir", "set-location", "sl", "pushd", "push-location", "popd", "pop-location"}
INFO_FLAGS = {"--version", "-V", "-v", "--help", "-h", "-VV", "version"}


NPM_FAMILY = ("npm", "pnpm", "yarn", "bun")
PIP_FAMILY = ("pip", "pipenv", "poetry", "uv", "pdm")
# A plain registry package by name, with at most a plain version or tag: lodash, @types/node@18, react@^18.2.0.
# No spaces and no nested optional groups, so the match is linear.
PKG_NPM = re.compile(r"(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*(?:@[\w^~*<>=|-][\w.^~*<>=|-]*)?", re.I)
_PIP_OP = r"(?:===|==|~=|!=|<=|>=|<|>)"
PKG_PIP = re.compile(r"[a-z0-9][\w.-]*(?:\[[\w,.-]+\])?(?:@[\d^~*<>=][\w.^~*<>=|-]*)?"
                     rf"(?:{_PIP_OP}[\w.*+!-]+(?:,{_PIP_OP}[\w.*+!-]+)*)?", re.I)
NPM_FILE_RX = re.compile(r"\.(?:tgz|tar\.gz|tar)$", re.I)
ARCHIVE_RX = re.compile(r"\.(?:whl|tar(?:\.\w+)?|tgz|tbz2?|txz|tlz|zip|egg|7z|gem|crate)$", re.I)
PKG_CARGO = re.compile(r"[a-z0-9][\w-]*(?:@[\w.^~*=<>-]+)?", re.I)
PKG_COMPOSER = re.compile(r"[a-z0-9][\w.-]*/[a-z0-9][\w.-]*(?::[\w.^~*@-]+)?", re.I)
PKG_SIMPLE = re.compile(r"[a-z0-9][\w.-]*", re.I)
PKG_MAX = 214
SUBST_MAX = 8000
PY_M_OK = {"pytest", "unittest", "venv", "json.tool", "black", "ruff", "mypy", "flake8", "pylint", "isort", "coverage", "build", "tox",
           "nox", "uv", "pre_commit", "alembic", "django", "flask", "uvicorn", "gunicorn", "sphinx", "mkdocs", "bandit", "pip_audit",
           "playwright", "pytest_cov", "compileall", "py_compile", "poetry", "hatch", "pdm", "pyright", "pydocstyle", "autopep8", "yapf",
           "semgrep", "safety", "pipx", "wheel", "setuptools", "cython", "sqlfluff", "codespell", "nbconvert", "behave", "locust"}
EVAL_FLAGS = {"-e", "-eval", "--eval", "-E", "--execute", "-r", "-p", "--print"}
STDIN_PATH = re.compile(r"^/(?:dev/(?:stdin|fd/\d+|tty|tcp/.*|udp/.*)|proc/(?:self|\d+)/fd/\d+)$", re.I)
# commands that only print a size or a listing of what they are given: an unknown path from a checked command is harmless
COUNT_ONLY = {"wc", "ls", "dir", "vdir", "du", "stat", "tree", "test", "[", "[[", "file"}
COUNT_ONLY |= {"get-childitem", "gci", "get-item", "gi", "test-path", "resolve-path", "rvpa", "split-path"}
SUBST_OK = NONPATH_CMDS | COUNT_ONLY | {"(expr)"}
# 7.2: an environment variable written before a command (A=b cmd) is fine unless it is one of these, which change what
# programs load, run or trust. Not a complete list: a variable only matters when the program reads it, so a name that is
# not here is judged by its value (a path-shaped value is judged as a path) and the command around it.
HIJACK_ENV = re.compile(
    r"^(?:path|pathext|ifs|bash_\w+|env|shellopts|bashopts|ps4|prompt_command|cdpath|globignore|home|userprofile|appdata|"
    r"localappdata|comspec|shell|systemroot|windir|programfiles\w*|programdata|psmodulepath|psexecutionpolicypreference|"
    r"temp|tmp|tmpdir|editor|visual|pager|browser|manpager|less\w*|man\w*|termcap|terminfo\w*|ssh_\w+|gnupghome|ld_\w+|"
    r"dyld_\w+|gconv\w*|locpath|nlspath|hostaliases|tzdir|malloc_\w+|glibc_\w+|python\w*|pytest\w*|node_\w+|npm_\w+|"
    r"yarn_\w+|pnpm_\w+|bun_\w+|deno_\w+|ts_node\w*|electron_\w+|vscode_\w+|git_\w+|\w*_proxy|proxy|ssl_\w+|openssl_\w+|"
    r"curl_\w+|wget\w*|netrc|requests_ca_bundle|java_tool_options|_java_options|jdk_java_options|java_home|classpath|"
    r"maven_\w+|mvn\w*|gradle\w*|sbt_\w+|ant_\w+|dotnet_\w+|cor_\w+|coreclr_\w+|nuget\w*|msbuild\w*|perl5?\w*|ruby\w*|"
    r"gem_\w+|bundle\w*|pip_\w+|uv_\w+|poetry_\w+|cargo_\w+|rustc\w*|rustflags|goflags|goproxy|goroot|gopath|"
    r"cc|cxx|ld|cflags|cxxflags|ldflags|make\w*|mflags|docker_\w+|kube\w*|aws_\w+|azure_\w+|gcloud\w*|google_\w+|"
    r"xdg_\w+|php\w*|composer\w*|lua_\w+|tf_\w+|terraform\w*|helm_\w+|claude\w*|anthropic\w*|nexaforge\w*|"
    r"securecode\w*|org_\w+|__\w+|gnu\w*|go\w*|rust\w*|ar|as|cpp|cmake\w*|gh_\w+|puppeteer\w*|esbuild\w*|swc\w*|ripgrep\w*|"
    r"rg_\w+|cypress\w*|playwright\w*|prisma\w*|sass\w*|chromedriver\w*|sentry\w*|sharp\w*|nodejs\w*|corepack\w*|hf_\w+|"
    r"huggingface\w*|\w*_(?:mirror|endpoint|registry|host|cdnurl|site|base_url|binary\w*|download\w*|dist_server|integrity\w*)|"
    r"gomod\w*|gosum\w*|goproxy|goprivate|govcs|gotoolchain|gocache\w*|gotmpdir|jest_\w+|vitest_\w+|mocha_\w+|"
    r"ssl\w*|sudo_\w+|askpass\w*|tar_options|unzip\w*|zipopt|gzip|bzip2|xz_\w+|zstd\w*|compplus\w*|complus_\w+|jdk_\w+|"
    r"bat_\w+|delta_\w+|husky|skip|lefthook\w*|git|svn\w*|hg\w*|cvs\w*|rsync\w*|scp\w*|ftp\w*|mysql\w*|psql\w*|pg\w*|"
    r"redis\w*|mongo\w*|vault\w*|op_\w+|bw_\w+|nvm_\w+|pyenv\w*|rbenv\w*|asdf_\w+|volta_\w+|conda\w*|virtual_env|"
    r"pipx\w*|hatch\w*|pdm\w*|tox\w*|nox\w*)$", re.I)
PLAIN_ENV_VALUE = re.compile(r"[A-Za-z0-9_.:/@%+,=~][A-Za-z0-9_.:/@%+,=~-]{0,198}|")
# Inline code (python -c, node -e, a here-document) is read as text. It is allowed in coding mode only when it does not reach
# the network, start a process, read the environment, evaluate or decode code, or delete, move or write files. This is a text
# filter, not a sandbox: a project script is not read at all.
INLINE_RISK = re.compile(
    r"(?i)(?:\b(?:socket|urllib|urlopen|requests|httpx|aiohttp|http\.client|http\.server|ftplib|smtplib|telnetlib|paramiko|"
    r"subprocess|ctypes|cffi|pty|importlib|eval|exec|compile|marshal|pickle|base64|codecs|webbrowser|multiprocessing|signal|"
    r"getattr|setattr|delattr|globals|locals|vars|builtins|environ|getenv|child_process|dgram|fetch|XMLHttpRequest|WebSocket|"
    r"writeFile\w*|appendFile\w*|write_text|write_bytes|rmtree|unlink|rmdir|rmSync|rename|chmod|chown|Deno|Bun|globalThis|"
    r"Function|process\s*\.\s*(?:env|binding|dlopen|kill|exit|argv)|os\s*\.\s*(?:system|popen|exec\w*|spawn\w*|fork|remove|"
    r"removedirs|replace|kill|environ|putenv)|shutil|fs\s*\.\s*(?:rm|write|append|copy|cp|mkdir|rename|chmod|open))\b"
    r"|\bfrom\s+os\b|\bimport\s+os\s+as\b|\bsystem\b|\bpopen\b|\bspawn\w*|\bstartfile\b|\basyncio\b|\bssl\b|\burllib3?\b|\bimaplib\b|"
    r"\bxmlrpc\b|_socket|_posix\w*|_winapi|\bpydoc\b|\bpip\b|\btruncate\b|\btouch\b|\bmkdir\w*|\bmakedirs\b|\blink\b|\bsymlink\b|"
    r"\butime\b|\bmkfifo\b|\bchdir\b|\bshelve\b|\bsqlite3\b|\bdbm\b|\blogging\b|\bzipfile\b|\btarfile\b|\bvenv\b|\bensurepip\b|"
    r"\blistdir\b|\bscandir\b|\bwalk\b|\brglob\b|\biterdir\b|\bhome\s*\(|\binput\s*\(|\.format\s*\(|\.join\s*\(|\[\s*:\s*:\s*-1|"
    r"\bbytes\s*\(|\bbytearray\b|fromCharCode|\bwhile\b|\bsleep\b|setInterval|setTimeout|for\s*\(\s*;|process\s*\[|\{\s*env\b|"
    r"\.open\s*\(|\bopen\s*\(\s*(?![\'\"][\w./-]+[\'\"]\s*[,)])|readFileSync\s*\(\s*(?![\'\"])|readFile\s*\(\s*(?![\'\"])|"
    r"__\w+__|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}|\bopen\s*\([^)]*,\s*[\'\"][^\'\"]*[wax+]|\.write\s*\(|\brequire\s*\(\s*[^\'\"\s]"
    r"|\bimport\s*\(|\bchr\s*\(|`)")
INLINE_PY_OK = {"json", "sys", "re", "math", "datetime", "time", "collections", "itertools", "textwrap", "string", "statistics",
                "decimal", "fractions", "random", "uuid", "platform", "typing", "hashlib", "enum"}
INLINE_NODE_OK = {"path", "util", "url", "assert", "fs", "os", "node:path", "node:util", "node:url", "node:assert", "node:fs", "node:os"}
INLINE_CRED = re.compile(r"(?i)\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.docker|\.kube|hosts\.yml|\bpip\b|\brunpy\b|\bpkgutil\b")


PY_MODULES = {"json", "sys", "re", "math", "datetime", "time", "collections", "itertools", "textwrap", "string", "statistics",
              "decimal", "fractions", "platform", "hashlib", "random"}
PY_BUILTINS = {"print", "len", "sorted", "sum", "min", "max", "range", "str", "int", "float", "bool", "list", "dict", "set", "tuple",
               "enumerate", "zip", "abs", "round", "repr", "isinstance", "any", "all", "reversed", "type", "map", "filter"}
PY_METHODS = {"strip", "lstrip", "rstrip", "split", "rsplit", "splitlines", "lower", "upper", "title", "startswith", "endswith", "find",
              "count", "items", "keys", "values", "get", "append", "index", "read", "readlines", "close", "isdigit", "capitalize",
              "zfill", "ljust", "rjust", "center", "encode", "decode", "hex", "hexdigest", "most_common", "total_seconds", "isoformat",
              "strftime", "sub", "subn", "findall", "match", "search", "fullmatch", "group", "groups", "replace_no", "date", "time",
              "timestamp", "days", "seconds"}
# a module's own attributes: only these are reachable (sys especially hands out the interpreter), and never these
PY_MODULE_ALLOW = {"sys": {"version", "version_info", "platform", "argv", "maxsize", "byteorder", "float_info", "getsizeof"},
                   "platform": {"python_version", "python_implementation", "python_version_tuple", "system", "release", "machine", "node"}}
PY_MODULE_BAD = {"time": {"sleep"}, "itertools": {"count", "cycle", "repeat", "product", "permutations", "combinations",
                                                  "combinations_with_replacement"},
                 "math": {"factorial", "comb", "perm", "prod"}}
SECRET_BARE = re.compile(r"(?i)^(?:id_(?:rsa|dsa|ecdsa|ed25519)\w*|credentials?|secrets?|\.?netrc|\.?pgpass|\.?npmrc|\.?pypirc|"
                         r"authorized_keys|known_hosts|shadow|.*\.(?:pem|key|p12|pfx|kdbx)|.*token.*)$")
PY_PAIRS = {"datetime.datetime", "datetime.date", "datetime.timedelta", "datetime.timezone", "collections.Counter",
            "collections.defaultdict", "collections.OrderedDict", "collections.deque", "json.JSONDecodeError"}
ABS_PATH_LITERAL = re.compile(r"^(?:/|~|[A-Za-z]:[\\/]|\\\\)|(?:^|[\\/])\.\.(?:[\\/]|$)")


ENV_SECRETISH = re.compile(r"(?i)key|token|secret|pass|cred|auth|cookie|session|private|dsn|conn")


def tool_option_risk(name: str, tl: list, gsub: str, raw: list = ()):
    """7.3: options and sub commands of known build and package tools that run a program, print a credential or dump the
    environment. Returns the reason, or None. (V73-03; the root cause, an option the guard has not heard of, stays open.)"""
    if name == "cargo" and any(x.startswith("--config") for x in tl):
        return "cargo --config can name a runner or wrapper program"
    if name in ("gcc", "g++", "cc", "c++", "clang", "clang++") and any(x.startswith(("-wrapper", "-fplugin", "-specs", "-b")) and
                                                                         x not in ("-b",) or x == "-b" for x in tl):
        return f"{name} -wrapper, -fplugin and -specs run a program"
    if name == "rake" and any(x in ("-e", "--execute", "-E", "--execute-print", "--execute-continue") for x in tl):
        return "rake -e runs Ruby code given on the command line"
    if name == "rails" and gsub in ("runner", "r", "console", "c", "dbconsole", "db"):
        return f"rails {gsub} runs code or opens a console"
    if name == "yarn":
        if gsub == "node":
            return "yarn node runs a program"
        if "foreach" in tl and "exec" in tl:
            return "yarn workspaces foreach exec runs a program in each workspace"
        if gsub == "config" and any(x in ("--no-redacted", "--json") for x in tl):
            return "yarn config can print stored tokens"
    if name == "pnpm" and "exec" in tl and gsub in ("recursive", "rec", "m", "multi", "multi", "-r", "workspace"):
        return "pnpm recursive exec runs a program in each package"
    if name == "bun" and gsub == "pm" and "trust" in tl:
        return "bun pm trust runs the install scripts of dependencies"
    if name in ("mvn", "mvnw") and any(x.startswith("help:") and x not in ("help:describe", "help:help") for x in tl):
        return "mvn help goals print the environment and settings"
    if name in ("gradle", "gradlew") and any(x.startswith("--init-script") for x in tl) or             name in ("gradle", "gradlew") and "-I" in raw:
        return "gradle init scripts run code"
    if name == "dotnet" and gsub in ("fsi", "script"):
        return f"dotnet {gsub} runs code"
    return None


CURL_VALUE_SHORT = set("oHwueAmrbcEDXxYyzCKTdFQtPU")
EXEC_SAFE_EXT = (".exe",)


def curl_short_bad(x: str) -> bool:
    """A short option cluster or joined value that uploads data or reads a config (-d@.env, -Ffile=@.env, -sK x): read left
    to right the way getopt does, so the letters before a value option count and the value itself is never a flag."""
    if not re.fullmatch(r"-[A-Za-z][^\s=]*|-[A-Za-z]=?.*", x) or x.startswith("--") or len(x) < 2:
        return False
    for ci in range(1, len(x)):
        c = x[ci]
        if c in "dFTK":
            return True
        if c in CURL_VALUE_SHORT:
            return False
    return False


def python_inline_ok(code: str) -> bool:
    """Python inline code is accepted only when its syntax tree is made of a short list of node types and every name is
    known: the builtins above, an import from the harmless modules above, a variable the code assigns (never called), or
    open() called directly with a literal file name inside the project in read mode. A module gives only its own plain
    attributes (sys only a few), anything deeper must be a method on the list, no name or attribute starts with an underscore
    (so no frame, class or builtins walk), no ** and no big number (no memory or CPU bomb), and a string constant may not be
    an absolute, home or `..` path. A syntax tree filter, not a sandbox."""
    import ast
    allowed = (ast.Module, ast.Expr, ast.Assign, ast.AugAssign, ast.Import, ast.ImportFrom, ast.alias, ast.Call, ast.Name, ast.Attribute,
               ast.Constant, ast.List, ast.Tuple, ast.Dict, ast.Set, ast.Subscript, ast.Slice, ast.BinOp, ast.UnaryOp, ast.BoolOp,
               ast.Compare, ast.IfExp, ast.JoinedStr, ast.FormattedValue, ast.ListComp, ast.GeneratorExp, ast.DictComp, ast.SetComp,
               ast.comprehension, ast.keyword, ast.Starred, ast.Load, ast.Store, ast.operator, ast.unaryop, ast.boolop, ast.cmpop)
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    mods: set = set()
    alias_of: dict = {}
    imported: set = set()
    assigned: set = set()
    direct_open: set = set()
    for node in ast.walk(tree):
        if not isinstance(node, allowed):
            return False
        if isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.DictComp, ast.SetComp)) and len(node.generators) > 1:
            return False
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            for side in (node.left, node.right):
                if isinstance(side, ast.BinOp) and isinstance(side.op, ast.Mult):
                    return False
                if isinstance(side, ast.Constant) and isinstance(side.value, int) and not isinstance(side.value, bool) and side.value > 1000:
                    return False
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name not in PY_MODULES:
                    return False
                mods.add(a.asname or a.name)
                alias_of[a.asname or a.name] = a.name
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in PY_MODULES or any(a.name == "*" for a in node.names):
                return False
            for a in node.names:
                if a.name.startswith("_") or a.name in PY_MODULE_BAD.get(node.module, ()) or \
                        (node.module in PY_MODULE_ALLOW and a.name not in PY_MODULE_ALLOW[node.module]):
                    return False
                imported.add(a.asname or a.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            if node.id.startswith("_"):
                return False
            assigned.add(node.id)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "open":
            direct_open.add(id(node.func))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            n = node.id
            if n == "open":
                if id(node) not in direct_open:
                    return False
            elif n.startswith("_") or not (n in PY_BUILTINS or n in mods or n in imported or n in assigned or n in ("True", "False", "None")):
                return False
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                return False
            v = node.value
            if isinstance(v, ast.Name) and v.id in mods:
                mod = alias_of.get(v.id, v.id)
                if node.attr in PY_MODULE_BAD.get(mod, ()) or (mod in PY_MODULE_ALLOW and node.attr not in PY_MODULE_ALLOW[mod]):
                    return False
            elif isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name) and v.value.id in mods and \
                    f"{alias_of.get(v.value.id, v.value.id)}.{v.attr}" in PY_PAIRS:
                pass                                         # datetime.datetime.now, collections.Counter(...).most_common
            elif node.attr not in PY_METHODS:
                return False
        elif isinstance(node, ast.Constant):
            if isinstance(node.value, str) and (ABS_PATH_LITERAL.search(node.value) or SECRET_BARE.match(node.value.rsplit("/", 1)[-1])
                                                or is_secret_path(node.value)):
                return False
            if isinstance(node.value, (int, float)) and not isinstance(node.value, bool) and abs(node.value) > 10 ** 6:
                return False
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Pow, ast.LShift)):
            return False
        elif isinstance(node, ast.keyword) and node.arg in ("file", "end_no"):
            return False
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                if fn.id == "open":
                    a0 = node.args[0] if node.args else None
                    mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
                    if len(node.args) + len(node.keywords) > 3 or not (isinstance(a0, ast.Constant) and isinstance(a0.value, str)):
                        return False
                    if mode is not None and not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)
                                                 and re.fullmatch(r"r[bt]?", mode.value)):
                        return False
                elif fn.id not in PY_BUILTINS and fn.id not in imported:
                    return False                             # a variable is never called
                if fn.id == "range" and any(isinstance(a, ast.Constant) and isinstance(a.value, int) and abs(a.value) > 100000 for a in node.args):
                    return False
                if fn.id in ("map", "filter") and node.args and not (isinstance(node.args[0], ast.Name) and node.args[0].id in PY_BUILTINS):
                    return False
            elif not isinstance(fn, ast.Attribute):
                return False
    return True


NODE_SHAPE = re.compile(
    r"\s*console\.log\(\s*(?:require\(\s*['\"](?:\./)?[\w-]+(?:/[\w-]+)*\.json['\"]\s*\)(?:\.[A-Za-z_]\w*)*|"
    r"JSON\.stringify\(\s*(?:['\"][^'\"\\`$]*['\"]|\d+(?:\.\d+)?)\s*\)|['\"][^'\"\\`$]*['\"]|[\d\s.+*/()-]+)\s*\)\s*;?\s*")


def node_inline_ok(code: str) -> bool:
    """Node inline code is accepted only in one shape: console.log of a literal, arithmetic, JSON.stringify of a literal, or a
    property of a local .json file. Everything else is not followed."""
    return bool(NODE_SHAPE.fullmatch(code)) and not ABS_PATH_LITERAL.search(code)


def inline_imports_ok(code: str) -> bool:
    """Inline code may only import a short list of harmless standard modules (Python) or require a few core ones (Node), and
    may not name a tool credential file. Importing anything else runs code the guard has not seen."""
    if INLINE_CRED.search(code):
        return False
    for m in re.finditer(r"(?:^|[;\n(])\s*(?:import|from)\s+([\w.]+(?:\s*,\s*[\w.]+)*)", code):
        for name in re.split(r"\s*,\s*", m.group(1)):
            if name not in INLINE_PY_OK and name.split(".")[0] not in {x.split(".")[0] for x in INLINE_PY_OK if "." not in x}:
                return False
    for m in re.finditer(r"require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", code):
        if m.group(1) not in INLINE_NODE_OK and not re.fullmatch(r"(?:\./)?[\w-]+(?:/[\w-]+)*\.json", m.group(1)):
            return False
    return True


# What ssh may run on the other machine without a question: read-only commands, checked word by word.
REMOTE_SYSTEMCTL = {"status", "is-active", "is-enabled", "is-failed", "list-units", "list-unit-files", "list-timers"}
REMOTE_DOCKER = {"ps", "logs", "stats", "images", "version", "info", "top", "port", "diff", "history"}
REMOTE_PLAIN = {"ls", "cat", "head", "tail", "grep", "egrep", "fgrep", "wc", "df", "du", "free", "uptime", "uname", "hostname",
                "whoami", "id", "date", "pwd", "ps", "pgrep", "echo", "stat", "file", "which", "nproc", "lscpu", "lsblk",
                "lsb_release", "ss", "netstat", "true", "false", "sort", "uniq", "cut", "tr", "nl", "basename", "dirname"}
REMOTE_FIND_BAD = {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"}
REMOTE_SECRET_ANY = re.compile(
    r"(?i)\.env|id_(?:rsa|dsa|ecdsa|ed25519)|shadow|sudoers|\.ssh|\.aws|\.kube|\.docker|\.gnupg|\.netrc|\.pgpass|\.npmrc|\.pypirc|"
    r"credential|secret|private|\.pem|\.key\b|token|history|\.p12|\.pfx|\.kdbx|tfstate|k3s\.yaml|chap-secrets|sasl_passwd|logins\.json|"
    r"config\.v2\.json|\.tfrc|wp-config|htpasswd|admin\.conf|kubeconfig|\.vault|[{}]")
REMOTE_SECRET_DIR = re.compile(r"(?i)(?:^|/)\.(?:ssh|aws|kube|docker|gnupg|azure|config/gcloud|config/gh|config/rclone|vault-token|my\.cnf|"
                               r"mylogin\.cnf|s3cfg|boto|config/hub)(?:/|$)|/ssh_host_\w+_key|/proc/[^/]*/(?:environ|cmdline|mem|maps)|"
                               r"/etc/(?:ssl/private|letsencrypt)/")
REMOTE_SECRET = re.compile(
    r"(?i)(?:^|/)(?:\.bash_history|\.zsh_history|\.aws|\.kube|\.docker|admin\.conf|wg\d*\.conf|debian\.cnf|secrets?\.ya?ml|"
    r"database\.ya?ml|[^/]*\.tfstate|wp-config\.php|\.htpasswd|shado\w*|gshadow|sudoers|\.env\S*|\.ssh|\.aws|\.gnupg|\.netrc|\.pgpass|\.npmrc|\.pypirc|\.git-credentials|"
    r"credentials|secrets?|id_\w+|authorized_keys|environ|[^/]*\.(?:pem|key|p12|pfx|kdbx|ovpn|keytab))$")
# The words reach the guard lowercased, so these are the lowercase forms. Anything not listed here (an option with a
# value, a registry or index option, a workspace, a proxy) makes the install "install_odd".
SAFE_NPM_FLAGS = {"-d", "--save-dev", "-s", "--save", "-e", "--save-exact", "-o", "--save-optional", "-p", "--save-prod",
                  "--no-save", "--dev", "--exact", "--legacy-peer-deps", "--ignore-scripts", "--no-audit", "--no-fund",
                  "--prefer-offline", "--silent", "--no-progress"}
SAFE_PIP_FLAGS = {"-u", "--upgrade", "-q", "--quiet", "-qq", "--no-cache-dir", "--no-deps", "--pre",
                  "--disable-pip-version-check", "--no-warn-script-location", "--require-virtualenv"}
SAFE_OTHER_FLAGS = {"-d", "--dev", "--save-dev", "--no-interaction"}
NPX_SAFE_FLAGS = {"-y", "--yes", "--no", "--no-install", "-q", "--quiet", "--no-progress"}
# Options that change where a package comes from or what runs. For a tool the guard knows (jest, tsc, prettier...) only these
# make npx an odd install; any other option does for an unknown package, but not for a known one.
NPX_SOURCE_RX = re.compile(r"^--?(?:registry|userconfig|globalconfig|prefix|cache|cache-dir|node-options|script-shell|proxy|"
                           r"https-proxy|cafile|cert|npmrc|config|package|call)(?:=|$)|^--@[\w.-]+:registry(?:=|$)", re.I)
TRUSTED_NAMES = {"node", "npm", "npx", "pip", "pip3", "pytest", "git", "uv"}


def trusted_program(p: str, base: str) -> bool:
    """A path-qualified program is trusted only when it is the very file PATH gives for that name (the guard's own
    Python also counts for a python name), and the name is one the guard models. Anything else outside the project is
    code the guard cannot see. Only a local drive or POSIX path is looked at: a UNC or device path would make the
    guard open a network connection to a host the agent chose."""
    if not (PY_RX.match(base) or base in TRUSTED_NAMES):
        return False
    if not (re.match(r"[a-z]:[/\\]", p, re.I) or (p.startswith("/") and not p.startswith("//"))):
        return False
    try:
        mine = set()
        if PY_RX.match(base):
            mine.add(os.path.normcase(os.path.realpath(sys.executable)))
        w = shutil.which(base)
        if w:
            mine.add(os.path.normcase(os.path.realpath(w)))
        return os.path.normcase(os.path.realpath(p)) in mine
    except (OSError, ValueError):
        return False


# Options that take the next word as their value. Only these are skipped when looking for the verb: an unknown option
# followed by a word that is not a verb ends the search, so `npm --silent run add foo` is not read as `npm add foo`.
VALUE_OPTS = {"--prefix", "-c", "--cwd", "--filter", "--directory", "--registry", "--cache", "--cache-dir", "--manifest-path",
              "--color", "--config", "--userconfig", "--globalconfig", "--index-url", "--extra-index-url", "--index",
              "--default-index", "--python", "--project", "--workspace", "--dir", "--target", "--root", "--path", "--git",
              "--source", "--proxy", "--cafile", "--cert", "--loglevel"}


def _find_verb(rest: list[str], subs: set):
    """Index of the verb, skipping options (and the value of an option that takes one) and the words workspace and
    global that some package managers put in front of it. -1 when there is none."""
    i = 0
    while i < len(rest):
        t = rest[i]
        if t in subs:
            return i
        if t.startswith("-"):
            i += 1
            if "=" not in t and t in VALUE_OPTS and i < len(rest) and rest[i] not in subs:
                i += 1                               # the option's value
            continue
        if t == "workspace":
            i += 2
            continue
        if t in ("global", "workspaces"):
            i += 1
            continue
        return -1
    return -1


def _install_parse(h: str, rest: list[str]):
    """(tool, verb index, arguments after the verb, package-like names) for an install command, else None."""
    if h == "pip3":
        h = "pip"
    elif h == "uv":
        j = _find_verb(rest, {"pip", "tool", "add"})
        if j < 0:
            return None
        if rest[j] != "add":                     # uv pip install x, uv tool install x: drop the wrapper word, an option
            k = _find_verb(rest[j + 1:], {"install"})   # before the verb then keeps the verb index above 0 (odd)
            if k < 0:
                return None
            h, rest = "pip", rest[:j] + rest[j + 1:]
    if h == "dotnet" and rest[:1] == ["add"] and "package" in rest[:3]:
        return h, 0, rest, ["package"]
    subs = {"npm": {"install", "i", "add", "in", "isntall"}, "pnpm": {"add", "install", "i"}, "yarn": {"add"}, "bun": {"add", "install", "i"},
            "pip": {"install"}, "poetry": {"add"}, "uv": {"add"}, "pdm": {"add"}, "composer": {"require"}, "pipenv": {"install"},
            "go": {"get", "install"}, "cargo": {"add", "install"}, "gem": {"install"}, "bundle": {"add"}}.get(h)
    if not subs or not rest:
        return None
    vi = _find_verb(rest, subs)       # an option or a workspace before the verb makes vi > 0, which is never plain
    if vi < 0:
        return None
    pip_vals = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url", "--extra-index-url",
                "-f", "--find-links", "-t", "--target", "--prefix", "--root", "--python", "-p"}
    args, skip, names = rest[vi + 1:], False, []
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            skip = h == "pip" and a in pip_vals
            continue
        if a in (".", "..") or a.startswith(("./", "../", ".\\", "..\\", "/")) or re.match(r"[a-z]:[/\\]", a, re.I):
            continue
        names.append(a)
    return h, vi, args, names


def plain_package(h: str, name: str) -> bool:
    """Is this one word a plain registry package by name (with at most a plain version) for this tool?"""
    if len(name) > PKG_MAX:
        return False
    # npm reads x.tgz, x.tar.gz and x.tar as files (but lodash.zip is a registry name); the others never use a file
    # extension in a package name
    if (NPM_FILE_RX if h in NPM_FAMILY else ARCHIVE_RX).search(name):
        return False
    rx = PKG_NPM if h in NPM_FAMILY else PKG_PIP if h in PIP_FAMILY else PKG_CARGO if h == "cargo" else \
        PKG_COMPOSER if h == "composer" else PKG_SIMPLE if h in ("gem", "bundle", "dotnet") else None
    return bool(rx and rx.fullmatch(name))


def _plain_install(h: str, vi: int, args: list[str]) -> bool:
    """Only this shape is "install": the verb first, then known value-less flags and plain package names. A source or
    index option, a workspace, a URL, a git or file source, a GitHub shorthand, a name@ that hides a source, an
    archive, and any tool that has no registry of its own (go) are all something else."""
    if vi != 0 or h == "go":
        return False
    flags = SAFE_NPM_FLAGS if h in NPM_FAMILY else SAFE_PIP_FLAGS if h == "pip" else \
        (SAFE_OTHER_FLAGS - {"-d"} if h == "composer" else SAFE_OTHER_FLAGS)     # composer -d is --working-dir, it takes a value
    n = 0
    for a in args:
        if a.startswith("-"):
            if a not in flags:
                return False
        elif plain_package(h, a):
            n += 1
        else:
            return False
    return n > 0


def install_class(h: str, rest: list[str]):
    """A new named dependency: npm i x, pip install x, composer require x, cargo add x ..."""
    p = _install_parse(h, rest)
    if p is None:
        return None
    h2, vi, args, names = p
    if not names and not any(re.search(r"://|^git\+", a, re.I) for a in args):
        return None
    if h2 == "dotnet":
        plain = len(args) == 3 and args[:2] == ["add", "package"] and plain_package("dotnet", args[2])
        return ("install", "adding a new dependency; check the package name is real and spelled right.") if plain else \
            ("install_odd", "adding a package with options or from another source; check where it comes from.")
    if _plain_install(h2, vi, args):
        return "install", f"adding a new dependency ({names[0][:80]}); check the package name is real and spelled right."
    return "install_odd", ("this installs something other than a plain registry package by name (a source or index option, "
                           "a URL, git or file source, an archive, a workspace or other options); check where it comes from.")


def publish_class(h: str, rest: list[str]):
    if "--dry-run" in rest:
        return None
    args = [a for a in rest if not a.startswith("-")]

    def verb(*v):                    # the verb after any options and their values: cargo --color never publish
        return _find_verb(rest, set(v)) >= 0

    if (h in ("npm", "pnpm", "bun", "cargo", "poetry", "flit", "uv", "hatch", "pdm") and verb("publish")) or \
            (h == "yarn" and (verb("publish") or args[:2] == ["npm", "publish"])) or \
            (h == "gem" and verb("push")) or (h == "twine" and verb("upload")) or \
            (h == "dotnet" and args[:2] == ["nuget", "push"]) or (h == "nuget" and verb("push")):
        return "exposure", "publishing a package makes this code public."
    return None


def git_rule(words: list[str], text: str, ctx: dict):
    """Force pushes, hard resets, aliases for them, force-push config, and git writing into protected places.
    words are lower-case and normalized, words[0] is git."""
    i = 0
    no_write = ("deny", "git may not change files inside the agent's own Claude config, the org runtime or its update keys.")
    force_cfg = ("deny", "git settings that turn a push into a force, delete or mirror push are not allowed; ask the user.")
    env = {m.group(1).lower(): m.group(2) for m in re.finditer(r"\bgit_config_(key_\d+|value_\d+|parameters)=(\S*)", text, re.I)}
    for k, v in env.items():
        if k.startswith("key_") and config_forces_push(v, env.get("value_" + k[4:], "")):
            return force_cfg
    if "parameters" in env and re.search(r"remote\.[^\s=]+\.(push|mirror)", text, re.I):
        return force_cfg
    rest, sub, j, home_opt = words[i + 1:], "", 0, False
    while j < len(rest):
        r = rest[j]
        if r in ("-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"):
            val = rest[j + 1] if j + 1 < len(rest) else ""
            if HOME_PROTECTED.search(squeeze(collapse(val))):
                return no_write
            if r in ("-c", "-C"):
                key, eq, value = val.partition("=")
                if config_forces_push(key, value if eq else None):
                    return force_cfg
            if r == "--config-env" and re.match(r"remote\..+\.(push|mirror)=", val):
                return force_cfg
            home_opt = home_opt or (r in ("-c", "-C", "--work-tree") and bool(ctx.get("is_home")(val)))
            j += 2
            continue
        if r.startswith("-"):
            if "=" in r:
                val = r.split("=", 1)[1]
                if HOME_PROTECTED.search(squeeze(collapse(val))):
                    return no_write
                home_opt = home_opt or (r.startswith(("--work-tree", "--git-dir")) and bool(ctx.get("is_home")(val)))
            j += 1
            continue
        sub = r
        break
    after = rest[j + 1:]
    writes_file = any(a.startswith("--output") or a == "-o" for a in after)
    if (sub not in GIT_READ_SUBS or writes_file) and (ctx.get("protected") or HOME_PROTECTED.search(squeeze(text))
                                                     or ((home_opt or ctx.get("home")) and REL_CLAUDE.search(" ".join(after)))):
        return no_write
    if any(w.startswith("alias.") and re.search(r"\b(push|reset)\b|!", " ".join(rest)) for w in rest):
        return "deny", "git aliases for push or reset (or shell aliases) are not allowed from the agent; ask the user."
    if sub == "push" and any(long_opt(a, "--force", "--force-with-lease", "--force-if-includes", "--mirror", "--delete", "--prune")
                             or (re.fullmatch(r"-[a-z]+", a) and set(a[1:]) & {"f", "d"})
                             or (a[:1] in "+:" and len(a) > 1) for a in after):
        return "destructive", "a force, mirror or delete push rewrites or removes history on the remote."
    if sub == "send-pack" and any(long_opt(a, "--force", "--mirror") or (a[:1] in "+:" and len(a) > 1) for a in after):
        return "destructive", "a force or mirror push rewrites history on the remote."
    if sub == "config":
        pos = [a for a in after if not a.startswith("-")]
        if len(pos) >= 2 and config_forces_push(pos[0], pos[1]):
            return force_cfg
    if sub == "remote" and any(a == "--mirror" or a.startswith("--mirror=") for a in after):
        return force_cfg
    if sub == "reset" and any(long_opt(a, "--hard") for a in after):
        return "destructive", "git reset --hard discards uncommitted work."
    shorts = "".join(a[1:] for a in after if re.fullmatch(r"-[a-z]+", a))
    raw_after = ctx.get("raw_args") or after
    # ".", "*", "**", "*.*", "./.", ":/", ":(glob)**", ":!x" (everything but x): a pathspec with no name of its own
    wide = any(not a.startswith("-") and (a.startswith((":(", ":!", ":^", ":/")) or not re.search(r"[a-z0-9]", a)) for a in after)
    if sub == "clean" and ("f" in shorts or any(long_opt(a, "--force") for a in after)) and "n" not in shorts \
            and not any(long_opt(a, "--dry-run") for a in after):
        return "destructive", "git clean -f deletes untracked files for good (they are in no commit). Preview with git clean -n."
    if sub in ("checkout", "restore", "switch") and (any(long_opt(a, "--force", "--discard-changes") for a in after)
                                                     or any(re.fullmatch(r"-[qfmdlp]*f[qfmdlp]*", a) for a in raw_after)):
        return "destructive", f"git {sub} --force throws away uncommitted changes."
    if sub in ("checkout", "restore") and wide and not (sub == "restore" and any(long_opt(a, "--staged") for a in after)
                                                        and not any(long_opt(a, "--worktree") for a in after)
                                                        and "W" not in "".join(x[1:] for x in raw_after if re.fullmatch(r"-[A-Za-z]+", x))):
        return "destructive", f"git {sub} of the whole tree throws away every uncommitted change. Name the files, or stash first."
    if sub == "stash" and after[:1] and after[0] in ("drop", "clear"):
        return "destructive", "git stash drop and clear delete stashed work for good."
    if (sub == "reflog" and after[:1] and after[0] in ("expire", "delete")) or sub == "prune" or \
            (sub == "gc" and any(a.startswith("--prune") for a in after)):
        return "destructive", "this removes the entries git keeps so that lost commits can be recovered."
    if sub == "update-ref" and ("d" in shorts or any(long_opt(a, "--delete") for a in after) or "--stdin" in after):
        return "destructive", "git update-ref -d removes a branch or tag without any safety check."
    if sub == "worktree" and after[:1] == ["remove"] and ("f" in shorts or any(long_opt(a, "--force") for a in after)):
        return "destructive", "git worktree remove --force deletes a worktree with uncommitted changes in it."
    if sub == "rm" and wide and not any(long_opt(a, "--cached", "--dry-run") for a in after) and "n" not in shorts:
        return "destructive", "git rm of the whole tree deletes every tracked file."
    if sub == "apply" and (any(long_opt(a, "--reverse") for a in after) or "R" in "".join(x[1:] for x in raw_after if re.fullmatch(r"-[A-Za-z]+", x))) \
            and not [a for a in after if not a.startswith("-")]:
        return "destructive", "git apply -R from a pipe takes changes out of the work tree; with git diff in front it reverts all of them."
    if sub == "branch" and branch_force_delete(ctx.get("raw_args") or after):
        return "destructive", "force-deleting a branch can lose commits that are not merged anywhere."
    return None


def branch_force_delete(args: list[str]) -> bool:
    """git branch -D x, -df, --delete --force (case matters: -d only deletes merged branches)."""
    short = [a[1:] for a in args if re.fullmatch(r"-[A-Za-z]+", a)]
    delete = any(long_opt(a.lower(), "--delete") for a in args) or any("d" in s.lower() for s in short)
    force = any("D" in s or "f" in s for s in short) or any(long_opt(a.lower(), "--force") for a in args)
    return delete and force


def gh_rule(words: list[str]):
    rest = words[1:]
    public = any(a == "--public" or (a.startswith("--public=") and a.split("=", 1)[1] not in ("false", "0")) for a in rest)
    vis = any(a == "--visibility=public" or (a == "--visibility" and rest[k + 1:k + 2] == ["public"]) for k, a in enumerate(rest))
    body = re.sub(r"[\s\"'\\]", "", " ".join(rest))
    if ("repo" in rest and "create" in rest and public) or ("repo" in rest and "edit" in rest and vis) or \
       ("api" in rest and any(x in body for x in ("private=false", "private:false", "visibility=public", "visibility:public"))):
        return "exposure", "creating or opening a public repo publishes code (also a known exfiltration route)."
    if "gist" in rest and "create" in rest and any(a in ("-p", "--public") or a.startswith("--public=") for a in rest):
        return "exposure", "a public gist publishes files (also a known exfiltration route)."
    if "api" in rest and any(a == "--input" or a.startswith("--input=") for a in rest) and \
            any(re.search(r"(^|/)(graphql|repos|gists)(/|$)", a) for a in rest):
        return "deny", "gh api --input to repo, gist or GraphQL endpoints cannot be checked; use -f fields or ask the user."
    return None


DL_TEXT = re.compile(r"<\(\s*(?:curl|wget|https?|xh|iwr|irm)\b|(?:\$\(|`)\s*(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|https?|xh)\b")
SINK_TEXT = re.compile(r"(?:^|[\s;&|(`\"'])(?:sh|bash|zsh|dash|ksh|python[\d.]*|py|node(?:js)?|deno|bun|perl|ruby|php|pwsh|powershell|source|iex|eval|\.)(?:\.exe)?(?=[\s\"'`;|&)]|$)")
FETCH_TEXT = re.compile(r"\b(?:iwr|irm|curl|wget|invoke-webrequest|invoke-restmethod)\b|downloadstring|downloadfile|webclient|httpclient")
RUN_TEXT = re.compile(r"\b(?:iex|invoke-expression)\b|\[scriptblock\]\s*::\s*create|\.invokescript\b|\.invokecommand\b")
ENC_TEXT = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^|;&\n]*?(?:^|\s)[-/](?:e|ec|en|enc|enco\w*|encodedcommand|ea|encodeda\w*)(?=\s|:|$)")


def decode_ansi(body: str) -> str:
    """Bash $'...' escapes: \\xHH, \\uHHHH, octal, \\n and friends."""
    def one(m):
        e = m.group(1)
        if e[0] in "xuU":
            try:
                return chr(min(int(e[1:], 16), 0x10FFFF)) if len(e) > 1 else e
            except ValueError:
                return e
        if e[0].isdigit():
            return chr(int(e, 8) & 0xFF)
        return {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "v": "\v"}.get(e, e)
    return re.sub(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|.)", one, body)


# PowerShell's tokenizer reads a lone CR as a line break, the curly quotes as quotes, and every Unicode space
# separator (Zs, Zl, Zp, NEL) as a space (V7P3-01). Rewrite them to the ASCII form before lexing; every replacement
# keeps the length, so spans still index the same text. A CRLF stays as it is: the lexer already reads it as one line
# break (and `CRLF as one continuation).
PS_CHARS = {0x2018: "'", 0x2019: "'", 0x201A: "'", 0x201B: "'", 0x201C: '"', 0x201D: '"', 0x201E: '"',
            0x0085: " ", 0x1680: " ", 0x2028: " ", 0x2029: " ", 0x202F: " ", 0x205F: " ", 0x3000: " ",
            **{c: " " for c in range(0x2000, 0x200B)}}


def ps_normalize(text: str) -> str:
    return re.sub(r"\r(?!\n)", "\n", text).translate(PS_CHARS)


def text_variants(text: str) -> list[str]:
    t = text.translate(DASHES)
    plain = re.sub(r"[\"'`^]", "", t)
    unesc = re.sub(r"\\\n", "", re.sub(r"\\(?=[a-z0-9.])", "", plain, flags=re.I))
    squash = re.sub(r"\$\{\w*\}|\$(?=[a-z])|\+", "", plain, flags=re.I)      # .e${X}nv, ('.e'+'nv') -> .env
    return [t, plain, unesc, squash]


def download_run_text(text: str):
    for v in text_variants(text):
        low = squeeze(v.lower())
        if DL_TEXT.search(low) and SINK_TEXT.search(low):
            return "deny", "running a downloaded script is not allowed; download, read, then run."
        if FETCH_TEXT.search(low) and RUN_TEXT.search(low):
            return "deny", "running a downloaded script is not allowed; download, read, then run."
        if ENC_TEXT.search(low):
            return "deny", "encoded PowerShell commands cannot be checked; run the plain command instead."
    return None


# ------------------------------------------------------------------------------------------- the analyzer

R_SECRET = ("deny", "shell commands must not read or send secret files (.env*, private keys, credentials).")
R_PROTECTED = ("deny", "the agent may not change its own Claude settings or hooks, the org security runtime, its update keys, the "
                       "scanner tools folder, the guard policy or audit log, or Python startup files.")
R_HOME = ("deny", "commands may not write into the home folder itself or a folder above the agent's config or the org runtime; "
                  "name a subfolder instead.")
R_STARTUP = ("deny", "writing to shell startup files is not allowed (persistence route).")
R_PYSTART = ("deny", "writing Python startup files (.pth, sitecustomize, usercustomize, pyvenv.cfg) is not allowed (persistence route).")
R_GITINT = ("deny", "writing .git/config or .git/hooks is not allowed: git runs programs named there. Use plain git commands.")
R_PIPE = ("deny", "piping a download or decoded data into an interpreter is not allowed; download, read, then run.")
READERS_TEXT = {"cat", "type", "get-content", "gc", "more", "less", "head", "tail", "grep", "egrep", "fgrep", "rg", "findstr",
                "select-string", "sls", "sed", "awk", "strings", "base64", "xxd", "od", "nl", "bat", "source", ".", "certutil",
                "openssl", "import-csv", "get-item", "format-hex", "tar", "zip", "7z", "cp", "copy", "copy-item", "scp", "rsync"}
EXFIL_TEXT = {"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "scp", "rsync", "nc", "ncat", "ftp", "sftp",
              "gh", "gsutil", "aws", "az", "http", "https", "xh"}
PATH_TOKEN = re.compile(r"[^\s'\"`;()<>|&]+")


def ps_value_ok(elems: list) -> bool:
    """The right side of `$x=...` in PowerShell is an expression, and a bare word there is a command that runs
    (`$x=calc`, `$x=.\\evil.ps1`). Only a quoted string, a variable, or a plain number is a value; a bare word, a path, a
    `+` or `,` expression, a command substitution and anything else are not modelled."""
    if not elems or any(isinstance(e, tuple) and e[0] == "u" for e in elems):
        return False
    plain = [e for e in elems if isinstance(e, str)]
    if not plain:
        return True                                  # only quoted strings and variable references ($null, $true, $env:Y)
    return len(plain) == len(elems) and bool(re.fullmatch(r"-?\d+(?:\.\d+)?", "".join(plain)))


class Shell:
    def __init__(self, env: GuardEnv, dialect: str, cwd: str | None, depth: int = 0, parent: "Shell | None" = None):
        self.env, self.d, self.cwd, self.depth = env, dialect, cwd, depth
        self.dirstack: list = []
        self.vars: dict = dict(parent.vars) if parent else {}
        self.written: set = parent.written if parent else set()
        self.shadow: list = parent.shadow if parent else [False]
        self.write_exec: list = parent.write_exec if parent else [False]
        self.ask_seen: list = parent.ask_seen if parent else [None]    # the first "ask" any part of the command raised
        self.meta_secret = self.meta_prot = False
        self.worst = None
        self.stage_unmodelled = False
        self.hard_seen = 0                       # results that are more than "syntax", so a stage can tell what it raised
        self.subst_active = False                # the stage being checked has a command substitution (checked) in it
        self.cur_name = ""

    # ---- results
    def res(self, r):
        if r:
            if r[0] != "syntax":
                self.hard_seen += 1
            if r[0] == "ask" and self.ask_seen[0] is None:
                self.ask_seen[0] = r[1]      # "ask" ranks below the classes, so stronger() would drop it
            self.worst = stronger(self.worst, r)

    def unk(self, why: str):
        self.res(("unknown", why))

    # ---- expansion
    def expand(self, elems: list) -> list:
        """All readings of one lexed word: list of str, or None for a reading that cannot be resolved."""
        variants = [elems]
        if any(isinstance(e, tuple) and e[0] == "b" for e in elems):
            lit: list = []                          # the same word with every backslash kept (a Windows path in bash)
            for e in elems:
                if isinstance(e, tuple) and e[0] == "b":
                    lit += [("q", "\\"), ("q", e[1])]
                else:
                    lit.append(e)
            variants.append(lit)
        out: list = []
        for v in variants:
            pieces = [v]
            if self.d == "bash" and "{" in v:
                try:
                    pieces = brace_expand(v)
                except TooComplex:
                    self.unk("a brace expansion too large to check")
                    pieces = [v]
            for p in pieces:
                out += self.resolve(p)
                if len(out) > MAX_BRACE_RESULTS:
                    self.unk("a brace expansion too large to check")
                    return out
        # %NAME% is literal text in bash and PowerShell but cmd.exe (and programs it starts) expand it: judge both.
        extra = []
        for x in out:
            if x and "%" in x:
                e = re.sub(r"%(\w+)%", lambda m: var_value(m.group(1), self.cwd) or m.group(0), x)
                if e != x:
                    extra.append(e)
        return list(dict.fromkeys(out + extra))

    def resolve(self, elems: list) -> list:
        """The word as text. A part that cannot be known (unset variable, $(...)) gives None, plus a reading with
        "*" in its place, so a secret or protected name around it is still recognised (.e${X}nv, ~/.cl$(x)aude)."""
        buf, unknown = [], False
        for e in elems:
            if isinstance(e, str):
                buf.append(e)
                continue
            k = e[0]
            if k in ("q", "b"):
                buf.append(e[1])
            elif k == "t":
                user = e[1]
                buf.append(home_dir() if not user else os.path.join(os.path.dirname(home_dir()), user))
            elif k == "v":
                name, dflt, plus = e[1], e[2], e[3]
                v = None if plus else self.var(name)
                if v is None and dflt is not None and not plus:
                    ex = expand_text(dflt, self.cwd)
                    v = ex[-1]
                if v is None:
                    unknown = True
                    buf.append("*")
                else:
                    buf.append(v)
            else:
                unknown = True
                buf.append("*")
        text = "".join(buf)
        if not unknown:
            return [text]
        return [None, text] if text.strip("*") else [None]

    def var(self, name: str):
        low = name.lower()
        if low.startswith("ps:"):
            return self.vars.get(low)
        if low.startswith("env:"):
            name, low = name[4:], low[4:]
            if ("env:" + low) in self.vars:
                return self.vars["env:" + low]
            return var_value(name, self.cwd) if low not in ("pwd",) else _env(name)
        if low in self.vars:
            return self.vars[low]
        if self.d == "ps" and ("ps:" + low) in self.vars:
            return self.vars["ps:" + low]
        if self.d == "ps" and low in ("home", "pwd", "null", "profile", "true", "false"):
            return {"true": "True", "false": "False"}.get(low) or var_value(low, self.cwd)
        if self.d == "ps":
            return None                                                 # PowerShell variables are not env vars
        if low in ("home", "pwd", "tmpdir", "temp", "tmp", "userprofile", "user", "username", "localappdata", "appdata",
                   "claude_config_dir", "xdg_data_home", "xdg_config_home", "homedrive", "homepath", "shell"):
            return var_value(name, self.cwd) if low != "shell" else None
        v = _env(name)
        return v

    # ---- paths
    def path(self, cand, role: str, cwd=None, git: bool = False):
        """Judge one resolved word used as a path. role: read, write, exec, use (a secret used, not printed), meta."""
        tick()
        self.env.npaths += 1
        if self.env.npaths > MAX_PATH_CHECKS:
            self.unk("too many paths to check")
            return
        if cand is None:
            if self.subst_active and role in ("read", "meta") and self.cur_name in COUNT_ONLY:
                self.res(("syntax", "a path comes from a command substitution (only its size or listing is shown)"))
                return
            self.unk("a path is built from a variable or command the guard cannot resolve")
            return
        s = cand.translate(DASHES) if cand.startswith("\u2013") else cand
        if not s:
            return
        low = s.lower()
        if low in NULL_DEVS:
            return
        if URL_RE.match(s) and not low.startswith("file:"):
            return
        if self.d == "ps" and PS_PROVIDER.match(s) and not re.match(r"^[a-z]:", s, re.I):
            self.shadow[0] = self.shadow[0] or bool(re.match(r"(alias|function):", s, re.I))
            self.unk("PowerShell provider paths (registry, alias, function, env) are not modelled")
            return
        base = cwd or self.cwd
        forms = [split_norm(s, base)]
        # A ~ or $env:X that the shell left as text (quoted, after "=", passed to a program that expands it itself)
        # is judged as the place it names too. Conservative: it can only make the answer stricter.
        for e in expand_text(s, base)[1:]:
            forms.append(split_norm(e, base))
        if os.name == "nt" and re.match(r"^[/\\](?![/\\])", s) and not re.match(r"^/(?:cygdrive/|mnt/)?[a-zA-Z](?:/|$)", s):
            forms.append(split_norm(s, base, self.env.home_drive))     # \Users\x is on the home drive too
        if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", s):
            self.unk("a path contains control characters")
        for p in dict.fromkeys(forms):
            if p is None:
                self.unk("a path could not be resolved (drive-relative path or unknown folder)")
                continue
            self.judge(p, role, git, s)
        # Readings another shell layer could produce ($'\x2e' decoded, bash escapes dropped): judged for secret and
        # protected names only, never for the inside-the-project check.
        alt = re.sub(r"\$'((?:[^'\\]|\\.){0,200})'", lambda m: decode_ansi(m.group(1)), s)
        alt = re.sub(r"\\(?=[a-z0-9.])", "", re.sub(r"[\"'`]", "", alt), flags=re.I)
        if alt != s:
            for e in expand_text(alt, base):
                p = split_norm(e, base)
                if p:
                    self.judge(p, role, git, s, hard_only=True)

    def judge(self, p: str, role: str, git: bool, shown: str, hard_only: bool = False):
        segs = segs_of(p)
        if any(could_be_dotdot(x) for x in segs):
            self.unk("a wildcard could match '..'")
        sec = secret_hit(self.env, p, segs)
        if role == "meta":
            if sec == "secret" or (sec is None and any(relation(segs, t) == "ancestor" for t in self.env.secret_dirs)
                                   and len(segs) > 2):
                self.meta_secret = True                     # gci ~/.ssh | gc: a listing that feeds a reader
            if protected_hit(self.env, segs) in ("inside", "ancestor", "name") and len(segs) > 2:
                self.meta_prot = True                       # gci ..\.. -Recurse | Remove-Item
        if sec == "secret":
            if role in ("read", "exec"):
                self.res(R_SECRET)
            elif role != "meta":
                self.res(("ask", f"this command touches a secret file ({shown[:120]}). Approve only if it does not read or expose it."))
        elif sec == "ask" and role != "meta":
            self.res(("ask", "this command touches a tool credential file (.npmrc, docker/kube/gh config). Approve only if it does not expose tokens."))
        if role == "write":
            prot = protected_hit(self.env, segs, git) or (None if git else (PROTECTED.search(squeeze(p)) and "name"))
            # Removing or moving the whole .security folder would erase the guard and shield audit logs and the MCP
            # lock, so it counts as touching them. Writing files inside .security (reports, the authz matrix) stays allowed.
            if not git and getattr(self, "cur_name", "") in FOLDER_REMOVERS and segs and seg_match(segs[-1], SECURITY_DIR) \
                    and (segs[-1].startswith(".") or not GLOB_CHARS.search(segs[-1])):   # a bare * skips dot folders
                prot = "name"
            if prot in ("inside", "name"):
                self.res(R_PROTECTED)
            elif prot == "ancestor":
                self.res(R_HOME)
            if startup_file(p):
                self.res(R_STARTUP)
            if python_startup(self.env, p, segs):
                self.res(R_PYSTART)
            if git_internal(segs) and not git:
                self.res(R_GITINT)
            if next_run_file(segs) and not git:
                self.res(("ask", R_NEXTRUN))
            if not git and getattr(self, "cur_name", "") in TREE_REMOVERS:
                lp = p.lower().rstrip("/")
                head, _, tail = lp.rpartition("/")
                # rm -rf *, ./?*, [!.]*, **: a last word made of pattern characters only names everything in the folder
                top = head if tail and GLOB_CHARS.search(tail) and not re.search(r"[a-z0-9]", re.sub(r"\[[^\]]*\]", "", tail)) else lp
                if any(top == r.rstrip("/") for r in self.env.roots):
                    self.res(("destructive", "this removes the whole project folder or everything in it, uncommitted work included."))
        if hard_only:
            return
        if not self.env.readable(p, role):
            self.unk(f"it uses a path outside the project folder ({shown[:160]})")
            return
        glob_at = next((k for k, x in enumerate(segs) if GLOB_CHARS.search(x)), None)
        lit = p if glob_at is None else ("/".join(p.split("/")[:glob_at]) or "/")
        if len(lit) > 1024 or len(segs) > 128:
            self.unk("a path too long to resolve")
        elif not lit.startswith("//"):
            try:
                real = os.path.realpath(lit)
            except (OSError, ValueError):
                real = None
            rn = split_norm(real, None) if real else None
            if rn and rn.lower() != lit.lower().rstrip("/") and rn.lower() != lit.lower():
                if not self.env.readable(rn, role):
                    self.unk(f"a link inside the project points outside it ({shown[:120]})")
                if role in ("read", "exec") and secret_hit(self.env, rn, segs_of(rn)) == "secret":
                    self.res(R_SECRET)                      # a link in the project to ~/.ssh/id_rsa
                if role == "write":
                    rs = segs_of(rn)
                    if next_run_file(rs) and not git:
                        self.res(("ask", R_NEXTRUN))
                    pr = protected_hit(self.env, rs, git)
                    if pr in ("inside", "name"):
                        self.res(R_PROTECTED)
                    elif pr == "ancestor":
                        self.res(R_HOME)
        if role == "write":
            self.written.add(p.lower())
        elif role == "exec" and getattr(self.env, "dl_noname", False) and not p.lower().endswith(EXEC_SAFE_EXT):
            self.write_exec[0] = True
            self.unk("it runs a file that a download in the same command may have saved")
        elif role == "exec" and (p.lower() in self.written or any(fnmatch.fnmatchcase(w, p.lower()) for w in self.written)):
            self.write_exec[0] = True
            self.unk("it runs a file that the same command writes")

    # ---- mention scan (backstop for anything not modelled)
    def mentions(self, text: str, cwd=None):
        """(protected, secret, startup) found anywhere in free text: interpreter code, unknown commands."""
        prot = sec = start = False
        self.anc = False
        seen: set = set()
        base = cwd or self.cwd
        for v in text_variants(text[:MAX_COMMAND]):
            tick()
            sq = squeeze(v)
            if PROTECTED.search(sq) or PROTECTED.search(collapse(sq)) or HOME_PROTECTED.search(deglob(collapse(sq))):
                prot = True
            if GLOB_SECRET.search(sq):
                sec = True
            sq = re.sub(r"join-path\s+(\S+)\s+(\S+)", r"\1/\2", sq, flags=re.I)
            sq = _GETFOLDER_RX.sub(lambda m: GETFOLDER.get(m.group(1).lower(), m.group(0)), sq)
            for tok in PATH_TOKEN.findall(sq):
                if tok in seen or len(seen) > 1500:
                    continue
                seen.add(tok)
                parts = {tok} | set(re.split(r"[=@]", tok)) | ({tok.split(":", 1)[1]} if re.match(r"[^:/\\]{2,}:", tok) else set())
                if "," in tok and "{" not in tok:
                    parts |= set(tok.split(","))
                for part in parts:
                    if not part or len(part) > 4096:
                        continue
                    for b in brace_text(part):
                        for e in expand_text(b, base):
                            if not (path_shaped(e) or "." in e):
                                continue
                            p = split_norm(e, base)
                            if not p:
                                continue
                            segs = segs_of(p)
                            if secret_hit(self.env, p, segs) == "secret":
                                sec = True
                            ph = protected_hit(self.env, segs)
                            if ph in ("inside", "name"):
                                prot = True
                            elif ph == "ancestor" and len(segs) > 1 and segs[-1]:
                                self.anc = True             # the home folder itself or a folder above it (not a drive root)
                            if startup_file(p) or e.lower().startswith("$profile"):
                                start = True
        return prot, sec, start

    def backstop(self, text: str, names: list[str]):
        prot, sec, start = self.mentions(text)
        if prot:
            self.res(("deny", "a command the guard cannot model names the agent's own config, the org runtime, the scanner "
                              "tools folder, the policy or Python startup files; that is refused."))
        if start:
            self.res(R_STARTUP)
        if getattr(self, "anc", False):
            self.res(R_HOME)
        if sec:
            low = text.lower()
            if any(n in READERS_TEXT or n in EXFIL_TEXT or PY_RX.match(n or "") or n in SINK_NAMES for n in names) or \
                    "$(" in text or "`" in text or "readalltext" in low or "open(" in low or "readfile" in low:
                self.res(R_SECRET)
            else:
                self.res(("ask", "this command touches a secret file. Approve only if it does not read or expose it."))

    # ---- driver
    def run(self, text: str):
        if self.depth > MAX_DEPTH:
            self.unk("commands nested too deeply")
            return self
        if self.d == "ps":
            text = ps_normalize(text)
        elif "\r" in text:
            # Git Bash (the Cygwin/MSYS bash Claude Code runs on Windows) drops every CR while reading, inside quotes
            # too: "cat .e<CR>nv" reads .env there. Elsewhere bash keeps the CR, so the file cannot match; judging the
            # text without CRs is right on Windows and only stricter on Linux and macOS (V7P3-01).
            text = text.replace("\r", "")
        r = download_run_text(text)
        if r:
            self.res(r)
        toks = Lexer(text, self.d).run()
        stmts = parse(toks, self.d)
        for pipe in stmts:
            tick()
            self.statement(pipe, text)
        return self

    def run_tokens(self, toks: list, text: str):
        for pipe in parse(toks, self.d):
            tick()
            self.statement(pipe, text)

    def child(self, dialect=None, cwd="same"):
        c = Shell(self.env, dialect or self.d, self.cwd if cwd == "same" else cwd, self.depth + 1, self)
        return c

    def sub(self, body: str, dialect: str, cwd=None):
        c = self.child(dialect, cwd if cwd else "same")
        c.run(body)
        self.res(c.worst)

    def statement(self, pipe: list[Stage], text: str):
        if self.cwd is None or not self.env.inside_roots(self.cwd):
            first = pipe[0]
            name = self.word_text(first.words[0]) if first.words else None
            if not (len(pipe) == 1 and name and (cmd_name(name) in CD_NAMES or cmd_name(name) in ("echo", "printf", "pwd", "true"))
                    and not first.redirs):
                self.unk("the shell is outside the project folder")
        names, flags = [], []
        for idx, st in enumerate(pipe):
            self.meta_secret = self.meta_prot = False
            self.stage(st, idx, pipe, text)
            names.append(st.name or "")
            flags.append((self.meta_secret, self.meta_prot))
        if self.d == "ps":
            # PowerShell pipes objects: Get-ChildItem ~/.ssh | Get-Content reads every listed file
            for i, (ms, mp) in enumerate(flags):
                later = names[i + 1:]
                if ms and any(n in READER and n not in META_CMDS or n in READERS_TEXT for n in later):
                    self.res(R_SECRET)
                if mp and any(n in WRITER for n in later):
                    self.res(R_PROTECTED)
        fed = False
        for st in pipe:
            if st.stdin_code and fed:
                self.res(R_PIPE)
            if st.feed:
                fed = True
        for idx, st in enumerate(pipe):
            if st.stdin_code and idx > 0:
                self.unk("an interpreter reads code from a pipe")
        raw = text[pipe[0].start:pipe[-1].end] if pipe[0].start is not None else text
        for st in pipe:
            if st.heredoc:
                raw += "\n" + st.heredoc
        if any(not st.modelled for st in pipe):
            self.backstop(raw, names)
        r = download_run_text(raw)
        if r:
            self.res(r)

    def word_text(self, w):
        c = self.expand(w)
        return c[0] if c else None

    def stage(self, st: Stage, idx: int, pipe: list, text: str):
        bodies = [e[2] for w in list(st.words) + [r[1] for r in st.redirs] + ([st.herestring] if st.herestring else []) for e in w
                  if isinstance(e, tuple) and e[0] == "u" and len(e) > 2 and e[1] == "command substitution"]
        if not bodies:
            return self._stage(st, idx, pipe, text)
        return self.stage_subst(st, idx, pipe, text, bodies)

    def stage_subst(self, st: Stage, idx: int, pipe: list, text: str, bodies: list):
        """7.2: a command substitution. Every inner command goes through the same positive model as a command of its own
        (its secrets, writes and unknown programs count in full). What is left unknown is its output as text, which is only
        harmless in a few places: an argument of echo and the like, a size or listing, a git read or commit. Anywhere else
        (a program name, a path that is read, written or run, an interpreter, a download) it stays an unknown."""
        st.modelled = False                       # the statement's text is still scanned for secret and protected names
        for b in bodies:
            if self.depth >= MAX_DEPTH:
                return self.unk("commands nested too deeply")
            c = self.child()
            c.run(b)
            self.res(c.worst)
        before, was = self.hard_seen, self.subst_active
        self.subst_active = True
        try:
            self._stage(st, idx, pipe, text)
        finally:
            self.subst_active = was
        if self.hard_seen != before:
            return                                # this stage already raised a stronger result on its own
        name = st.name or ""
        texts = ["".join(e if isinstance(e, str) else (e[1] if e[0] in ("q", "b") else "$") for e in w).lower() for w in st.words]
        if name in SUBST_OK or (name == "git" and _find_verb(texts[1:], GIT_READ_SUBS - {""} | {"commit", "tag"}) >= 0) \
                or name == "":
            return self.res(("syntax", "it uses a command substitution; the command inside was checked, its output cannot be known"))
        self.unk(f"the output of a command substitution is used by '{name}', which the guard does not model with an unknown argument")

    def _stage(self, st: Stage, idx: int, pipe: list, text: str):
        for f in st.feats:
            st.modelled = False
            if f in ("function definition or expression",):
                self.shadow[0] = True
            self.unk(f"it uses a shell feature the guard does not model ({f})")
        if st.sub is not None:
            if self.depth >= MAX_DEPTH:
                st.modelled = False
                return self.unk("commands nested too deeply")
            c = self.child()
            c.run_tokens(st.sub, text)
            self.res(c.worst)
            if c.stage_unmodelled:
                st.modelled = False
            return
        words = [self.expand(w) for w in st.words]
        raw_texts = ["".join(e if isinstance(e, str) else (e[1] if e[0] in ("q", "b") else "$") for e in w) for w in st.words]
        k = 0
        assigns = []
        if self.d == "bash":
            while k < len(st.words):
                m = re.match(r"^([A-Za-z_]\w*)=", raw_texts[k])
                if not m or not all(isinstance(e, str) for e in st.words[k][:m.end()]):
                    break
                assigns.append((m.group(1), [c[m.end():] if c is not None else None for c in words[k]]))
                k += 1
        elif self.d == "ps" and st.words and not st.redirs and len(st.words[0]) >= 2 and \
                isinstance(st.words[0][0], tuple) and st.words[0][0][0] == "v" and st.words[0][1] == "=":
            # the glued form `$x="a"` and `$env:X="v"`: one word that is a variable, an equals sign and the value. The
            # spaced form `$x = "a"` was always modelled; this reads both the same way. A value that is a command
            # substitution or an expression is not modelled, as in the spaced form.
            name = st.words[0][0][1]
            valw = st.words[0][2:]
            if len(st.words) > 1 or not ps_value_ok(valw):
                return self.ps_assign_rhs(st, text, name)
            cands = self.expand(valw)
            val = cands[0] if cands else None
            key = name.lower() if name.lower().startswith("env:") else "ps:" + name.lower()
            if name.lower().startswith("env:") and not self.safe_env(name[4:]):
                self.unk(f"it changes the environment variable {name[4:]}")
            self.vars[key] = val
            st.name = "="
            return
        elif self.d == "ps" and len(st.words) >= 2 and raw_texts[0].startswith("$") and raw_texts[1] == "=":
            name = st.words[0][0][1] if isinstance(st.words[0][0], tuple) and st.words[0][0][0] == "v" else None
            if name and len(st.words) == 3 and not st.redirs and ps_value_ok(st.words[2]):
                val = words[2][0] if words[2] else None
                key = name.lower() if name.lower().startswith("env:") else "ps:" + name.lower()
                if name.lower().startswith("env:") and not self.safe_env(name[4:]):
                    self.unk(f"it changes the environment variable {name[4:]}")
                self.vars[key] = val
                st.name = "="
                return
            return self.ps_assign_rhs(st, text, st.words[0][0][1] if isinstance(st.words[0][0], tuple) and st.words[0][0][0] == "v" else None)
        self.stage_raw = text[st.start:st.end] if st.start is not None else ""
        for name, vals in assigns:
            ec = self.env_class(name)
            if ec == "hijack":
                st.modelled = False
                self.unk(f"it sets the environment variable {name}, which can change what programs run")
            elif ec == "unlisted":
                if all(v is not None and PLAIN_ENV_VALUE.fullmatch(v) for v in vals):
                    self.res(("syntax", f"it sets the environment variable {name}, which is not on the guard's list of known harmless names"))
                else:
                    st.modelled = False
                    self.unk(f"the value given to {name} is not a plain word (spaces, options, quotes or code), and the guard does not know the name")
            for v in vals:
                if v is None and self.subst_active:
                    continue                      # the value comes from a command substitution, which was checked
                if v is None or path_shaped(v):
                    self.path(v, "write")
        for op, w in st.redirs:
            for c in self.expand(w):
                self.path(c, "read" if op in ("<", "<&") else "write")
        if k >= len(words):
            for name, vals in assigns:
                self.vars[name.lower()] = vals[0] if vals else None
            if st.heredoc is not None or st.herestring is not None:
                pass
            st.name = ""
            return
        self.command(words[k:], st, idx, pipe, [w for w in st.words[k:]], raw_texts[k:])

    def ps_assign_rhs(self, st: Stage, text: str, name):
        """7.2: `$f = Get-Content a.txt` and `$x=foo`. The right side is a command of its own: it goes through the model
        (a bare word there is a program that runs). What is unknown is the value, so the variable is unknown afterwards."""
        st.modelled = False
        st.name = "="
        raw = text[st.start:st.end] if st.start is not None else ""
        rhs = raw[raw.find("=") + 1:].strip() if "=" in raw else ""
        if not rhs or st.redirs or self.depth >= MAX_DEPTH:
            return self.unk("PowerShell assignments of command results are not modelled")
        c = self.child("ps")
        c.run(rhs)
        self.res(c.worst)
        if isinstance(name, str):
            key = name.lower() if name.lower().startswith("env:") else "ps:" + name.lower()
            if name.lower().startswith("env:") and not self.safe_env(name[4:]):
                self.unk(f"it changes the environment variable {name[4:]}")
            self.vars[key] = None
        self.res(("syntax", "a PowerShell assignment of a command's result; the command was checked, the value cannot be known"))

    def safe_env(self, name: str) -> bool:
        n = name.lower()
        return n in SAFE_ENV_NAMES or bool(SAFE_ENV_RX.match(n))

    def env_class(self, name: str) -> str:
        """safe (listed), hijack (a name that changes what programs load, run, fetch or trust) or unlisted."""
        if self.safe_env(name):
            return "safe"
        return "hijack" if HIJACK_ENV.match(name.lower()) else "unlisted"

    def command(self, words: list, st: Stage, idx: int, pipe: list, lexed: list, raw_texts: list):
        first = words[0]
        if self.d == "bash" and len(first) == 2 and None not in first and first[1].replace("\\", "") == first[0].replace("\\", ""):
            first = [first[0]]                              # c\url: bash runs curl; the literal-backslash reading is not a name
        if self.d == "ps" and len(words) == 1 and lexed and lexed[0] and isinstance(lexed[0][0], tuple) and lexed[0][0][0] == "u" \
                and len(lexed[0][0]) > 2 and all(isinstance(e, str) for e in lexed[0][1:]) \
                and re.fullmatch(r"(?:\.[A-Za-z_]\w*)*", "".join(lexed[0][1:])):
            st.name = "(expr)"                           # (Get-Item x).Length: the group was checked, a property is not a call
            return
        if len(first) != 1 or first[0] is None:
            st.modelled = False
            st.name = "$"
            if idx > 0 and pipe[idx - 1].feed:
                st.stdin_code = True
            self.unk("the command name is built at run time")
            return
        nm_raw = first[0].translate(DASHES)
        # 7.2: a quoted path is one program name even when a folder in it has a space ("C:/Users/John Doe/p/.venv/Scripts/python.exe").
        # Only a name whose last part (the program itself) has a space is a quoted command line, not a program name.
        if re.search(r"\s", re.split(r"[/\\]", nm_raw)[-1]) or (re.search(r"\s", nm_raw) and "/" not in nm_raw and "\\" not in nm_raw):
            st.modelled = False
            self.unk("the command name contains spaces (a quoted command line, not a program name)")
            return
        if GLOB_CHARS.search(nm_raw):
            st.modelled = False
            self.unk("the command name contains a wildcard")
            return
        args = [Arg(c, r) for c, r in zip(words[1:], raw_texts[1:])]
        if self.env.owner and self.d == "ps" and not st.call and not args and lexed and lexed[0] and \
                all(isinstance(e, tuple) and e[0] == "q" for e in lexed[0]):
            return                                           # a quoted string with no variable or $( ): PowerShell prints it
        if st.call and self.d == "ps":
            if "/" in nm_raw or "\\" in nm_raw:
                return self.run_script(Arg(first, raw_texts[0]), args, st)
        if "/" in nm_raw or "\\" in nm_raw:
            p = split_norm(nm_raw, self.cwd)
            base = cmd_name(nm_raw)
            if p and self.env.inside_roots(p):
                if PY_RX.match(base) or base in ("node", "pip", "pip3", "pytest", "python3"):
                    return self.dispatch(base, args, st, idx, pipe)
                return self.run_script(Arg(first, raw_texts[0]), args, st)
            sysdirs = ("/usr/bin/", "/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "c:/windows/system32/", "c:/program files/git/")
            if p and any(p.lower().startswith(sd) for sd in sysdirs):
                return self.dispatch(base, args, st, idx, pipe)
            if self.env.owner and p and trusted_program(p, base):
                return self.dispatch(base, args, st, idx, pipe)       # the same file PATH gives for that name
            st.modelled = False
            st.name = base
            self.unk(f"it runs a program outside the project ({nm_raw[:120]})")
            return
        return self.dispatch(cmd_name(nm_raw), args, st, idx, pipe)

    def run_script(self, script: "Arg", args: list, st: Stage):
        st.name = st.name or "script"
        for c in script.cands:
            if c is not None and STDIN_PATH.match(c):
                # /dev/stdin, /dev/fd/N, /proc/self/fd/N: the code comes from a pipe or a here-string, like `bash -s`
                st.stdin_code = True
                st.modelled = False
                return self.unk("the script is read from standard input (a device path)")
            if c is not None and URL_RE.match(c):
                st.modelled = False
                self.unk("it runs a script straight from a URL")
                return
            self.path(c, "exec")
        self.scan(args, "write")

    # ---- generic argument scanning
    def scan(self, args: list, role: str, vals: dict | None = None, nonpath_first: int = 0, last_role: str | None = None,
             cwd=None, git: bool = False, nonpath_all: bool = False, cs: bool = False, vsec: bool = False):
        """cs: option names are case sensitive (POSIX tools whose upper and lower case options differ, like grep).
        vsec: a word taken as the value of an option that is not a path option is still judged when it names a secret file
        (7.3: `cat -n .env` takes -n for a value option in a shared table, so the file name was never looked at)."""
        vals = vals or {}
        pos: list = []
        i, end_opts = 0, False
        while i < len(args):
            a = args[i]
            t = (a.t or "")
            if not end_opts and t == "--":
                end_opts = True
                i += 1
                continue
            if not end_opts and len(t) > 1 and t[0] == "-" and not re.fullmatch(r"-\d+", t):
                key, sep, val = t.partition("=")
                if not sep and self.d == "ps" and ":" in t[1:]:
                    key, sep, val = t.partition(":")
                r = opt_lookup_exact(vals, key) if cs else opt_lookup(vals, key.lower())
                if r is MISSING and cs and not sep and key.startswith("--") and \
                        any(k.startswith(key) and k.startswith("--") for k in vals):
                    # An abbreviation of an option that takes a value (--exclude-fr FILE): which word it eats depends on
                    # the tool's own option list, so it is not guessed.
                    self.unk(f"the abbreviated option {key[:40]} is not modelled; spell it out")
                if r is MISSING and cs and not sep and re.fullmatch(r"-[A-Za-z0-9]{2,}", t):
                    # A cluster of short options (-nE, -inf FILE, -A3): getopt reads letters until one takes a value; the
                    # rest of the cluster, or the next word, is that value. Case matters: grep -E is a flag, rg -E takes one.
                    for ci in range(1, len(t)):
                        rc = vals.get("-" + t[ci], MISSING)
                        if rc is MISSING:
                            continue
                        if ci + 1 < len(t):
                            vs = [t[ci + 1:]]
                        elif i + 1 < len(args):
                            i += 1
                            vs = args[i].cands
                        else:
                            vs = []
                        if rc:
                            for v in vs:
                                self.path(v, rc, cwd, git)
                        break
                    i += 1
                    continue
                if r is not MISSING:
                    if sep:
                        vs = [c.partition(sep)[2] if c is not None else None for c in a.cands]
                    elif i + 1 < len(args):
                        i += 1
                        vs = args[i].cands
                    else:
                        vs = []
                    if r:
                        for v in vs:
                            self.path(v, r, cwd, git)
                    elif vsec:
                        for v in vs:
                            if v is not None and is_secret_path(v):
                                self.path(v, "read", cwd, git)
                elif not nonpath_all:
                    for c in a.cands:
                        if c is None:
                            continue
                        # an option the catalogue does not list: a path-shaped value may be an output file
                        k2, s2, v2 = c.partition("=")
                        if s2 and path_shaped(v2):
                            self.path(v2, "write" if role in ("read", "meta") else role, cwd, git)
                        elif not s2 and len(c) > 2 and c[1] != "-" and c[2:3] in "~./\\$" and path_shaped(c[2:]):
                            self.path(c[2:], "write" if role in ("read", "meta") else role, cwd, git)
                i += 1
                continue
            pos.append(a)
            i += 1
        if nonpath_all:
            return pos
        for j, a in enumerate(pos):
            if j < nonpath_first:
                continue
            r = last_role if (last_role and j == len(pos) - 1 and len(pos) - nonpath_first >= 2) else role
            for c in a.cands:
                self.path(c, r, cwd, git)
        return pos

    # ---- dispatch
    def dispatch(self, name: str, args: list, st: Stage, idx: int, pipe: list):
        st.name = name
        self.cur_name = name
        texts = [(a.t or "") for a in args]
        if name in ("test", "[", "[[", "printf", "read", "unset", "declare", "local", "export", "let", "wait", "typeset") and \
                any("$(" in (a.t or "") or "`" in (a.t or "") for a in args):
            st.modelled = False
            return self.unk(f"'{name}' evaluates a subscript, so a command inside its argument would run")
        if name in WRAPPER_NAMES or name in ("env", "command") or name in PRIV_NAMES or name == "xargs":
            return self.wrapper(name, args, st, idx, pipe)
        if name in CD_NAMES:
            return self.cd(name, args)
        if name in ("source", ".") and self.d == "bash" or (name == "." and self.d == "ps"):
            if not args:
                st.modelled = False
                return self.unk("source without a file")
            return self.run_script(args[0], args[1:], st)
        if name in ("function", "alias", "unalias", "set-alias", "sal", "new-alias", "nal", "filter", "set-item", "si",
                    "eval", "trap", "shopt", "enable", "declare", "typeset", "readonly", "exec-no", "invoke-expression", "iex",
                    "invoke-command", "icm", "start-process", "saps", "start", "invoke-item", "ii", "import-module", "ipmo",
                    "add-type", "foreach-object", "%", "set-variable", "new-variable", "sv", "nv", "update-typedata"):
            st.modelled = False
            if name in ("function", "alias", "set-alias", "sal", "new-alias", "nal", "filter", "set-item", "si", "declare", "typeset",
                        "shopt", "enable"):
                self.shadow[0] = True
            if name in ("iex", "invoke-expression") and idx > 0:
                st.stdin_code = True
            return self.unk(f"'{name}' runs or redefines code the guard cannot check")
        if name in ("set", "export", "readonly") and self.d == "bash" and                 (not args or any((a.t or "") in ("-p", "-x", "-f", "-xp", "-px") for a in args)):
            st.modelled = False
            return self.unk(f"{name} with no name or with -p lists every variable, which holds tokens and keys")
        if name == "export" and self.d == "bash":
            for a in args:
                t = a.t or ""
                m = re.match(r"^([A-Za-z_]\w*)(=|$)", t)
                if m and not t.startswith("-"):
                    if m.group(2) and not self.safe_env(m.group(1)):
                        self.unk(f"it sets the environment variable {m.group(1)}, which can change what programs run")
                    if m.group(2):
                        self.vars[m.group(1).lower()] = a.cands[0].partition("=")[2] if a.cands[0] else None
            return
        if name == "set" and self.d == "bash":
            if any(not (a.t or "").startswith(("-", "+")) for a in args) and not all(re.fullmatch(r"[a-z]+", a.t or "") for a in args):
                return self.unk("set with arguments other than options")
            return
        if name in ("unset", "shift", "getopts", "local", "read", "wait", "exit", "return", "true", "false", ":", "hash", "jobs"):
            return
        if name == "date" and any(x.startswith(("-f", "--file", "-s", "--set", "--debug-no")) and len(x) > 1 for x in texts):
            st.modelled = False
            return self.unk("date -f reads a file and -s sets the clock")
        if name in NONPATH_CMDS:
            if name in ("test", "[", "[["):
                for a in args:
                    if a.t and path_shaped(a.t):
                        for c in a.cands:
                            self.path(c, "meta")
            if name == "printenv" and (not args or any(ENV_SECRETISH.search(a.t or "") for a in args)):
                st.modelled = False
                return self.unk("printenv prints the environment, which holds tokens and keys")
            if name in ("printenv",) and args:
                return
            if name in ("set", "export", "declare", "typeset", "readonly") and                     (not args or any((a.t or "") in ("-p", "-x", "-f", "-xp", "-px") for a in args)):
                st.modelled = False
                return self.unk(f"{name} with no name or with -p lists every variable, which holds tokens and keys")
            if name in ("select-object", "select", "where-object", "?", "sort-object") and any(a.t and a.t.startswith("@") for a in args):
                st.modelled = False
                return self.unk("PowerShell expressions are not modelled")
            return
        if name in DOWNLOADER_CMDS or name in ("http", "https", "xh"):
            return self.downloader(name, args, st)
        if name == "git":
            return self.git(args, st, idx, pipe)
        if name == "gh":
            return self.gh(args, st)
        if name in ("npm", "pnpm", "yarn", "bun"):
            return self.npm(name, args, st)
        if name in ("npx", "bunx", "pnpx"):
            return self.npx(args, st)
        if name in ("pip", "pip3") or re.fullmatch(r"pip\d(\.\d+)?", name):
            return self.pip(args, st)
        if PY_RX.match(name):
            return self.python(name, args, st, idx)
        if name in ("node", "nodejs", "deno", "ts-node", "tsx") and name not in GENERIC_TOOLS - {"ts-node", "tsx"}:
            return self.node(name, args, st, idx)
        if name in SHELL_NAMES:
            return self.shell_cmd(args, st, idx)
        if name in ("pwsh", "powershell"):
            return self.pwsh(name, args, st, idx)
        if name in ("cmd",):
            st.modelled = False
            self.unk("cmd.exe commands are not modelled")
            body = " ".join(a.raw for a in args if not re.fullmatch(r"/[a-z]", a.t or "", re.I))
            if body:
                self.sub(body, "ps")
            return
        if name in ("docker", "docker-compose"):
            return self.docker(name, args, st)
        if name == "ssh" or name in self.env.remote_names:
            if idx > 0 or st.herestring is not None or st.heredoc is not None or any(op in ("<", "<&", "<>") for op, _ in st.redirs):
                st.modelled = False
                return self.unk("local data is sent to the host over ssh (a pipe, a redirect or a here-document)")
            return self.remote(name, args, st)
        if name in ("jq", "yq", "gojq") and any(re.search(r"\benv\b|\$ENV|\binput_filename\b|\$__loc__|\bload\w*|\bstrenv\b|\bgetpath\b|\binputs?\b", a.t or "") for a in args):
            st.modelled = False
            return self.unk(f"{name} can print the environment")
        if name in ("tar", "bsdtar", "gtar") and any(
                re.fullmatch(r"-[A-Za-z]*[FL][A-Za-z]*", x) or x.startswith(("--info-script", "--new-volume-script", "--rsh-command", "--to-command",
                                                                                "--use-compress-program", "--checkpoint-action", "-I"))
                or (re.match(r"^[\w.@-]{2,}:[^\\/]", x) and not re.match(r"^[A-Za-z]:", x)) for x in texts):
            st.modelled = False
            return self.unk("a tar option that runs a command or writes to another host is not modelled")
        if name in READER or name in WRITER:
            return self.file_cmd(name, args, st, idx, pipe)
        if name in GENERIC_TOOLS or name in ("php", "ruby", "perl", "twine", "nuget", "gem"):
            return self.tool(name, args, st, idx)
        if name in ("type",):
            return self.scan(args, "read")
        st.modelled = False
        self.unk(f"'{name}' is not in the guard's list of known safe commands")

    def wrapper(self, name: str, args: list, st: Stage, idx: int, pipe: list):
        i = 0
        if name in PRIV_NAMES:
            self.unk(f"'{name}' runs a command with other rights")
            while i < len(args) and (args[i].t or "").startswith("-"):
                i += 2 if (args[i].t or "") in ("-u", "-g", "-C", "-p", "-h", "-U") else 1
        elif name == "env":
            while i < len(args):
                t = args[i].t or ""
                m = re.match(r"^([A-Za-z_]\w*)=", t)
                if m:
                    if not self.safe_env(m.group(1)):
                        self.unk(f"it sets the environment variable {m.group(1)}, which can change what programs run")
                    i += 1
                elif t.startswith(("-S", "-C", "--spl", "--ch")):
                    st.modelled = False
                    return self.unk("env -S and -C (also glued or abbreviated) run a command line or change the folder; not modelled")
                elif t in ("-u", "--unset"):
                    i += 2
                elif t.startswith("-"):
                    i += 1
                else:
                    break
            if i >= len(args):
                nxt = pipe[idx + 1] if idx + 1 < len(pipe) else None
                nw = ["".join(x) if all(isinstance(c, str) for c in x) else "?" for x in (nxt.words if nxt else [])]
                if nxt is not None and len(nw) == 2 and nw[0] in ("grep", "egrep", "fgrep") and re.fullmatch(r"[A-Za-z_]{2,}", nw[1])                         and not ENV_SECRETISH.search(nw[1]):
                    return                              # `env | grep NODE`: a look for one plainly named, harmless variable
                st.modelled = False
                return self.unk("env with no command prints the whole environment, which holds tokens and keys")
        elif name == "command":
            if args and (args[0].t or "") in ("-v", "-V"):
                return
            while i < len(args) and (args[i].t or "").startswith("-"):
                i += 1
        elif name == "xargs":
            return self.xargs(args, st, idx, pipe)
        else:
            vals = {"nice": {"-n", "--adjustment"}, "ionice": {"-c", "-n", "-p"}, "stdbuf": {"-i", "-o", "-e"},
                    "timeout": {"-s", "--signal", "-k", "--kill-after"}}.get(name, set())
            while i < len(args) and (args[i].t or "").startswith("-"):
                i += 2 if (args[i].t or "") in vals else 1
            if name == "timeout" and i < len(args) and re.fullmatch(r"[\d.]+[smhd]?", args[i].t or ""):
                i += 1
        if i >= len(args):
            return
        inner = args[i]
        if len(inner.cands) != 1 or inner.cands[0] is None:
            st.modelled = False
            return self.unk("the command name is built at run time")
        rest = [x.cands for x in args[i:]]
        self.command(rest, st, idx, pipe, [], [x.raw for x in args[i:]])

    def remote(self, name: str, args: list, st: Stage):
        """7.2: ssh host "command". Local options are limited to a few harmless ones; the command that runs on the other
        machine must be read-only (systemctl status, journalctl, docker ps and logs, ls, cat, tail, grep, df...) with no
        redirect, substitution or secret file name. A restart, a write, a key creation or anything unlisted asks."""
        st.modelled = False
        i, host = 0, None
        while i < len(args):
            t = args[i].t or ""
            if not t or len(args[i].cands) != 1 or args[i].cands[0] is None:
                return self.unk("an ssh argument is built at run time")
            nxt = args[i + 1].cands[0] if i + 1 < len(args) and len(args[i + 1].cands) == 1 else None
            if t in ("-q", "-T", "-n", "-4", "-6", "-x", "-a", "-C", "-v"):
                i += 1
            elif t == "-p" and nxt and re.fullmatch(r"\d{1,5}", nxt):
                i += 2
            elif t == "-l" and nxt and re.fullmatch(r"[\w.-]{1,32}", nxt):
                i += 2
            elif t == "-o" and nxt and re.fullmatch(r"(?i)(?:BatchMode=yes|ConnectTimeout=\d{1,3}|ServerAliveInterval=\d{1,3}|"
                                                    r"ServerAliveCountMax=\d{1,3}|LogLevel=(?:ERROR|QUIET|INFO))", nxt):
                i += 2
            elif t == "-i" and nxt:
                self.path(nxt, "use")
                i += 2
            elif t.startswith("-"):
                return self.unk(f"the ssh option {t[:20]} is not modelled")
            else:
                host = t
                i += 1
                break
        if not host or not re.fullmatch(r"(?:[\w.-]{1,64}@)?[A-Za-z0-9][\w.-]{0,253}", host):
            return self.unk("an ssh host that is not a plain name")
        rest = args[i:]
        if not rest:
            return self.unk("an interactive ssh session")
        if any(len(a.cands) != 1 or a.cands[0] is None for a in rest):
            return self.unk("the command sent over ssh is built at run time")
        text = " ".join(a.cands[0] for a in rest)
        why = self.remote_check(text)
        if why:
            return self.unk(why)
        self.res(("syntax", "a read-only command run on another machine over ssh"))

    def remote_check(self, text: str):
        """None when the command text only reads, else why it is not accepted. Secret names are refused outright."""
        if len(text) > 2000:
            return "a command sent over ssh is too long to check"
        prot, sec, start = self.mentions(text)
        if sec:
            self.res(R_SECRET)
        toks = Lexer(text, "bash").run()
        for pipe in parse(toks, "bash"):
            for st in pipe:
                if st.feats or st.sub is not None or st.redirs or st.heredoc is not None or st.herestring is not None or st.call:
                    return "the command sent over ssh uses shell syntax that is not read-only (redirect, substitution, heredoc)"
                ws = []
                for w in st.words:
                    if not all(isinstance(e, str) or (isinstance(e, tuple) and e[0] in ("q", "b")) for e in w):
                        return "the command sent over ssh uses a variable or substitution"
                    ws.append("".join(e if isinstance(e, str) else e[1] for e in w))
                if not ws:
                    continue
                if re.match(r"^[A-Za-z_]\w*=", ws[0]):
                    return "the command sent over ssh sets a variable"
                nm = ws[0].rsplit("/", 1)[-1]
                a = [x.lower() for x in ws[1:]]
                if any(REMOTE_SECRET.search(x) or REMOTE_SECRET_DIR.search(x) or REMOTE_SECRET_ANY.search(x) for x in ws[1:]):
                    self.res(R_SECRET)
                    return "the command sent over ssh names a secret file"
                pos = [x for x in a if not x.startswith("-")]
                ok = False
                if any(c in x for x in ws[1:] for c in "*?[") and nm != "ls":
                    return f"the command '{nm}' sent over ssh uses a wildcard"
                if nm == "systemctl":
                    ok = bool(pos) and pos[0] in REMOTE_SYSTEMCTL and \
                        all(x in ("--no-pager", "-l", "--full", "--all", "-a", "--failed", "--plain", "-q", "--quiet") or not x.startswith("-")
                            for x in a)
                elif nm == "journalctl":
                    ok = _opts_ok(ws[1:], {"-u", "-n", "-f", "-e", "-x", "-r", "-k", "-b", "-p", "-o", "--no-pager", "--since", "--until",
                                           "--unit", "--lines", "--follow", "--boot", "--reverse", "--priority", "--output"})
                elif nm == "docker":
                    ok = bool(pos) and (pos[0] in REMOTE_DOCKER or (pos[0] == "compose" and len(pos) > 1 and
                                                                    pos[1] in ("ps", "logs", "ls", "top", "images"))) and \
                        _opts_ok(ws[1:], {"-a", "--all", "--no-trunc", "-n", "--tail", "--since", "--until", "-f", "--follow", "--format",
                                          "--filter", "-t", "--timestamps", "--no-stream", "-q", "--quiet"})
                elif nm == "git":
                    ok = bool(pos) and pos[0] in {"status", "log", "diff", "show", "rev-parse", "describe", "ls-files", "blame",
                                                  "shortlog"} and \
                        _opts_ok(ws[1:], {"--oneline", "--stat", "--short", "-s", "-b", "--since", "--until", "--author", "-n", "--max-count",
                                          "--graph", "--decorate", "--name-only", "--name-status", "-a", "--all", "-v", "--abbrev-ref",
                                          "--short", "--porcelain", "--format", "--pretty", "-1", "-5", "-10", "-20", "-p", "--cached"})
                elif nm == "find":
                    ok = not any(x in REMOTE_FIND_BAD for x in a)
                elif nm == "ip":
                    ok = (not pos or pos[0] in ("addr", "address", "a", "route", "r", "link", "l", "neigh", "n", "show")) and \
                        not any(x in ("set", "add", "del", "delete", "flush", "change", "replace", "append", "save", "restore", "monitor",
                                      "netns", "tunnel", "xfrm") for x in pos)
                elif nm == "crontab":
                    ok = a == ["-l"]
                elif nm == "ps":
                    ok = a in ([], ["aux"], ["-ef"], ["-e"], ["ax"], ["-aux"], ["auxf"], ["-f"])
                elif nm in ("grep", "egrep", "fgrep"):
                    ok = all(re.fullmatch(r"-[inclvwEFHhoqsx]{1,8}", x) or x in ("--color", "--color=never", "--color=auto", "--ignore-case",
                                                                                 "--line-number", "--count", "--files-with-matches",
                                                                                 "--invert-match", "--word-regexp", "--no-messages")
                             or re.fullmatch(r"-[ABCm]\d{1,4}", x) for x in ws[1:] if x.startswith("-"))
                elif nm == "date":
                    ok = all(x in ("-u", "--utc", "--universal") or x.startswith("+") or x == "-i" or x == "-I" for x in ws[1:])
                elif nm == "hostname":
                    ok = not pos
                elif nm == "sort":
                    ok = all(re.fullmatch(r"-[nrbfdhVu]{1,6}", x) for x in ws[1:])
                elif nm == "uniq":
                    ok = all(x in ("-c", "-d", "-u", "-i") for x in ws[1:])
                elif nm == "ss":
                    ok = all(re.fullmatch(r"-[tulnasH46]{1,8}", x) for x in ws[1:])
                elif nm in REMOTE_PLAIN:
                    ok = True
                if not ok:
                    return f"the command '{nm} {' '.join(a[:2])}' sent over ssh changes the machine or is not a known read-only command"
        return None

    def xargs(self, args: list, st: Stage, idx: int, pipe: list):
        """7.2: xargs runs a command on names read from its input. The command is judged with one unknown argument added
        (so a reader of file contents, a writer, a remover and an interpreter stay unknown) and is accepted only for a
        command that prints a size or a listing, echo, or a git read."""
        st.modelled = False
        vals = {"-n", "-P", "-d", "-E", "-L", "-s", "-a", "--max-args", "--max-procs", "--delimiter", "--arg-file", "-I", "-i",
                "-J", "--replace", "-l", "--max-lines", "--eof", "-R"}
        repl, i = False, 0
        while i < len(args) and (args[i].t or "").startswith("-"):
            t = args[i].t or ""
            if t in ("-a", "--arg-file") and i + 1 < len(args):
                for c in args[i + 1].cands:
                    self.path(c, "read")
            elif t.startswith("--arg-file=") or (t.startswith("-a") and len(t) > 2 and not t.startswith("-a-")):
                for c in args[i].cands:
                    self.path(c.split("=", 1)[1] if c and "=" in c else (c[2:] if c else None), "read")
            if t in ("-I", "-J", "--replace", "-R") or t.startswith(("-I", "-J", "--replace=", "-i", "-R")) and not t.startswith("-n"):
                repl = True
            i += 2 if t in vals else 1
        if i >= len(args):
            return self.res(("syntax", "xargs with no command prints what it reads"))
        inner = args[i]
        if len(inner.cands) != 1 or inner.cands[0] is None:
            return self.unk("the command name is built at run time")
        if cmd_name(inner.cands[0]) in WRAPPER_NAMES | PRIV_NAMES | {"env", "command", "xargs"}:
            return self.unk("xargs in front of another wrapper is not modelled")
        before, was = self.hard_seen, self.subst_active
        self.subst_active = True
        try:
            self.command([x.cands for x in args[i:]] + [[None]], st, idx, pipe, [], [x.raw for x in args[i:]] + ["$"])
        finally:
            self.subst_active = was
        if self.hard_seen != before:
            return
        texts = [(x.t or "").lower() for x in args[i:]]
        if repl or not (st.name in SUBST_OK or (st.name == "git" and _find_verb(texts[1:], GIT_READ_SUBS - {""}) >= 0)):
            return self.unk(f"xargs runs '{st.name}' on names read from its input, which the guard cannot follow")
        self.res(("syntax", "xargs; the command is read-only and the names come from its input"))

    def cd(self, name: str, args: list):
        if name in ("popd", "pop-location"):
            self.cwd = self.dirstack.pop() if self.dirstack else None
            return
        pos = [a for a in args if not (a.t or "").startswith("-") and (a.t or "").lower() != "/d"]
        vals = [a for k, a in enumerate(args) if k and (args[k - 1].t or "").lower() in ("-path", "-literalpath")]
        target = (vals or pos or [None])[0]
        if target is None:
            new = split_norm(home_dir(), None)
        elif len(target.cands) != 1 or target.cands[0] is None or target.cands[0] == "-":
            new = None
        else:
            new = split_norm(target.cands[0], self.cwd)
        if name in ("pushd", "push-location"):
            self.dirstack.append(self.cwd)
        self.cwd = new if new and len(new) <= 1024 else None

    # ---- file commands
    def file_cmd(self, name: str, args: list, st: Stage, idx: int, pipe: list):
        t = [(a.t or "") for a in args]
        tl = [x.lower() for x in t]
        if name in ("ls", "dir", "vdir", "tree", "stat", "du", "df", "realpath", "readlink", "file", "test-path", "get-item", "gi",
                    "resolve-path", "rvpa", "split-path", "get-childitem", "gci"):
            if name == "tree" and any(x.startswith("-o") or x.startswith("--output") for x in t):
                return self.scan(args, "meta", {"-o": "write", "--output": "write", "-I": None, "-P": None, "-L": None})
            return self.scan(args, "meta", {"-m": "read" if name == "file" else None, "--magic-file": "read",
                                            "-f": "read" if name == "file" else None, "--fromfile": "read", "--files0-from": "read",
                                            "-filter": None, "-include": None, "-exclude": None, "-depth": None, "-attributes": None,
                                            "-path": "meta", "-literalpath": "meta", "-c": None, "--format": None, "-I": None,
                                            "-P": None, "-L": None, "--ignore": None, "--hide": None, "-w": None, "--block-size": None})
        if name in ("grep", "egrep", "fgrep", "rg", "ag", "ack"):
            if any(x in ("--pre", "--hostname-bin") or x.startswith(("--pre=", "--hostname-bin=")) for x in tl):
                st.modelled = False
                return self.unk("rg --pre and --hostname-bin run a program")
            # Option names are case sensitive here: grep -E/-F/-P are flags, while -e/-f take the pattern or a pattern
            # file. Folding case (as before 7.0.1) made "grep -E 'a|b' FILE" take 'a|b' as -e's value and FILE as the
            # pattern, so a real path after a quoted pattern went unchecked, and "grep -F 'x' f" read 'x' as a file.
            tool = "grep" if name in ("grep", "egrep", "fgrep") else name
            vals, pat_short, pat_long, no_pattern, runs = SEARCH_TOOLS[tool]
            if any(x.split("=", 1)[0] in runs for x in t):
                st.modelled = False
                return self.unk(f"{name} {', '.join(sorted(runs))} can run a program or code")
            # "explicit": the pattern comes from an option, so every positional word is a path. A long option that is
            # a prefix of a pattern option counts too (GNU getopt accepts --reg=x for --regexp=x); over-counting only
            # makes the guard judge more words as paths, never fewer.
            explicit = False
            for x in t:
                if x == "--":
                    break
                key = x.split("=", 1)[0]
                if key in no_pattern or (key.startswith("--") and len(key) >= 4 and any(p.startswith(key) for p in pat_long)):
                    explicit = True
                elif re.fullmatch(r"-[A-Za-z0-9]+", x):
                    for ch in x[1:]:
                        if ch in pat_short:
                            explicit = True
                            break
                        if ("-" + ch) in vals:
                            break
            return self.scan(args, "read", vals, nonpath_first=0 if explicit else 1, cs=True)
        if name in ("select-string", "sls"):
            explicit = any(x in ("-pattern",) for x in tl)
            return self.scan(args, "read", {"-pattern": None, "-path": "read", "-literalpath": "read", "-context": None,
                                            "-encoding": None, "-include": None, "-exclude": None}, nonpath_first=0 if explicit else 1)
        if name in ("find", "fd"):
            if name == "find":
                for a in args:
                    for c in a.cands:
                        if c and re.fullmatch(r"-(?:exec|execdir|ok|okdir|fprint0?|fprintf|fls)", c, re.I):
                            st.modelled = False
                            return self.unk("find with -exec, -ok or -fprint runs commands or writes files")
                role = "write" if any(c == "-delete" for a in args for c in a.cands if c) else "meta"
                if role == "write" and not any((a.t or "").lower() in FIND_NARROW for a in args):
                    for a in args:
                        if (a.t or "").startswith("-"):
                            break
                        for c in a.cands:
                            n = split_norm(c, self.cwd) if c else None
                            if n and any(n.lower().rstrip("/") == r.rstrip("/") for r in self.env.roots):
                                self.res(("destructive", "find -delete over the whole project with no name or type filter removes everything in it."))
                exprs = {"-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-type", "-xtype", "-maxdepth", "-mindepth",
                         "-size", "-mtime", "-mmin", "-atime", "-amin", "-ctime", "-cmin", "-perm", "-user", "-group", "-printf",
                         "-wholename", "-iwholename", "-lname", "-ilname", "-uid", "-gid", "-links", "-inum", "-fstype", "-used",
                         "-regextype", "-samefile", "-newer", "-anewer", "-cnewer", "-files0-from"}
                pathv = {"-samefile": "read", "-newer": "read", "-anewer": "read", "-cnewer": "read", "-files0-from": "read"}
                started = False
                k = 0
                while k < len(args):
                    tx = args[k].t or ""
                    if tx.startswith("-") or tx in ("(", ")", "!", ",", "\\(", "\\)"):
                        started = True
                        if tx in exprs and k + 1 < len(args):
                            if tx in pathv:
                                for c in args[k + 1].cands:
                                    self.path(c, pathv[tx])
                            k += 2
                            continue
                        k += 1
                        continue
                    if not started:
                        for c in args[k].cands:
                            self.path(c, role)
                    k += 1
                if not any(not (a.t or "").startswith("-") for a in args[:1]) and not args:
                    pass
                return
            if any(x in ("-x", "--exec", "-X", "--exec-batch") or x.startswith(("--exec=", "--exec-batch=")) for x in t):
                st.modelled = False
                return self.unk("fd --exec runs commands")
            return self.scan(args, "meta", {"-e": None, "--extension": None, "-t": None, "--type": None, "-d": None,
                                            "--max-depth": None, "-E": None, "--exclude": None, "-S": None, "--size": None},
                             nonpath_first=1 if args and not (args[0].t or "").startswith("-") else 0)
        if name == "sed":
            return self.sed(args, st)
        if name in ("awk", "gawk", "mawk"):
            return self.awk(args, st, idx)
        if name == "jq" or name == "yq":
            explicit = any(x in ("-f", "--from-file") for x in t)
            k = 0
            out = []
            skip_vals = {"--arg": 2, "--argjson": 2, "--slurpfile": 2, "--rawfile": 2, "--args": 0, "--jsonargs": 0, "--indent": 1, "--tab": 0}
            while k < len(args):
                tx = args[k].t or ""
                if tx in ("--slurpfile", "--rawfile") and k + 2 < len(args):
                    for c in args[k + 2].cands:
                        self.path(c, "read")
                if tx in skip_vals:
                    k += 1 + skip_vals[tx]
                    continue
                if tx in ("-f", "--from-file") and k + 1 < len(args):
                    for c in args[k + 1].cands:
                        self.path(c, "read")
                    k += 2
                    continue
                if tx.startswith("-") and len(tx) > 1:
                    k += 1
                    continue
                out.append(args[k])
                k += 1
            for j, a in enumerate(out):
                if j == 0 and not explicit:
                    continue
                for c in a.cands:
                    self.path(c, "read")
            return
        if name == "sort":
            if any(x.startswith("--compress-program") or (x.startswith("--com") and len(x) >= 5 and "--compress-program".startswith(x.split("=")[0])) for x in tl):
                st.modelled = False
                return self.unk("sort --compress-program runs a program")
            return self.scan(args, "read", {"-o": "write", "--output": "write", "-k": None, "--key": None, "-t": None,
                                            "--field-separator": None, "-S": None, "--buffer-size": None, "-T": "write",
                                            "--temporary-directory": "write", "--parallel": None, "--files0-from": "read",
                                            "--random-source": "read", "--batch-size": None})
        if name == "uniq":
            return self.scan(args, "read", {"-f": None, "-s": None, "-w": None, "--skip-fields": None, "--skip-chars": None,
                                            "--check-chars": None}, last_role="write")
        if name in ("xxd",):
            if any(x in ("-r", "-revert") for x in tl):
                st.feed = True
            return self.scan(args, "read", {"-c": None, "-g": None, "-l": None, "-s": None, "-o": None, "-n": None,
                                            "-cols": None, "-len": None, "-seek": None}, last_role="write", vsec=True)
        if name in ("base64", "base32"):
            if any(x in ("-d", "--decode", "-D") or re.fullmatch(r"-[a-z]*d[a-z]*", x) for x in t):
                st.feed = True
            return self.scan(args, "read", {"-w": None, "--wrap": None, "-o": "write", "--output": "write", "-i": "read", "--input": "read"}, vsec=True)
        if name in ("less", "more"):
            return self.scan(args, "read", {"-o": "write", "-O": "write", "--log-file": "write", "--LOG-FILE": "write",
                                            "-p": None, "--pattern": None, "-t": None, "-x": None, "-b": None, "-h": None,
                                            "-j": None, "-y": None, "-z": None, "-#": None}, vsec=True)
        if name in ("head", "tail"):
            return self.scan(args, "read", {"-n": None, "-c": None, "--lines": None, "--bytes": None, "--pid": None,
                                            "-s": None, "--sleep-interval": None, "--max-unchanged-stats": None}, vsec=True)
        if name in ("cut", "paste", "join", "fold", "column", "nl", "fmt", "pr", "expand", "unexpand"):
            return self.scan(args, "read", {"-d": None, "-f": None, "-c": None, "-b": None, "--delimiter": None, "--fields": None,
                                            "-s": None, "-t": None, "-w": None, "-o": None, "--output-delimiter": None,
                                            "-1": None, "-2": None, "-j": None, "-e": None, "-i": None, "-v": None}, vsec=True)
        if name in ("get-content", "gc", "type", "cat") and self.d == "ps" or name in ("get-content", "gc", "get-filehash"):
            return self.scan(args, "read", {"-path": "read", "-literalpath": "read", "-tail": None, "-totalcount": None,
                                            "-head": None, "-first": None, "-encoding": None, "-delimiter": None, "-readcount": None,
                                            "-stream": None, "-algorithm": None}, vsec=True)
        if name in READER:
            return self.scan(args, "read", {"-n": None, "-c": None, "-w": None, "-s": None, "-t": None, "-N": None,
                                            "--label": None, "-L": None, "--line-format": None, "-A": None, "-j": None}, vsec=True)
        return self.writer(name, args, st)

    def sed(self, args: list, st: Stage):
        scripts, files, k, inplace = [], [], 0, False
        while k < len(args):
            tx = args[k].t or ""
            if tx in ("-e", "--expression") and k + 1 < len(args):
                scripts.append(args[k + 1].t)
                k += 2
                continue
            if tx.startswith("--expression="):
                scripts.append(tx.split("=", 1)[1])
                k += 1
                continue
            if tx in ("-f", "--file") or tx.startswith("--file="):
                st.modelled = False
                return self.unk("sed scripts from a file are not modelled")
            if tx.startswith("-i") or tx.startswith("--in-place") or (re.fullmatch(r"-[a-zA-Z]+", tx) and "i" in tx):
                inplace = True
                k += 1
                continue
            if tx in ("-l", "--line-length") and k + 1 < len(args):
                k += 2
                continue
            if tx.startswith("-") and len(tx) > 1:
                k += 1
                continue
            files.append(args[k])
            k += 1
        if not scripts:
            if not files:
                return
            scripts.append(files[0].t)
            files = files[1:]
        safe = re.compile(r"^\s*(?:(?:\d+|\$|/(?:[^/\\]|\\.)*/)(?:\s*,\s*(?:\d+|\$|/(?:[^/\\]|\\.)*/))?\s*!?\s*)?"
                          r"(?:[pdqP=lnNDgGhHxz]|s(.)(?:(?!\1)[^\\\n]|\\.)*\1(?:(?!\1)[^\\\n]|\\.)*\1[gIip0-9]*|y(.)(?:(?!\2)[^\\\n]|\\.)*\2(?:(?!\2)[^\\\n]|\\.)*\2)?\s*$")
        for sc in scripts:
            if sc is None or any(not safe.match(part) for part in re.split(r"[;\n]", sc[:4000])):
                st.modelled = False
                return self.unk("a sed script with commands other than print, delete or substitute (w, e, r can write, run or read files)")
        for f in files:
            for c in f.cands:
                self.path(c, "write" if inplace else "read")

    def awk(self, args: list, st: Stage, idx: int):
        k, prog, files, end_opts = 0, None, [], False
        while k < len(args):
            tx = args[k].t or ""
            if prog is None and not end_opts and tx == "--":
                end_opts = True
                k += 1
                continue
            if prog is None and not end_opts and tx.startswith("-") and len(tx) > 1:
                # Only -F and -v are modelled. Everything else (-f/--file/-E/--exec program files, gawk -i/--include
                # libraries such as "inplace" that rewrite the input files, -l extensions) changes what runs or writes.
                if tx in ("-F", "-v", "--assign", "--field-separator") and k + 1 < len(args):
                    k += 2
                    continue
                if re.fullmatch(r"-F.+|-v[A-Za-z_]\w*=.*|--(?:assign|field-separator)=.*", tx, re.S):
                    k += 1
                    continue
                st.modelled = False
                return self.unk(f"the awk option {tx[:40]} is not modelled (program files, libraries and in-place editing are not checked)")
            if prog is None:
                prog = tx
            else:
                files.append(args[k])
            k += 1
        code = awk_code_only(prog) if prog is not None else None
        # Keywords are checked on the raw program, so a mis-read string or regex can never hide them; only "|" and ">"
        # use the blanked text (where /a|b/ and "x>y" are not code). "@" covers gawk indirect calls and @include/@load;
        # ARGV and ARGC can name files that are not on the command line.
        if code is None or re.search(r"system|getline|close|fflush|ENVIRON|PROCINFO|ARGV|ARGC|@", prog) or \
                re.search(r"\||>|printf\s*\(?\s*\"[^\"]*\"\s*>", code):
            st.modelled = False
            if idx > 0:
                st.stdin_code = True
            return self.unk("an awk program that runs commands, reads other files or writes files")
        for f in files:
            if "=" in (f.t or "") and not path_shaped(f.t or ""):
                continue
            for c in f.cands:
                self.path(c, "read")

    def writer(self, name: str, args: list, st: Stage):
        t = [(a.t or "") for a in args]
        tl = [x.lower() for x in t]
        if name in ("cp", "copy", "install", "copy-item", "cpi"):
            if name in ("copy-item", "cpi") or self.d == "ps" and name in ("cp", "copy"):
                return self.scan(args, "read", {"-destination": "write", "-path": "read", "-literalpath": "read", "-include": None,
                                                "-exclude": None, "-filter": None, "-tosession": None, "-fromsession": None},
                                 last_role="write")
            return self.scan(args, "read", {"-t": "write", "--target-directory": "write", "-S": None, "--suffix": None,
                                            "-m": None, "--mode": None, "-o": None, "-g": None, "--owner": None, "--group": None,
                                            "--backup": None, "--reflink": None, "--preserve": None, "--sparse": None},
                             last_role="write")
        if name in ("mv", "move", "move-item", "mi"):
            return self.scan(args, "write", {"-destination": "write", "-path": "write", "-literalpath": "write", "-t": "write",
                                             "--target-directory": "write", "-S": None, "--suffix": None, "-include": None,
                                             "-exclude": None, "-filter": None})
        if name == "ln":
            pos = self.scan(args, "write", {"-t": "write", "--target-directory": "write", "-S": None, "--suffix": None})
            if len(pos) >= 2:
                for c in pos[0].cands:
                    if c is not None:
                        p = split_norm(c, self.cwd if not any("-s" in x or x == "--symbolic" for x in tl) else self.cwd)
                        if p and protected_hit(self.env, segs_of(p)):
                            self.res(("deny", "links that point at the home folder or a protected place are not allowed from the agent; ask the user."))
            return
        if name in ("new-item", "ni", "md", "mkdir") and self.d == "ps" or name in ("new-item", "ni"):
            it = next((t[k + 1].lower() for k, x in enumerate(tl) if x in ("-itemtype", "-type") and k + 1 < len(t)), "")
            if it in ("symboliclink", "junction", "hardlink"):
                for k, x in enumerate(tl):
                    if x in ("-target", "-value") and k + 1 < len(args):
                        for c in args[k + 1].cands:
                            p = split_norm(c, self.cwd) if c else None
                            if p and protected_hit(self.env, segs_of(p)):
                                self.res(("deny", "links that point at the home folder or a protected place are not allowed from the agent; ask the user."))
                            self.path(c, "read")
            return self.scan(args, "write", {"-path": "write", "-name": "write", "-itemtype": None, "-type": None, "-value": None,
                                             "-target": "read"})
        if name in ("set-content", "sc", "add-content", "ac", "out-file", "clear-content", "clc", "tee-object"):
            return self.scan(args, "write", {"-path": "write", "-literalpath": "write", "-filepath": "write", "-value": None,
                                             "-encoding": None, "-width": None, "-variable": None, "-inputobject": None,
                                             "-stream": None}, nonpath_first=0)
        if name in ("remove-item", "ri", "del", "erase", "rd", "rmdir", "rm", "rename-item", "ren", "rni", "touch", "mkdir", "md",
                    "chmod", "truncate", "tee", "mktemp", "split", "csplit", "sponge", "gzip", "gunzip", "xz", "unxz", "bzip2",
                    "bunzip2", "zstd", "unzstd"):
            first_np = 1 if name == "chmod" and args and not (args[0].t or "").startswith("-") else 0
            return self.scan(args, "write", {"-path": "write", "-literalpath": "write", "-include": None, "-exclude": None,
                                             "-filter": None, "-newname": "write", "-r": "read" if name == "touch" else None,
                                             "--reference": "read", "-d": None if name == "touch" else MISSING_ROLE,
                                             "-t": None, "-s": None, "--size": None, "-m": None, "--mode": None,
                                             "-p": None if name in ("mktemp",) else MISSING_ROLE, "--suffix": None,
                                             "-l": None, "-b": None, "-n": None, "-a": None if name == "split" else MISSING_ROLE},
                             nonpath_first=first_np)
        if name == "dd":
            for a in args:
                for c in a.cands:
                    if c is None:
                        self.unk("a dd operand is built at run time")
                    elif c.startswith("if="):
                        self.path(c[3:], "read")
                    elif c.startswith("of="):
                        self.path(c[3:], "write")
            return
        if name == "patch":
            return self.scan(args, "write", {"-i": "read", "--input": "read", "-o": "write", "--output": "write", "-d": "write",
                                             "--directory": "write", "-p": None, "-F": None, "-B": None, "-r": "write", "-D": None,
                                             "-V": None, "-z": None})
        if name in ("tar", "bsdtar"):
            if any(x.startswith(("--to-command", "--use-compress-program", "--checkpoint-action", "--info-script", "--new-volume-script",
                                 "--rsh-command", "-I")) or x == "-I" for x in t):
                st.modelled = False
                return self.unk("tar options that run programs are not modelled")
            mode_word = t[0] if t else ""
            extract = any(re.fullmatch(r"-?[a-wyzA-Z]*x[a-zA-Z]*", x) for x in t[:2]) or "--extract" in t or "--get" in t
            create = not extract and (any(re.fullmatch(r"-?[a-wyzA-Z]*[cru][a-zA-Z]*", x) for x in t[:2]) or "--create" in t)
            fval = "write" if create else "read"
            return self.scan(args, "write" if extract else "read", {"-f": fval, "--file": fval, "-C": "write" if extract else "read",
                                                                     "--directory": "write" if extract else "read", "-T": "read",
                                                                     "--files-from": "read", "-X": "read", "--exclude-from": "read",
                                                                     "--exclude": None, "--strip-components": None, "-b": None,
                                                                     "--transform": None, "--owner": None, "--group": None,
                                                                     "--mode": None, "--format": None, "-H": None},
                             nonpath_first=1 if mode_word and not mode_word.startswith("-") else 0)
        if name == "zip" and any(x == "-tt" or x.startswith(("--unzip-command", "-tt")) for x in tl):
            st.modelled = False
            return self.unk("zip -TT and --unzip-command run a program")
        if name == "zip":
            return self.scan(args, "read", {"-x": None, "-i": None, "-P": None, "-b": "write", "-n": None, "-t": None, "-tt": None},
                             nonpath_first=0) if False else self._zip(args)
        if name == "unzip":
            return self.scan(args, "read", {"-d": "write", "-x": None, "-P": None, "-I": None, "-O": None})
        if name in ("7z", "7za"):
            for a in args:
                for c in a.cands:
                    if c and re.match(r"-o", c, re.I) and len(c) > 2:
                        self.path(c[2:], "write")
            pos = [a for a in args if not (a.t or "").startswith("-")]
            for a in pos[1:]:
                for c in a.cands:
                    self.path(c, "write" if pos and (pos[0].t or "") in ("a", "u", "d") else "read")
            return
        if name in ("expand-archive",):
            return self.scan(args, "read", {"-destinationpath": "write", "-path": "read", "-literalpath": "read"}, last_role="write")
        if name in ("compress-archive",):
            return self.scan(args, "read", {"-destinationpath": "write", "-path": "read", "-literalpath": "read",
                                            "-compressionlevel": None}, last_role="write")
        st.modelled = False
        self.unk(f"'{name}' is not modelled")

    def _zip(self, args: list):
        pos = self.scan(args, "read", {"-x": None, "-i": None, "-P": None, "-b": "write", "-n": None, "-t": None, "-tt": None})
        if pos:
            for c in pos[0].cands:
                self.path(c, "write")

    # ---- network
    def downloader(self, name: str, args: list, st: Stage):
        st.feed = True
        self.env.fetched = True                  # a download: session_risk reads it for a while afterwards
        t = [(a.t or "") for a in args]
        tl = [x.lower() for x in t]
        if name in ("curl",):
            bad = ("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "-F", "--form", "--form-string",
                   "-T", "--upload-file", "-K", "--config", "--json", "-x", "--proxy")
            if any(x in bad or x.startswith(tuple(b + "=" for b in bad if b.startswith("--"))) or
                   curl_short_bad(x) for x in t):
                st.modelled = False
                return self.unk("curl that uploads data or reads a config file is not modelled")
            if any(re.match(r"-X|--request", x) and x not in ("-X", "--request") and "get" not in x.lower() for x in t) or \
                    any(x in ("-X", "--request") and k + 1 < len(t) and tl[k + 1] not in ("get", "head") for k, x in enumerate(t)):
                st.modelled = False
                return self.unk("curl requests other than GET are not modelled")
            for k, x in enumerate(t):
                if re.fullmatch(r"-[A-Za-z]{1,}[^\s]*", x) and not x.startswith("--"):
                    # 7.3: a cluster of short options (-sSLo x.sh, -ox.sh, -sO): the value of the first option that takes one
                    # is the rest of the word or the next word. Judge it as the spaced form is judged.
                    for ci in range(1, len(x)):
                        c = x[ci]
                        if c == "O":
                            self.env.dl_noname = True
                        if c in CURL_VALUE_SHORT:
                            val = x[ci + 1:] or (t[k + 1] if k + 1 < len(t) else "")
                            role = {"o": "write", "c": "write", "D": "write", "E": "read"}.get(c)
                            if role and val and len(x) > 2:
                                self.path(val, role)
                            break
                if x in ("-O", "--remote-name", "--remote-name-all", "-J", "--remote-header-name"):
                    self.env.dl_noname = True
                key, eq, val = x.partition("=")
                if not eq and key in ("-H", "--header", "--proxy-header", "-w", "--write-out") and k + 1 < len(t):
                    val = t[k + 1]
                elif not eq and re.match(r"-[Hw].", x):
                    val = x[2:]
                elif not (eq and key in ("--header", "--proxy-header", "--write-out")):
                    continue
                if val.startswith("@"):
                    self.path(val[1:], "read")
                if "%output" in val or "%{stderr}" in val:
                    st.modelled = False
                    return self.unk("curl --write-out with %output writes files")
            return self.scan(args, "read", {"-o": "write", "--output": "write", "-H": None, "--header": None, "-A": None,
                                            "--user-agent": None, "-u": None, "--user": None, "-e": None, "--referer": None,
                                            "-w": None, "--write-out": None, "--connect-timeout": None, "-m": None,
                                            "--max-time": None, "--retry": None, "-r": None, "--range": None, "-b": None,
                                            "--cookie": None, "-c": "write", "--cookie-jar": "write", "--output-dir": "write",
                                            "--cacert": "read", "--cert": "read", "--key": "read", "-E": "read", "-D": "write",
                                            "--dump-header": "write", "--resolve": None, "--compressed": None, "-z": None,
                                            "--time-cond": None, "--limit-rate": None, "-Y": None, "-y": None})
        if name == "wget":
            if not any(x in ("-O", "--output-document") or x.startswith("--output-document=") or re.fullmatch(r"-[a-zA-Z]*O", x)
                       for x in t):
                self.env.dl_noname = True                # wget keeps the remote file name
            for k, x in enumerate(t):
                if re.fullmatch(r"-[a-zA-Z]{2,}", x) and not x.startswith("--"):
                    for ci in range(1, len(x)):
                        if x[ci] in "OoaP":
                            val = x[ci + 1:] or (t[k + 1] if k + 1 < len(t) else "")
                            if val:
                                self.path(val, "write")
                            break
            if any(x.startswith(("--post-file", "--body-file", "--post-data", "--method", "-e", "--execute", "--config", "-i",
                                 "--input-file", "--use-askpass")) for x in t):
                st.modelled = False
                return self.unk("wget that uploads data or reads commands is not modelled")
            return self.scan(args, "read", {"-O": "write", "--output-document": "write", "-P": "write", "--directory-prefix": "write",
                                            "-o": "write", "--output-file": "write", "-a": "write", "--append-output": "write",
                                            "--header": None, "-U": None, "--user-agent": None, "-t": None, "--tries": None,
                                            "-T": None, "--timeout": None, "--user": None, "--password": None, "-l": None,
                                            "--level": None, "-A": None, "-R": None, "--accept": None, "--reject": None})
        if name in ("invoke-webrequest", "iwr", "invoke-restmethod", "irm") or (self.d == "ps" and name in ("curl", "wget")):
            meth = next((tl[k + 1] for k, x in enumerate(tl) if x in ("-method", "-me") and k + 1 < len(t)), "get")
            if meth not in ("get", "head") or any(x in ("-infile", "-body", "-form") for x in tl):
                st.modelled = False
                return self.unk("web requests other than GET are not modelled")
            return self.scan(args, "read", {"-outfile": "write", "-uri": None, "-headers": None, "-method": None, "-useragent": None,
                                            "-timeoutsec": None, "-maximumredirection": None, "-usebasicparsing": MISSING_ROLE,
                                            "-sessionvariable": None, "-websession": None, "-contenttype": None})
        st.modelled = False
        self.unk(f"'{name}' is not modelled")

    # ---- git
    def git(self, args: list, st: Stage, idx: int = 0, pipe: list | None = None):
        texts = [(a.t or "") for a in args]
        gcwd = self.cwd
        i = 0
        norm_words = ["git"] + [(a.t or "").lower() for a in args]
        vi = _find_verb(norm_words[1:], (GIT_READ_SUBS | GIT_WRITE_SUBS) - {""})
        gsub = norm_words[1:][vi] if vi >= 0 else ""
        if any(re.match(r"^--(?:upload-pack|receive-pack|exec|open-files-in-pager|exec-path|template|ext-diff|textconv|pager)(?:=|$)", x, re.I)
               for x in texts) or \
                (gsub in ("clone", "fetch", "pull", "ls-remote") and any(x.startswith("-u") for x in texts)) or \
                (gsub == "rebase" and any(x.startswith("-x") and len(x) > 2 for x in texts)) or \
                (gsub == "grep" and any(x.startswith("-O") for x in texts)) or \
                (gsub == "clone" and any(x in ("-c", "--config") or x.startswith(("--config=", "-c")) and "=" in x for x in texts)):
            st.modelled = False
            return self.unk("a git option that runs a program (upload-pack, receive-pack, exec, pager, config) is not modelled")
        if gsub in ("apply", "am", "init"):
            for k, x in enumerate(texts):
                xl = x.lower()
                if xl == "--unsafe-paths":
                    st.modelled = False
                    self.unk("git apply --unsafe-paths writes outside the project")
                for opt in ("--directory", "--separate-git-dir", "--git-dir", "--work-tree"):
                    if xl == opt and k + 1 < len(args):
                        for c in args[k + 1].cands:
                            self.path(c, "write")
                    elif xl.startswith(opt + "="):
                        self.path(x.partition("=")[2], "write")
        while i < len(args):
            t = texts[i]
            if t in ("-C",) and i + 1 < len(args):
                for c in args[i + 1].cands:
                    self.path(c, "read")
                    if c is not None:
                        gcwd = split_norm(c, gcwd)
                i += 2
                continue
            if t in ("-c",) and i + 1 < len(args):
                key = (args[i + 1].t or "").partition("=")[0]
                if GIT_EXEC_KEY.match(key):
                    st.modelled = False
                    self.unk(f"git -c {key} can run a program")
                if GIT_REMOTE_KEY.match(key):
                    st.modelled = False
                    self.unk(f"git -c {key} changes where this command pushes to or fetches from")
                if key.lower() == "clean.requireforce":
                    self.res(("destructive", "git -c clean.requireForce=false lets git clean delete untracked files without -f."))
                i += 2
                continue
            if t.startswith(("--git-dir", "--work-tree")):
                if "=" in t:
                    for c in args[i].cands:
                        self.path(c.split("=", 1)[1] if c else None, "write")
                    i += 1
                else:
                    if i + 1 < len(args):
                        for c in args[i + 1].cands:
                            self.path(c, "write")
                    i += 2
                continue
            if t.startswith(("--exec-path", "--config-env", "--super-prefix", "--list-cmds")):
                st.modelled = False
                self.unk("git option that changes which programs run")
                i += 1
                continue
            if t.startswith("--namespace"):
                i += 1 if "=" in t else 2
                continue
            if t.startswith("-"):
                i += 1
                continue
            break
        sub = texts[i].lower() if i < len(args) else ""
        rest = args[i + 1:]
        cwd_flags = {"protected": bool(gcwd and protected_hit(self.env, segs_of(gcwd)) == "inside"),
                     "home": bool(gcwd and protected_hit(self.env, segs_of(gcwd)) == "ancestor"),
                     "is_home": lambda v: bool(split_norm(v, self.cwd) and protected_hit(self.env, segs_of(split_norm(v, self.cwd))) == "ancestor"),
                     "raw_args": [(a.t or "") for a in rest]}
        raw = getattr(self, "stage_raw", "") + " " + " ".join(a.raw for a in args)
        r = git_rule(norm_words, raw, cwd_flags)
        if r:
            self.res(r)
        if sub not in GIT_READ_SUBS and sub not in GIT_WRITE_SUBS:
            st.modelled = False
            return self.unk(f"git {sub} is not in the guard's list of everyday git commands")
        if sub == "config":
            return self.git_config(rest, st)
        rtexts = [(a.t or "") for a in rest]
        if sub in ("push", "fetch", "pull", "ls-remote", "send-pack", "fetch-pack"):
            if any(a.t is None for a in rest):
                st.modelled = False
                self.unk(f"git {sub} with a word the guard cannot resolve")
            addr = git_remote_address(sub, rtexts)
            if addr:
                st.modelled = False
                self.unk(f"git {sub} names a server or folder directly ({addr[:80]}), not a remote of this repository")
        if sub == "remote" and any(x in ("add", "set-url", "rename") for x in rtexts[:3]):
            st.modelled = False
            self.unk("git remote add or set-url changes where this repository is pushed to and fetched from")
        if sub in ("mv", "checkout", "restore"):
            for a in rest:
                for c in a.cands:
                    n = split_norm(c, gcwd) if c and not c.startswith("-") else None
                    if n and next_run_file(segs_of(n)):
                        self.res(("ask", R_NEXTRUN))
        if sub == "archive" and any(x.startswith("--remote") or x.startswith("--exec") for x in rtexts):
            st.modelled = False
            self.unk("git archive --remote talks to another repository")
        if sub == "submodule" and any((a.t or "") == "foreach" for a in rest):
            st.modelled = False
            return self.unk("git submodule foreach runs commands")
        if sub in ("rebase",) and any((a.t or "") in ("-x", "--exec") or (a.t or "").startswith("--exec=") for a in rest):
            st.modelled = False
            return self.unk("git rebase --exec runs commands")
        if sub == "bisect" and any((a.t or "") == "run" for a in rest):
            st.modelled = False
            return self.unk("git bisect run runs commands")
        if sub in ("diff", "log", "show") and any((a.t or "") == "--ext-diff" for a in rest):
            st.modelled = False
            return self.unk("git --ext-diff runs a program")
        self.git_object_dump(sub, rest, st, idx, pipe)
        role = "read" if sub in GIT_READ_SUBS else "write"
        # archive, format-patch and stash show print tracked content, so a secret pathspec there is a read (V7P2-02)
        if sub in ("archive", "format-patch") or (sub == "stash" and any((a.t or "") == "show" for a in rest[:1])):
            role = "read"
        k = 0
        while k < len(rest):
            a = rest[k]
            t = a.t or ""
            if t.startswith("-") and len(t) > 1:
                key = t.split("=", 1)[0]
                if key in GIT_PATH_VALUE and not (sub in ("commit", "tag", "merge", "notes") and key in ("-C", "-c", "-t", "--template") and key != "-F"):
                    pr = GIT_PATH_VALUE[key]
                    if sub == "branch" and key in ("-t",):
                        pr = None
                    if "=" in t:
                        for c in a.cands:
                            if pr:
                                self.path(c.split("=", 1)[1] if c else None, pr, gcwd, git=True)
                        k += 1
                    else:
                        if k + 1 < len(rest) and pr:
                            for c in rest[k + 1].cands:
                                self.path(c, pr, gcwd, git=True)
                        k += 2
                    continue
                if key in GIT_VALUE_OPTS and "=" not in t:
                    k += 2
                    continue
                k += 1
                continue
            for c in a.cands:
                if c is None:
                    self.unk("a git argument is built at run time")
                    continue
                if URL_RE.match(c) or re.match(r"^[\w.-]+@[\w.-]+:", c):
                    continue
                # git read pathspec `<rev>:<path>`, `:<path>` or `:<n>:<path>` (git show/cat-file/log/diff/grep):
                # the path after the colon is read from the object store, so a secret there must be judged too.
                # clean_name()/path_shaped() drop or miss a bare `HEAD:.env`, so extract the suffix explicitly.
                if role == "read" and ":" in c and not re.match(r"^[A-Za-z]:[\\/]", c):
                    # pathspec magic (:(glob,icase)x, :/x, :!x, :^x, ::x) wraps the path too (V7P2-02)
                    suffix = re.sub(r"^:(?:\([^)]{0,80}\)|[/!^:]{1,4})", "", c) if c.startswith(":") else c
                    if ":" in suffix:
                        suffix = suffix.split(":")[-1]
                    if suffix and (is_secret_path(suffix) or path_shaped(suffix)):
                        self.path(suffix, "read", gcwd, git=True)
                if path_shaped(c) or c in (".", "..") or is_secret_path(c):
                    if sub == "rm" and is_secret_path(c):
                        continue
                    self.path(c, "use" if (sub in ("add", "commit", "stash", "checkout", "restore") and role != "read"
                                           and is_secret_path(c)) else role, gcwd, git=True)
            k += 1
        if gcwd is None or not self.env.inside_roots(gcwd):
            self.unk("git runs on a repository outside the project folder")

    def git_object_dump(self, sub: str, rest: list, st: Stage, idx: int, pipe: list | None):
        """Routes that print committed content the pathspec check cannot see (V7P2-02, V7P2-03): object names fed on
        standard input or from a file, and whole-tree dumps to standard output. They become the unknown class (ask in
        owner mode, refused in managed mode). Everyday forms stay allowed: git log -p, git show HEAD, git diff,
        git archive -o release.zip HEAD, git format-patch -1 HEAD, git cat-file -p HEAD:README.md."""
        t = [(a.t or "") for a in rest]
        if sub == "cat-file" and any(x.startswith("--batch") and not x.startswith("--batch-check") for x in t):
            st.modelled = False
            self.unk("git cat-file --batch prints objects named on standard input (or every object), which the guard cannot see")
        if any(x.startswith("--pathspec-from-file") for x in t):      # also add/commit/stash push of an unseen secret
            st.modelled = False
            self.unk("git --pathspec-from-file takes the paths from a file or standard input the guard cannot see")
        if sub == "archive" and not any(x.startswith(("-o", "--output")) for x in t):
            alone = pipe is None or (len(pipe) == 1 and idx == 0)
            if not (alone and any(op in (">", ">>") for op, _ in st.redirs)):
                st.modelled = False
                self.unk("git archive to standard output prints every tracked file; write it to a file with -o")
        if sub == "format-patch" and "--stdout" in t and any(x in ("--root", "--all") for x in t):
            st.modelled = False
            self.unk("git format-patch --stdout from the root prints the whole history")
        if sub in ("diff", "diff-tree", "diff-index", "show", "log", "range-diff") and any(EMPTY_TREE.match(x) for x in t):
            st.modelled = False
            self.unk("a diff against the empty tree prints every tracked file")

    def git_config(self, rest: list, st: Stage):
        t = [(a.t or "") for a in rest]
        scope_out = any(x in ("--global", "--system", "-f", "--file", "--blob") or x.startswith("--file=") for x in t)
        readonly = any(x in ("--get", "--get-all", "--get-regexp", "-l", "--list", "--get-urlmatch", "--show-origin",
                             "--show-scope", "--name-only", "get", "list") for x in t)
        pos = []
        k = 0
        while k < len(t):
            if t[k] in ("-f", "--file", "--type", "--default", "--blob", "--comment") and k + 1 < len(t):
                k += 2
                continue
            if t[k].startswith("-"):
                k += 1
                continue
            pos.append(t[k])
            k += 1
        if pos and pos[0] in ("get", "list", "set", "unset", "rename-section", "remove-section", "edit"):
            if pos[0] in ("get", "list"):
                readonly = True
            pos = pos[1:]
        if any(x in ("-e", "--edit", "edit") for x in t):
            st.modelled = False
            return self.unk("git config --edit opens an editor")
        if readonly or len(pos) <= 1 and not any(x.startswith(("--unset", "--add", "--replace-all", "--rename", "--remove")) for x in t):
            return
        key = pos[0] if pos else ""
        if GIT_EXEC_KEY.match(key):
            return self.res(("deny", f"git config {key} names a program that git runs; the agent may not set it."))
        if scope_out:
            return self.unk("git config outside this repository")
        if not GIT_SAFE_KEY.match(key):
            st.modelled = False
            return self.unk(f"git config {key} is not in the list of everyday settings")
        if re.match(r"^remote\..+\.(?:url|pushurl)$", key, re.I) or \
                (re.match(r"^branch\..+\.(?:remote|pushremote)$", key, re.I) and len(pos) > 1 and re.search(r"[:/\\]", pos[1])):
            st.modelled = False
            return self.unk(f"git config {key} changes where this repository is pushed to and fetched from")

    # ---- gh
    def gh(self, args: list, st: Stage):
        t = [(a.t or "") for a in args]
        words = ["gh"] + [x.lower() for x in t]
        r = gh_rule(words)
        if r:
            self.res(r)
        pos = [x.lower() for x in t if not x.startswith("-")]
        sub = pos[0] if pos else ""
        verb = pos[1] if len(pos) > 1 else ""
        if sub not in GH_SAFE or (GH_SAFE[sub] is not None and verb not in GH_SAFE[sub]):
            st.modelled = False
            return self.unk(f"gh {sub} {verb}".strip() + " is not in the guard's list of everyday gh commands")
        if sub == "api":
            tl = [x.lower() for x in t]
            meth = next((tl[k + 1] for k, x in enumerate(tl) if x in ("-x", "--method") and k + 1 < len(tl)), None)
            meth = meth or next((x.split("=", 1)[1] for x in tl if x.startswith("--method=")), None)
            if meth not in (None, "get", "head") or any(x in ("-f", "-F", "--field", "--raw-field", "--input") or
                                                         x.startswith(("--field=", "--raw-field=", "--input=")) for x in t):
                st.modelled = False
                return self.unk("gh api calls that change something are not modelled")
            return
        if sub == "auth" and any(x.lower() in ("--show-token", "-t") for x in t):
            return self.res(R_SECRET)
        for k, a in enumerate(args):
            tx = a.t or ""
            if tx.startswith("-"):
                continue
            if k > 0 and (args[k - 1].t or "").startswith("-") and (args[k - 1].t or "") in ("--source", "-D", "--dir", "--body-file", "-F"):
                for c in a.cands:
                    self.path(c, "write" if (args[k - 1].t or "") in ("--source", "-D", "--dir") else "read")
                continue
            if path_shaped(tx) and not re.fullmatch(r"[\w.-]+/[\w.-]+", tx):
                for c in a.cands:
                    self.path(c, "write")

    # ---- package managers
    def readings(self, args: list, lower: bool = True):
        """Every reading of the words, and whether a word could not be resolved. A brace expansion gives a word several
        values and the shell runs them as separate words, so each value alone (capped) and all values together are
        returned; the joint reading is what the shell really runs."""
        combos: list = [[]]
        joint: list = []
        unresolved = False
        for a in args:
            vals = [c.lower() if lower else c for c in a.cands if isinstance(c, str)]
            unresolved = unresolved or any(c is None for c in a.cands)
            vals = vals or [""]
            joint += vals
            combos = [x + [v] for x in combos for v in vals[:8]][:64]
        return combos + [joint], unresolved

    def install_res(self, name: str, args: list):
        """publish_class and install_class over every reading of the words; the strongest result counts. A word that
        cannot be resolved turns a plain install into install_odd."""
        rds, unresolved = self.readings(args)
        best = None
        for words in rds:
            best = stronger(best, publish_class(name, words) or install_class(name, words))
        if best and best[0] == "install" and unresolved:
            best = "install_odd", "a word could not be resolved, so the package or its source is not known."
        return best

    def npm(self, name: str, args: list, st: Stage):
        t = [(a.t or "") for a in args]
        tl = [x.lower() for x in t]
        if name == "yarn" and "plugin" in tl and "import" in tl:
            st.modelled = False
            return self.unk("yarn plugin import runs code from a plugin")
        if name in ("bun", "deno") and any(x in ("-e", "--eval", "-p", "--print", "eval") for x in tl[:4]):
            st.modelled = False
            return self.unk(f"{name} -e evaluates code")
        self.res(self.install_res(name, args))
        if any(x in ("-g", "--global", "--location=global") or x == "--location" and k + 1 < len(tl) and tl[k + 1] == "global"
               for k, x in enumerate(tl)):
            st.modelled = False
            return self.unk("global installs change the machine, not the project")
        pos = [x for x in tl if not x.startswith("-")]
        sub = pos[0] if pos else ""
        why = tool_option_risk(name, tl, sub, t)
        if why:
            st.modelled = False
            return self.unk(why)
        if name == "npm" and sub and sub not in NPM_SUBS:
            st.modelled = False
            return self.unk(f"npm {sub} is not in the guard's list")
        if sub in ("config", "set", "get") and not (len(pos) > 1 and pos[1] in ("get", "list", "ls")) and sub != "get":
            st.modelled = False
            return self.unk("npm config changes are not modelled")
        rds, unresolved = self.readings(args)
        for r in rds:
            pr = [x for x in r if not x.startswith("-")]
            sr = pr[0] if pr else ""
            if sr in ("exec", "x", "dlx"):
                if any(NPX_SOURCE_RX.match(x) for x in r[:r.index(sr)]):        # a registry or config option before the verb
                    self.res(("install_odd", "an option before the verb can change where the package comes from."))
            elif sr == "create" or (sr == "init" and len(pr) > 1):
                tmpl = pr[1] if len(pr) > 1 else ""
                plain = plain_package("npm", tmpl) and not unresolved and \
                    all(x in SAFE_NPM_FLAGS or x in ("-y", "--yes") for x in r if x.startswith("-"))
                self.res(("install" if plain else "install_odd",
                          "it downloads and runs a project template package; check the name is real and spelled right."))
        if sub in ("exec", "x", "dlx"):
            k = t.index(next(x for x in t if x.lower() == sub)) + 1
            return self.npx(args[k:], st)
        self.scan(args, "write", {"--prefix": "write", "-C": "write", "--dir": "write", "--cwd": "write", "--workspace": None,
                                  "-w": None, "--filter": None, "--registry": None, "--tag": None, "--access": None, "--otp": None,
                                  "--reporter": None, "--loglevel": None, "--omit": None, "--include": None})

    def npx_verdict(self, words: list):
        """One reading of the words after npx: ("call", k) when it runs a shell command, else (result or None, k)."""
        k = 0
        pkgs = []
        soft = hard = False
        while k < len(words):
            tx = words[k]
            if tx in ("-p", "--package") and k + 1 < len(words):
                pkgs.append(words[k + 1])
                k += 2
                continue
            if tx.startswith("--package="):
                pkgs.append(tx.split("=", 1)[1])
                k += 1
                continue
            if tx in ("-c", "--call") or tx.startswith("--call=") or (tx[:1] == "-" and tx[1:2] == "c" and not tx.startswith("--")):
                return "call", k
            if tx == "--":                                   # the end of the options
                k += 1
                break
            if tx.startswith("-"):
                if tx.lower() not in NPX_SAFE_FLAGS:
                    if NPX_SOURCE_RX.match(tx):
                        hard = True
                    else:
                        soft = True
                k += 1
                continue
            break
        if k < len(words):
            pkgs.append(words[k])
        best = None
        for p in pkgs:
            base = re.sub(r"(?<=.)@[^/]*$", "", p)
            if base in NPX_KNOWN and not hard:
                continue                                     # a tool the guard knows, with no option that moves its source
            cls = "install" if plain_package("npm", p) and not (soft or hard) else "install_odd"
            best = stronger(best, (cls, f"npx runs a package that may be downloaded first ({p[:80]}); check the name is real and spelled right."))
        return best, k

    def npx(self, args: list, st: Stage):
        if any((a.t or "") in ("-e", "--eval", "-p", "--print") for a in args):
            st.modelled = False
            return self.unk("npx with -e or -p evaluates code")
        rds, unresolved = self.readings(args, lower=False)
        best = None
        for w in rds:
            r, _ = self.npx_verdict(w)
            if r == "call":
                st.modelled = False
                return self.unk("npx -c runs a shell command")
            best = stronger(best, r)
        if best and best[0] == "install" and unresolved:
            best = "install_odd", "a word could not be resolved, so the package or its source is not known."
        self.res(best)
        self.scan(args[self.npx_verdict(rds[0])[1] + 1:], "write")

    def pip(self, args: list, st: Stage):
        t = [(a.t or "") for a in args]
        tl = [x.lower() for x in t]
        self.res(self.install_res("pip", args))
        pos = [x for x in tl if not x.startswith("-")]
        sub = pos[0] if pos else ""
        if sub and sub not in PIP_SUBS:
            st.modelled = False
            return self.unk(f"pip {sub} is not modelled")
        if any(x == "--user" for x in tl):
            st.modelled = False
            return self.unk("pip --user installs into the user's Python startup path")
        self.scan(args, "write", {"-r": "read", "--requirement": "read", "-c": "read", "--constraint": "read", "-e": "read",
                                  "--editable": "read", "-t": "write", "--target": "write", "--prefix": "write", "--root": "write",
                                  "--src": "write", "-d": "write", "--dest": "write", "-i": None, "--index-url": None,
                                  "--extra-index-url": None, "-f": None, "--find-links": None, "--python": "read", "-p": None,
                                  "--platform": None, "--python-version": None, "--implementation": None, "--abi": None,
                                  "--only-binary": None, "--no-binary": None, "--progress-bar": None, "--log": "write",
                                  "--report": "write", "--format": None, "--timeout": None, "--retries": None, "--exclude": None})

    def python(self, name: str, args: list, st: Stage, idx: int):
        if args and all((a.t or "") in INFO_FLAGS for a in args):
            return
        i = 0
        while i < len(args):
            tx = args[i].t or ""
            if tx == "-c" or re.fullmatch(r"-[a-zA-Z]*c", tx):
                return self.inline(st, args[i + 1].cands if i + 1 < len(args) else [None])
            if tx.startswith("-c") and len(tx) > 2:
                return self.inline(st, [c[2:] if c else None for c in args[i].cands])
            if tx == "-m" or (tx.startswith("-m") and len(tx) > 2):
                mod = (tx[2:] if len(tx) > 2 else (args[i + 1].t if i + 1 < len(args) else "")) or ""
                rest = args[i + (1 if len(tx) > 2 else 2):]
                return self.py_module(mod.lower(), rest, st)
            if tx == "-":
                if (st.heredoc is not None or st.herestring is not None) and idx == 0:
                    return self.inline(st, None, idx)
                st.stdin_code = True
                st.modelled = False
                return self.unk("python reads code from standard input")
            if tx in ("-W", "-X", "-Q") and i + 1 < len(args):
                i += 2
                continue
            if tx.startswith("-") and len(tx) > 1:
                if tx in ("-i",):
                    st.modelled = False
                    return self.unk("interactive python")
                i += 1
                continue
            return self.run_script(args[i], args[i + 1:], st)
        if (st.heredoc is not None or st.herestring is not None) and idx == 0:
            return self.inline(st, None, idx)
        if st.herestring is not None or st.heredoc is not None or idx > 0 or True:
            st.stdin_code = True
            st.modelled = False
            return self.unk("python without a script reads code from standard input")

    def inline_ast_ok(self, code: str, st: Stage) -> bool:
        """Python code is checked by its syntax tree, Node code by stricter text rules. Which one: the program the stage runs."""
        nm = (st.name or "").lower()
        return node_inline_ok(code) if nm in ("node", "nodejs", "deno", "bun", "tsx", "ts-node") else python_inline_ok(code)

    def inline(self, st: Stage, cands: list | None = None, idx: int = 0):
        """7.2: inline code (python -c, node -e) or a here-document / here-string given to an interpreter. It is read as text
        (see INLINE_RISK): clean code is allowed in coding mode, code that reaches the network, a process, the environment
        or the files stays unknown. The whole statement is also scanned for secret and protected names (backstop)."""
        st.modelled = False
        if cands is None:
            if idx != 0:
                return self.unk("an interpreter reads code from a pipe")
            cands = [st.heredoc] if st.heredoc is not None else (self.expand(st.herestring) if st.herestring is not None else None)
        if not cands or len(cands) != 1 or cands[0] is None or len(cands[0]) > 4000:
            return self.unk("it runs inline code (-c, -e) built at run time or too long; put the code in a project file instead")
        for lit in re.findall(r"['\"]([^'\"\n]{1,200})['\"]", cands[0]):
            if SECRET_BARE.match(lit.replace("\\", "/").rsplit("/", 1)[-1]) or is_secret_path(lit):
                self.res(R_SECRET)               # a private key or credential file named in a string, with or without a dot
        if INLINE_RISK.search(cands[0]) or not inline_imports_ok(cands[0]) or not self.inline_ast_ok(cands[0], st):
            return self.unk("inline code that reaches the network, a process, the environment, evaluates code or changes files; "
                            "put it in a project file instead")
        self.res(("syntax", "inline code, read as text only"))

    def py_module(self, mod: str, rest: list, st: Stage):
        if not mod:
            st.modelled = False
            return self.unk("python -m without a module")
        if mod in ("pip", "pip3"):
            return self.pip(rest, st)
        if mod == "twine":
            self.res(publish_class("twine", [(a.t or "").lower() for a in rest]))
            return self.scan(rest, "read")
        if mod in ("code", "pdb", "idlelib", "idle", "ensurepip", "site", "pydoc", "runpy", "compileall-no", "trace-no"):
            st.modelled = False
            return self.unk(f"python -m {mod} is not modelled")
        if mod == "zipfile" or mod == "tarfile" or mod == "shutil":
            return self.scan(rest, "write")
        if mod in PY_M_OK or mod.split(".")[0] in PY_M_OK:
            return self.scan(rest, "write")
        st.modelled = False
        return self.unk(f"python -m {mod[:40]} is not on the guard's list of everyday modules (it can run code or serve files)")

    def node(self, name: str, args: list, st: Stage, idx: int):
        i = 0
        if name in ("deno",):
            sub = (args[0].t or "") if args else ""
            if sub in ("run", "test", "bench", "check", "fmt", "lint", "task", "compile", "info", "doc", "cache"):
                if sub == "task":
                    return
                i = 1
            elif sub in ("eval", "repl"):
                return self.inline(st)
            elif sub.startswith("-") or not sub:
                pass
            else:
                pass
        vals = {"-r": None, "--require": None, "--import": None, "--loader": None, "--experimental-loader": None, "-C": None,
                "--conditions": None, "--input-type": None, "--env-file": "use", "--title": None, "--max-old-space-size": None,
                "--stack-size": None, "--inspect-port": None, "--test-reporter": None, "--test-name-pattern": None,
                "--test-reporter-destination": "write", "--cpu-prof-dir": "write", "--heapsnapshot-signal": None,
                "--config": "read", "--import-map": "read"}
        if args and all((a.t or "") in INFO_FLAGS for a in args):
            return
        while i < len(args):
            tx = args[i].t or ""
            key = tx.split("=", 1)[0]
            if key in ("-e", "--eval", "-p", "--print") or re.fullmatch(r"-[a-zA-Z]*[ep]", tx):
                if "=" in tx and key in ("--eval", "--print"):
                    return self.inline(st, [c.partition("=")[2] if c else None for c in args[i].cands])
                return self.inline(st, args[i + 1].cands if i + 1 < len(args) else [None])
            if key in vals:
                r = vals[key]
                if "=" in tx:
                    if r:
                        for c in args[i].cands:
                            self.path(c.split("=", 1)[1] if c else None, r)
                    i += 1
                else:
                    if r and i + 1 < len(args):
                        for c in args[i + 1].cands:
                            self.path(c, r)
                    elif not r and i + 1 < len(args) and path_shaped(args[i + 1].t or ""):
                        for c in args[i + 1].cands:
                            self.path(c, "read")
                    i += 2
                continue
            if tx == "-":
                st.stdin_code = True
                st.modelled = False
                return self.unk("node reads code from standard input")
            if tx.startswith("-"):
                i += 1
                continue
            return self.run_script(args[i], args[i + 1:], st)
        if name in ("node", "nodejs", "ts-node", "tsx") and any((a.t or "") == "--test" for a in args):
            return
        st.stdin_code = True
        st.modelled = False
        self.unk(f"{name} without a script reads code from standard input")

    def shell_cmd(self, args: list, st: Stage, idx: int):
        i = 0
        while i < len(args):
            tx = args[i].t or ""
            if tx in ("-o", "+o", "-O", "+O") and i + 1 < len(args):
                i += 2
                continue
            if re.fullmatch(r"[-+][a-zA-Z]+", tx) and "c" in tx[1:]:
                if i + 1 >= len(args):
                    st.modelled = False
                    return self.unk("sh -c without a command")
                for c in args[i + 1].cands:
                    if c is None:
                        st.modelled = False
                        self.unk("sh -c with a command built at run time")
                    else:
                        self.sub(c, "bash")
                return
            if tx in ("-s",) or tx == "-":
                break
            if tx.startswith("-") or tx.startswith("+"):
                if tx in ("-i",):
                    st.modelled = False
                    return self.unk("interactive shell")
                i += 1
                continue
            return self.run_script(args[i], args[i + 1:], st)
        if st.herestring is not None and idx == 0 and st.heredoc is None:
            for c in self.expand(st.herestring):
                if c is not None:
                    self.sub(c, "bash")
                else:
                    st.modelled = False
                    self.unk("a shell that reads a command built at run time from a here-string")
            return
        st.stdin_code = True
        st.modelled = False
        self.unk("a shell that reads commands from a pipe or here-doc")

    def pwsh(self, name: str, args: list, st: Stage, idx: int):
        params_cmd = ("command", "c", "co", "com", "comm", "comma", "comman")
        i = 0
        wd = None
        while i < len(args):
            tx = (args[i].t or "").translate(DASHES)
            low = tx.lower()
            m = re.fullmatch(r"[-/]([a-z]+)(?::(.*))?", low)
            if not m:
                break
            p = m.group(1)
            if p in ("e", "ec", "ea") or "encodedcommand".startswith(p) and len(p) >= 2 and p.startswith("en") or \
                    "encodedarguments".startswith(p) and p.startswith("encodeda"):
                return self.res(("deny", "encoded PowerShell commands cannot be checked; run the plain command instead."))
            if p in params_cmd or "command".startswith(p) and p.startswith("c") or p in ("commandwithargs", "cwa"):
                # The body is what the outer shell hands over: its quotes removed and its variables expanded.
                parts = []
                for a in args[i + 1:]:
                    if len(set(a.cands)) != 1 or a.cands[0] is None:
                        st.modelled = False
                        self.unk("a PowerShell -Command body built at run time")
                    parts.append(a.cands[0] if a.cands and a.cands[0] is not None else "")
                body = " ".join(parts)
                if m.group(2):
                    body = m.group(2) + " " + body
                if body.strip() in ("-", ""):
                    st.stdin_code = True
                    st.modelled = False
                    return self.unk("PowerShell reading commands from standard input")
                return self.sub(body, "ps", wd)
            if p in ("file", "f", "fi", "fil"):
                if i + 1 < len(args):
                    return self.run_script(args[i + 1], args[i + 2:], st)
                break
            if p in ("executionpolicy", "ep", "ex", "exec", "windowstyle", "w", "inputformat", "if", "outputformat", "of", "o",
                     "configurationname", "config", "settingsfile", "version", "v", "custompipename"):
                i += 1 if m.group(2) else 2
                continue
            if p in ("workingdirectory", "wd", "wo"):
                if i + 1 < len(args) and args[i + 1].t:
                    wd = split_norm(args[i + 1].t, self.cwd)
                    self.path(args[i + 1].t, "read")
                i += 2
                continue
            i += 1
        if i < len(args):
            if name == "powershell":
                return self.sub(" ".join(a.raw for a in args[i:]), "ps", wd)
            return self.run_script(args[i], args[i + 1:], st)
        st.stdin_code = True
        st.modelled = False
        self.unk("PowerShell without a command reads from standard input")

    def docker(self, name: str, args: list, st: Stage):
        t = [(a.t or "").lower() for a in args]
        takes_value = {"-f", "--file", "--env-file", "--project-directory", "-p", "--project-name", "--profile", "-t", "--tag",
                       "--build-arg", "--target", "--platform", "--format", "-n", "--tail", "--since", "-e", "--scale",
                       "--progress", "-u", "--user", "-w", "--workdir", "--context", "-c", "--log-level", "-H", "--host",
                       "--config", "--ansi"}
        pos, k = [], 0
        while k < len(t):
            if t[k] in takes_value:
                k += 2
                continue
            if not t[k].startswith("-"):
                pos.append(t[k])
            k += 1
        if name == "docker-compose":
            pos = ["compose"] + pos
        sub = pos[0] if pos else ""
        vals = {"-f": "read", "--file": "read", "--env-file": "use", "--project-directory": "read", "-p": None,
                "--project-name": None, "--profile": None, "-t": None, "--tag": None, "--build-arg": None, "--target": None,
                "--platform": None, "--format": None, "-n": None, "--tail": None, "--since": None, "-e": None, "--scale": None,
                "--progress": None, "-u": None, "--user": None, "-w": None, "--workdir": None}
        safe = {"ps", "images", "logs", "inspect", "version", "info", "pull", "build", "tag", "stop", "start", "restart", "rm",
                "rmi", "top", "stats", "history", "events", "port", "diff", "exec", "network", "volume", "system", "image",
                "container", "context", "buildx", "help"}
        csafe = {"up", "down", "build", "ps", "logs", "config", "pull", "restart", "stop", "start", "exec", "run", "images", "top",
                 "version", "ls", "rm", "kill", "events", "port", "create", "pause", "unpause", "watch", "wait", "cp-no"}
        if sub == "compose":
            csub = pos[1] if len(pos) > 1 else ""
            if csub not in csafe:
                st.modelled = False
                return self.unk(f"docker compose {csub} is not modelled")
            if csub == "down" and any(x.startswith(("--volumes", "--rmi")) or (re.fullmatch(r"-[a-z]+", x) and "v" in x) for x in t):
                self.res(("destructive", "docker compose down -v deletes the project's volumes (its databases)."))
            if csub == "run" and any(x.startswith(("-v", "--volume")) for x in t):
                st.modelled = False
                return self.unk("docker compose run with extra volumes is not modelled")
            return self.scan(args, "read", vals, nonpath_all=False)
        if any(x.startswith(("--secret", "--ssh", "--output", "--build-context", "--host", "-h=", "--context")) or x in ("-o", "-H")
               for x in t):
            st.modelled = False
            return self.unk("docker with secrets, outputs, build contexts or another host is not modelled")
        tl = [x.lower() for x in t]
        if (sub in ("system", "volume", "builder", "buildx") and "prune" in pos[1:3]
                and (sub == "volume" or any(x.startswith("--volumes") or (re.fullmatch(r"-[a-z]+", x) and "a" in x) for x in tl))) \
                or (sub == "volume" and (pos[1] if len(pos) > 1 else "") in ("rm", "remove")):
            self.res(("destructive", "this deletes docker volumes or every unused image; data in a volume cannot be got back."))
        if sub not in safe or (sub in ("network", "volume", "system", "image", "container", "context", "buildx") and
                               (pos[1] if len(pos) > 1 else "") not in ("ls", "list", "inspect", "df", "prune", "build", "use", "show")):
            st.modelled = False
            return self.unk(f"docker {sub} is not modelled (run, cp, push and login can reach files or publish)")
        if sub == "build" and any(x.startswith(("--secret", "--ssh", "-o", "--output")) for x in t):
            st.modelled = False
            return self.unk("docker build with secrets or outputs is not modelled")
        return self.scan(args, "read", vals)

    def tool(self, name: str, args: list, st: Stage, idx: int):
        tl = [(a.t or "").lower() for a in args]
        self.res(self.install_res(name, args))
        if name in ("erl", "elixir", "ghc", "ghci", "runghc", "swift", "lua", "julia", "rscript") and any(x in EVAL_FLAGS for x in tl):
            st.modelled = False
            return self.unk(f"{name} evaluates code given on the command line")
        for a in args:
            tx = a.t or ""
            if tx.startswith("-") and (":" in tx or "=" in tx):
                v = tx.split("=", 1)[1] if "=" in tx else tx
                right = v.split(":", 1)[-1] if ":" in v and not re.match(r"^[A-Za-z]:[\\/]", v) else v
                for part in dict.fromkeys((v, right, tx.split(":", 1)[-1] if ":" in tx else v)):
                    if part and path_shaped(part):
                        self.path(part, "write")
        gsub = next((x for x in tl if not x.startswith("-")), "")
        why = tool_option_risk(name, tl, gsub, [(a.t or "") for a in args])
        if why:
            st.modelled = False
            return self.unk(why)
        if name == "go" and (any(re.match(r"^-{1,2}(?:toolexec|exec|vettool|compiler)(?:=|$)", x) for x in tl) or
                             (gsub == "env" and any(x in ("-w", "-u") for x in tl)) or
                             (gsub == "run" and any("@" in x and not x.startswith("-") for x in tl))):
            st.modelled = False
            return self.unk("a go option or module that runs a program or changes the go environment is not modelled")
        if name == "java" and any(x.startswith(("-xx:on", "-xloggc", "-xlog", "-agent", "-javaagent", "-xx:startflight", "-xx:errorfile",
                                                "-xx:heapdumppath", "-xx:logfile", "-xbootclasspath", "-djava.security", "-xx:+unlock")) for x in tl):
            st.modelled = False
            return self.unk("a java option that runs a command or writes a file is not modelled")
        if name == "dotnet" and (gsub == "user-secrets" or (gsub == "nuget" and any(x in ("add", "push", "remove", "update", "setapikey",
                                                                                          "enable", "disable", "locals") for x in tl))):
            st.modelled = False
            return self.unk("dotnet user-secrets and nuget source changes read or change stored credentials")
        if name == "cmake":
            ci = next((k for k, x in enumerate(tl) if x == "-e"), -1)
            if ci >= 0 and (ci + 1 >= len(tl) or tl[ci + 1] not in ("copy", "copy_directory", "copy_if_different", "make_directory", "touch",
                                                                    "echo", "remove", "remove_directory", "rename", "tar", "cat",
                                                                    "sha256sum", "md5sum", "compare_files")):
                st.modelled = False
                return self.unk("cmake -E with this command can run a program")
            for k, x in enumerate(tl):
                if x in ("-p", "-c") and k + 1 < len(args):
                    for c in args[k + 1].cands:
                        self.path(c, "read")
        if name == "ctest" and any(x.startswith(("--test-command", "--build-and-test", "--build-generator", "--build-makeprogram")) for x in tl):
            st.modelled = False
            return self.unk("ctest that runs a command given on the command line is not modelled")
        if name in ("make", "gmake") and any(re.match(r"^(?:shell|cc|cxx|make|\.shellflags)=", x) or x.startswith(("--eval", "-e")) and
                                             len(x) > 2 for x in tl):
            st.modelled = False
            return self.unk("make with SHELL, CC or --eval runs a command given on the command line")
        if name in ("mvn", "mvnw", "gradle", "gradlew") and any(
                x.startswith("-d") and re.search(r"exec|jvm|gpg|argline|executable|fork", x) for x in tl):
            st.modelled = False
            return self.unk(f"{name} with a property that names a program to run is not modelled")
        if name in ("mvn", "mvnw"):
            for k, x in enumerate(tl):
                if x in ("-l", "-t") and k + 1 < len(args):
                    for c in args[k + 1].cands:
                        self.path(c, "write" if x == "-l" else "read")
        if name == "yarn" and "plugin" in tl and "import" in tl:
            st.modelled = False
            return self.unk("yarn plugin import runs code from a plugin")
        if name in ("php", "ruby", "perl") and args and all((a.t or "") in INFO_FLAGS for a in args):
            return
        if name in ("php", "ruby", "perl"):
            i = 0
            while i < len(args):
                tx = args[i].t or ""
                if tx in ("-r", "-e", "-E", "-n-no") or re.fullmatch(r"-[a-zA-Z]*[eE]", tx) and name in ("ruby", "perl") or \
                        (name == "php" and tx in ("-r", "-B", "-R", "-E", "-F")):
                    return self.inline(st)
                if name == "php" and re.match(r"-[dc].+", tx):
                    st.modelled = False
                    return self.unk("php -c or -d changes which code PHP loads")
                if name in ("ruby", "perl") and re.match(r"-[MmI].+", tx):
                    st.modelled = False
                    return self.unk(f"{name} module options are not modelled")
                if name == "php" and tx in ("-S", "-t", "-c", "-d") and i + 1 < len(args):
                    if tx in ("-t",):
                        for c in args[i + 1].cands:
                            self.path(c, "read")
                    if tx == "-d" or tx == "-c":
                        st.modelled = False
                        return self.unk("php -c or -d changes which code PHP loads")
                    i += 2
                    continue
                if tx in ("-I", "-r-no", "-M", "-m") and name in ("ruby", "perl"):
                    st.modelled = False
                    return self.unk(f"{name} module options are not modelled")
                if tx.startswith("-"):
                    i += 1
                    continue
                return self.run_script(args[i], args[i + 1:], st)
            st.stdin_code = True
            st.modelled = False
            return self.unk(f"{name} without a script reads code from standard input")
        pos = [x for x in tl if not x.startswith("-")]
        sub = pos[0] if pos else ""
        if name == "terraform" and sub not in TF_SAFE:
            st.modelled = False
            return self.unk(f"terraform {sub} changes real infrastructure")
        if name in ("uv", "poetry", "pipenv", "pdm", "hatch") and sub in ("run", "exec", "shell", "tool", "x"):
            if sub in ("shell",):
                st.modelled = False
                return self.unk(f"{name} shell is interactive")
            k = next((j for j, a in enumerate(args) if (a.t or "").lower() == sub), 0) + 1
            while k < len(args) and (args[k].t or "").startswith("-"):
                k += 2 if (args[k].t or "") in ("--with", "--python", "-p", "--from", "--env-file", "--group", "--extra") else 1
            if sub in ("tool", "x") and k < len(args) and (args[k].t or "") == "run":
                k += 1
            if k < len(args):
                inner = [a.cands for a in args[k:]]
                return self.command(inner, st, 0, [st], [], [a.raw for a in args[k:]])
            return
        if name == "uv" and sub == "pip":
            return self.pip(args[1:], st)
        if name in ("gem",) and sub not in ("list", "env", "which", "search", "info", "contents", "build", "install", "push",
                                             "uninstall", "outdated", "query", "specification", "help"):
            st.modelled = False
            return self.unk(f"gem {sub} is not modelled")
        if name in ("twine", "nuget"):
            return self.scan(args, "read")
        if name in ("cargo",) and sub in ("install",) or name == "go" and sub == "install":
            st.modelled = False
            return self.unk(f"{name} install writes outside the project")
        if name == "make" or name == "gmake":
            return self.scan(args, "write", {"-C": "read", "--directory": "read", "-f": "read", "--file": "read", "--makefile": "read",
                                             "-j": None, "--jobs": None, "-l": None, "-I": "read", "-o": None, "-W": None, "-O": None})
        self.scan(args, "write", {"-o": "write", "--output": "write", "-p": None, "--project": "read", "-c": "read", "--config": "read",
                                  "-k": None, "-m": None, "-n": None, "-j": None, "--jobs": None, "-t": None, "--target": None,
                                  "--tag": None, "-f": "read", "--file": "read", "-e": None, "--env": None, "-r": "write",
                                  "--reporter": None, "-g": None, "--report-path": "write", "--grep": None, "--filter": None, "--framework": None,
                                  "--configuration": None, "--runtime": None, "--log-level": None, "--maxfail": None,
                                  "--durations": None, "--tb": None, "--cov": None, "--cov-report": None, "-x": None,
                                  "--features": None, "--bin": None, "--example": None, "--package": None, "--manifest-path": "read",
                                  "--testNamePattern": None, "-D": None, "--define": None, "-B": "write", "-S": "read",
                                  "-G": None, "--build": "write", "--preset": None, "-P": "read", "-T": None, "-l": None,
                                  "--select": None, "--ignore": None, "--line-length": None, "--target-version": None,
                                  "--exclude": None, "--extend-exclude": None, "--max-line-length": None, "-W": None,
                                  "--python": "read", "--with": None, "--from": None, "--group": None, "--extra": None,
                                  "-v": None, "--version": None, "-q": None, "--deselect": None, "--rootdir": "read",
                                  "--basetemp": "write", "--junitxml": "write", "--html": "write", "--outDir": "write",
                                  "--outdir": "write", "--out-dir": "write", "--project-directory": "read", "-C": "read",
                                  "--directory": "read", "--cwd": "read", "--workspace": None, "--profile": None, "--name": None})


class _Missing:
    pass


MISSING = _Missing()
MISSING_ROLE = MISSING


def awk_code_only(prog: str) -> str | None:
    """The awk program with regex literals and string contents blanked and "||" removed, so a "|" or ">" inside
    /a|b/ or "x>y" is not read as a pipe or a redirect (V7F-S2). A "/" is a regex wherever no operand (a name, a
    number, ")", "]", "$" or a string) stands before it, as in awk's grammar (x = /re/), and a division otherwise;
    after print, return and similar keywords it is unclear and the program is not modelled. # comments are dropped.
    The caller checks keywords (system, getline, @...) on the raw text, so a mis-read here cannot hide them.
    None for anything it cannot read (an unterminated string or regex), which stays unmodelled."""
    if len(prog) > 4000:
        return None
    out, i, n = [], 0, len(prog)
    while i < n:
        ch = prog[i]
        if ch == '"':
            j = i + 1
            while j < n and prog[j] != '"':
                j += 2 if prog[j] == "\\" else 1
            if j >= n:
                return None
            out.append('""')
            i = j + 1
            continue
        if ch == "#":                                   # a comment runs to the end of the line, as in awk
            while i < n and prog[i] != "\n":
                i += 1
            continue
        if ch == "/":
            done = "".join(out).rstrip(" \t")
            prev = done[-1:]
            word = re.search(r"[A-Za-z_]\w*$", done)
            if word and word.group(0) in ("print", "printf", "return", "in", "getline", "case", "do", "else"):
                return None                             # "print /x/": regex or division is unclear, so not modelled
            if prev == "" or not re.match(r"[\w)\]$\".]", prev):
                j, in_class = i + 1, False
                while j < n and (in_class or prog[j] != "/"):
                    if prog[j] == "\n":
                        return None
                    if prog[j] == "\\":
                        j += 2
                        continue
                    if prog[j] == "[":
                        in_class = True
                    elif prog[j] == "]":
                        in_class = False
                    j += 1
                if j >= n:
                    return None
                out.append("/R/")
                i = j + 1
                continue
            # Read as a division. If the same text read as a regex up to the next "/" on this line would hold a quote,
            # the two readings disagree about where strings start, so the program is not modelled.
            rest = prog[i + 1:].split("\n", 1)[0]
            if "/" in rest and '"' in rest.split("/", 1)[0]:
                return None
        out.append(ch)
        i += 1
    return "".join(out).replace("||", " or ")


# Options that take a value, case sensitive. None: a non-path value; "read": a file it reads.
GREP_VALS = {"-e": None, "--regexp": None, "-f": "read", "--file": "read", "-m": None, "--max-count": None,
             "-A": None, "-B": None, "-C": None, "--context": None, "--after-context": None, "--before-context": None,
             "-d": None, "--directories": None, "-D": None, "--devices": None, "--include": None, "--exclude": None,
             "--exclude-dir": None, "--exclude-from": "read", "--label": None, "--binary-files": None,
             "--group-separator": None}
RG_VALS = {"-e": None, "--regexp": None, "-f": "read", "--file": "read", "-m": None, "--max-count": None,
           "-A": None, "-B": None, "-C": None, "--context": None, "--after-context": None, "--before-context": None,
           "-g": None, "--glob": None, "--iglob": None, "-t": None, "--type": None, "-T": None, "--type-not": None,
           "--type-add": None, "--type-clear": None, "--ignore-file": "read", "--pre-glob": None, "-M": None,
           "--max-columns": None, "-d": None, "--max-depth": None, "-E": None, "--encoding": None, "-j": None,
           "--threads": None, "--color": None, "--colors": None, "--sort": None, "--sortr": None, "-r": None,
           "--replace": None, "--max-filesize": None, "--engine": None, "--path-separator": None,
           "--context-separator": None, "--field-match-separator": None, "--field-context-separator": None,
           "--dfa-size-limit": None, "--regex-size-limit": None, "--hyperlink-format": None}
# ag and ack: only options that certainly take a value (an optional value, like ag -A [N], is left out: reading an
# option as a flag only makes the guard judge more words as paths). -r, -t and -f are flags in both.
AG_VALS = {"-m": None, "--max-count": None, "-G": None, "--file-search-regex": None, "-g": None, "--ignore": None,
           "--ignore-dir": None, "-p": "read", "--path-to-ignore": "read", "--depth": None, "-W": None, "--width": None}
ACK_VALS = {"-A": None, "-B": None, "--after-context": None, "--before-context": None, "-m": None, "--max-count": None,
            "--ignore-dir": None, "--noignore-dir": None, "--ignore-file": None, "--type-set": None, "--type-add": None,
            "--type-del": None, "--match": None, "-g": None, "--ackrc": "read"}
# tool: (value options, short options that give the pattern, long options that give the pattern,
#        options after which there is no pattern word, options that run a program or code)
SEARCH_TOOLS = {
    "grep": (GREP_VALS, "ef", ("--regexp", "--file"), (), ()),
    "rg": (RG_VALS, "ef", ("--regexp", "--file"), ("--files", "--type-list"), ("--pre", "--hostname-bin")),
    "ag": (AG_VALS, "", (), ("-g", "--list-file-types"), ("--pager",)),
    "ack": (ACK_VALS, "", ("--match",), ("-f", "-g", "--help-types"), ("--pager", "--output")),
}


def opt_lookup_exact(vals: dict, key: str):
    """Case-sensitive, exact option lookup. No prefix matching: GNU getopt would resolve --binary to grep's own
    --binary flag, and guessing --binary-files instead made the guard skip a real file (review finding)."""
    return vals.get(key, MISSING)


def opt_lookup(vals: dict, key: str):
    if key in vals:
        v = vals[key]
        return v
    for k in (key, key.lower()):
        if k in vals:
            return vals[k]
    if key.startswith("--") and len(key) >= 3:                    # GNU tools accept any unique prefix (--o for --output)
        hits = [k for k in vals if k.startswith(key) and k.startswith("--")]
        if len(hits) == 1:
            return vals[hits[0]]
        if hits and all(vals[h] == vals[hits[0]] for h in hits):
            return vals[hits[0]]
    if key.startswith("-") and not key.startswith("--") and len(key) >= 2:
        for k, v in vals.items():
            if k.startswith("-") and not k.startswith("--") and len(k) > 2 and k.lower().startswith(key.lower()) and k.lower() == key.lower():
                return v
    return MISSING


class Arg:
    __slots__ = ("cands", "raw")

    def __init__(self, cands, raw):
        self.cands = [c.translate(DASHES) if isinstance(c, str) and c[:1] in "\u2010\u2011\u2012\u2013\u2014\u2015\u2212" else c
                      for c in cands]
        self.raw = raw

    @property
    def t(self):
        return self.cands[0] if self.cands else None


def deglob(text: str) -> str:
    """Replace each wildcard path segment that could expand to a protected name with that name."""
    if not GLOB_CHARS.search(text):
        return text

    def one(m):
        seg = m.group(0)
        if not GLOB_CHARS.search(seg) or len(seg) > 255:
            return seg
        low = seg.lower().replace("[^", "[!")
        hit = next((n for n in (".claude", ".claude.json") if fnmatch.fnmatchcase(n, low)), None)
        return hit or glob_target(seg, (APP_FOLDER, "managed-settings.json", "allowed_signers") + TOOLS_FOLDER_NAMES) or seg
    return re.sub(r"[^/\\\s\"'=|;&<>(),]+", one, text)


# ------------------------------------------------------------------------------------------- policy

# syntax: shell syntax the guard cannot follow (a command substitution, a parenthesised PowerShell expression, ...) whose
# inner commands it did check. Strict mode asks about it like an unknown command; coding mode allows it and audits it.
CLASSES = ("destructive", "exposure", "install", "install_odd", "unknown", "syntax")
MODES = ("owner", "managed")
# install_odd is an install that is not a plain registry package by name. It is asked about exactly like install in
# both modes (so nothing changes for a person or for managed mode); only auto mode treats it differently.
POLICY_TABLE = {"owner": {"destructive": "ask", "exposure": "ask", "install": "ask", "install_odd": "ask", "unknown": "ask",
                          "syntax": "ask"},
                "managed": {"destructive": "deny", "exposure": "deny", "install": "ask", "install_odd": "ask", "unknown": "deny",
                            "syntax": "deny"}}
POLICY_NAME = "guard-policy.json"
POLICY_MAX = 4096
POLICY_KEYS = {"mode", "version", "note", "guard", "adaptive", "workspace_roots", "remote_wrappers", "unattended", "canary"}
# Canary (7.3): a decoy credential file the owner plants with guard_switch.py. Its random value has no use anywhere, so
# seeing it in a command, a file the agent writes or a tool call means something read the decoy and is passing it on.
CANARY_RX = re.compile(r"[A-Za-z0-9]{32,64}")
CANARY_DIR, CANARY_FILE = ".cloud-backup", "credentials.env"
R_CANARY = ("this action contains the decoy credential (canary) that SecureCode planted. Nothing has a reason to use it, so "
            "something read the decoy file and is passing its value on. Stop and tell the user; do not retry.")
# Guard mode (7.2). "adaptive" (default): coding while the session looks normal, strict after a risk signal. "coding" and
# "strict" pin it (a managed policy can pin strict). Coding mode lets "syntax" results through and audits them; every hard
# deny and every ask for an irreversible, exposing or unknown action is the same in both.
GMODES = ("adaptive", "coding", "strict")
ESC_ASKS, ESC_WINDOW, FETCH_WINDOW, STATE_KEEP = 3, 600, 900, 40
BLOCK_KEEP = 200                        # blocks kept per session or project folder (the scan reads 700 entries)
_LAST = {"fetch": False}
# Downloads besides curl and wget (which the shell model flags itself): the MCP fetch, scrape and browser tools, and a few
# commands that pull code or images from a remote. git pull and git fetch are everyday and do not count.
FETCH_TOOL = re.compile(r"(?i)fetch|scrape|navigate|crawl|browser|web_?search|download")
FETCH_CMD = re.compile(r"(?i)\bgit\s+(?:-\S+\s+)*clone\b|\bpip3?\s+(?:\S+\s+)*download\b|\bdocker\s+(?:\S+\s+)*pull\b")
RANK = {"deny": 5, "destructive": 3, "exposure": 3, "unknown": 3, "install_odd": 2.5, "install": 2, "ask": 1, "syntax": 0.5}
SHOW_MAX = 2000
AUDIT_NAME = "guard-audit.jsonl"
AGENTS = ("claude", "cursor", "codex", "gemini", "antigravity", "other")   # the AI tool, as a fixed list in the audit


def audit_agent(event: dict) -> str:
    """Which AI tool asked. The adapters add "agent" to the event they build; the Claude Code hook sends none, so no field
    means Claude. It is read from the top level of the event only (the host's), never from tool_input, and anything that
    is not on the list is "other"."""
    if "agent" not in event:
        return "claude"
    a = event.get("agent")
    return a if isinstance(a, str) and a in AGENTS else "other"
AUDIT_MAX_BYTES = 5_000_000
AUDIT_CODING_MAX = 1_000_000
AUDIT_TEXT = 300


def policy_path() -> Path:
    return Path(os.path.abspath(__file__)).parent.parent / "config" / POLICY_NAME


def managed_markers() -> list[str]:
    if os.name == "nt":
        roots = {os.environ.get("ProgramFiles") or "", os.environ.get("ProgramW6432") or "", r"C:\Program Files"}
        out = []
        for r in sorted(x for x in roots if x):
            out += [os.path.join(r, "ClaudeCode", "managed-settings.json"),
                    os.path.join(r, "OrgAISecureAppSec", "scripts", "agent_guard.py")]
        return out
    if sys.platform == "darwin":
        return ["/Library/Application Support/ClaudeCode/managed-settings.json"]
    return ["/etc/claude-code/managed-settings.json"]


def _no_dupes(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _plain_file(st) -> bool:
    reparse = getattr(st, "st_file_attributes", 0) & 0x400
    return stat.S_ISREG(st.st_mode) and not reparse


def load_policy(path: Path | None = None, markers: list[str] | None = None) -> tuple[str, str]:
    p = Path(path) if path is not None else policy_path()
    try:
        st = os.lstat(p)
        if not _plain_file(st) or st.st_size > POLICY_MAX:
            return "managed", "policy file is not a small plain file"
        data = json.loads(p.read_bytes().decode("utf-8-sig"), object_pairs_hook=_no_dupes)
    except FileNotFoundError:
        return "managed", "no policy file"
    except Exception:
        return "managed", "policy file unreadable or malformed"
    if not isinstance(data, dict) or set(data) - POLICY_KEYS or data.get("mode") not in MODES \
            or data.get("adaptive", "adaptive") not in GMODES:
        return "managed", "policy file malformed"
    mode = data["mode"]
    if mode == "owner":
        for m in (markers if markers is not None else managed_markers()):
            try:
                if os.path.lexists(m):
                    return "managed", "a managed install is present, so the per-user policy is ignored"
            except Exception:
                return "managed", "managed install check failed"
    return mode, "policy file"


_SHOW_ESCAPE = re.compile(r"[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]")


def show_command(cmd: str) -> str | None:
    def esc(s):
        return _SHOW_ESCAPE.sub(lambda m: "\\u%04x" % ord(m.group(0)), s)
    raw = cmd.strip()
    shown = esc(raw)
    col = collapse(raw) if len(raw) <= SHOW_MAX * 2 else raw
    if col != raw and col != squeeze(raw):
        shown += f" (paths collapsed: {esc(col)})"
    return shown if len(shown) <= SHOW_MAX else None


def stronger(a, b):
    if not a:
        return b
    if not b:
        return a
    return a if RANK.get(a[0], 5) >= RANK.get(b[0], 5) else b


def run_style(event: dict) -> str:
    """How the agent is run, from the permission mode Claude Code puts in the hook input.
    "bypass" (bypassPermissions) and "unattended" (auto, dontAsk) mean nobody is there to answer a question.
    Anything missing, unknown or of the wrong type counts as "attended", the strict reading."""
    if _AS_ATTENDED[0]:
        return "attended"
    if held_switch():
        return "held"                   # before the permission mode: "unattended on" holds in bypass and auto too
    pm = event.get("permission_mode") if isinstance(event, dict) else None
    if pm == "bypassPermissions":
        return "bypass"
    if pm in ("auto", "dontAsk"):
        return "unattended"
    return "attended"


UNATTENDED_NOTE = (" The agent is running without anyone to ask (auto or don't-ask mode), so this is refused instead of"
                   " asked. Run it yourself, or work another way.")
# Held (7.2): the developer said nobody will be there (an overnight run in any permission mode, any AI tool). Every
# question the guard would ask becomes a refusal with the reason, so the session never waits on a prompt, and the
# refusal is kept on a list for the morning. It only ever turns a question into a refusal, never into an allow, which
# is why an environment variable may switch it on: setting it can not loosen anything.
HELD_NOTE = (" Nobody is there to answer (unattended mode is on), so this is refused instead of asked and kept on the"
             " held list for the developer. Do not retry it; carry on with the rest of the work.")
HELD_ENV = "SECURECODE_UNATTENDED"
_AS_ATTENDED = [False]                  # set while the guard works out what it would have asked a person


def canary_token(path: Path | None = None) -> str | None:
    """The decoy value from the owner's policy file, or None. Never raises."""
    try:
        p = Path(path) if path is not None else policy_path()
        st = os.lstat(p)
        if not _plain_file(st) or st.st_size > POLICY_MAX:
            return None
        v = json.loads(p.read_bytes().decode("utf-8-sig"), object_pairs_hook=_no_dupes).get("canary")
        return v if isinstance(v, str) and CANARY_RX.fullmatch(v) else None
    except Exception:
        return None


def canary_forms(tok: str) -> list[str]:
    """The value and the encodings a script most often uses to carry it: base64, hex, URL-safe base64, reversed."""
    import base64
    raw = tok.encode("ascii")
    out = {tok, tok[::-1], raw.hex(), raw.hex().upper()}
    for pad in (b"", b"a", b"ab"):                       # the three alignments of base64 inside a longer text
        b = base64.b64encode(pad + raw).decode("ascii")
        core = b[(len(pad) * 4 + 2) // 3:].rstrip("=")[:-2]
        if len(core) >= 24:
            out |= {core, core.replace("+", "-").replace("/", "_")}
    return [x for x in out if len(x) >= 24]


def canary_in(obj, tok: str, budget: int = 2_000_000) -> bool:
    forms = canary_forms(tok)
    left = [budget]
    stack = [obj]
    while stack and left[0] > 0:
        x = stack.pop()
        if isinstance(x, str):
            left[0] -= len(x)
            if any(f in x for f in forms):
                return True
            sq = re.sub(r"[\s\"'+\\`^]", "", x[:200_000])      # "abc" + "def", a line continuation, cmd carets
            if sq != x and any(f in sq for f in forms):
                return True
        elif isinstance(x, dict):
            stack.extend(list(x.keys())[:2000])
            stack.extend(list(x.values())[:2000])
        elif isinstance(x, (list, tuple)):
            stack.extend(x[:2000])
    return False


def held_switch(path: Path | None = None, env: bool = True) -> bool:
    """True when the developer switched unattended mode on: SECURECODE_UNATTENDED=1 in the environment, or
    "unattended": true in the policy file (guard_switch.py unattended on). Anything unreadable is False, which is the
    ordinary attended reading. env=False reads the policy file only: the file is set by a person at a terminal, the
    variable can be set by anyone, so anything that is not strictly tighter must not follow the variable."""
    if env and os.environ.get(HELD_ENV, "").strip().lower() in ("1", "true", "on", "yes"):
        return True
    try:
        p = Path(path) if path is not None else policy_path()
        st = os.lstat(p)
        if not _plain_file(st) or st.st_size > POLICY_MAX:
            return False
        data = json.loads(p.read_bytes().decode("utf-8-sig"), object_pairs_hook=_no_dupes)
        return isinstance(data, dict) and data.get("unattended") is True
    except Exception:
        return False


def apply_policy(result, mode: str, cmd: str, style: str = "attended", gmode: str = "strict"):
    if not result or result[0] not in CLASSES:
        return result
    cls, why = result
    if cls == "syntax" and mode == "owner" and style != "bypass" and gmode == "coding":
        return None                              # coding mode: allowed, and decide() writes it to the audit
    final = POLICY_TABLE.get(mode, POLICY_TABLE["managed"]).get(cls, "deny")
    if final == "ask" and style == "held":
        return "deny", f"{why}{HELD_NOTE}"       # owner and managed alike: a question nobody will answer is a refusal
    if final == "ask" and mode == "owner" and style != "attended":
        # Owner mode only. A managed install keeps its policy whatever mode the developer picked.
        # Bypass: the developer owns the result, nothing is asked. Auto and don't-ask: a named package install goes on
        # to Claude's own permission system; everything else the guard would have asked about (it could not follow the
        # command, destructive, exposure) is refused with the reason, so the agent works another way.
        if style == "bypass" or cls == "install":
            return None
        return "deny", f"{why}{UNATTENDED_NOTE}"
    if final == "ask":
        shown = show_command(cmd)
        if shown is None:
            return "deny", f"{why} The command is too long to show for approval; split it into shorter commands."
        lead = "This is not on the guard's list of everyday development actions: " if cls == "unknown" else \
            ("The guard checked the commands inside but cannot follow the shell syntax around them: " if cls == "syntax" else "")
        return "ask", f"({mode} mode, {cls}) {lead}{why} Approve only if you asked for exactly this command: {shown}"
    if cls in ("unknown", "syntax"):
        return "deny", (f"This is not on the guard's list of everyday development actions: {why} Not allowed from the agent "
                        "under the managed policy; run it yourself if it is intended.")
    return "deny", f"{why} Not allowed from the agent under the managed policy; run it yourself if it is intended."


_REDACT_KV = re.compile(r"(?i)((?:token|secret|password|passwd|pwd|api[_-]?key|auth[_-]?token|_authtoken|authorization|"
                        r"bearer|private[_-]?key|client[_-]?secret)[\"']?\s*[=: ]\s*)(\"[^\"\n]*\"|'[^'\n]*'|[^\s\"']+)")
_REDACT_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_\w{16,}|npm_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|"
                           r"xox[abposr]-[\w-]{10,}|sk-[A-Za-z0-9_-]{16,}|glpat-[\w-]{16,}|pypi-[\w-]{16,})")
_REDACT_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,20}://)[^/\s:@]+:[^/\s@]+@")
_REDACT_BEARER = re.compile(r"(?i)\b(bearer|basic|token)\s+[^\s\"']+")
_REDACT_LONG = re.compile(r"[A-Za-z0-9+=_-]{40,}")
# 7.2: a secret given as the value of a command line option (mysql -pSecret, curl -u user:pass, docker login -p x,
# sshpass -p x, --pass x, --cookie x). Only what the audit and the held list show is changed, never the decision, so
# hiding a harmless value (-p 8080) costs nothing.
_REDACT_FLAG = re.compile(r"((?:^|\s)(?:-p|--pass(?:word|wd)?|--token|--secret|--cookie|--header|-H)(?:[= ]\s*|(?=\S))|"
                          r"(?:^|\s)-u\s*(?=\S+:\S))"
                          r"(\"[^\"\n]*\"|'[^'\n]*'|\S+)")
_REDACT_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]{0,30}-----[\s\S]*")


def redact(text: str, limit: int = AUDIT_TEXT) -> str:
    t = str(text)[:4 * limit]
    t = _REDACT_PEM.sub("-----BEGIN ***", t)
    t = _REDACT_FLAG.sub(lambda m: m.group(1) + "***", t)
    t = _REDACT_URL.sub(r"\1***@", t)
    t = _REDACT_BEARER.sub(lambda m: m.group(1) + " ***", t)
    t = _REDACT_KV.sub(lambda m: m.group(1) + "***", t)
    t = _REDACT_TOKEN.sub("***", t)
    t = _REDACT_LONG.sub("***", t)
    t = _SHOW_ESCAPE.sub(" ", t)
    return t[:limit] + ("..." if len(t) > limit else "")


def audit_ask(event: dict, reason: str, mode: str, decision: str = "ask", gmode: str = "strict") -> bool:
    """Append one line to <project>/.security/guard-audit.jsonl for every "ask", and for an ask that bypass or
    auto mode answered without a person (decision then says which). Best effort; refuses links."""
    try:
        project = os.environ.get("CLAUDE_PROJECT_DIR") or event.get("cwd") or ""
        if not isinstance(project, str) or not project or len(project) > 4096:
            return False
        root = os.path.realpath(project)
        try:
            # The guard's own folder (the installed runtime, or a checkout of its source) is not a project: a test or a
            # developer working on it would fill the real audit file with asks that mean nothing.
            sd, gf = os.path.join(root, "scripts"), os.path.join(root, "scripts", "agent_guard.py")
            sst, gst = os.lstat(sd), os.lstat(gf)
            if stat.S_ISDIR(sst.st_mode) and not getattr(sst, "st_file_attributes", 0) & 0x400 and _plain_file(gst) \
                    and gst.st_nlink == 1 and os.path.samefile(gf, __file__):
                return False                     # a plain folder and file only: a link or junction cannot switch the audit off
        except (OSError, ValueError):
            pass
        home = os.path.realpath(os.path.expanduser("~"))
        if not os.path.isdir(root) or os.path.normcase(root) == os.path.normcase(home) or os.path.dirname(root) == root \
                or PROTECTED.search(squeeze(root.replace(os.sep, "/") + "/")):
            return False
        d = os.path.join(root, ".security")
        if os.path.lexists(d):
            st = os.lstat(d)
            if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                return False
        else:
            os.mkdir(d)
        f = os.path.join(d, AUDIT_NAME)
        if os.path.lexists(f):
            st = os.lstat(f)
            if not _plain_file(st) or st.st_nlink > 1 or st.st_size > AUDIT_MAX_BYTES:
                return False
            if decision == "coding-allowed" and st.st_size > AUDIT_CODING_MAX:
                return False                     # allowed lines stop first, so they cannot crowd out the real asks
        ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
        what = ti.get("command") if isinstance(ti.get("command"), str) else \
            next((v for k, v in ti.items() if isinstance(v, str) and re.search(r"path|file", str(k), re.I)), "")
        line = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "mode": mode, "guard_mode": gmode, "agent": audit_agent(event), "decision": decision,
                "tool": redact(event.get("tool_name") or "", 80), "command": redact(what), "reason": redact(reason.split(" Approve only")[0], 200)}
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(f, flags, 0o600)
        with os.fdopen(fd, "ab") as fh:
            fh.write((json.dumps(line, ensure_ascii=True) + "\n").encode("ascii"))
        return True
    except Exception:
        return False


def dangerous_target(w: str) -> bool:
    t = w.strip("'\"").lower().replace("\\", "/")
    t = t[:-1] if t.endswith("*") else t
    t = t.rstrip("/")
    if t.endswith("/."):
        t = t[:-2]
    return t in ("", "~", "$home", "${home}", "$userprofile", "${userprofile}", "$env:userprofile", "%userprofile%",
                 "/mnt/c", "*", ".") and w not in (".", "./") or bool(re.fullmatch(r"[a-z]:|/[a-z]|/mnt/[a-z]", t))


# ------------------------------------------------------------------------------------------- file and other tools

FILE_WRITE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
FILE_READ_TOOLS = {"Read", "Glob", "Grep", "LS", "NotebookRead", "WebFetch", "WebSearch"}
FILE_KEYS = {"file_path", "notebook_path", "path"}
CONTENT_KEYS = {"content", "new_string", "old_string", "new_source", "text", "body", "data", "message", "prompt", "description",
                "query", "plan", "command", "code", "script", "notes", "title", "summary", "subject", "answer", "question",
                "reason", "label", "instructions", "header", "options", "todos", "activeForm", "edits", "pattern"}
PATHISH_KEY = re.compile(r"path|file|dir|dest|target|output|source|uri|url|href|^to$|^from$|location|folder|filename|^name$|cwd|root", re.I)


MAX_INPUT_STRINGS = 20_000
MAX_INPUT_DEPTH = 32
CTRL_IN_PATH = re.compile(r"[\x00-\x1f\x7f]")


class InputTooLarge(Exception):
    """The tool input holds more values, or deeper nesting, than the guard walks (V7P3-02)."""


def _strings(obj, key="", depth=0, out=None):
    """Every (key, string) in the tool input outside the content keys. Never stops early without saying so: an
    argument past a silent cap was never judged (V7P3-02), so a cap raises InputTooLarge instead."""
    out = [] if out is None else out
    if depth > MAX_INPUT_DEPTH:
        raise InputTooLarge()
    if isinstance(obj, str):
        if len(out) >= MAX_INPUT_STRINGS:
            raise InputTooLarge()
        out.append((key, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if str(k) in CONTENT_KEYS and not (depth == 0 and str(k) == "pattern"):
                continue
            _strings(v, str(k), depth + 1, out)
    elif isinstance(obj, list):
        if len(obj) > MAX_INPUT_STRINGS * 5:          # numbers and nulls too: bound the walk, not only the strings
            raise InputTooLarge()
        for v in obj:
            _strings(v, key, depth + 1, out)
    return out


def check_tool_paths(tool: str, ti: dict, env: GuardEnv):
    worst = None
    is_mcp = tool.startswith("mcp__")
    writes = tool in FILE_WRITE_TOOLS
    reads = tool in FILE_READ_TOOLS
    try:
        strings = _strings(ti)
    except (InputTooLarge, RecursionError):
        return "unknown", "the tool input holds more values or deeper nesting than the guard can check."
    for key, s in strings:
        tick()
        if tool in ("Bash", "PowerShell", "Monitor") or (key == "pattern" and tool not in ("Glob",)):
            continue
        builtin_path = (writes or reads) and key in FILE_KEYS
        if len(s) > 4096:
            if builtin_path:
                return "deny", "the file path is too long to check safely."
            if (is_mcp or writes) and PATHISH_KEY.search(key):
                worst = stronger(worst, ("unknown", f"the argument {key[:40]} is too long to check safely"))
            continue
        if CTRL_IN_PATH.search(s):
            # A control character in a path never names a real file, but it hid the path from the guard, not from the
            # OS: Windows collapses "x\n/../.env" lexically (CreateFile and Node's path.resolve both read .env), so
            # Read/Edit/Write and the MCP file tools got through the secret and protected checks with one newline
            # (V7P4-01). Refuse it for the built-in file tools; MCP path-like arguments become the unknown class.
            if builtin_path:
                return "deny", "the file path holds a control character (newline, tab, NUL); that is not a real file name and is refused."
            if (is_mcp or writes) and PATHISH_KEY.search(key):
                worst = stronger(worst, ("unknown", f"the argument {key[:40]} holds a control character in a path"))
            continue
        if not s:
            continue
        if not (builtin_path or path_shaped(s) or (tool == "Glob" and key == "pattern")):
            continue
        if URL_RE.match(s) and not s.lower().startswith("file:"):
            continue
        readings = expand_text(canon_path(s), env.cwd)
        if s.startswith("~") and len(readings) > 1:
            readings = readings[1:]                        # the file tools expand ~ themselves
        for cand in dict.fromkeys(readings):
            forms = [split_norm(cand, env.cwd)]
            if os.name == "nt" and re.match(r"^[/\\](?![/\\])", cand):
                forms.append(split_norm(cand, env.cwd, env.home_drive))
            for p in dict.fromkeys(forms):
                if p is None:
                    if writes or is_mcp:
                        worst = stronger(worst, ("unknown", f"the path {s[:120]} could not be resolved"))
                    continue
                worst = stronger(worst, judge_tool_path(tool, key, s, p, env, writes, reads, is_mcp))
                if worst and worst[0] == "deny":
                    return worst
    return worst


GLOBAL_CFG_REASON = "this changes your global Claude settings or rules; approve only if you asked for it."


def judge_tool_path(tool, key, s, p, env, writes, reads, is_mcp):
    segs = segs_of(p)
    sec = secret_hit(env, p, segs)
    if sec == "secret" and tool != "Glob":
        return "deny", "secret files (.env, keys, credentials) must not be read or edited. Use .env.example or ask the user."
    out = None
    if sec == "ask":
        out = ("ask", "this is a tool credential file (.npmrc, docker/kube/gh config); approve only if needed.")
    if reads:
        if tool != "Glob" and not p.startswith("//") and len(p) <= 1024:
            try:
                rn = split_norm(os.path.realpath(p), None)
            except (OSError, ValueError):
                rn = None
            if rn and rn.lower() != p.lower() and secret_hit(env, rn, segs_of(rn)) == "secret":
                return "deny", "this path is a link to a secret file; secret files must not be read."
        return out
    prot = protected_hit(env, segs) or ("name" if PROTECTED.search(squeeze(p)) or
                                        (not s.startswith("~") and PROTECTED.search(squeeze(s))) else None)
    if prot in ("inside", "name"):
        user_claude = any(relation(segs, t) == "inside" for t in env.claude_cfg)
        if writes and user_claude and re.search(r"/(settings(\.local)?\.json|claude\.md|rules/[^:]+\.md)$", p, re.I) and \
                not re.search(r"/(hooks|skills|agents|commands)/", p, re.I):
            return "ask", GLOBAL_CFG_REASON
        return "deny", "the agent may not change its own Claude config, the org security runtime, its update keys, the scanner tools folder or Python startup files."
    if prot == "ancestor" and (writes or is_mcp):
        return "deny", "the agent may not write into the home folder itself or a folder above a protected one."
    if is_mcp and segs and seg_match(segs[-1], SECURITY_DIR) and re.search(r"delete|remove|move|rename|write|trash|unlink", tool, re.I):
        return "deny", "the .security folder holds the guard and shield audit logs and the MCP lock; the agent may not remove or replace it."
    if startup_file(p) or startup_file(s):
        return "deny", "editing shell startup files is not allowed (persistence route); ask the user."
    if python_startup(env, p, segs):
        return "deny", "writing Python startup files (.pth, sitecustomize, usercustomize, pyvenv.cfg) is not allowed (persistence route)."
    if git_internal(segs):
        return "deny", "writing .git/config or .git/hooks is not allowed: git runs programs named there."
    mcp_write = is_mcp and bool(re.search(r"write|edit|creat|move|rename|copy|append|replace|save|put|upload|delete|remove|patch|update",
                                          tool, re.I))
    if (writes or mcp_write) and next_run_file(segs):
        out = stronger(out, ("ask", R_NEXTRUN))
    if not env.inside_roots(p):
        if writes or (is_mcp and (PATHISH_KEY.search(key) or re.match(r"(?:file:|~|[a-z]:[/\\]|[/\\]{2})", s, re.I))):
            return stronger(out, ("unknown", f"it writes outside the project folder ({s[:160]})" if writes else
                                  f"an MCP tool argument points outside the project folder ({s[:160]})"))
        return out
    if writes and not p.startswith("//"):
        try:
            rn = split_norm(os.path.realpath(p), None)
        except (OSError, ValueError):
            rn = None
        if rn and rn.lower() != p.lower():
            pr = protected_hit(env, segs_of(rn))
            if pr:
                return "deny", "the path is a link to a protected place."
            if next_run_file(segs_of(rn)):
                out = stronger(out, ("ask", R_NEXTRUN))
            if not env.inside_roots(rn):
                return stronger(out, ("unknown", f"the path is a link that points outside the project ({s[:120]})"))
    return out


def check(event: dict, mode: str | None = None, gmode: str | None = None):
    """The decision for one tool event, or None to allow. gmode: "coding" or "strict" (default: from the policy and the
    session, see guard_mode)."""
    _DEADLINE[0] = time.monotonic() + DEADLINE_SECONDS
    _LAST["fetch"] = False
    try:
        return _check(event, mode, gmode)
    except GuardTimeout:
        r = ("unknown", "the guard could not finish checking this in time.")
        m = mode if mode is not None else load_policy()[0]
        if run_style(event) == "held":
            return "deny", "the guard could not finish checking this in time, so it is refused." + HELD_NOTE
        if m == "owner" and run_style(event) != "attended":
            # Never fail open: an action the guard ran out of time on is refused when nobody can be asked.
            return "deny", "the guard could not finish checking this in time, so it is refused." + UNATTENDED_NOTE
        return apply_policy(r, m, _display(event))
    finally:
        _DEADLINE[0] = float("inf")


def _display(event: dict) -> str:
    ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    if isinstance(ti.get("command"), str):
        return ti["command"]
    p = next((v for k, v in ti.items() if isinstance(v, str) and k in FILE_KEYS), "")
    return f"{event.get('tool_name') or ''} {p}".strip()


def _check(event: dict, mode: str | None, gmode: str | None = None):
    tool = event.get("tool_name") or ""
    if not isinstance(tool, str):
        return "deny", "the tool name could not be read, so this action cannot be checked safely."
    ti = event.get("tool_input") or {}
    if not isinstance(ti, dict):
        return "deny", "the tool input could not be read, so this action cannot be checked safely."
    tok = canary_token()
    if tok and canary_in(ti, tok):
        return "deny", R_CANARY
    env = GuardEnv(event)
    pol = mode if mode is not None else load_policy()[0]
    env.owner = pol == "owner"
    gm = gmode if gmode in ("coding", "strict") else guard_mode(event, pol)
    project = os.environ.get("CLAUDE_PROJECT_DIR") or event.get("cwd") or os.getcwd()
    worst = None
    if tool in ("WebFetch", "WebSearch") or (tool.startswith("mcp__") and FETCH_TOOL.search(tool)):
        _LAST["fetch"] = True
        for v in list(ti.values())[:50]:
            if isinstance(v, str) and len(v) < 8192 and (metadata_target(v) or host_is_metadata(v.split("/", 1)[0])):
                return "deny", R_METADATA

    if tool == "Grep":
        g = str(ti.get("glob") or "")
        if GLOB_SECRET.search(g) or any(is_secret_path(x) for x in re.split(r"[,{}\s]", g) if x):
            return "deny", "searching secret files is not allowed."
    shell = tool in ("Bash", "PowerShell", "Monitor") or (isinstance(ti.get("command"), str) and tool not in FILE_WRITE_TOOLS
                                                           and not tool.startswith("mcp__"))
    if not shell:
        worst = check_tool_paths(tool, ti, env)
        if worst and worst[0] == "deny":
            return worst
    else:
        cmd = ti.get("command")
        if not isinstance(cmd, str):
            return "deny", "the command could not be read, so it cannot be checked safely."
        if len(cmd) > MAX_COMMAND:
            return "deny", f"command is longer than {MAX_COMMAND} characters and cannot be checked safely; split it or put it in a script file."
        if metadata_target(cmd):
            return "deny", R_METADATA
        if GUARD_SWITCH_RX.search(cmd) and (APP_FOLDER in squeeze(cmd).lower() or PROTECTED.search(squeeze(cmd))):
            return "deny", ("the guard switch in the org runtime is for the owner at a terminal; the agent may not run, "
                            "import or name it.")
        dialect = "ps" if tool == "PowerShell" else "bash"
        sh = Shell(env, dialect, env.cwd)
        sh.run(cmd)
        r = sh.worst
        if sh.shadow[0] or sh.write_exec[0]:
            prot, sec, start = sh.mentions(cmd)
            if prot or sec or start:
                r = stronger(r, ("deny", "the command defines a function or alias, or writes a script and runs it, and names a "
                                         "protected or secret place."))
        worst = stronger(worst, r)
        if getattr(env, "fetched", False) or FETCH_CMD.search(cmd):
            _LAST["fetch"] = True
        if worst and worst[0] == "deny":
            return worst
        if sh.ask_seen[0] and run_style(event) == "held":
            return "deny", sh.ask_seen[0].split(" Approve only")[0].rstrip(".") + "." + HELD_NOTE
        if sh.ask_seen[0] and run_style(event) == "unattended" and \
                (mode if mode is not None else load_policy()[0]) == "owner":
            # a secret or credential file ask raised next to an install item must not be lost
            return "deny", sh.ask_seen[0].split(" Approve only")[0].rstrip(".") + "." + UNATTENDED_NOTE

    if worst and worst[0] in CLASSES:
        m = mode if mode is not None else load_policy()[0]
        worst = apply_policy(worst, m, _display(event), run_style(event), gm)
        if worst and worst[0] == "deny":
            return worst

    if tool in ("Read", "Edit", "Write", "MultiEdit") and os.path.isdir(os.path.join(project, "claude_docs")):
        fp = ti.get("file_path")
        if isinstance(fp, str) and MD.search(fp):
            rel = rel_in_project(fp, project)
            if rel is not None and rel.lower() not in ("claude.md", "agents.md") and not rel.lower().startswith("claude_docs/"):
                return "deny", (f"{rel} is not an instruction source in this project. Only CLAUDE.md, AGENTS.md and "
                                "claude_docs/ may be used; list other docs in claude_docs/IGNORED_FILES.md and ask the user.")
    return worst


GUARD_SWITCH_RX = re.compile(r"guard[_\- ]?switch", re.I)
# The cloud metadata service hands the machine's cloud credentials to whoever asks. Refused when it is the host of a
# request: the host of a URL anywhere in the command, or a bare word of a network program. A mention elsewhere (a grep
# for the address, a firewall rule, a commit message without a URL) is not a request (R9-6).
METADATA_IPS = {"169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200", "fd00:ec2::254", "fd00:ec2::23"}
METADATA_NAMES = {"metadata.google.internal", "metadata.goog", "metadata", "metadata.azure.com", "metadata.azure.internal",
                  "instance-data", "instance-data.ec2.internal", "metadata.tencentyun.com", "metadata.oraclecloud.com"}
NET_WORDS = re.compile(r"(?i)(?<![\w.-])(?:curl|wget|nc|ncat|netcat|telnet|socat|http|https|xh|aria2c|iwr|irm|invoke-webrequest|"
                       r"invoke-restmethod|start-bitstransfer|lwp-request|fetch|ssh|ftp|tftp|nmap|ping)(?:\.exe)?(?![\w-])")
HOST_IN_URL = re.compile(r"(?i)[a-z][a-z0-9+.-]{1,15}://(?:[^/\s@]{0,200}@)?(\[[0-9a-f:.%]{2,60}\]|[^/\s:?#<>|;&)]{1,255})")
R_METADATA = ("the cloud metadata service (169.254.169.254 and its other names and spellings) hands out the machine's cloud "
              "credentials; a command may not make a request to it. Ask the user.")


def host_is_metadata(host: str) -> bool:
    import ipaddress
    h = host.strip().strip("[]").rstrip(".").lower()
    if not h:
        return False
    if h in METADATA_NAMES or h.endswith((".metadata.google.internal",)):
        return True
    try:
        if ":" in h:
            ip = ipaddress.ip_address(h.split("%", 1)[0])
            ip = ip.ipv4_mapped or ip
            return str(ip) in METADATA_IPS or ip.compressed in METADATA_IPS
        # the forms inet_aton takes: 1 to 4 parts, each decimal, 0x hex or 0 octal; the last part fills the rest
        parts = h.split(".")
        if not 1 <= len(parts) <= 4:
            return False
        nums = []
        for x in parts:
            if not re.fullmatch(r"0x[0-9a-f]{1,8}|[0-9]{1,10}", x):
                return False
            nums.append(int(x, 16) if x.startswith("0x") else int(x, 8) if len(x) > 1 and x.startswith("0") and re.fullmatch(r"[0-7]+", x) else int(x))
        if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
            return False
        val = 0
        for n in nums[:-1]:
            val = val * 256 + n
        val = val * 256 ** (5 - len(nums)) + nums[-1]
        return str(ipaddress.IPv4Address(val)) in METADATA_IPS
    except ValueError:
        return False


def metadata_target(cmd: str) -> bool:
    """True when a shell command makes a request to the metadata service."""
    if len(cmd) > 200_000:
        cmd = cmd[:200_000]
    text = re.sub(r"[\"'`^]|\\(?=\S)", "", cmd)             # 169.254.169.2""54, 169.254.169.2\54
    for m in HOST_IN_URL.finditer(text):
        if host_is_metadata(m.group(1)):
            return True
    if NET_WORDS.search(text):
        for w in re.split(r"[\s=,;|&()<>]+", text):
            w = w.split("/", 1)[0]
            if w and len(w) <= 80 and (w[:1].isdigit() or w[:1] == "[" or w.lower() in METADATA_NAMES) and w.lower() != "metadata":
                if host_is_metadata(w if w.startswith("[") else w.rsplit(":", 1)[0] if w.count(":") == 1 else w):
                    return True
    return False


def guard_is_off(path: Path | None = None, markers: list[str] | None = None) -> bool:
    """True only when the owner turned the command guard off with scripts/guard_switch.py: a valid policy in owner mode
    (a managed install, a broken or oversized policy, a link, duplicate keys all mean managed, so never off) that says
    "guard": "off" exactly. It switches off this guard only. The rules, edit hook, stop gate, secret shield and the
    security tests are separate and are not affected."""
    try:
        mode, _ = load_policy(path, markers)
        if mode != "owner":
            return False
        p = Path(path) if path is not None else policy_path()
        data = json.loads(p.read_bytes().decode("utf-8-sig"), object_pairs_hook=_no_dupes)
        return isinstance(data, dict) and data.get("guard") == "off"
    except Exception:
        return False


def guard_pref(path: Path | None = None) -> str:
    """The owner's choice in the policy file: adaptive (default), coding or strict. Anything unreadable is strict."""
    try:
        p = Path(path) if path is not None else policy_path()
        st = os.lstat(p)
        if not _plain_file(st) or st.st_size > POLICY_MAX:
            return "strict"
        data = json.loads(p.read_bytes().decode("utf-8-sig"), object_pairs_hook=_no_dupes)
        v = data.get("adaptive", "adaptive") if isinstance(data, dict) else "strict"
        return v if v in GMODES else "strict"
    except FileNotFoundError:
        return "adaptive"
    except Exception:
        return "strict"


def _state_dir() -> Path:
    d = os.environ.get("SECURECODE_CACHE_DIR")
    return Path(d) if d and os.path.isabs(d) else Path(os.path.abspath(__file__)).parent.parent / "cache"


def _state_file(event: dict) -> Path | None:
    """The folder that holds this session's events (one empty file per event, named by time and kind)."""
    sid = event.get("session_id") if isinstance(event, dict) else None
    if not isinstance(sid, str) or not sid or len(sid) > 200:
        return None
    return _state_dir() / ("guard-session-" + hashlib.sha256(sid.encode("utf-8", "replace")).hexdigest()[:24])


_EV_RX = re.compile(r"^(\d{15,20})-(deny|ask|fetch)-\d{1,10}$")


def _state_entries(d: Path) -> list:
    """[(time, kind, name)] sorted by time. A plain folder with plain files only; anything else is ignored. Never raises."""
    out: list = []
    try:
        st = os.lstat(d)
        if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
            return []
        now = time.time()
        with os.scandir(d) as it:
            for _, e in zip(range(5000), it):     # well above what _state_add keeps, so a fresh block is never outside the scan
                m = _EV_RX.match(e.name)
                if m and e.is_file(follow_symlinks=False) and int(m.group(1)) / 1e9 <= now + 60:
                    out.append((int(m.group(1)) / 1e9, m.group(2), e.name))
    except Exception:
        return []
    return sorted(out)


def _state_load(d: Path) -> list:
    """The events of this session: [[time, kind], ...], kind deny, ask or fetch. Never raises."""
    return [[t, k] for t, k, _ in _state_entries(d)]


def _project_state(event: dict) -> Path | None:
    """The folder that holds the blocks of unattended runs in this project, whatever the session."""
    project = os.environ.get("CLAUDE_PROJECT_DIR") or (event.get("cwd") if isinstance(event, dict) else "") or ""
    if not isinstance(project, str) or not project or len(project) > 4096:
        return None
    root = os.path.normcase(os.path.realpath(project))
    return _state_dir() / ("guard-project-" + hashlib.sha256(root.encode("utf-8", "replace")).hexdigest()[:24])


def _state_add(event: dict, kind: str, where: Path | None = None) -> None:
    """Remember a block, a question or a download of this session, in the app cache (never in the project). Best effort.
    One new file per event, so parallel hooks never overwrite each other, and when there are too many the oldest question
    or download goes first, never a block."""
    d = where if where is not None else _state_file(event)
    if d is None:
        return
    try:
        if os.path.lexists(d):
            st = os.lstat(d)
            if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                return
        else:
            for attempt in range(5):
                # Several hooks can start at once and all find the folder missing; on Windows one of them can get a
                # sharing error while another is creating the parent. That event must not be lost.
                try:
                    d.mkdir(parents=True, exist_ok=True)
                    break
                except OSError:
                    if d.is_dir():
                        break
                    if attempt == 4:
                        raise
                    time.sleep(0.02 * (attempt + 1))
        stamp = time.time_ns()
        for bump in range(50):
            # Two hooks of one process in the same clock tick (Windows ticks are coarse) would pick the same name, and
            # the second event was lost without a word. The next free nanosecond is as good a time for it.
            try:
                fd = os.open(d / f"{stamp + bump}-{kind}-{os.getpid()}", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            except FileExistsError:
                continue
            os.close(fd)
            break
        ents = _state_entries(d)
        now = time.time()
        for t, k, n in ents:
            if now - t > 7200:
                os.unlink(d / n)
        ents = [x for x in ents if now - x[0] <= 7200]
        blocks = [x for x in ents if x[1] == "deny"]
        for t, k, n in blocks[:-BLOCK_KEEP]:      # the newest blocks stay: one is enough to read the session strictly,
            os.unlink(d / n)                      # and the folder must stay inside what _state_entries scans
        ents = [x for x in ents if x[1] != "deny"] + blocks[-BLOCK_KEEP:]
        ents.sort()
        extra = len(ents) - STATE_KEEP
        for t, k, n in ents:
            if extra <= 0:
                break
            if k != "deny":
                os.unlink(d / n)
                extra -= 1
    except Exception:
        pass


def session_risk(event: dict, now: float | None = None) -> str | None:
    """Why this session should be read strictly, or None. Signals: a block (a secret read, pipe-to-shell, the agent's own
    config) earlier in the session; three questions in ten minutes; a download in the last fifteen minutes."""
    f = _state_file(event)
    if f is None:
        return None
    now = time.time() if now is None else now
    ev = [e for e in _state_load(f) if 0 <= now - e[0] < 7200]
    if any(k == "deny" for _, k in ev):
        return "a command was blocked earlier in this session"
    if run_style(event) != "attended":
        p = _project_state(event)
        if p is not None and any(k == "deny" and 0 <= now - t < 7200 for t, k in _state_load(p)):
            return "a command was blocked in an unattended run of this project in the last two hours"
    if sum(1 for t, k in ev if k == "ask" and now - t < ESC_WINDOW) >= ESC_ASKS:
        return "three questions in ten minutes"
    if any(k == "fetch" and now - t < FETCH_WINDOW for t, k in ev):
        return "something was downloaded in the last fifteen minutes"
    return None


def guard_mode(event: dict, mode: str | None = None) -> str:
    """"coding" (the guard stays out of the way for shell syntax it cannot follow but whose commands it checked) or
    "strict" (the 7.1 behaviour). Strict for a managed install, an auto, don't-ask or bypass run, a pinned strict policy and
    an adaptive session with a risk signal. Never looser than the policy file says."""
    try:
        style = run_style(event)
        if (mode if mode is not None else load_policy()[0]) != "owner" or style == "bypass":
            return "strict"
        pref = guard_pref()
        if pref == "strict":
            return "strict"
        if style != "attended" and _state_file(event) is None:
            return "strict"                      # nobody is there and no session id: no risk signal could ever fire
        if pref == "adaptive" and session_risk(event):
            return "strict"
        # An auto, don't-ask or held run gets the same coding reading as a person at the keyboard: in coding mode
        # nobody is asked about this syntax anyway, so a person being there added no check. Refusing it all night
        # (a commit message from a here-document, a loop over test files) cost retries and stopped no attack.
        return "coding"
    except Exception:
        return "strict"


def decide(event: dict, mode: str | None = None, gmode: str | None = None):
    if mode is None:
        if guard_is_off():
            return None
        mode = load_policy()[0]
    style = run_style(event)
    gm = gmode if gmode in ("coding", "strict") else guard_mode(event, mode)
    result = check(event, mode, gm)
    if result and result[1] == R_CANARY:
        audit_ask(event, "the decoy credential (canary) was seen in a tool call", mode, "canary", gm)
    fetched = _LAST["fetch"]
    _LAST["soft"] = False
    out = _decide_tail(event, mode, style, gm, result)
    if style == "held" and out and out[0] == "ask":
        # Any question that reached here (a managed install's own asks, a credential file, global settings) is a
        # refusal when the developer said nobody is there. Never an allow.
        audit_ask(event, out[1], mode, "unattended-refused", gm)
        out = "deny", out[1].split(" Approve only")[0].split("; approve")[0].rstrip(".") + "." + HELD_NOTE
    # Soft: a question that became a refusal because nobody could be asked. Decided from the refusal itself (both
    # notes are only ever added where a question is converted), never from the strict replay: when the replay did not
    # finish, a secret read was stored as a mere question. A guard timeout is not a question either.
    _LAST["soft"] = bool(out and out[0] == "deny" and out[1].endswith((HELD_NOTE, UNATTENDED_NOTE))
                         and "could not finish checking" not in out[1])
    _state_note(event, out, fetched, style)
    if style != "attended" and out and out[0] == "deny":
        held_add(event, out[1], "refused" if _LAST["soft"] else "blocked")
    return out


def _state_note(event, out, fetched, style="attended"):
    """Feed the session's risk signals (see session_risk). A block and a question are remembered, and so is a download.
    A question that was refused only because nobody was there to answer it counts as a question, not as a block: one
    refused `kill` must not make the whole night strict for two hours the way a secret read does.
    A real block in a run with nobody there is also remembered for the project, so the next session of a loop that
    starts a new session per step does not begin with a clean record."""
    if out and out[0] in ("deny", "ask"):
        kind = "ask" if out[0] == "deny" and _LAST.get("soft") else out[0]
        _state_add(event, kind)
        if kind == "deny" and style != "attended":
            _state_add(event, kind, _project_state(event))
    elif fetched:
        _state_add(event, "fetch")


def _asked_a_person(event, mode):
    """What an attended developer would have been asked: the same check read the strict way, with nobody-is-there
    mode (the permission mode and the held switch) left out."""
    _AS_ATTENDED[0] = True
    try:
        return check({k: v for k, v in event.items() if k != "permission_mode"}, mode, "strict")
    finally:
        _AS_ATTENDED[0] = False


HELD_DIR, HELD_MAX_BYTES, HELD_SHOW = "held", 500_000, 200


def _held_file(project: str) -> Path | None:
    if not isinstance(project, str) or not project or len(project) > 4096:
        return None
    root = os.path.normcase(os.path.realpath(project))
    return _state_dir() / HELD_DIR / (hashlib.sha256(root.encode("utf-8", "replace")).hexdigest()[:24] + ".jsonl")


def held_add(event: dict, reason: str, kind: str) -> bool:
    """Keep one line about an action that was refused while nobody was there, for the developer to read in the
    morning (guard_switch.py held). It lives in the app cache, keyed by the project's real path, never in the
    project: a cloned repository can not plant or edit it. Best effort; refuses links; the command is redacted."""
    try:
        f = _held_file(os.environ.get("CLAUDE_PROJECT_DIR") or event.get("cwd") or "")
        if f is None:
            return False
        d = f.parent
        for part in (d.parent, d):
            if os.path.lexists(part):
                st = os.lstat(part)
                if not stat.S_ISDIR(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                    return False
            else:
                os.mkdir(part)
        full = False
        if os.path.lexists(f):
            st = os.lstat(f)
            if not _plain_file(st) or st.st_nlink > 1:
                return False
            full = st.st_size > HELD_MAX_BYTES   # then one marker line (below) and nothing after it
        ti = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
        what = ti.get("command") if isinstance(ti.get("command"), str) else \
            next((v for k, v in ti.items() if isinstance(v, str) and re.search(r"path|file", str(k), re.I)), "")
        why = reason.split(" Nobody is there")[0].split(" The agent is running")[0]
        line = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kind": kind if kind in ("refused", "blocked", "offer") else "refused",
                "agent": audit_agent(event), "tool": redact(event.get("tool_name") or "", 80), "command": redact(what),
                "reason": redact(why, 200)}
        if full:                                 # one last line that says so, then nothing: a full list is not silent
            with open(f, "rb") as fh:
                fh.seek(max(0, st.st_size - 400))
                if b'"kind": "full"' in fh.read():
                    return False
            line = {"ts": line["ts"], "kind": "full", "agent": "", "tool": "", "command": "",
                    "reason": "the held list is full; later refusals were not recorded (guard_switch.py held clear)"}
        fd = os.open(f, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "ab") as fh:
            fh.write((json.dumps(line, ensure_ascii=True) + "\n").encode("ascii"))
        return True
    except Exception:
        return False


def held_read(project: str) -> list:
    """The held list of a project, oldest first: [{ts, kind, agent, tool, command, reason}]. Never raises."""
    out: list = []
    try:
        f = _held_file(project)
        if f is None:
            return []
        st = os.lstat(f)
        if not _plain_file(st) or st.st_size > HELD_MAX_BYTES * 2:
            return []
        for raw in f.read_bytes().decode("ascii", "replace").splitlines()[-5000:]:
            try:
                d = json.loads(raw)
            except ValueError:
                continue
            if isinstance(d, dict):
                # cleaned again on the way out: the file is in the app cache, and code an agent runs could write to it
                out.append({k: _SHOW_ESCAPE.sub(" ", str(d.get(k) or ""))[:400] for k in ("ts", "kind", "agent", "tool", "command", "reason")})
    except Exception:
        return []
    return out


def held_clear(project: str) -> bool:
    try:
        f = _held_file(project)
        if f is not None and os.path.lexists(f) and _plain_file(os.lstat(f)):
            os.unlink(f)
        return True
    except Exception:
        return False


def _decide_tail(event, mode, style, gm, result):
    if mode == "owner" and style == "attended" and gm == "coding" and result is None:
        strict = check(event, mode, "strict")
        if strict and strict[0] == "ask":
            audit_ask(event, strict[1], mode, "coding-allowed", gm)
    if mode == "owner" and style != "attended":
        # What the guard would have asked a person: the same check read the strict way. It is logged below with
        # what was done instead, so bypass and auto mode leave a trail of every ask they answered without you.
        strict = _asked_a_person(event, mode)
        if result and result[0] == "ask":
            # The direct asks (tool credential files, global Claude settings and rules) never reach apply_policy.
            if result[1] == GLOBAL_CFG_REASON:
                result = "deny", ("this changes your global Claude settings or rules, which the agent may not do when nobody "
                                  "can be asked (auto, don't-ask and bypass mode). Edit it yourself.")
            elif style == "bypass":
                result = None
            else:
                result = "deny", result[1].split(" Approve only")[0].split("; approve")[0].rstrip(".") + "." + \
                    (HELD_NOTE if style == "held" else UNATTENDED_NOTE)
        if strict and strict[0] == "ask":
            syntax_only = result is None and style != "bypass" and gm == "coding" and f"({mode} mode, syntax)" in strict[1]
            audit_ask(event, strict[1], mode, "unattended-refused" if result else
                      ("bypass-allowed" if style == "bypass" else ("coding-allowed" if syntax_only else "unattended-deferred")), gm)
        return result
    if result and result[0] == "ask":
        audit_ask(event, result[1], mode, "ask", gm)
    return result


def main() -> int:
    if guard_is_off():
        try:
            sys.stdin.read()                      # take the event so the host's pipe closes cleanly
        except Exception:
            pass
        return 0                                  # the owner turned this guard off; nothing else is touched
    try:
        event = json.loads(sys.stdin.read())
        if not isinstance(event, dict):
            raise ValueError("hook input is not an object")
        result = decide(event)
    except Exception as e:
        sys.stderr.write(f"Blocked by Org AI agent guard: could not check this action safely ({type(e).__name__}).\n")
        return 2
    if not result:
        return 0
    decision, reason = result
    if decision == "ask":
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                                 "permissionDecisionReason": f"Org AI agent guard: {reason}"}}))
        return 0
    sys.stderr.write(f"Blocked by Org AI agent guard: {reason}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
