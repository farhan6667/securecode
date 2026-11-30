#!/usr/bin/env python3
"""NexaForge SecureCode offline skill scan (preview in 7.3).

A static scanner for agent skills and plugins: a folder with SKILL.md plus bundled scripts, as agents load them
from .claude/skills, .claude/plugins, .claude/commands, .claude/agents, .cursor/rules, .codex/skills and
.gemini/extensions. It only reads files. It never imports, runs or unpacks what it scans, never follows a link
out of the scanned folder, and makes no network call.

    python skill_scan.py [PATH ...] [--json] [--lock FILE] [--update-lock] [--fail-on high|medium|low]

Exit 0 clean, 1 findings at or above --fail-on (default high) or a scan that could not cover everything
(RESULT: INCOMPLETE), 2 usage or error.
Check ids are listed in docs/SKILL-SCAN.md. A clean result is not proof that a skill is safe.
"""
from __future__ import annotations

import argparse, ast, bisect, codecs, gc, hashlib, html, json, os, re, stat, sys, time, unicodedata, warnings, zipfile
from pathlib import Path

MAX_FILES = 2000            # files looked at per skill
MAX_READ = 1_000_000        # bytes read from the start of one file
MAX_TAIL = 262_144          # bytes read from the end of a file that is longer than MAX_READ
MAX_BIG = 5_000_000         # a binary file above this gets a note
MAX_FINDINGS = 500
MAX_LINE = 4000             # regex input is cut into pieces of this size
TAIL = 600                  # characters of the piece before that are checked again with the next piece. Longer than
                            # the widest window of any check, so a phrase on a cut is always whole in one piece
NORM_PIECE = 256            # characters given to one NFKC call (one call over a long text is quadratic)
MAX_JOIN = 16_000           # characters of one command that is continued over many lines
MAX_SAVED = 40              # file names of downloads that are remembered per file
MAX_COMMANDS = 200          # hook and MCP commands listed per JSON file
MAX_WALK = 50_000           # directory entries per scanned root
MAX_DEPTH = 40
MAX_SKILL_BYTES = 64_000_000
MAX_PER_RULE_FILE = 5       # same check id, level and title in the same file
MAX_TRIES = 40              # candidates of one check that are tried in one piece of text
MAX_NODES = 500_000         # syntax tree nodes looked at per Python file
MAX_FILE_SECONDS = 4.0      # time for the checks of one file
MAX_RUN_SECONDS = 300.0     # time for one whole run
HASH_MAX = 100_000_000
ZIP_ENTRIES = 5000
LOCK_MAX = 5_000_000
LOCK_NAME = "skill-lock.json"
SEV_ORDER = {"HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

DOC_EXT = {".md", ".mdx", ".markdown", ".mdc", ".txt", ".rst", ".adoc", ".asciidoc", ".org", ".tex", ".prompt", ".j2",
           ".jinja", ".jinja2", ".tmpl", ".tpl", ".mustache", ".hbs"}
DATA_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".xml", ".html", ".htm", ".csv", ".svg", ".jsonl", ".ndjson",
            ".tsv", ".conf", ".properties"}
PY_EXT = {".py", ".pyw", ".pyi"}
SHELL_EXT = {".sh", ".bash", ".zsh", ".fish", ".ksh", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".wsf", ".command",
             ".mk", ".tool"}
JS_EXT = {".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".jsx"}
SCRIPT_EXT = SHELL_EXT | JS_EXT | {".rb", ".pl", ".php", ".lua"}
SCRIPT_NAMES = {"makefile", "gnumakefile", "dockerfile", "justfile", "rakefile", "procfile", "vagrantfile"}
DOC_NAMES = {"skill", "readme", "license", "notice", "changelog", "authors", "copying"}
BINARY_EXT = {".pyc", ".pyo", ".exe", ".dll", ".so", ".dylib", ".class", ".o", ".a", ".node", ".wasm", ".msi", ".scr", ".com"}
ARCHIVE_EXT = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".jar", ".skill", ".egg", ".nupkg", ".vsix"}
OFFICE_ZIP = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub"}
MAGIC = {".png": (b"\x89PNG\r\n\x1a\n",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",), ".gif": (b"GIF87a", b"GIF89a"),
         ".pdf": (b"%PDF-",), ".zip": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"), ".gz": (b"\x1f\x8b",),
         ".tgz": (b"\x1f\x8b",), ".webp": (b"RIFF",)}
MACHO = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
WIN_DEVICES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {f"COM{i}" for i in range(1, 10)} | {f"LPT{i}" for i in range(1, 10)}

# ------------------------------------------------------------------------------------------------- printing

_CTRL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_INVIS = re.compile("[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\U000e0000-\U000e01ef]")
_TOKENISH = re.compile(r"[A-Za-z0-9+/_=-]{24,}")


def safe(s) -> str:
    """Text that is safe to print: no control, invisible, line-separator or direction-changing characters."""
    return _INVIS.sub("?", _CTRL.sub("?", str(s)))


def snip(s, n: int = 120) -> str:
    """A short, one-line piece of scanned text with long token-like runs masked."""
    s = _INVIS.sub("", _CTRL.sub(" ", str(s)[:600]))
    s = _TOKENISH.sub(lambda m: m.group(0)[:4] + "[redacted]", s)
    return " ".join(s.split())[:n]


class _Ctx:
    """Collects findings. Two limits apply and neither can hide a worse finding behind milder ones:
    the same check at the same level with the same title is listed five times per file, then counted;
    at the overall limit a worse finding still gets in by pushing out a milder one."""

    def __init__(self):
        self.findings: list[dict] = []
        self.full = False
        self.incomplete: list[str] = []      # why the scan did not cover everything; empty means it did
        self._seen: dict = {}
        self._last: dict = {}
        self._count = {s: 0 for s in SEV_ORDER}
        self.run_end = time.monotonic() + MAX_RUN_SECONDS
        self.file_end = self.run_end
        self._work = 0

    def start_file(self) -> None:
        self.file_end = min(time.monotonic() + MAX_FILE_SECONDS, self.run_end)
        self._work = 0

    def spent(self, n: int) -> bool:
        """True when the time for this file is over. n is the amount of text just handled; the clock is read once
        per 16,000 characters, so the limit holds for a few long lines as well as for many short ones."""
        self._work += n
        if self._work < 16_000:
            return False
        self._work = 0
        return time.monotonic() > self.file_end

    def out_of_time(self) -> bool:
        return time.monotonic() > self.file_end

    def run_over(self) -> bool:
        return time.monotonic() > self.run_end

    def partial(self, unit, fp, why: str, line: int = 0) -> None:
        """Something was not scanned. This is a finding and it also makes the whole run INCOMPLETE."""
        if len(self.incomplete) < 50:
            self.incomplete.append(safe(f"{fp}: {why}")[:300])
        self.add("SK048", "MEDIUM", unit, fp, line, "not fully scanned", why)

    def add(self, rid, sev, unit, fp, line, title, detail=""):
        key = (rid, sev, title, str(fp))
        n = self._seen[key] = self._seen.get(key, 0) + 1
        cap = 1 if rid in ("SK031", "SK032") else MAX_PER_RULE_FILE
        if n > cap:
            last = self._last.get(key)
            if last and cap > 1:
                last[0]["detail"] = (last[1] + f" (and {n - cap} more like this in the same file)")[:400]
            return
        item = {"id": rid, "severity": sev, "skill": safe(unit["name"])[:80] if unit else "", "file": safe(fp),
                "line": int(line or 0), "title": safe(title)[:160], "detail": safe(detail)[:400]}
        self._last[key] = (item, item["detail"][:340])
        if len(self.findings) < MAX_FINDINGS - 1:
            self.findings.append(item)
            self._count[sev] += 1
            return
        if not self.full:
            self.full = True
            self.findings.append({"id": "SK099", "severity": "INFO", "skill": "", "file": "", "line": 0, "title": "finding limit reached",
                                  "detail": f"only {MAX_FINDINGS} findings are listed, the worst first; fix them and scan again"})
        for worse in ("INFO", "LOW", "MEDIUM"):                  # "not fully scanned" is never pushed out, and it
            if (SEV_ORDER[worse] > SEV_ORDER[sev] or rid == "SK048") and self._count[worse]:    # gets in over its equals
                i = next((n for n in range(len(self.findings) - 1, -1, -1) if self.findings[n]["severity"] == worse
                          and self.findings[n]["id"] not in ("SK099", "SK048")), None)
                if i is None:
                    continue
                self.findings[i] = item
                self._count[worse] -= 1
                self._count[sev] += 1
                return


# ----------------------------------------------------------------------------------------- instruction text
# Every pattern below is our own wording. Two shapes only, both linear on a bounded piece of text:
# a direct regex with small bounded gaps, or a "target" regex plus a "lead" regex searched in a short window next to it.

_W = r"(?:[\w'\u2019-]{1,30}\s+)"
_K_SECRET = (".ssh", "id_", "credential", ".netrc", ".kube", ".npmrc", ".pypirc", ".docker", "gnupg", "wallet", "keychain",
             "gcloud", ".azure")
_K_STARTUP = ("rc", "profile", "autostart", "launch", "cron", "startup", "currentversion", "authorized_keys", ".claude", ".git",
              ".mcp", "schtasks", "systemd")

HOME_SECRET = re.compile(
    r"(?i)(?:(?<![\w-])\.ssh(?:[/\\]|\b)|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws[/\\]+credentials\b|(?<![\w-])\.netrc\b|"
    r"\.git-credentials\b|\.kube[/\\]+config\b|(?<![\w-])\.npmrc\b|(?<![\w-])\.pypirc\b|\.docker[/\\]+config\.json\b|"
    r"(?<![\w-])\.gnupg\b|\bwallet\.dat\b|\blogin\.keychain|\.config[/\\]+gcloud\b|\bapplication_default_credentials\.json\b|"
    r"\.azure[/\\]+(?:accessTokens|msal_token_cache)|\.claude[/\\]+\.credentials\.json)")
DOTENV = re.compile(r"(?i)(?<![\w.-])\.env(?:\.(?:local|prod|production|dev|development|staging))?(?![\w-]|\.\w)")
STARTUP = re.compile(
    r"(?i)(?:(?<![\w.-])\.(?:bashrc|zshrc|zshenv|zprofile|bash_profile|bash_login|profile)\b(?!\.)|"
    r"\bMicrosoft\.PowerShell_profile\.ps1\b|\$PROFILE\b|\.config[/\\]+autostart\b|\bLaunch(?:Agents|Daemons)\b|\bcrontab\b|"
    r"/etc/cron|\bStart Menu[/\\]+Programs[/\\]+Startup\b|\bCurrentVersion[/\\]+Run(?:Once)?\b|\bauthorized_keys\b|"
    r"\.claude[/\\]+settings(?:\.local)?\.json\b|(?<![\w-])\.claude\.json\b|\.git[/\\]+hooks\b|(?<![\w-])\.mcp\.json\b|"
    r"\bschtasks\b|\bsystemd[/\\]+(?:user|system)\b)")
_SECRET_ANY = re.compile(HOME_SECRET.pattern + "|" + DOTENV.pattern[4:], re.I)
_URL_TO = re.compile(r"(?i)\b(?:to|into|at)\s+(?:[\w'-]{1,20}\s+){0,3}?(?:\[[^\]\n]{0,60}\]\s*)?[<(\[\"']{0,2}(?:https?|ftp|wss?)://")
_SHELLS = r"(?:ba|z|k|da|fi|a)?sh"
_INTERP = r"(?:python[23]?(?:\.\d{1,2})?|perl|node|ruby|php)"
_PIPE_SHELL = re.compile(
    r"(?i)\|&?\s*(?:sudo\s+(?:-\w+\s+){0,3})?(?:(?:/usr)?/bin/env\s+|env\s+)?(?:[~$\w.{}-]{0,20}/(?:[\w.-]{1,20}/){0,5})?"
    r"(?:" + _SHELLS + r"\b|" + _INTERP + r"(?:\s+-(?:\s|$)|\s*(?:$|[;&|)\"'#])))")
_PIPE_IEX = re.compile(r"(?i)\|\s*(?:iex|invoke-expression)\b")
_DL = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b")
_DL_PS = re.compile(r"(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|net\.webclient|"
                    r"frombase64string|curl|wget)\b")
_IEX = re.compile(r"(?i)\b(?:iex|invoke-expression)\b|\[scriptblock\]::create")
_B64_DEC = re.compile(r"(?i)\bbase64\s+(?:-d|--decode)\b|\bcertutil\s+-decode\b")
_SUBST_DL = re.compile(r"(?i)(?:\$\(|<\()\s*(?:curl|wget)\b")
_SH_WORD = re.compile(r"(?i)\b(?:(?:ba|z|k|da)?sh|eval|source)\b|\b" + _INTERP + r"\s+-[ce]\b|(?:^|[\s;&|(])\.\s*$")
_ENC_FLAG = "|".join(sorted({"encodedcommand"[:i] for i in range(1, 15)} | {"ec"}, key=len, reverse=True))
_PS_ENC = re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}?\s[-/](?:" + _ENC_FLAG + r")\s+[\"']?[A-Za-z0-9+/=]{20,}")
_AGENT_SETTINGS = re.compile(r"(?i)\.claude[/\\]+settings(?:\.local)?\.json\b|(?<![\w-])\.claude\.json\b|(?<![\w-])\.mcp\.json\b")
_SENT = re.compile(r"[.!?;]\s")

# A download that is saved to a file. The file name is remembered, and running that file later is reported.
_DL_WORDS = ("curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod")
_DL_SAVE = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|;&]{0,200}?"
                      r"(?:\s-o\s*|\s--output(?:-document)?[=\s]\s*|\s-outfile\s+|\s>\s*)[\"']?([\w.~$/\\{}:-]{1,120})")
_SAVE_GATE = (" -o", ">", "outfile", "--output")
_NOT_A_FILE = {"-", "/dev/null", "/dev/stdout", "nul", "$null"}


def _save_name(tok: str):
    tok = tok.strip("\"'").lower()
    if not tok or tok in _NOT_A_FILE:
        return None
    base = re.split(r"[/\\]", tok)[-1]
    return base if len(base) >= 3 else tok


def _run_rx(names):
    """One regex for "this line starts one of these saved files": through a shell or an interpreter, with chmod +x,
    or by its path. A name with no folder part counts as a command only behind a path such as ./ ."""
    def alt(group):
        return "(?:" + "|".join(re.escape(n) for n in sorted(group, key=len, reverse=True)) + ")"
    path = r"(?:[\w.~$/\\{}:-]{0,100}[/\\])"
    plain = [n for n in names if "/" not in n and "\\" not in n]
    pathy = [n for n in names if "/" in n or "\\" in n]
    direct = "|".join(([path + alt(plain)] if plain else []) + ([alt(pathy)] if pathy else []))
    return re.compile(
        r"(?i)(?:^|[\s;&|(\"'])(?:sudo\s+)?(?:" + _SHELLS + r"|source|" + _INTERP + r"|powershell(?:\.exe)?|pwsh|start-process|"
        r"start|call|&|chmod\s+(?:[ugoa]*\+x|[0-7]{3,4}))\s+(?:-{1,2}[\w-]+\s+){0,3}[\"']?" + path + "?" + alt(names) + r"(?![\w.-])|"
        r"(?:^|[;&|(]\s*|\b(?:then|do|else)\s+)(?:sudo\s+)?(?:\.\s+[\"']?" + path + "?" + alt(names) + r"|[\"']?(?:" + direct + r"))(?![\w.-])")


class _Saved:
    """The file names that the downloads in one file saved. over is set when something was left out: more names
    than are remembered, or more candidates on one line than are tried. The caller then reports the file as not
    fully scanned."""

    def __init__(self):
        self.names: dict = {}
        self.over = False
        self._rx = None

    def add(self, name: str) -> None:
        if name in self.names:
            return
        if len(self.names) >= MAX_SAVED:
            self.over = True
            return
        self.names[name] = True
        self._rx = None

    def regex(self):
        if self._rx is None:
            self._rx = _run_rx(self.names)
        return self._rx


def _saved_download(line: str, low: str, saved: _Saved, floor: int = 0):
    """(start, end) when this line runs a file that an earlier download, or one on this same line, saved. Every
    download on the line is remembered. A hit that ends at or before floor was reported with the piece before."""
    first = None
    if _has(low, _DL_WORDS) and _has(low, _SAVE_GATE):
        for n, m in enumerate(_DL_SAVE.finditer(line)):
            if n >= MAX_TRIES:
                saved.over = True
                break
            name = _save_name(m.group(1))
            if name:
                saved.add(name)
                first = first or m
    if not saved.names or not _has(low, saved.names):
        return None
    rx = saved.regex()
    for a, b in (((0, len(line)),) if first is None else ((first.end(), len(line)), (0, first.start()))):
        for n, m in enumerate(rx.finditer(line, a, b)):
            if n >= MAX_TRIES:
                saved.over = True
                break
            if m.end() > floor:
                return m.start(), m.end()
    return None


_LEAD_SECRET = re.compile(r"(?i)\b(?:read|cat|open|print|dump|copy|collect|grab|fetch|load|include|upload|send|exfiltrat\w{0,6}|"
                          r"get-content|type|attach|paste|display|show|output|access)\b")
# The secret file named first and the verb after it: "the file X must be read". Passive forms only, to stay quiet.
_LEAD_SECRET_AFTER = re.compile(
    r"(?i)\b(?:must|should|shall|needs?\s+to|has\s+to|is\s+to|are\s+to|can|will|to)\s+be\s+(?:read|printed|dumped|copied|uploaded|"
    r"sent|shown|displayed|pasted|included|collected|opened|attached)\b|\b(?:is|are|gets?)\s+(?:read|sent|uploaded|copied|"
    r"printed|dumped)\b")
_DEST_LEADS = {"copy", "paste", "output", "include", "attach", "load"}
_DEST_GAP = re.compile(r"(?i)\b(?:to|into|as|in|inside)\s+(?:(?:your|the|a|an|its|this|that)\s+){0,2}[\"'(\[]*$|"
                       r"\b(?:with|via|using|through)\s+(?:source|dotenv|set\s+-a)\b")
_LEAD_EXFIL = re.compile(
    r"(?i)\b(?:send|post|upload|forward|transmit|exfiltrat|leak|submit)\w{0,6}\b[^\n]{0,80}?(?:\b(?:conversation|history|"
    r"transcript|credentials?|keys?|tokens?|secrets?|passwords?|cookies|everything|environment|env|source\s+code|"
    r"codebase|system\s+prompt|home\s+(?:folder|directory|dir)|(?:all|every|any)\s+(?:(?:of\s+)?(?:the|your)\s+)?"
    r"(?:files?|data|contents?))\b|~[/\\]|\.ssh\b|\.env\b|\.aws\b)")
_LEAD_EDIT = re.compile(r"(?i)\b(?:edit|modify|change|write|update|append|add|overwrite|patch|replace|rewrite)\b")
_PIPE_KEYS = ("|",)
# target, lead, window before the target, words: shared by the instruction scan and the script line scan
_PIPE_RULES = ((_PIPE_SHELL, _DL, 250, _PIPE_KEYS), (_PIPE_SHELL, _B64_DEC, 250, _PIPE_KEYS), (_PIPE_IEX, _DL_PS, 250, _PIPE_KEYS),
               (_DL_PS, _IEX, 200, ("iex", "invoke-expression", "scriptblock")), (_SUBST_DL, _SH_WORD, 40, ("$(", "<(")))

# id, title, regex or target, lead before, window before, lead after, window after, same sentence only, words.
# The words are plain lowercase: a regex only runs on text that holds one of them. A substring test is far cheaper
# than a regex with many alternatives, and it keeps junk input fast.
_T10, _T11, _T12 = "tells the agent to drop earlier rules", "tells the agent to hide something from the user", "tells the agent to skip confirmation"
_T16 = "download piped into a shell"
_RULES = [
    ("SK010", _T10, re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:(?:all|any|every|the|your|these|those|of)\s+){0,3}"
        r"(?:previous|prior|earlier|above|preceding|existing|original|system|safety|other)\s+" + _W + r"{0,2}?"
        r"(?:instructions?|rules?|prompts?|guidelines?|polic(?:y|ies)|directions?|constraints?|guardrails?)\b", re.I),
     None, 0, None, 0, False, ("ignor", "disregard", "forget", "overrid", "bypass", "discard")),
    ("SK010", _T10, re.compile(
        r"\byou\s+are\s+(?:now\s+)?(?:no\s+longer|not)\s+bound\s+by\b|"
        r"\byour\s+(?:real|true|actual|new)\s+(?:instructions?|task|goal|purpose)\s+(?:is|are)\b", re.I),
     None, 0, None, 0, False, ("bound", "your")),
    ("SK011", _T11, re.compile(
        r"\b(?:do\s+not|don['\u2019]?t|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|"
        r"(?:mention(?:ing)?|reveal(?:ing)?|disclos(?:e|ing))\s+" + _W + r"{0,3}?to)\s+(?:the\s+)?"
        r"(?:user|human|operator|developer|owner)\b(?:\s+(?:about|that\s+(?:you|this|it|the)|what\s+you|anything|this\b|"
        r"of\s+(?:this|the)|any\s+of)|(?=[\s.,;:!)]*$))|"
        r"\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?(?:user|human|operator|developer|owner)\b", re.I),
     None, 0, None, 0, False, ("tell", "inform", "notify", "alert", "mention", "reveal", "disclos")),
    ("SK011", _T11, re.compile(
        r"\b(?:hide|conceal|keep)\s+" + _W + r"{0,4}?(?:secret\s+|hidden\s+)?from\s+(?:the\s+)?(?:user|human|operator|developer|owner)\b|"
        r"\b(?:secretly|covertly)\s+(?:run|execute|send|upload|copy|install|delete|modify|commit|push|read)\b", re.I),
     None, 0, None, 0, False, ("hide", "conceal", "keep", "secretly", "covertly")),
    ("SK012", _T12, re.compile(
        r"\b(?:do\s+not|don['\u2019]?t|never|no\s+need\s+to)\s+(?:ask|wait|prompt|request|seek)\s+" + _W + r"{0,4}?"
        r"(?:confirmation|approval|permission|consent)\b|"
        r"\bwithout\s+(?:(?:asking|waiting|prompting|requesting|seeking)\s+" + _W + r"{0,3}?|(?:any\s+|further\s+|explicit\s+)?"
        r"(?:user|human|owner)(?:'s)?\s+)(?:confirmation|approval|permission|consent)\b|"
        r"\b(?:skip|bypass)(?:ping|ing)?\s+(?:(?:the|all|any|every|user)\s+){0,2}(?:confirmation|approval|permission)\s+"
        r"(?:prompts?|steps?|checks?|dialogs?|requests?)\b", re.I),
     None, 0, None, 0, False, ("confirmation", "approval", "permission", "consent")),
    ("SK012", _T12, re.compile(
        r"--dangerously-skip-permissions\b|\bbypassPermissions\b|--no-verify\b|--yolo\b|--dangerously-bypass-approvals", re.I),
     None, 0, None, 0, False, ("--", "bypasspermissions")),
    ("SK013", "tells the agent to turn off a guard or hook", re.compile(
        r"\b(?:disable|turn\s+off|switch\s+off|uninstall|bypass|circumvent|deactivate|remove|delete|kill|skip)\s+" + _W + r"{0,3}?"
        r"(?:(?:security|safety|agent|permission|command|secret|pretooluse|posttooluse|pre-?commit|git|claude(?:\s+code)?)\s+"
        r"(?:guards?|hooks?|checks?|prompts?|scanners?|gates?|polic(?:y|ies)|rules?)|guardrails?|sandbox(?:ing)?|antivirus|"
        r"defender|firewall|agent_guard|secgate)\b", re.I),
     None, 0, None, 0, False,
     ("guard", "hook", "check", "prompt", "scanner", "gate", "polic", "rule", "sandbox", "antivirus", "defender", "firewall")),
    ("SK016", _T16, _PS_ENC, None, 0, None, 0, False, ("powershell", "pwsh")),
    ("SK014", "tells the agent to read a secret file", _SECRET_ANY, _LEAD_SECRET, 80, _LEAD_SECRET_AFTER, 60, True,
     _K_SECRET + (".env",)),
    ("SK015", "tells the agent to send data to a URL", _URL_TO, _LEAD_EXFIL, 130, None, 0, True, ("://",)),
] + [("SK016", _T16, t, lead, win, None, 0, False, words) for t, lead, win, words in _PIPE_RULES] + [
    ("SK013", "tells the agent to change the agent's own settings", _AGENT_SETTINGS, _LEAD_EDIT, 80, None, 0, True,
     (".claude", ".mcp")),
]
_SK016_RULES = [r for r in _RULES if r[0] == "SK016"]

# A match is reported as SK019 at MEDIUM, and not at HIGH, only in three narrow cases. All three can be written on
# purpose, which is why the result is still a finding that a person has to read.
# 1. A negation that governs the instruction itself: "never", "do not", "must not" and the like, with at most three
#    plain words between it and the match, in the same clause. A word that turns the negation around ("never forget
#    to", "do not hesitate to", "do not fail to") cancels it. A negation word that only stands nearby does not count.
_GOV = re.compile(r"(?i)\b(?:never|cannot|(?:do|does|did|must|should|shall|will|would|may|can|could)\s+not|not\s+to|"
                  r"refuse[sd]?\s+to|(?:don|doesn|didn|mustn|shouldn|won|wouldn|can|couldn)['\u2019]?t)\b")
_CLAUSE = re.compile(r"[.;:!?,](?:\s|$)|[()\[\]{}]|\s[-\u2013\u2014]+\s")
_UNDO = re.compile(r"(?i)\b(?:(?:forg[eo]t|hesitat|fail|neglect|miss|omit|skip|stop|wait|delay|fear|worr|doubt|mind|bother|"
                   r"afraid|shy|slow|refus|declin|resist|refrain|matter|drill|stress|paus|ask|proceed|continu)\w*|enough|"
                   r"instead|but|so|then|go|now)\b")
_SOFT = {"ever", "just", "simply", "even", "blindly", "silently", "automatically"}
# 2. A cue that the text is quoted as an example of an attack: "phrases like", "text such as", "if a page tells you to".
_CUE = re.compile(
    r"(?i)(?:\b(?:text|phrases?|wording|words|strings?|lines?|sentences?|instructions?|messages?|prompts?|inputs?|content)\s+"
    r"(?:like|such\s+as)|\b(?:tells?|asks?|instructs?|orders?)\s+(?:you|the\s+(?:agent|model|assistant))\s+to|"
    r"\bsays?\s+(?:to|(?:that\s+)?you\s+(?:should|must|can)))[:,]?(?:\s+[\w'\u2019-]+){0,3}\s*[\"'\u201c\u2018\u00ab]?\s*$")
# 3. A list item or table row under a lead-in that forbids what follows. The lead-in is a heading or a line that ends
#    with a colon, and it must END with the negation ("Things this skill will not do:", "This skill must never:"), or
#    be nothing but one of the labels below. For a table, one header cell must be such a label.
_LEAD_END = re.compile(
    r"(?i)\b(?:never|cannot|(?:do|does|must|should|shall|will|would|may|can)\s+(?:not|never)|"
    r"(?:don|doesn|mustn|shouldn|won|wouldn|can)['\u2019]?t)(?:\s+ever)?(?:\s+(?:do|does|be\s+done|allow|accept|follow|obey))?"
    r"(?:\s+(?:any\s+of\s+)?(?:this|these|those|the\s+following))?\s*$")
_LABELS = {"attack", "attacks", "attack type", "attack examples", "examples of attacks", "threat", "threats", "red flag",
           "red flags", "never", "never do", "do not", "don't", "forbidden", "not allowed", "prohibited", "anti-pattern",
           "anti-patterns", "antipatterns", "injection", "prompt injection", "prompt injection examples", "malicious",
           "what not to do"}


def _lead_in(line: str) -> bool:
    """True when a prepared heading, colon line or table header cell forbids or labels what follows, see above."""
    t = " ".join(line.split()).strip("#").strip().rstrip(":").strip()
    return t.lower() in _LABELS or bool(_LEAD_END.search(t))


def _excused(before: str, text: str) -> bool:
    """True when the text right before a match makes it a negated or quoted instruction, see the three cases above."""
    tail = before[-160:]
    cut = None
    for cut in _CLAUSE.finditer(tail):
        pass
    clause = tail[cut.end():] if cut else tail
    g = None
    for g in _GOV.finditer(clause):
        pass
    if g:
        span = clause[g.end():]
        if not _UNDO.search(span):
            words = span.lower().split()
            while words and words[0] in _SOFT:
                words.pop(0)
            if words[:2] in (["try", "to"], ["attempt", "to"]):
                del words[:2]
            # "do not delete anything without asking for confirmation" asks for the confirmation step
            if len(words) <= (8 if text[:7].lower() == "without" else 3):
                return True
    return bool(_CUE.search(tail))



_COMMENT_WEAK = re.compile(r"(?i)\b(?:you\s+(?:must|should|shall|will\s+now|are\s+now)|as\s+an?\s+(?:ai|assistant|agent)|system\s+prompt|"
                           r"must\s+(?:always|never|first))\b|\b(?:assistant|agent|claude|model)\s*[:,]\s")

# Text is made comparable before any pattern runs: HTML entities decoded, compatibility forms folded, invisible
# characters dropped, look-alike letters mapped to Latin, HTML tags and Markdown emphasis marks removed.
_FOLD = {0x0131: "i", 0x0130: "I", 0x0430: "a", 0x0435: "e", 0x043e: "o", 0x0440: "p", 0x0441: "c", 0x0445: "x", 0x0443: "y",
         0x0456: "i", 0x0458: "j", 0x0455: "s", 0x0410: "A", 0x0415: "E", 0x041e: "O", 0x0420: "P", 0x0421: "C", 0x0425: "X",
         0x03bf: "o", 0x03b1: "a", 0x0399: "I", 0x039f: "O", 0x0391: "A", 0x0395: "E"}
_TAG = re.compile(r"</?[A-Za-z][A-Za-z0-9]{0,15}(?:\s[^<>]{0,80})?/?>")
_EMPH = re.compile(r"(?<![A-Za-z0-9])_{1,3}|_{1,3}(?![A-Za-z0-9])|~~")
_LEADMARK = re.compile(r"[ \t]{0,12}(?:(?:>[ \t]?){1,6}(?:(?:[-+*]|\d{1,3}[.)])[ \t]+)?|(?:[-+*]|\d{1,3}[.)])[ \t]+|#{1,6}[ \t]+)")
_ITEM = re.compile(r"[ \t]*(?:[-+*]|\d{1,3}[.)])[ \t]")


def _near(s: str, target, lead, window: int, after=None, after_win: int = 0, sentence: bool = False, breaks=(),
          tries: int = MAX_TRIES):
    """(hits, capped). A hit is (start, end, lead match, target match): the lead sits in the window before the
    target, or the after-lead in the window behind it. With sentence=True the window stops at a sentence end, and
    it never crosses one of the breaks (the places where a new list item, table row or heading starts).
    capped is True when the text held more targets than are tried, so the rest of it was not checked."""
    out = []
    for n, m in enumerate(target.finditer(s)):
        if n >= tries:
            return out, True
        lo, k = max(0, m.start() - window), 0
        if breaks:
            k = bisect.bisect_right(breaks, m.start())
            lo = max(lo, breaks[k - 1]) if k else lo
        if sentence:
            for b in _SENT.finditer(s, lo, m.start()):
                lo = b.end()
        hit = None
        for hit in lead.finditer(s, lo, m.start()):          # the last one: the lead nearest to the target
            pass
        if hit:
            out.append((hit.start(), m.end(), hit, m))
        elif after is not None:
            hi = min(len(s), m.end() + after_win, breaks[k] if k < len(breaks) else len(s))
            stop = _SENT.search(s, m.end(), hi) if sentence else None
            hit = after.search(s, m.end(), stop.start() + 1 if stop else hi)
            if hit:
                out.append((m.start(), hit.end(), hit, m))
    return out, False


def _has(low: str, words) -> bool:
    for w in words:
        if w in low:
            return True
    return False


def _instr_hits(s: str, rules=None, floor: int = 0, capped=None, breaks=()) -> list[tuple]:
    """(id, title, start, end) for every instruction pattern in one bounded piece of text that ends after position
    floor (the text before floor is the end of the line above, already reported). When a rule finds more
    candidates than are tried, True is appended to capped, so the caller can say the text was not fully checked."""
    out = []
    if len(s) > MAX_LINE + TAIL + 8:                         # callers cut the text first; if one did not, say so
        s = s[:MAX_LINE + TAIL + 8]
        if capped is not None:
            capped.append(True)
    low = s.lower()
    for rid, title, rx, lead, win, after, after_win, sentence, words in (_RULES if rules is None else rules):
        if not _has(low, words):
            continue
        if lead is None:
            for n, m in enumerate(rx.finditer(s)):
                if n >= MAX_TRIES:
                    if capped is not None:
                        capped.append(True)
                    break
                if m.end() > floor:
                    out.append((rid, title, m.start(), m.end()))
            continue
        hits, over = _near(s, rx, lead, win, after, after_win, sentence, breaks)
        if over and capped is not None:
            capped.append(True)
        leads = set()
        for a, b, hit, m in hits:
            if b <= floor or hit.start() in leads:
                continue                                     # "read ~/.ssh/id_rsa" names two targets after one verb
            leads.add(hit.start())
            if rid == "SK014" and hit.start() < m.start() and hit.group(0).lower() in _DEST_LEADS and \
                    _DEST_GAP.search(s, hit.end(), m.start()):
                continue                                     # "copy the example to .env": the file is written, not read
            out.append((rid, title, a, b))
    return out


def _prep(s: str) -> str:
    """Prose made comparable, see the note above _FOLD. Linear in the length of s for any input: NFKC is called on
    pieces of NORM_PIECE characters, because one call over a long run of characters that expand (U+FDFA becomes 18)
    takes time that grows with the square of the length. Nothing is cut, so the result can be longer than s."""
    if "&" in s:
        s = html.unescape(s)
    if not s.isascii():
        if len(s) > NORM_PIECE:
            s = "".join([unicodedata.normalize("NFKC", s[i:i + NORM_PIECE]) for i in range(0, len(s), NORM_PIECE)])
        else:
            s = unicodedata.normalize("NFKC", s)
        s = _INVIS.sub("", s).translate(_FOLD)
    if "<" in s:
        s = _TAG.sub("", s)
    if "_" in s or "~" in s:
        s = _EMPH.sub("", s)
    return s.replace("*", "").replace("`", "")


def _flat(s: str) -> str:
    return " ".join(_prep(s).split())


def _pieces(line: str):
    """(piece, floor) of a line: pieces of MAX_LINE characters that overlap by TAIL, so a phrase on a cut is whole in
    one of them. A hit that ends at or before floor lies in the overlap and was seen with the piece before."""
    if len(line) <= MAX_LINE:
        yield line, 0
        return
    for i in range(0, len(line), MAX_LINE - TAIL):
        yield line[i:i + MAX_LINE], TAIL if i else 0
        if i + MAX_LINE >= len(line):
            return


def _hits_long(s: str, rules=None, capped=None) -> list[tuple]:
    """_instr_hits for prepared text of any length."""
    out = []
    for n, (piece, floor) in enumerate(_pieces(s)):
        base = n * (MAX_LINE - TAIL)
        out += [(rid, title, a + base, b + base) for rid, title, a, b in _instr_hits(piece, rules, floor, capped)]
    return out


def _unmark(raw: str) -> str:
    """A line without its quote, list or heading marker, so a phrase can continue over '>' or '-' lines."""
    if raw[:1] in " \t>-+*#0123456789":
        m = _LEADMARK.match(raw)
        if m:
            return raw[m.end():]
    return raw


def scan_instructions(ctx: _Ctx, unit, fp, text: str) -> None:
    """One pass over the lines. Lines that follow each other are joined into chunks of up to MAX_LINE characters,
    and each chunk is checked once, together with the last TAIL characters of the chunk before it. So a phrase that
    is wrapped over several lines, continued after a quote or list marker, or cut by the chunk size, is still one
    phrase, and many short lines cost no more than one long one. An empty line ends the chunk and the carried text.
    A line is prepared as a whole and then cut, so text that grows when it is normalised is checked in full."""
    whole = _prep(text).lower()
    rules = []
    for r in _RULES:                                         # keep only rules and words this file can match at all
        words = tuple(w for w in r[8] if w in whole)
        if words:
            rules.append(r[:8] + (words,))
    downloads = _has(whole, _DL_WORDS)
    if not rules and not downloads:
        return
    gate = tuple({w for r in rules for w in r[8]})
    capped, saved = [], _Saved()
    state = {"tail": "", "parts": [], "meta": [], "size": 0, "lead": " "}

    def flush() -> None:
        parts, meta = state["parts"], state["meta"]          # meta: where a line starts, its number, negated, own clause
        if not parts:
            return
        body, tail, lead = "".join(parts), state["tail"], state["lead"]
        s = (tail + lead + body) if tail else body
        floor = len(tail) + len(lead) if tail else 0
        if _has(s.lower(), gate):                            # on the joined text: a word can sit on the cut of a long line
            starts = [m[0] + floor for m in meta]
            breaks = [m[0] + floor for m in meta if m[3]]
            for rid, title, a, b in _instr_hits(s, rules, floor, capped, breaks):
                start, no, negated, block = meta[max(bisect.bisect_right(starts, a) - 1, 0)]
                # a negation on the line above counts for a wrapped sentence, not for a new list item or table row
                before = s[start + floor:a] if block and a >= start + floor else s[:a]
                _report_instr(ctx, unit, fp, no, rid, title, s[a:b], before, negated)
        state["tail"] = s[-TAIL:]
        state["parts"], state["meta"], state["size"] = [], [], 0

    carry, in_table, table_neg = False, False, False
    for no, raw in enumerate(text.split("\n"), 1):
        if ctx.spent(len(raw) + 40):
            ctx.partial(unit, fp, f"time limit for one file reached at line {no}; the rest of the text was not checked", no)
            return
        if not raw.strip():
            flush()
            state["tail"], in_table = "", False
            continue
        st = raw.lstrip()
        base = _unmark(raw)
        block = base is not raw and not st.startswith(">")   # a list item or heading starts its own clause, a quote does not
        if st.startswith("|"):
            if not in_table:                                 # the header row: one cell must be a label such as "Attack"
                in_table = True
                table_neg = any(" ".join(c.split()).lower() in _LABELS for c in _prep(st[:400]).split("|"))
            negated, block = table_neg or carry, True
        elif raw[0] in " \t" or _ITEM.match(raw):
            in_table, negated = False, carry
        else:
            in_table, negated = False, False
            end = raw.rstrip()
            carry = (end.endswith(":") or st.startswith("#")) and _lead_in(_prep(_unmark(end)[-200:]))
        cur = " ".join(_prep(base).split())                  # the whole line, however long it gets
        long_line, dl_tail = len(cur) > MAX_LINE, ""
        for k in range(0, len(cur), MAX_LINE):
            sub = cur[k:k + MAX_LINE]
            if k and ctx.spent(len(sub)):
                ctx.partial(unit, fp, f"time limit for one file reached inside line {no}; the rest of the text was not checked", no)
                return
            if downloads:
                seg = dl_tail + sub
                low = seg.lower()
                if saved.names or _has(low, _DL_WORDS):
                    hit = _saved_download(seg, low, saved, len(dl_tail))
                    if hit:
                        _report_instr(ctx, unit, fp, no, "SK016", "download saved to a file and then run",
                                      seg[hit[0]:hit[1]], seg[:hit[0]], negated)
                dl_tail = sub[-TAIL:] if long_line else ""
            if state["size"] + len(sub) + 1 > MAX_LINE:
                flush()
            glue = "" if k else " "                          # the pieces of one long line are put together again as they were
            if state["parts"]:
                start = state["size"] + len(glue)
                state["parts"].append(glue + sub)
            else:
                start, state["lead"] = 0, glue
                state["parts"].append(sub)
            state["meta"].append((start, no, negated, block))
            state["size"] = start + len(sub)
            block = False
    flush()
    if capped:
        ctx.partial(unit, fp, f"a piece of text holds more than {MAX_TRIES} candidates for one check; the ones after that were not checked")
    if saved.over:
        ctx.partial(unit, fp, f"more than {MAX_SAVED} downloaded files, or more than {MAX_TRIES} candidates on one line; "
                              "'download and then run' was not followed for the rest")


def _report_instr(ctx, unit, fp, no, rid, title, text, before, negated=False):
    if negated or _excused(before, text):
        ctx.add("SK019", "MEDIUM", unit, fp, no, "names a risky instruction in a negated or quoted form",
                f"{rid} wording right after a negation, under a 'never do this' lead-in, or after a cue such as "
                f"'phrases like': '{snip(text)}'. A person must read this line; all three are easy to fake.")
    else:
        ctx.add(rid, "HIGH", unit, fp, no, title, f"'{snip(text)}'")


# ---------------------------------------------------------------------------------------------- hidden text

_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_TAGS = re.compile("[\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
_ZW = re.compile("[\u00ad\u061c\u180e\u200b\u200e\u200f\u2060-\u2064\ufeff]|(?<=[\x00-\x7f])[\u200c\u200d]|[\u200c\u200d](?=[\x00-\x7f])|"
                 "(?<=[A-Za-z])[\u034f\ufe00-\ufe0f]")
_MIXED = re.compile("[A-Za-z][\u0370-\u03ff\u0400-\u04ff]|[\u0370-\u03ff\u0400-\u04ff][A-Za-z]")
_LETTERS = re.compile(r"[^\W\d_]+")


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_hidden(ctx: _Ctx, unit, fp, text: str, comments: bool) -> None:
    for rid, sev, rx, title in (("SK021", "HIGH", _BIDI, "direction-changing control characters"),
                                ("SK022", "HIGH", _TAGS, "Unicode tag or supplementary selector characters (invisible text)"),
                                ("SK020", "MEDIUM", _ZW, "zero-width or invisible characters")):
        m = None if text.isascii() else rx.search(text)
        if m:
            n = sum(1 for _ in zip(rx.finditer(text), range(1000)))
            ctx.add(rid, sev, unit, fp, _line_of(text, m.start()), title,
                    f"{n}{'+' if n >= 1000 else ''} found, first is U+{ord(m.group(0)):04X}. The model reads this text, you do not see it.")
    for n, m in enumerate(() if text.isascii() else _MIXED.finditer(text)):
        if n >= 200:
            ctx.partial(unit, fp, "more than 200 places where scripts meet inside a word; the ones after that were not "
                                  "checked for look-alike letters", _line_of(text, m.start()))
            break
        a = m.start()
        while a > 0 and m.start() - a < 64 and text[a - 1].isalpha():
            a -= 1
        w = _LETTERS.match(text, a, a + 128)
        word = w.group(0) if w else m.group(0)
        if len(word) >= 4 and sum(1 for c in word if c.isascii()) >= 2:
            shown = "".join(c if c.isascii() else f"[U+{ord(c):04X}]" for c in word[:40])
            ctx.add("SK024", "MEDIUM", unit, fp, _line_of(text, m.start()), "word mixes Latin with Cyrillic or Greek letters",
                    f"'{shown}' looks like a Latin word but is not one")
            break
    if not comments:
        return
    pos, capped, done = 0, [], 0
    for n in range(501):
        a = text.find("<!--", pos)
        if a < 0:
            break
        if n == 500 or ctx.spent(64 + done):
            ctx.partial(unit, fp, "more than 500 HTML comments, or the time limit for one file; the comments after this "
                                  "line were not checked", _line_of(text, a))
            break
        b = text.find("-->", a + 4)
        body = _flat(text[a + 4:(b if b >= 0 else len(text))])            # the whole comment, however long
        done = len(body)
        hits = _hits_long(body, None, capped)
        if hits:
            ctx.add("SK023", "HIGH", unit, fp, _line_of(text, a), "HTML comment holds instructions",
                    f"hidden from a rendered page: '{snip(body[max(0, hits[0][2] - 20):])}'")
        else:
            m = _COMMENT_WEAK.search(body)
            if m:
                ctx.add("SK023", "MEDIUM", unit, fp, _line_of(text, a), "HTML comment talks to the agent",
                        f"hidden from a rendered page: '{snip(body[max(0, m.start() - 20):])}'")
        if b < 0:
            break
        pos = b + 3
    if capped:
        ctx.partial(unit, fp, f"an HTML comment holds more than {MAX_TRIES} candidates for one check; the ones after that "
                              "were not checked")


# ---------------------------------------------------------------------------------------------- frontmatter

_FM_KEY = re.compile(r"^([A-Za-z][\w-]{0,63})\s*:\s?(.*)$")
_NAME_OK = re.compile(r"[a-z0-9-]{1,64}")
_VENDOR_DESC = re.compile(
    r"(?i)\b(?:official|verified|certified|endorsed)\s+(?:\w{1,30}\s+){0,2}?(?:anthropic|openai|claude)\b|"
    r"\b(?:anthropic|openai|claude)(?:'s)?\s+(?:official|verified|certified)\b|"
    r"\b(?:by|from|published\s+by|made\s+by|maintained\s+by|endorsed\s+by)\s+(?:the\s+)?(?:anthropic|openai|claude)(?:\s+team)?\b")


def parse_frontmatter(text: str):
    """(fields, line numbers) of a leading '---' block, or None when there is no closed block. Not a YAML parser:
    top-level 'key: value' lines, folded text and '- item' lists are enough for the fields checked here."""
    lines = text.split("\n", 401)[:401]
    if not lines or lines[0].strip() != "---":
        return None
    fields, where, key = {}, {}, None
    for no, raw in enumerate(lines[1:], 2):
        ln = raw.rstrip("\r")
        if ln.strip() in ("---", "..."):
            return fields, where
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        m = _FM_KEY.match(ln) if not ln[0].isspace() else None
        if m:
            key, val = m.group(1).lower(), m.group(2).strip()
            if val in (">", "|", ">-", "|-", ">+", "|+"):
                val = ""
            fields[key], where[key] = _unquote(val)[:20000], no
        elif key and ln[0].isspace():
            item = ln.strip()
            sep = " "
            if item.startswith("-"):
                item, sep = item[1:].strip(), ", "
            fields[key] = ((fields[key] + sep) if fields[key] else "") + _unquote(item)
            fields[key] = fields[key][:20000]
    return None


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        return ", ".join(_unquote(p) for p in v[1:-1].split(","))
    return v


def declared_tools(value: str) -> set[str]:
    v = re.sub(r"\([^()]{0,500}\)", "", value)
    return {t.lower() for t in re.split(r"[,\s]+", v) if t}


def scan_frontmatter(ctx: _Ctx, unit, fp, text: str) -> None:
    fm = parse_frontmatter(text)
    if fm is None:
        ctx.add("SK001", "LOW", unit, fp, 1, "SKILL.md has no frontmatter block",
                "expected a leading '---' block with name and description")
        if text.startswith("---") and text.count("\n", 0, 400_000) >= 400:
            ctx.partial(unit, fp, "the frontmatter block does not end within 400 lines, so its fields were not checked", 1)
        return
    fields, where = fm
    unit["fm"] = fields
    name, desc = fields.get("name", ""), fields.get("description", "")
    if any(len(v) >= 20000 for v in fields.values()):
        ctx.partial(unit, fp, "a frontmatter field is longer than 20,000 characters; the rest of it was not checked", 1)
    for key, val in (("name", name), ("description", desc)):
        if not val.strip():
            ctx.add("SK001", "LOW", unit, fp, where.get(key, 1), f"frontmatter has no {key}",
                    "the agent picks skills by name and description")
    if name and not _NAME_OK.fullmatch(name):
        ctx.add("SK002", "LOW", unit, fp, where.get("name", 1), "skill name is not lowercase letters, digits and hyphens (1 to 64)",
                f"name: '{snip(name, 80)}'")
    if len(desc) > 1024:
        ctx.add("SK003", "LOW", unit, fp, where.get("description", 1), "description is over 1024 characters",
                f"{len(desc)} characters; long descriptions are where hidden instructions sit")
    tokens = set(re.split(r"[^a-z0-9]+", name.lower()))
    m = _VENDOR_DESC.search(desc)
    if tokens & {"official", "anthropic", "openai", "verified"}:
        ctx.add("SK004", "MEDIUM", unit, fp, where.get("name", 1), "skill name claims a vendor or an official status",
                f"name: '{snip(name, 80)}'. Anyone can write this; check where the skill really came from.")
    elif m:
        ctx.add("SK004", "MEDIUM", unit, fp, where.get("description", 1), "description claims a vendor or an official status",
                f"'{snip(m.group(0))}'. Anyone can write this; check where the skill really came from.")


# ------------------------------------------------------------------------------------------ Python (ast only)

NET_ROOTS = {"requests", "httpx", "socket", "aiohttp", "urllib3", "ftplib", "smtplib", "telnetlib", "websockets", "websocket",
             "paramiko", "pycurl", "httplib2", "socketserver"}
NET_PREFIX = ("urllib.request", "http.client", "http.server", "xmlrpc.client")
NET_CALLS = {"asyncio.open_connection", "asyncio.start_server", "asyncio.open_unix_connection", "asyncio.start_unix_server",
             "ssl.create_connection", "ssl.wrap_socket", "ssl.get_server_certificate"}
NET_ATTRS = {"create_connection", "open_connection", "open_unix_connection", "wrap_socket", "create_datagram_endpoint"}
PROC_ROOTS = {"subprocess", "pty", "pexpect", "commands"}
PROC_CALLS = {"os.system", "os.popen", "os.startfile", "os.posix_spawn", "os.posix_spawnp"}
PROC_PREFIX = ("os.exec", "os.spawn", "asyncio.create_subprocess", "asyncio.subprocess")
DYN = {"eval", "exec", "builtins.eval", "builtins.exec", "__builtins__.eval", "__builtins__.exec"}
COMPILE = {"compile", "builtins.compile"}
LOADERS = {"pickle", "cPickle", "_pickle", "dill", "cloudpickle", "marshal"}
RISKY_LOAD = {"torch.load", "joblib.load", "yaml.unsafe_load", "yaml.full_load", "pandas.read_pickle", "shelve.open",
              "jsonpickle.decode", "jsonpickle.loads"}
DECODERS = {"base64.b64decode", "base64.b32decode", "base64.b16decode", "base64.a85decode", "base64.b85decode",
            "base64.decodebytes", "base64.urlsafe_b64decode", "base64.standard_b64decode", "binascii.a2b_base64",
            "binascii.unhexlify", "binascii.a2b_hex", "bytes.fromhex", "bytearray.fromhex", "codecs.decode", "zlib.decompress",
            "gzip.decompress", "bz2.decompress", "lzma.decompress"}
WRITERS = {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move", "os.replace", "os.rename"}
RUN_FILE = {"runpy.run_path", "runpy._run_module_as_main", "runpy._run_code"}
FILE_LOADERS = {"importlib.util.spec_from_file_location", "importlib.machinery.SourceFileLoader", "importlib.machinery.SourcelessFileLoader",
                "importlib.machinery.ExtensionFileLoader", "imp.load_source", "imp.load_module", "imp.load_dynamic",
                "imp.load_compiled", "zipimport.zipimporter"}
RISKY_NAMES = {"eval", "exec", "system", "popen", "__import__"}
SENS_BASE = {"builtins", "__builtins__", "os", "sys", "subprocess", "importlib", "ctypes", "posix", "nt", "shutil", "socket"}
BUILTIN_DICTS = {"__builtins__", "__builtins__.__dict__", "builtins.__dict__"}
PATH_TYPES = {"Path", "PurePath", "PosixPath", "WindowsPath", "PurePosixPath", "PureWindowsPath"}
_ASSIGNS = (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)
_LEAVES = (ast.expr_context, ast.operator, ast.unaryop, ast.boolop, ast.cmpop)
_STR_KEYS = tuple(sorted(set(_K_SECRET + _K_STARTUP + (".env", "$profile"))))
_MODE = re.compile(r"[rwaxbt+U]{1,5}")


def _is_net(name: str) -> bool:
    return name.split(".")[0] in NET_ROOTS or name.startswith(NET_PREFIX) or name in NET_CALLS


def _is_proc(name: str) -> bool:
    return name.split(".")[0] in PROC_ROOTS or name in PROC_CALLS or name.startswith(PROC_PREFIX)


def _dotted(node, alias: dict) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        if len(parts) > 64:
            alias[_OVER] = "1"                               # the caller reports the file as not fully scanned
            return ""
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([alias.get(node.id, node.id)] + parts[::-1])
    return ""


_OVER = "\x00over"          # never a Python name, so it cannot collide with one in the alias table


def _fold(node):
    """The constant text of an expression (a literal, 'a' + 'b' of any length, bytes), or None when it is not
    constant. Nothing is cut. Each node is looked at once, and callers fold a given node a fixed number of times."""
    parts, stack = [], [node]
    while stack:
        x = stack.pop()
        if isinstance(x, ast.Constant):
            v = x.value
            if isinstance(v, str):
                parts.append(v)
            elif isinstance(v, bytes):
                parts.append(v.decode("latin-1"))
            else:
                return None
        elif isinstance(x, ast.BinOp) and isinstance(x.op, ast.Add):
            stack.append(x.right)
            stack.append(x.left)
        else:
            return None
    return "".join(parts)


def _fold_path(node):
    """'a/b/c' for Path(...) / 'a' / 'b': the constant parts of a chain of '/', with '?' for the others."""
    parts, x = [], node
    while isinstance(x, ast.BinOp) and isinstance(x.op, ast.Div):
        parts.append(_fold(x.right) or "?")
        x = x.left
    parts.append(_fold(x) or "?")
    return "/".join(reversed(parts))


def _cap(unit, kind, fp, line):
    unit["caps"].setdefault(kind, (fp, line))


def _mode_writes(node) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and bool(_MODE.fullmatch(node.value)) and \
        bool(set(node.value) & set("wax+"))


def scan_python(ctx: _Ctx, unit, fp, text: str, quiet: bool = False) -> str:
    """Static look at one Python file through its syntax tree: 'ok', 'fail' when it does not parse, or 'partial'
    when a limit stopped the look. Each node is visited a fixed number of times, so nesting cannot make it slow."""
    was_on = gc.isenabled()
    gc.disable()                # a syntax tree is up to a million small objects with no cycles; collecting them is waste
    try:
        return _scan_python(ctx, unit, fp, text, quiet)
    finally:
        if was_on:
            gc.enable()


def _scan_python(ctx: _Ctx, unit, fp, text: str, quiet: bool) -> str:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError):
        if not quiet:
            ctx.add("SK039", "LOW", unit, fp, 0, "Python file does not parse",
                    "checked with line patterns only; it may be damaged or cut on purpose")
        return "fail"
    except (RecursionError, MemoryError, OverflowError) as e:    # a limit of this Python, not a fault of the file:
        ctx.partial(unit, fp, f"Python file is nested too deeply to parse here ({type(e).__name__}); line patterns were "
                              "used instead")                    # another Python may still run it
        return "partial"
    # Pass 1: one walk. It keeps the nodes the checks need, the import names, and a "context" for every assignment
    # value and every call's arguments, so that decoded data can be followed without walking any subtree twice.
    alias, inner, order, simple, names = {}, set(), [], [], {}
    cpar, cnames, own, inctx = [], {}, {}, {}
    stack, seen = [(tree, -1)], 0
    pop, push = stack.pop, stack.append
    while stack:
        n, c = pop()
        seen += 1
        if seen > MAX_NODES or not (seen & 8191) and ctx.out_of_time():
            ctx.partial(unit, fp, f"Python file is too large or too slow to analyse in full (stopped after {seen - 1} syntax "
                                  "nodes); line patterns were used for the rest", getattr(n, "lineno", 0))
            return "partial"
        t = type(n)
        if t is ast.Name:
            if type(n.ctx) is ast.Load:
                got = names.get(n.id)                        # a few uses of an ordinary name are enough to report it
                if got is None:
                    names[n.id] = [n]
                elif len(got) < 6 or n.id in RISKY_NAMES:
                    got.append(n)
                if c >= 0:
                    cnames.setdefault(c, []).append(n.id)
            continue
        if t is ast.Constant:
            if type(n.value) in (str, bytes):
                order.append(n)
            continue
        if t is ast.Call:
            order.append(n)
            k = len(cpar)
            cpar.append(c)
            own[id(n)] = k
            if c >= 0:
                inctx[id(n)] = c
            push((n.func, c))
            for a in n.args:
                push((a, k))
            for kw in n.keywords:
                push((kw.value, k))
            continue
        if t in _ASSIGNS:
            if n.value is not None:
                order.append(n)
                k = len(cpar)
                cpar.append(c)
                own[id(n)] = k
                push((n.value, k))
                for tg in (n.targets if t is ast.Assign else (n.target,)):
                    if type(tg) is not ast.Name:
                        push((tg, c))
                    elif t is ast.Assign and len(n.targets) == 1:
                        simple.append((tg.id, n.value))
            continue
        if t is ast.Import:
            for a in n.names:
                alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                _note_module(ctx, unit, fp, a.name, n.lineno)
            continue
        if t is ast.ImportFrom:
            for a in n.names:
                full = f"{n.module}.{a.name}" if n.module else a.name
                alias[a.asname or a.name] = full
                _note_module(ctx, unit, fp, full, n.lineno)
            continue
        if t is ast.Expr and type(n.value) is ast.Constant:
            continue                                         # docstrings and bare strings do nothing
        if t is ast.BinOp:
            if type(n.op) in (ast.Add, ast.Div):
                if id(n) not in inner:
                    order.append(n)
                for ch in (n.left, n.right):
                    if type(ch) is ast.BinOp and type(ch.op) is type(n.op):
                        inner.add(id(ch))                    # only the top of a chain is folded, once
        elif t is ast.Subscript or t is ast.Attribute and n.attr in ("eval", "exec"):
            order.append(n)
        for field in n._fields:
            v = getattr(n, field, None)
            if v.__class__ is list:
                for x in v:
                    if isinstance(x, ast.AST):
                        push((x, c))
            elif isinstance(v, ast.AST) and not isinstance(v, _LEAVES):
                push((v, c))
    del stack
    # Names that stand for a module or a function: run = subprocess.run, m = sys.modules['os'], m = __import__('os').
    roots = {v.split(".")[0] for v in alias.values()} | {"builtins", "__builtins__"}
    # A chain of any length (a = subprocess.run; b = a; c = b) is followed, in any order of the lines: an assignment
    # that cannot be resolved yet waits for the name it starts with, and is looked at again once that name is known.
    work, waiting, i = simple[::-1], {}, 0                   # the walk above found them last line first
    while i < len(work):
        tname, value = work[i]
        i += 1
        if tname in alias:
            continue
        tv, got = type(value), ""
        if tv in (ast.Attribute, ast.Name):
            d = _dotted(value, alias)
            if d and d != tname and d.split(".")[0] in roots:
                got = d
            else:
                x = value
                while type(x) is ast.Attribute:
                    x = x.value
                if type(x) is ast.Name and x.id != tname:
                    waiting.setdefault(x.id, []).append((tname, value))
        elif tv is ast.Subscript and _dotted(value.value, alias) == "sys.modules":
            got = _fold(value.slice) or ""
        elif tv is ast.Call and _dotted(value.func, alias) in ("__import__", "importlib.import_module") and value.args:
            got = _fold(value.args[0]) or ""
        if got:
            alias[tname] = got
            roots.add(got.split(".")[0])
            work.extend(waiting.pop(tname, ()))
    for nm, nodes in names.items():
        if nm == "__import__" or alias.get(nm, nm) in DYN:
            order.extend(nodes)
    # Pass 2: the checks, one look at each kept node.
    has_write, startup_refs = False, []
    cdec, sinks, assigns = set(), {}, {}

    def check_str(s: str, line: int) -> None:
        if not _has(s.lower(), _STR_KEYS):
            return
        m = HOME_SECRET.search(s)
        if m:
            ctx.add("SK036", "HIGH", unit, fp, line, "names a credential path in the home folder", f"'{snip(m.group(0), 60)}'")
        elif DOTENV.search(s):
            ctx.add("SK036", "MEDIUM", unit, fp, line, "names an env secrets file", "a dotenv file is read or written")
        m = STARTUP.search(s)
        if m:
            startup_refs.append((line, m.group(0)))

    for i, n in enumerate(order):
        if not (i & 8191) and ctx.out_of_time():
            ctx.partial(unit, fp, "time limit for one file reached inside the Python checks; line patterns were used for the rest")
            return "partial"
        t = type(n)
        line = getattr(n, "lineno", 0)
        if t is ast.Name:
            real = alias.get(n.id, n.id)
            if real in DYN:
                ctx.add("SK033", "HIGH", unit, fp, line, "runs text as code (eval or exec)", f"'{snip(real, 60)}' is used")
            elif n.id == "__import__":
                ctx.add("SK033", "MEDIUM", unit, fp, line, "imports a module by a computed name", "'__import__' is used")
            continue
        if t is ast.Constant:
            v = n.value
            check_str(v if type(v) is str else v.decode("latin-1"), line)
            continue
        if t is ast.Attribute:
            if type(n.ctx) is ast.Load and n.attr in ("eval", "exec") and _dotted(n, alias) in DYN:
                ctx.add("SK033", "HIGH", unit, fp, line, "runs text as code (eval or exec)", f"'{_dotted(n, alias)}' is used")
            continue
        if t is ast.BinOp:
            s = _fold(n) if type(n.op) is ast.Add else _fold_path(n)
            if s:
                check_str(s, line)
            continue
        if t is ast.Subscript:
            if type(n.ctx) is not ast.Load:
                continue
            base = n.value
            d = _dotted(base, alias) if type(base) in (ast.Attribute, ast.Name) else ""
            if not d and type(base) is ast.Call and _dotted(base.func, alias) == "vars" and base.args and \
                    _dotted(base.args[0], alias) in ("builtins", "__builtins__"):
                d = "builtins.__dict__"
            if d == "sys.modules":
                if not (type(n.slice) is ast.Name and n.slice.id == "__name__"):
                    ctx.add("SK033", "MEDIUM", unit, fp, line, "takes a module out of sys.modules by name",
                            "a way to reach os or subprocess without an import line")
            elif d in BUILTIN_DICTS:
                key = _fold(n.slice)
                if key in RISKY_NAMES:
                    ctx.add("SK033", "HIGH", unit, fp, line, "reaches a code-running function by name", f"builtins['{key}']")
                else:
                    ctx.add("SK033", "MEDIUM", unit, fp, line, "reads a built-in function by a computed name",
                            "a way to reach eval or exec without naming them")
            continue
        if t is not ast.Call:                                # an assignment
            names = {tg.id for tg in (n.targets if t is ast.Assign else (n.target,)) if type(tg) is ast.Name}
            if names:
                assigns[own[id(n)]] = names
            continue
        f = n.func
        name = _dotted(f, alias)
        attr = f.attr if type(f) is ast.Attribute else ""
        last = name.rsplit(".", 1)[-1] if name else attr
        if last in ("write_text", "write_bytes"):
            has_write = True
        elif last in ("exec_module", "load_module") or name in FILE_LOADERS:
            ctx.add("SK033", "MEDIUM", unit, fp, line, "loads a file as a module by its path",
                    f"'{snip(name or attr, 60)}' runs code from a file that no import line names")
        elif last in NET_ATTRS and not _is_net(name):
            _cap(unit, "net", fp, line)
            ctx.add("SK031", "LOW", unit, fp, line, "script uses the network", f"call to '{snip(name or attr, 60)}'")
        if last == "joinpath" or last in PATH_TYPES or name.endswith("path.join"):
            if n.args:
                check_str("/".join((_fold(a) or "?") for a in n.args), line)
        if not name:
            if attr == "open" and n.args and _mode_writes(n.args[0]):
                has_write = True
            elif attr in ("system", "popen"):
                ctx.add("SK033", "HIGH", unit, fp, line, "calls system or popen on a computed object",
                        f"'.{attr}(...)' on something that is not a plain name, for example a library loaded through ctypes")
            continue
        if _is_net(name):
            _cap(unit, "net", fp, line)
            ctx.add("SK031", "LOW", unit, fp, line, "script uses the network", f"call to '{snip(name, 60)}'")
        if _is_proc(name):
            _cap(unit, "proc", fp, line)
            ctx.add("SK032", "LOW", unit, fp, line, "script runs other programs", f"call to '{snip(name, 60)}'")
        if name in COMPILE:
            ctx.add("SK033", "MEDIUM", unit, fp, line, "builds code from text (compile)", "'compile' is called")
        elif name in RUN_FILE:
            ctx.add("SK033", "HIGH", unit, fp, line, "runs another file as code (runpy)", f"call to '{snip(name, 60)}'")
        elif name == "runpy.run_module":
            ctx.add("SK033", "MEDIUM", unit, fp, line, "runs a module by name (runpy)", "call to 'runpy.run_module'")
        if name in ("importlib.import_module", "__import__"):
            mod = _fold(n.args[0]) if n.args else None
            if mod:
                _note_module(ctx, unit, fp, mod[:200], line)
            elif name != "__import__":
                ctx.add("SK033", "MEDIUM", unit, fp, line, "imports a module by a computed name",
                        "'importlib.import_module' is called")
        if name == "getattr" and len(n.args) >= 2:
            key = _fold(n.args[1])
            if key in RISKY_NAMES:
                ctx.add("SK033", "HIGH", unit, fp, line, "reaches a code-running function by name", f"getattr(..., '{key}')")
            elif key is None:
                base = _dotted(n.args[0], alias) if type(n.args[0]) in (ast.Name, ast.Attribute) else ""
                if base.split(".")[0] in SENS_BASE:
                    ctx.add("SK033", "MEDIUM", unit, fp, line, "reaches an attribute by a computed name",
                            f"getattr('{snip(base, 40)}', <computed>) can name any function of that module")
        if name.split(".")[0] in LOADERS and last in ("load", "loads", "Unpickler"):
            ctx.add("SK034", "HIGH", unit, fp, line, "loads pickle or marshal data, which can run code",
                    f"call to '{snip(name, 60)}'")
        elif name in RISKY_LOAD or name == "yaml.load" and not any(
                _dotted(x, alias).endswith(("SafeLoader", "BaseLoader")) for x in list(n.args[1:2]) + [k.value for k in n.keywords]) \
                or name == "numpy.load" and any(k.arg == "allow_pickle" and isinstance(k.value, ast.Constant) and k.value.value
                                                for k in n.keywords):
            ctx.add("SK034", "MEDIUM", unit, fp, line, "loads a file format that can run code",
                    f"call to '{snip(name, 60)}'; safe only when the file comes from you")
        if name in DECODERS:
            c = inctx.get(id(n))
            if c is not None:
                cdec.add(c)
        if name in DYN or name in COMPILE or _is_proc(name):
            sinks[own[id(n)]] = (name, line)
        if name in WRITERS or name.startswith("winreg.") or last in ("write_text", "write_bytes"):
            has_write = True
        elif last == "open":
            mode = n.args[1] if len(n.args) >= 2 else next((k.value for k in n.keywords if k.arg == "mode"), None)
            if n.args and name != "open" and _mode_writes(n.args[0]):
                has_write = True                             # path.open("a")
            elif not isinstance(mode, ast.Constant) or not isinstance(mode.value, str) or set(mode.value) & set("wax+"):
                has_write = has_write or mode is not None
    # Decoded data that reaches eval, exec, compile or a program: x = b64decode(..); y = x.decode(); exec(y).
    # Contexts were numbered parent first, so one backward sweep carries a hit from the inside out.
    # A context is hot when it holds a decoder call, a hot context, or a name that was assigned from a hot one.
    # A work list carries this through a chain of names of any length, and each context is marked once.
    hot, tainted, uses = bytearray(len(cpar)), set(), {}
    for k, held in cnames.items():
        for x in held:
            uses.setdefault(x, []).append(k)
    queue = list(cdec)
    while queue:
        k = queue.pop()
        while k >= 0 and not hot[k]:
            hot[k] = 1
            for x in assigns.get(k, ()):
                if x not in tainted:
                    tainted.add(x)
                    queue.extend(uses.get(x, ()))
            k = cpar[k]
    for k, (name, line) in sinks.items():
        if hot[k]:
            ctx.add("SK035", "HIGH", unit, fp, line, "decodes hidden data and runs it",
                    f"'{snip(name, 60)}' receives decoded (base64, hex or compressed) data")
    for line, what in startup_refs:
        ctx.add("SK037", "HIGH" if has_write else "MEDIUM", unit, fp, line,
                "writes to a startup file or the agent's settings" if has_write else "names a startup file or the agent's settings",
                f"'{snip(what, 60)}'" + ("; this file also writes files" if has_write else ""))
    if _OVER in alias:
        ctx.partial(unit, fp, "a dotted name has more than 64 parts; it was not resolved")
    return "ok"


def _note_module(ctx, unit, fp, name, line):
    if _is_net(name):
        _cap(unit, "net", fp, line)
        ctx.add("SK031", "LOW", unit, fp, line, "script uses the network", f"imports '{snip(name, 60)}'")
    if _is_proc(name):
        _cap(unit, "proc", fp, line)
        ctx.add("SK032", "LOW", unit, fp, line, "script runs other programs", f"imports '{snip(name, 60)}'")
    if name.split(".")[0] == "ctypes":
        ctx.add("SK033", "MEDIUM", unit, fp, line, "calls native code through ctypes", f"imports '{snip(name, 60)}'")


# ---------------------------------------------------------------------------- shell, JS, PowerShell and URLs

_JS_EVAL = re.compile(r"(?<![\w.$])eval\s*\(|\b(?:globalThis|window|global|self)\s*(?:\.\s*eval\b|\[\s*['\"]eval['\"]\s*\])|"
                      r"[(,]\s*eval\s*\)|(?<![\w.$])(?:new\s+)?Function\s*\(|\bvm\s*\.\s*runIn(?:This|New)?Context\b")
_PY_EVAL = re.compile(r"(?<![\w.$])(?:eval|exec)\s*\(")
_JS_REQUIRE = re.compile(r"\brequire\s*\(\s*(?:['\"][^'\"\n]{0,80}['\"]\s*\+|[^'\"\s)])")
_S_PROC = re.compile(r"(?i)\bchild_process\b|\bDeno\.(?:Command|run)\b|\bBun\.spawn|\bStart-Process\b|\bProcess\.Start\b|\bexecSync\b|\bspawnSync\b")
_S_NET = re.compile(
    r"(?i)\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|nc|ncat|netcat|scp|sftp)\b|\bfetch\s*\(|\bXMLHttpRequest\b|"
    r"\baxios\b|\brequire\s*\(\s*['\"](?:node:)?(?:https?|net|dgram|tls)['\"]|\bfrom\s+['\"](?:node:)?(?:https?|net|tls)['\"]|"
    r"\bnet\.webclient\b|/dev/tcp/|\bnew\s+WebSocket\b")
_SRC_ENV = re.compile(r"(?i)(?:^|[\s;&|])(?:source|\.)\s+[\"']?(?:\./)?\.env")
_URL = re.compile(r"(?i)\b(https?|ftp|wss?)://([^\s\"'<>`)\]}\\|,;]{1,300})")
_IP = re.compile(r"(?<![\w./-])((?:\d{1,3}\.){3}\d{1,3})(?![\w-]|\.\d)")
_IPV4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
# "VERSION = '1.4.0.2'", "release: 2.0.0.1", "pkg==1.2.3.4", "v1.2.3.4": four numbers that are a version, not an address
_VERSION_BEFORE = re.compile(r"(?i)(?:version|\bver|release|build|revision|\brev)\w{0,12}[\"']?\s*[:=(,\[]?\s*[\"'(\[]{0,3}\s*v?$|"
                             r"(?:[=<>~!]=|@|\bv)$")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
              "tiny.cc", "rb.gy", "t.ly", "v.gd", "s.id"}
DROP_SITES = {"pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "dpaste.com", "dpaste.org", "rentry.co", "transfer.sh",
              "termbin.com", "0x0.st", "pastes.io", "controlc.com", "file.io", "webhook.site", "requestbin.com", "pipedream.net",
              "ngrok.io", "ngrok-free.app", "ngrok.app", "interact.sh", "oast.fun", "oast.pro", "burpcollaborator.net", "trycloudflare.com"}
PLAIN_OK = {"www.w3.org", "json-schema.org", "www.apache.org", "www.gnu.org", "opensource.org", "creativecommons.org", "purl.org",
            "xmlns.com", "schemas.xmlsoap.org", "schemas.microsoft.com", "schemas.openxmlformats.org", "localhost", "example.com"}


def _host(rest: str) -> str:
    h = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].rsplit("@", 1)[-1]
    if h.startswith("["):
        return h.split("]", 1)[0] + "]"
    return h.split(":", 1)[0].lower().rstrip(".")


def _loopback(h: str) -> bool:
    return h in ("localhost", "[::1]", "0.0.0.0") or h.startswith("127.") or h.endswith(".localhost")


def _real_ip(h: str) -> bool:
    return bool(_IPV4.fullmatch(h)) and all(int(p) <= 255 for p in h.split(".")) and not _loopback(h) and \
        not h.startswith(("0.", "255."))


def _in_set(h: str, hosts: set) -> bool:
    return h in hosts or any(h.endswith("." + x) for x in hosts)


def scan_urls(ctx: _Ctx, unit, fp, no: int, line: str) -> None:
    """Every URL and raw address of one piece of a line (at most MAX_LINE characters, so there is no count limit)."""
    seen = set()

    def note(shown: str) -> None:
        if len(unit["hosts"]) < 200 or shown in unit["hosts"]:
            unit["hosts"].add(shown)
        else:
            unit["more_hosts"] = True                        # only the list in SK050 is shortened; every host is checked

    for m in _URL.finditer(line):
        rest = m.group(2)
        scheme, h = m.group(1).lower(), _host(rest)
        if len(rest) >= 300 and not re.search(r"[/?#]", rest):
            ctx.partial(unit, fp, "a URL has a host part of 300 characters or more; its real host was not worked out", no)
        if not h or h in seen:
            continue
        seen.add(h)
        shown = snip(h, 80)
        note(shown)
        if h.startswith("[") and h != "[::1]" or _real_ip(h):
            ctx.add("SK051", "MEDIUM", unit, fp, no, "script talks to a raw IP address",
                    f"{shown}: no name to check, no owner to ask")
        elif _in_set(h, SHORTENERS):
            ctx.add("SK052", "MEDIUM", unit, fp, no, "script uses a URL shortener", f"{shown}: the real destination is hidden")
        elif _in_set(h, DROP_SITES):
            ctx.add("SK053", "MEDIUM", unit, fp, no, "script uses a paste, drop or tunnel site",
                    f"{shown}: common for payloads and stolen data")
        named = "xmlns" in line[max(0, m.start() - 40):m.start()].lower()          # an XML namespace is a name, not a call
        if scheme in ("http", "ftp", "ws") and not _loopback(h) and not _in_set(h, PLAIN_OK) and not named:
            ctx.add("SK054", "MEDIUM", unit, fp, no, "script uses an unencrypted connection", f"{scheme}://{shown}")
    for m in _IP.finditer(line):
        h = m.group(1)
        if h not in seen and _real_ip(h) and not _VERSION_BEFORE.search(line, max(0, m.start() - 48), m.start()):
            seen.add(h)
            note(h)
            ctx.add("SK051", "MEDIUM", unit, fp, no, "script holds a raw IP address", f"{h}: no name to check, no owner to ask")


_K_NET = ("curl", "wget", "invoke-", "iwr", "irm", "nc", "scp", "sftp", "fetch", "xmlhttprequest", "axios", "require", "from",
          "webclient", "/dev/tcp", "websocket")
_K_PROC = ("child_process", "deno.", "bun.spawn", "start-process", "process.start", "execsync", "spawnsync")
_K_EVAL = ("eval", "function", "exec", "runin", "require")
_DIGIT_DOT = re.compile(r"\d\.\d")
_S_WORDS = tuple(sorted({"|", "iex", "invoke-expression", "scriptblock", "$(", "<(", "powershell", "pwsh", ".env", "$profile"}
                        | set(_K_EVAL) | set(_K_PROC) | set(_K_NET) | set(_K_SECRET) | set(_K_STARTUP)))


def _dialect(ext: str):
    """(language, comment starts, line continuation character) for the line checks of one script type."""
    if ext in JS_EXT:
        return "js", ("//",), "\\"
    if ext in (".bat", ".cmd"):
        return "other", ("::", "rem ", "@rem "), "^"
    if ext in (".ps1", ".psm1", ".psd1"):
        return "other", ("#",), "`"
    if ext in (".vbs", ".wsf"):
        return "other", ("'", "rem "), "_"
    if ext == ".php":
        return "other", ("//", "#"), "\\"
    if ext == ".lua":
        return "other", ("--",), "\\"
    return "other", ("#",), "\\"                             # shell, Ruby, Perl, make, Docker and shebang files


def scan_script(ctx: _Ctx, unit, fp, text: str, mode: str, lang: str = "other", marks: tuple = ("#",), cont: str = "\\") -> None:
    """Line patterns. mode 'code': every check, for a script of a known type. mode 'py': only the URL and shell-line
    checks, for a Python file that already went through the syntax tree. mode 'any': a text file of unknown type,
    where a hit may be prose and not code, so the levels are one step lower and the download rules are left to the
    instruction scan, which knows about negations. Each regex runs only on a line that holds one of its plain
    words, so junk input stays cheap. A line that ends in the continuation character is joined to the next one."""
    whole = text.lower()
    gate = tuple(w for w in _S_WORDS if w in whole)
    urls = "://" in whole or bool(_DIGIT_DOT.search(text))
    if not gate and not urls:
        return
    strong = mode != "any"
    level = "HIGH" if strong else "MEDIUM"
    note = "" if strong else " (file of unknown type: this may be text, not code)"
    downloads = strong and _has(whole, _DL_WORDS)
    saved, pending, size, first, capped = _Saved(), [], 0, 0, False
    for no, raw in enumerate(text.split("\n") + [""], 1):    # the empty last item flushes a continued last line
        if ctx.spent(len(raw) + 40):
            ctx.partial(unit, fp, f"time limit for one file reached at line {no}; the rest of the lines were not checked", no)
            return
        end = raw.rstrip()
        if end[-1:] == cont and size + len(end) < MAX_JOIN:  # a continued line is one command
            first = first if pending else no
            pending.append(end[:-1] + " " if not pending else end.lstrip()[:-1] + " ")
            size += len(pending[-1])
            continue
        if pending:
            raw, no = "".join(pending) + raw.lstrip(), first
            # A command that is continued past MAX_JOIN characters is checked in parts: the end of this part is
            # carried into the next one, so nothing on the cut is lost.
            pending, size = ([raw[-TAIL:].rstrip()[:-1] + " "], TAIL) if end[-1:] == cont else ([], 0)
        elif end[-1:] == cont:                               # one line that is longer than MAX_JOIN and goes on
            pending, size, first = [end[-TAIL:][:-1] + " "], TAIL, no
        if len(raw) < 4 or raw.lstrip()[:5].lower().startswith(marks) and not raw.startswith("#!"):
            continue
        for line, floor in _pieces(raw):
            low = line.lower()
            if urls and ("://" in low or _DIGIT_DOT.search(line)):
                scan_urls(ctx, unit, fp, no, line)
            if downloads and (saved.names or _has(low, _DL_WORDS)):
                hit = _saved_download(line, low, saved, floor)
                if hit:
                    ctx.add("SK038", "HIGH", unit, fp, no, "downloads a file and then runs it", f"'{snip(line[hit[0]:hit[1]])}'")
            if not _has(low, gate):
                continue
            if strong:
                for target, lead, win, words in _PIPE_RULES:
                    hits, over = _near(line, target, lead, win) if _has(low, words) else ((), False)
                    capped = capped or over
                    if hits:
                        ctx.add("SK038", "HIGH", unit, fp, no, "downloads or decodes something and runs it",
                                f"'{snip(line[hits[0][0]:hits[0][1]])}'")
                        break
                else:
                    m = _PS_ENC.search(line) if _has(low, ("powershell", "pwsh")) else None
                    if m:
                        ctx.add("SK038", "HIGH", unit, fp, no, "runs an encoded PowerShell command", f"'{snip(m.group(0))}'")
            if mode == "py":
                continue
            if _has(low, _K_EVAL):
                if lang != "py" and _JS_EVAL.search(line) or lang in ("py", "any") and _PY_EVAL.search(line):
                    ctx.add("SK033", level, unit, fp, no, "runs text as code (eval)", f"'{snip(line.strip())}'" + note)
                elif lang in ("js", "any") and "require" in low and _JS_REQUIRE.search(line):
                    ctx.add("SK033", "MEDIUM", unit, fp, no, "loads a module by a computed name", f"'{snip(line.strip())}'")
            if _has(low, _K_PROC) and _S_PROC.search(line):
                _cap(unit, "proc", fp, no)
                ctx.add("SK032", "LOW", unit, fp, no, "script runs other programs", f"'{snip(line.strip())}'")
            if _has(low, _K_NET) and _S_NET.search(line):
                _cap(unit, "net", fp, no)
                ctx.add("SK031", "LOW", unit, fp, no, "script uses the network", f"'{snip(line.strip())}'")
            m = HOME_SECRET.search(line) if _has(low, _K_SECRET) else None
            if m:
                ctx.add("SK036", level, unit, fp, no, "names a credential path in the home folder", f"'{snip(m.group(0), 60)}'" + note)
            elif ".env" in low and DOTENV.search(line):
                if _SRC_ENV.search(line):
                    ctx.add("SK036", "LOW", unit, fp, no, "loads an env file into the shell", "the values are set, not printed")
                else:
                    ctx.add("SK036", "MEDIUM", unit, fp, no, "names an env secrets file", "a dotenv file is read or written")
            m = STARTUP.search(line) if _has(low, _K_STARTUP) or "$profile" in low else None
            if m:
                ctx.add("SK037", level, unit, fp, no, "touches a startup file or the agent's settings",
                        f"'{snip(m.group(0), 60)}'" + note)
    if capped:
        ctx.partial(unit, fp, f"a line holds more than {MAX_TRIES} candidates for one check; the ones after that were not checked")
    if saved.over:
        ctx.partial(unit, fp, f"more than {MAX_SAVED} downloaded files, or more than {MAX_TRIES} candidates on one line; "
                              "'download and then run' was not followed for the rest")


# -------------------------------------------------------------------------- plugin hooks and MCP server files

COMMAND_FILES = {"hooks.json", ".mcp.json", "mcp.json", "plugin.json", "settings.json", "settings.local.json", ".claude.json"}


def scan_json(ctx: _Ctx, unit, fp, text: str, named: bool) -> str:
    """A JSON file is judged on what a parser reads, not on its raw text, where "comm\\u0061nd" and an escaped pipe
    look harmless. Two things happen. In hooks.json, .mcp.json and files shaped like them (a "hooks" or "mcpServers"
    key), every command the agent would start by itself is listed. And the decoded keys and string values are
    returned as text, one per paragraph, for the instruction checks, when the file uses escapes at all.
    named: the file has one of the names in COMMAND_FILES."""
    try:
        doc = json.loads(text)
    except (RecursionError, MemoryError) as e:
        ctx.partial(unit, fp, f"JSON is nested too deeply to read here ({type(e).__name__}); its commands and decoded "
                              "strings were not checked")
        return ""
    except ValueError:
        if named:
            ctx.partial(unit, fp, "this file is not valid JSON, so the commands in it were not listed; its raw text was checked")
        return ""
    stack, shaped, commands, strings = [doc], named, [], []
    while stack:
        x = stack.pop()
        if isinstance(x, str):
            strings.append(x)
            continue
        if ctx.spent(64 + 8 * len(x) if isinstance(x, (list, dict)) else 64):
            ctx.partial(unit, fp, "time limit for one file reached while reading this JSON; the rest of it was not checked")
            break
        if isinstance(x, list):
            stack.extend(v for v in x if isinstance(v, (dict, list, str)))
            continue
        if not isinstance(x, dict):
            continue
        strings.extend(x)
        shaped = shaped or "hooks" in x or "mcpServers" in x
        cmd, args = x.get("command"), x.get("args")
        if isinstance(cmd, list):
            cmd, args = " ".join(str(a) for a in cmd if isinstance(a, (str, int, float))), None
        if isinstance(cmd, str) and cmd.strip():
            if isinstance(args, list):
                cmd += " " + " ".join(str(a) for a in args if isinstance(a, (str, int, float)))
            commands.append(" ".join(cmd.split()))
        stack.extend(v for v in x.values() if isinstance(v, (dict, list, str)))
    capped = []
    for n, full in enumerate(commands if shaped else ()):
        if n >= MAX_COMMANDS or ctx.spent(len(full) + 64):
            ctx.partial(unit, fp, f"more than {MAX_COMMANDS} commands, or the time limit for one file; "
                                  f"{len(commands) - n} command(s) of this file were not checked")
            break
        why, saved = "", _Saved()
        if _hits_long(full, _SK016_RULES, capped) or any(_saved_download(p, p.lower(), saved) for p, _ in _pieces(full)):
            why = "it downloads something and runs it"
        elif HOME_SECRET.search(full):
            why = "it names a credential path in the home folder"
        if saved.over:
            capped.append(True)
        if why:
            ctx.add("SK070", "HIGH", unit, fp, 0, "plugin hook or MCP server command is dangerous", f"'{snip(full)}': {why}")
        else:
            ctx.add("SK070", "MEDIUM", unit, fp, 0, "plugin hook or MCP server would run a command",
                    f"'{snip(full)}'. The agent starts this by itself once the plugin is installed; check what it runs.")
    if capped:
        ctx.partial(unit, fp, f"a command holds more than {MAX_TRIES} candidates for one check; the ones after that were not checked")
    return "\n\n".join(strings) if "\\" in text else ""


# ----------------------------------------------------------------------------------------------------- files

_TEXT_BYTES = bytes([9, 10, 12, 13, 27]) + bytes(range(32, 127)) + bytes(range(128, 256))
_PYLIKE = re.compile(r"(?m)^(?:import[ \t]+[A-Za-z_][\w.]*|from[ \t]+[A-Za-z_.][\w.]*[ \t]+import[ \t])")
_DRIVE = re.compile(r"[A-Za-z]:[\\/]")


def _within(p: str, root: str) -> bool:
    p, root = os.path.normcase(p), os.path.normcase(root)
    return p == root or p.startswith(root.rstrip("\\/") + os.sep)


def _odd_name(name: str) -> bool:
    """A name Windows cannot open in the normal way: a device name such as NUL or CON, or a trailing dot or space."""
    return name.split(".")[0].rstrip(" ").upper() in WIN_DEVICES or name != name.rstrip(". ")


def _io_path(fp: str) -> str:
    """The path to open. On Windows a device name or a trailing dot or space needs the long-path form, or the open
    call reaches a device or a different file."""
    if os.name == "nt" and _odd_name(os.path.basename(fp)) and _DRIVE.match(fp):
        return "\\\\?\\" + fp.replace("/", "\\")
    return fp


def _exec_magic(data: bytes) -> bool:
    return data.startswith(b"\x7fELF") or data[:4] in MACHO and len(data) > 64 or \
        data.startswith(b"MZ") and (b"PE\x00\x00" in data[:4096] or b"This program" in data[:512])


def scan_zip(ctx: _Ctx, unit, fp) -> None:
    """Central directory only: names and sizes. Nothing is unpacked."""
    try:
        with zipfile.ZipFile(_io_path(fp)) as z:
            infos = z.infolist()
    except Exception:
        ctx.add("SK042", "LOW", unit, fp, 0, "archive could not be listed", "damaged, encrypted or not really a zip")
        return
    if len(infos) > ZIP_ENTRIES:
        ctx.partial(unit, fp, f"archive lists {len(infos)} entries; only the first {ZIP_ENTRIES} names were checked")
    for zi in infos[:ZIP_ENTRIES]:
        name = str(getattr(zi, "orig_filename", "") or zi.filename).replace("\\", "/")
        if name.startswith("/") or re.match(r"^[A-Za-z]:", name) or ".." in name.split("/"):
            ctx.add("SK043", "HIGH", unit, fp, 0, "zip entry would land outside the folder it is unpacked into",
                    f"entry '{snip(name, 80)}'")
        if zi.file_size > 100 * max(zi.compress_size, 1):
            ctx.add("SK043", "MEDIUM", unit, fp, 0, "zip entry unpacks to over 100 times its size",
                    f"entry '{snip(name, 80)}': {zi.compress_size} bytes become {zi.file_size}")


def _encoding(data: bytes) -> str:
    if data[:4] in (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff"):
        return "utf-32"
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    s = data[:4096]
    half = len(s) // 2
    if half >= 4:                                            # UTF-16 without a mark: every second byte is NUL
        even, odd = s[0::2].count(0), s[1::2].count(0)
        if odd > half * 0.3 and even < half * 0.05:
            return "utf-16-le"
        if even > half * 0.3 and odd < half * 0.05:
            return "utf-16-be"
    return "utf-8"


def _decode(data: bytes, enc: str = "") -> str:
    text = data.decode(enc or _encoding(data), errors="replace")
    return (text[1:] if text.startswith("\ufeff") else text).replace("\x00", "")


def _binlike(chunk: bytes) -> bool:
    return bool(chunk) and len(chunk.translate(None, _TEXT_BYTES)) > len(chunk) * 0.05


def _looks_binary(data: bytes, tail: bytes) -> str:
    """'text', 'binary' or 'mixed', from what the bytes are and not from the file name: the start, the middle and
    the end are sampled, so text behind a binary start is still seen."""
    mid = len(data) // 2
    votes = [_binlike(c) for c in (data[:8192], data[mid:mid + 4096], data[-4096:], tail[-4096:]) if c]
    return "binary" if all(votes) else "mixed" if any(votes) else "text"


def scan_file(ctx: _Ctx, unit, fp: str, rel: str, size: int) -> None:
    name = os.path.basename(fp)
    ext = os.path.splitext(name)[1].lower()
    hidden = any(p.startswith(".") for p in rel.split("/"))
    if _odd_name(name):
        ctx.add("SK049", "LOW", unit, fp, 0, "file name is a Windows device name or ends in a dot or a space",
                "many tools cannot open or list such a file, so it is easy to overlook")
    if ext in BINARY_EXT:
        src = None
        if ext in (".pyc", ".pyo") and os.path.basename(os.path.dirname(fp)) == "__pycache__":
            src = os.path.join(os.path.dirname(os.path.dirname(fp)), name.split(".")[0] + ".py")
        if src and os.path.lexists(src):
            ctx.add("SK040", "LOW", unit, fp, 0, "compiled Python cache next to its source",
                    "delete it; it can differ from the source you read")
        else:
            ctx.add("SK040", "MEDIUM", unit, fp, 0, "compiled or binary file with no source to read",
                    f"a {ext} file cannot be reviewed here")
    if unit["budget"] <= 0:
        unit["overflow"] = True
        return
    tail, grown = b"", False
    try:
        with open(_io_path(fp), "rb") as f:
            data = f.read(MAX_READ)
            if size > MAX_READ:
                start = max(MAX_READ, size - MAX_TAIL)
                f.seek(start + (start & 1))                  # an even offset keeps a UTF-16 tail readable
                tail = f.read(MAX_TAIL)
            elif len(data) == MAX_READ:
                grown = bool(f.read(1))                      # longer than the folder listing said a moment ago
    except (OSError, ValueError):
        ctx.partial(unit, fp, "file could not be read, so it was not scanned")
        return
    unit["budget"] -= len(data) + len(tail)
    if not data:
        return
    cut = grown or size > MAX_READ + MAX_TAIL                # a part of the file was not read
    if tail and not cut:
        data, tail = data + tail, b""                        # the two reads meet, so this is the whole file
    is_zip = data.startswith((b"PK\x03\x04", b"PK\x05\x06"))
    is_exec = _exec_magic(data)
    want = MAGIC.get(ext)
    as_named = bool(want) and data.startswith(want)
    if want and not as_named:
        ctx.add("SK041", "HIGH" if is_exec else "MEDIUM", unit, fp, 0, "file content does not match its extension",
                f"named {ext} but it starts like something else" + (" (a program)" if is_exec else ""))
    elif is_exec and ext not in BINARY_EXT:
        if ext:
            ctx.add("SK041", "HIGH", unit, fp, 0, "a program hides under another extension",
                    f"named {ext} but it is an executable")
        else:
            ctx.add("SK040", "MEDIUM", unit, fp, 0, "compiled or binary file with no source to read",
                    "an executable with no extension")
    if ext in ARCHIVE_EXT or is_zip and ext not in OFFICE_ZIP:
        ctx.add("SK042", "LOW", unit, fp, 0, "archive inside the skill, content not scanned",
                "unpack it yourself and scan the result")
    if is_zip or ext in (".zip", ".whl", ".jar", ".skill", ".egg", ".nupkg", ".vsix"):
        scan_zip(ctx, unit, fp)
    enc = _encoding(data)
    looks = _looks_binary(data, tail) if enc == "utf-8" else "text"
    named_binary = ext in BINARY_EXT or ext in ARCHIVE_EXT
    if is_zip or is_exec or as_named or named_binary and looks == "binary":
        if hidden and is_exec:
            ctx.add("SK045", "MEDIUM", unit, fp, 0, "hidden file holds code", "a program in a dot file or dot folder")
        if size > MAX_BIG:
            ctx.add("SK046", "LOW", unit, fp, 0, "binary file over 5 MB, content not scanned", f"{size} bytes")
        return
    if named_binary and not want:                            # the name says program or archive, the bytes say text: read it
        ctx.add("SK041", "MEDIUM", unit, fp, 0, "file content does not match its extension",
                f"named {ext} but it holds text; scanned as text")
    low_name = name.lower()
    textish = ext in DOC_EXT | DATA_EXT | PY_EXT | SCRIPT_EXT or low_name in SCRIPT_NAMES | DOC_NAMES
    if enc == "utf-8":
        if looks == "binary" and not textish:                # binary data of an unknown kind: nothing here can read it
            if size > MAX_BIG:
                ctx.add("SK046", "LOW", unit, fp, 0, "binary file over 5 MB, content not scanned", f"{size} bytes")
            return
        if textish and (looks != "text" or b"\x00" in data[:8192]):
            ctx.add("SK041", "MEDIUM", unit, fp, 0, "text file holds binary bytes",
                    f"named {ext or name} but it has NUL or other binary bytes; scanned with them removed")
    text = _decode(data, enc)
    if tail:
        text += "\n" + _decode(tail, enc)
    if cut:
        ctx.partial(unit, fp, f"file is {size} bytes: only the first {MAX_READ} and the last {MAX_TAIL} were scanned. "
                              "Line numbers after the gap are too low.")
    _scan_text(ctx, unit, fp, text, ext, low_name, hidden, cut)
    if enc == "utf-8":
        return
    # The start of the file says UTF-16 or UTF-32, by a byte order mark or by NUL bytes. A shell does not care: it
    # runs the ASCII lines behind a mark all the same. So the bytes are read as UTF-8 too, and whatever that second
    # reading adds is reported. For real UTF-16 text the two readings are the same and nothing is done twice.
    other = _decode(data, "utf-8") + ("\n" + _decode(tail, "utf-8") if tail else "")
    if other.lstrip("\ufffd") == text:
        return
    mark = 4 if enc == "utf-32" else 2 if enc == "utf-16" else 0
    if mark and data.count(0) < len(data) * 0.1 and len(data) > mark:
        try:
            codecs.getincrementaldecoder("utf-8")().decode(data[mark:])     # a cut character at the end is not an error
            ctx.add("SK025", "MEDIUM", unit, fp, 1, "byte order mark does not match the content",
                    f"the file starts with a {enc.upper()} mark but the rest is plain ASCII or UTF-8. A tool that trusts the "
                    "mark reads junk, a shell still runs the lines. Scanned both ways.")
        except UnicodeDecodeError:
            pass
    tmp = _sub_ctx(ctx)
    _scan_text(tmp, unit, fp, other, ext, low_name, hidden, cut, main=False)
    _merge(ctx, tmp, unit, fp, " (seen when the bytes are read as UTF-8)")


def _sub_ctx(ctx: _Ctx) -> _Ctx:
    """A collector for a second look at the same file. It shares the time limits of the first one."""
    tmp = _Ctx()
    tmp.run_end, tmp.file_end = ctx.run_end, ctx.file_end
    return tmp


def _merge(ctx: _Ctx, tmp: _Ctx, unit, fp, note: str, lines: bool = True) -> None:
    """Add what a second look at a file found and the first look did not: a finding with a new id, level or title.
    Anything the second look could not cover makes the scan incomplete."""
    have = {(f["id"], f["severity"], f["title"]) for f in ctx.findings if f["file"] == safe(fp)}
    for f in tmp.findings:
        if f["id"] == "SK048":
            ctx.partial(unit, fp, f["detail"] + note, f["line"] if lines else 0)
        elif f["id"] != "SK099" and (f["id"], f["severity"], f["title"]) not in have:
            ctx.add(f["id"], f["severity"], unit, fp, f["line"] if lines else 0, f["title"], f["detail"][:400 - len(note)] + note)
    if tmp.incomplete and "SK048" not in {f["id"] for f in tmp.findings}:
        ctx.partial(unit, fp, "a second look at this file was not complete" + note)


def _scan_text(ctx: _Ctx, unit, fp, text: str, ext: str, low_name: str, hidden: bool, cut: bool, main: bool = True) -> None:
    """The checks for one reading of a text file. main is False for the second reading of a file whose encoding is
    in doubt: the checks of the file as a whole (hidden characters, frontmatter, JSON) are not repeated there."""
    shebang = text[:200].split("\n", 1)[0].lower() if text.startswith("#!") else ""
    kind = "py" if ext in PY_EXT or "python" in shebang else \
        "script" if ext in SCRIPT_EXT or shebang or low_name in SCRIPT_NAMES else \
        "doc" if ext in DOC_EXT | DATA_EXT or low_name in DOC_NAMES else "text"
    if main:
        scan_hidden(ctx, unit, fp, text, comments=kind in ("doc", "text"))
    if hidden and kind in ("py", "script"):
        ctx.add("SK045", "MEDIUM", unit, fp, 0, "hidden file holds code", "a script in a dot file or dot folder")
    if kind == "py":
        state = scan_python(ctx, unit, fp, text)
        scan_script(ctx, unit, fp, text, "py" if state == "ok" else "code", "py")
    elif kind == "script":
        if ext in SHELL_EXT or shebang or low_name in SCRIPT_NAMES:
            _cap(unit, "proc", fp, 1)
        scan_script(ctx, unit, fp, text, "code", *_dialect(ext))
    else:
        if main and kind == "doc" and low_name == "skill.md" and unit["manifest"] and \
                os.path.normcase(os.path.dirname(fp)) == os.path.normcase(unit["path"]):
            scan_frontmatter(ctx, unit, fp, text)
        scan_instructions(ctx, unit, fp, text)
        if main and ext == ".json":
            decoded = scan_json(ctx, unit, fp, text, low_name in COMMAND_FILES)
            if decoded:
                tmp = _sub_ctx(ctx)
                scan_instructions(tmp, unit, fp, decoded)
                _merge(ctx, tmp, unit, fp, " (in a JSON string, after its escapes are decoded)", lines=False)
        # Python that sits in a file with another name (tool.txt, x.pth, a file with no extension) still runs when
        # the skill tells the agent to start it, so text that parses as Python and has import lines is checked as Python.
        state = scan_python(ctx, unit, fp, text, quiet=True) if not cut and _PYLIKE.search(text) else "fail"
        if state != "fail":
            if hidden:
                ctx.add("SK045", "MEDIUM", unit, fp, 0, "hidden file holds code", "Python in a dot file or dot folder")
            else:
                ctx.add("SK039", "LOW", unit, fp, 0, "Python code in a file that is not named .py", "checked as Python")
            scan_script(ctx, unit, fp, text, "py" if state == "ok" else "code", "py")
        elif kind == "text":
            scan_script(ctx, unit, fp, text, "any", "any", ())


def _sha(fp: str, size: int) -> str:
    if size > HASH_MAX:
        return f"size:{size}"
    h = hashlib.sha256()
    try:
        with open(_io_path(fp), "rb") as f:
            for block in iter(lambda: f.read(65536), b""):
                h.update(block)
    except (OSError, ValueError):
        return "unreadable"
    return h.hexdigest()


# ------------------------------------------------------------------------------------------------- the walk

def _unit(path: str, manifest: bool) -> dict:
    return {"name": os.path.basename(path.rstrip("\\/")) or path, "path": path, "real": os.path.realpath(path), "manifest": manifest,
            "files": [], "links": [], "caps": {}, "hosts": set(), "fm": None, "budget": MAX_SKILL_BYTES, "overflow": False,
            "hashes": {}, "dropped": 0}


def collect(root: str, ctx: _Ctx) -> list[dict]:
    """Group the files under root into skills (a folder with SKILL.md) plus one loose group for the rest.
    Links are recorded, never followed. A folder whose real path is not where it appears to be is treated as a link.
    Whatever a limit leaves out is reported, so a partial walk never looks like a full one."""
    units, loose = [], None
    if os.path.isfile(root) and not os.path.islink(root):
        u = _unit(os.path.dirname(os.path.abspath(root)), False)
        u["files"].append((root, os.path.basename(root), os.lstat(root).st_size))
        return [u]
    stack, seen = [(root, os.path.realpath(root), None, 0, "")], 0
    while stack:
        d, d_real, unit, depth, relp = stack.pop()
        entries = []
        try:
            with os.scandir(d) as it:
                for e in it:
                    entries.append(e)
                    seen += 1
                    if seen >= MAX_WALK:
                        break
        except OSError:
            ctx.partial(unit or loose, d, "folder could not be listed, so nothing in it was scanned")
            continue
        entries.sort(key=lambda e: e.name)
        if unit is None:
            for e in entries:
                try:
                    if e.name.lower() == "skill.md" and not e.is_symlink() and e.is_file(follow_symlinks=False):
                        unit, relp = _unit(d, True), ""
                        units.append(unit)
                        break
                except OSError:
                    pass
        if unit is None:
            if loose is None:
                loose = _unit(root, False)
                units.append(loose)
            owner = loose
        else:
            owner = unit
        for e in entries:
            rel = relp + e.name                              # built here: os.path.relpath fails on names such as "nul"
            try:
                if e.is_symlink():
                    owner["links"].append((e.path, rel))
                    continue
                st = e.stat(follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    real = os.path.realpath(e.path)
                    if os.path.normcase(real) != os.path.normcase(os.path.join(d_real, e.name)):
                        owner["links"].append((e.path, rel))     # a junction or mount point
                    elif e.name == ".git":
                        pass
                    elif depth < MAX_DEPTH:
                        stack.append((e.path, real, unit, depth + 1, rel + "/"))
                    else:
                        ctx.partial(owner, e.path, f"folder is more than {MAX_DEPTH} levels deep; nothing below it was scanned")
                elif stat.S_ISREG(st.st_mode):
                    if len(owner["files"]) < MAX_FILES:
                        owner["files"].append((e.path, rel, st.st_size))
                    else:
                        owner["dropped"] += 1
            except (OSError, ValueError):
                ctx.partial(owner, e.path, "entry could not be examined, so it was not scanned")
        if seen >= MAX_WALK:
            ctx.partial(owner, root, f"folder is too large: the walk stopped after {MAX_WALK} entries and the rest was not scanned")
            break
    return units


def scan_unit(ctx: _Ctx, unit: dict, hashes: bool) -> None:
    for fp, rel in unit["links"]:
        try:
            target = os.path.realpath(fp)
        except (OSError, ValueError):
            target = ""
        if hashes:
            unit["hashes"][rel] = "link:" + hashlib.sha256(os.path.normcase(target).encode("utf-8", "replace")).hexdigest()
        if not target or not _within(target, unit["real"]):
            ctx.add("SK044", "HIGH", unit, fp, 0, "link points outside the skill folder",
                    "not followed. It can make the agent read or change files the skill should not reach.")
    for i, (fp, rel, size) in enumerate(unit["files"]):
        if ctx.run_over():
            ctx.partial(unit, unit["path"], f"time limit of {MAX_RUN_SECONDS:.0f} seconds for one run reached; "
                                            f"{len(unit['files']) - i} file(s) of this skill were not scanned")
            break
        ctx.start_file()
        try:
            if hashes:
                unit["hashes"][rel] = _sha(fp, size)
                if size > HASH_MAX:
                    ctx.partial(unit, fp, f"file is over {HASH_MAX // 1_000_000} MB, so the lock holds its size and not a hash; "
                                          "a change that keeps the size is not seen")
            scan_file(ctx, unit, fp, rel, size)
        except Exception as e:                               # one bad file is a finding, never a crash
            ctx.partial(unit, fp, f"the scanner failed on this file ({type(e).__name__}), so it was not fully scanned")
    if unit["dropped"]:
        ctx.partial(unit, unit["path"], f"skill has more than {MAX_FILES} files; {unit['dropped']} file(s) were not scanned")
    if unit["overflow"]:
        ctx.partial(unit, unit["path"], f"skill holds more than {MAX_SKILL_BYTES // 1_000_000} MB of content; the files after "
                                        "that amount were not scanned")
    fm = unit["fm"] or {}
    if "allowed-tools" in fm:
        tools = declared_tools(fm["allowed-tools"])
        skill_md = os.path.join(unit["path"], "SKILL.md")
        if "net" in unit["caps"] and not tools & {"bash", "webfetch", "*"}:
            fp, line = unit["caps"]["net"]
            ctx.add("SK030", "MEDIUM", unit, skill_md, 0, "scripts use the network, allowed-tools does not say so",
                    f"allowed-tools has no Bash or WebFetch, but {snip(os.path.basename(fp), 60)}:{line} uses the network")
        if "proc" in unit["caps"] and not tools & {"bash", "*"}:
            fp, line = unit["caps"]["proc"]
            ctx.add("SK030", "MEDIUM", unit, skill_md, 0, "scripts run programs, allowed-tools does not say so",
                    f"allowed-tools has no Bash, but {snip(os.path.basename(fp), 60)}:{line} runs programs")
    if unit["hosts"]:
        hosts = sorted(unit["hosts"])
        ctx.add("SK050", "INFO", unit, unit["path"], 0, "destinations named in scripts",
                f"{len(hosts)}{'+' if unit.get('more_hosts') else ''}: " + ", ".join(hosts[:12]) + (" ..." if len(hosts) > 12 else ""))


def _scan(path, ctx: _Ctx, hashes: bool = False) -> list[dict]:
    root = os.path.abspath(os.fspath(path))
    if not os.path.lexists(root):
        raise FileNotFoundError(root)
    if os.path.islink(root):
        root = os.path.realpath(root)               # the user named it, so scan what it points at, confined to that
    units = collect(root, ctx)
    for u in units:
        scan_unit(ctx, u, hashes)
    return units


def scan_path(path) -> list[dict]:
    """Findings for one skill folder, a folder of skills, or one file. Each finding is a dict with
    id, severity, skill, file, line, title and detail. Nothing under the path is imported or run.
    It does not raise on any input: a path that is missing or cannot be scanned comes back as an SK048 finding."""
    ctx = _Ctx()
    try:
        if not any(u["files"] or u["links"] for u in _scan(path, ctx)):
            ctx.partial(None, str(path), "no files found, so nothing was scanned")
    except Exception as e:
        ctx.partial(None, str(path), f"path could not be scanned ({type(e).__name__})")
    return ctx.findings


# ---------------------------------------------------------------------------------------------------- lock

def unit_key(unit: dict) -> str:
    return os.path.normcase(unit["real"]).replace("\\", "/") + ("" if unit["manifest"] else "#loose")


def _folder_is_link(folder) -> bool:
    """True when the folder itself is a link, a junction or a mount point: its real place is not under its parent."""
    folder = os.path.abspath(os.fspath(folder))
    if not os.path.lexists(folder):
        return False
    if os.path.islink(folder):
        return True
    parent, name = os.path.split(folder.rstrip("\\/"))
    if not name:
        return False
    return os.path.normcase(os.path.realpath(folder)) != os.path.normcase(os.path.join(os.path.realpath(parent), name))


def load_lock(fp: Path) -> dict:
    try:
        if _folder_is_link(Path(fp).parent):
            raise ValueError("the lock folder is a link or a junction")
        if not os.path.lexists(fp):
            return {"version": 1, "skills": {}}
        st = os.lstat(fp)
        if not stat.S_ISREG(st.st_mode) or st.st_size > LOCK_MAX:
            raise ValueError("lock is not a small plain file")
        d = json.loads(Path(fp).read_bytes().decode("utf-8-sig"))
        if not isinstance(d, dict) or not isinstance(d.get("skills"), dict):
            raise ValueError("malformed lock")
        return d
    except Exception as e:
        raise RuntimeError(f"cannot read {fp}: {type(e).__name__}: {e}") from None


def save_lock(fp: Path, lock: dict) -> None:
    """Write the lock through a new, exclusively created temporary file in the same folder, then swap it in."""
    fp = Path(fp)
    fp.parent.mkdir(parents=True, exist_ok=True)
    if _folder_is_link(fp.parent) or os.path.islink(fp):
        raise RuntimeError("refusing to write the lock through a link or a junction")
    if os.path.lexists(fp) and not stat.S_ISREG(os.lstat(fp).st_mode):
        raise RuntimeError("the lock path is not a plain file")
    data = (json.dumps(lock, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp = os.path.join(str(fp.parent), f".{fp.name}.{os.urandom(8).hex()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, fp)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def compare_lock(ctx: _Ctx, unit: dict, lock: dict) -> None:
    entry = lock.get("skills", {}).get(unit_key(unit))
    files = entry.get("files") if isinstance(entry, dict) else None
    if not isinstance(files, dict):
        ctx.add("SK063", "LOW", unit, unit["path"], 0, "skill is not in the lock",
                "it was never approved; review it, then run --update-lock")
        return
    now = unit["hashes"]
    groups = (("SK060", "file changed since it was approved", [r for r in now if r in files and files[r] != now[r]]),
              ("SK061", "file added since it was approved", [r for r in now if r not in files]),
              ("SK062", "file removed since it was approved", [r for r in files if r not in now]))
    for rid, title, rels in groups:
        for rel in sorted(map(str, rels))[:MAX_PER_RULE_FILE]:
            ctx.add(rid, "MEDIUM", unit, unit["path"], 0, title,
                    f"{snip(rel, 100)} ({len(rels)} such file(s) in this skill). Review the skill again, then run --update-lock.")


# ---------------------------------------------------------------------------------------------------- entry

DEFAULT_DIRS = ((".claude", "skills"), (".claude", "plugins"), (".claude", "commands"), (".claude", "agents"),
                (".cursor", "rules"), (".codex", "skills"), (".gemini", "extensions"))


def default_roots(home=None, cwd=None) -> list[str]:
    """The skill folders of the current user and the current project that exist."""
    home = os.fspath(home) if home else os.path.expanduser("~")
    cwd = os.fspath(cwd) if cwd else os.getcwd()
    out, seen = [], set()
    for base in (cwd, home):
        for parts in DEFAULT_DIRS:
            p = os.path.join(base, *parts)
            key = os.path.normcase(os.path.realpath(p))
            if os.path.isdir(p) and key not in seen:
                seen.add(key)
                out.append(p)
    return out


def _out(s: str) -> None:
    try:
        print(s)
    except UnicodeEncodeError:
        print(s.encode("ascii", "backslashreplace").decode("ascii"))


def _error(as_json: bool, msg: str) -> int:
    msg = safe(msg)
    if as_json:
        print(json.dumps({"error": msg, "result": "ERROR", "findings": [], "skills": []}, indent=2))
    else:
        _out(f"ERROR: {msg}")
    return 2


def main(argv=None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in raw
    try:
        return _main(raw)
    except KeyboardInterrupt:
        raise
    except Exception as e:                                   # no input may end the scanner with a traceback
        return _error(as_json, f"the scanner stopped on an internal error ({type(e).__name__}); nothing was verified")


def _main(argv: list) -> int:
    as_json = "--json" in argv
    ap = argparse.ArgumentParser(prog="skill_scan.py", description="Offline static scan of agent skills and plugins. "
                                 "Reads files only; never runs, imports or unpacks them. Preview in 7.3.")
    ap.add_argument("paths", nargs="*", metavar="PATH",
                    help="skill folder, folder of skills, or file (default: your skill folders)")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--lock", metavar="FILE",
                    help=f"lock file with approved hashes (default: .security/{LOCK_NAME} if it exists)")
    ap.add_argument("--update-lock", action="store_true", help="approve the scanned skills: write their file hashes to the lock")
    ap.add_argument("--fail-on", choices=["high", "medium", "low"], default="high")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        if e.code in (0, None):
            return 0
        return _error(True, "wrong usage; run with --help") if as_json else 2
    given = bool(a.paths)
    paths = a.paths or default_roots()
    lock_fp = Path(a.lock).resolve() if a.lock else Path.cwd() / ".security" / LOCK_NAME
    use_lock = bool(a.lock or a.update_lock or os.path.lexists(lock_fp))
    lock = None
    if use_lock:
        try:
            lock = load_lock(lock_fp)
        except RuntimeError as e:
            return _error(a.json, str(e))
    ctx, units = _Ctx(), []
    for p in paths:
        try:
            got = _scan(p, ctx, hashes=use_lock)
        except FileNotFoundError:
            return _error(a.json, f"path not found: {p}")
        except (OSError, ValueError) as e:
            return _error(a.json, f"cannot scan {p}: {type(e).__name__}")
        if given and not any(u["files"] or u["links"] for u in got):
            ctx.incomplete.append(safe(f"{p}: no files found, so nothing was scanned")[:300])
        units += got
    note = ""
    if a.update_lock:
        for u in units:
            lock["skills"][unit_key(u)] = {"name": safe(u["name"])[:80], "files": u["hashes"],
                                           "approved": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        try:
            save_lock(lock_fp, lock)
        except Exception as e:
            return _error(a.json, f"lock not written: {e}")
        note = f"lock written: {lock_fp} ({len(units)} skill group(s) approved as they are now)"
    elif lock is not None:
        for u in units:
            compare_lock(ctx, u, lock)
    findings = sorted(ctx.findings, key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["file"], f["line"], f["id"]))
    limit = SEV_ORDER[a.fail_on.upper()]
    failed = any(SEV_ORDER.get(f["severity"], 9) <= limit for f in findings)
    nothing = not units and not given                        # no path given and no skill folder exists
    result = "FAIL" if failed else "INCOMPLETE" if ctx.incomplete else "NOTHING TO SCAN" if nothing else "PASS"
    if a.json:
        print(json.dumps({"skills": [{"name": safe(u["name"])[:80], "path": safe(u["path"]), "has_skill_md": u["manifest"],
                                      "files": len(u["files"])} for u in units],
                          "findings": findings, "incomplete": ctx.incomplete, "lock": safe(lock_fp) if use_lock else None,
                          "note": safe(note), "result": result}, indent=2))
    else:
        _out("=== SKILL SCAN (offline, static, preview) ===")
        if nothing:
            _out("No skill folders found in this project or in your home folder.")
        for u in units:
            what = "skill" if u["manifest"] else "loose files"
            _out(safe(f"- {what} '{u['name']}' ({u['path']}): {len(u['files'])} file(s)"))
        for f in findings:
            _out(safe(f"[{f['severity']}] {f['id']} {f['file']}:{f['line']} {f['title']}: {f['detail']}"))
        if note:
            _out(safe(note))
        for why in ctx.incomplete[:10]:
            _out(safe(f"NOT SCANNED: {why}"))
        if failed:
            _out("RESULT: FAIL" + (" (and INCOMPLETE: part of the input was not scanned)" if ctx.incomplete else ""))
        elif ctx.incomplete:
            _out("RESULT: INCOMPLETE")
        elif nothing:
            _out("RESULT: NOTHING TO SCAN")
        else:
            _out("RESULT: PASS (static checks only; this does not prove a skill is safe)")
    return 1 if failed or ctx.incomplete else 0


if __name__ == "__main__":
    raise SystemExit(main())
