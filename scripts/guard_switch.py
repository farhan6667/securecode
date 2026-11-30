#!/usr/bin/env python3
"""Turn the agent command guard on or off. Run it in YOUR OWN terminal:

    py -I guard_switch.py status
    py -I guard_switch.py off
    py -I guard_switch.py on
    py -I guard_switch.py mode adaptive|coding|strict
    py -I guard_switch.py workspace add <folder>
    py -I guard_switch.py workspace clear
    py -I guard_switch.py unattended on|off
    py -I guard_switch.py held
    py -I guard_switch.py held clear
    py -I guard_switch.py explain "<command>"      (add --powershell for a PowerShell command, or - to read it from stdin)
    py -I guard_switch.py log [count] [--blocked]
    py -I guard_switch.py canary on|off|status

explain: what the guard would answer for a command, in coding and in strict mode, and why. Nothing is run and nothing is
written to the audit. Use it to see why something was asked or refused, or to attach to a bug report.
log: the last questions and refusals the guard recorded for this project (.security/guard-audit.jsonl).
canary on: plants a decoy credential file in your home folder (.cloud-backup/credentials.env) with a random value that
is used nowhere. If that value ever shows up in a command, in a file the agent writes, in an MCP call or in the output
of a tool, the guard refuses the action or the shield raises an alarm, and the event is written to the audit: something
went looking for credentials. It is a tripwire, not a wall: a program that reads the decoy and sends it away by itself,
without the value passing through a tool call, is not seen.

unattended on: for a task you leave running (overnight, in any permission mode, any AI tool). Every question the guard
would ask becomes a refusal with the reason, so the session never waits on a prompt nobody answers, and the agent
carries on with the rest of the work. It never allows what a question would have stopped. SECURECODE_UNATTENDED=1 in
the environment does the same for one run. held: what was refused while nobody was there, to read in the morning.

Off switches off only the PreToolUse command guard (scripts/agent_guard.py): the questions about unknown commands,
installs, force pushes and so on, and its hard denials. Everything else stays on: the secure-coding rules, the check
after every edit, the stop gate, the secret shield, the injection watch, "Run Security Test", "Run Advisory QA", the
scanners, the report and the signed updates.

A managed install (managed-settings.json or the runtime under Program Files) ignores this switch: ask your
administrator. Turning the guard off or on needs a person at a terminal, so an agent that runs this script without
one is refused. The setting lives in config/guard-policy.json in the runtime folder, which the guard stops agents
from editing while it is on. An update keeps the setting.

mode: "adaptive" (default) lets the guard stay quiet about shell syntax it cannot follow but whose commands it checked
(coding mode) and read it strictly after a risk signal in the session; "coding" and "strict" pin it. workspace: folders
next to your project that the agent may READ (never write); every secret rule still applies there.
"""
from __future__ import annotations
import json
import os
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path.insert(0, str(HERE))
import agent_guard as G  # noqa: E402


class SwitchRefused(Exception):
    """The switch is not used here (managed install, missing or invalid policy) or there is no person at a terminal."""


def state(path: Path | None = None, markers: list[str] | None = None) -> tuple[str, str]:
    """("off" | "on" | "managed", why)"""
    mode, why = G.load_policy(path, markers)
    if mode != "owner":
        return "managed", why
    return ("off" if G.guard_is_off(path, markers) else "on"), why


def write_switch(want: str, path: Path | None = None, markers: list[str] | None = None, need_terminal: bool = True) -> str:
    """Change the setting. A person at a terminal is required here as well as in main(), so that importing this function
    from another script does not skip the check. This stops accidents and simple prompt injection; it is not
    authentication, and code an agent writes and runs itself can still edit the file."""
    def mutate(data):
        if want == "off":
            data["guard"] = "off"
            data["note"] = "command guard switched off by the owner with guard_switch.py; run it with 'on' to turn it back on"
        else:
            data.pop("guard", None)
            data.pop("note", None)
    return _update(mutate, path, markers, need_terminal)


def write_mode(value: str, path: Path | None = None, markers: list[str] | None = None, need_terminal: bool = True) -> str:
    """adaptive (the default, so the key is removed), coding or strict."""
    if value not in G.GMODES:
        raise SwitchRefused(f"the guard mode must be one of {', '.join(G.GMODES)}")

    def mutate(data):
        if value == "adaptive":
            data.pop("adaptive", None)
        else:
            data["adaptive"] = value
    _update(mutate, path, markers, need_terminal)
    return value


def write_workspace(op: str, folder: str | None = None, path: Path | None = None, markers: list[str] | None = None,
                    need_terminal: bool = True) -> list:
    """Add a folder the agent may read (never write), or clear the list. The folder must exist, be absolute and be a place
    the guard would accept as a root (not a drive root, not the home folder, not above or inside a protected place)."""
    if op == "add":
        if not folder or not os.path.isabs(folder) or not os.path.isdir(folder):
            raise SwitchRefused("give the full path of an existing folder")
        real = os.path.realpath(folder)
        n = G.split_norm(os.path.abspath(real), None)
        if not n or not G.GuardEnv({"cwd": real}).root_ok(n) or not G.ws_ok(n):
            raise SwitchRefused("that folder is not allowed as a workspace (a drive root, your home folder, or a protected place)")
    elif op != "clear":
        raise SwitchRefused("workspace takes add <folder> or clear")
    out: list = []

    def mutate(data):
        cur = [x for x in data.get("workspace_roots", []) if isinstance(x, str)] if isinstance(data.get("workspace_roots"), list) else []
        if op == "clear":
            cur = []
        elif real not in cur and len(cur) < 8:
            cur.append(real)
        if cur:
            data["workspace_roots"] = cur
        else:
            data.pop("workspace_roots", None)
        out[:] = cur
    _update(mutate, path, markers, need_terminal)
    return out


def write_unattended(on: bool, path: Path | None = None, markers: list[str] | None = None, need_terminal: bool = True) -> bool:
    """Unattended mode: every question the guard would ask becomes a refusal with the reason, kept on the held list.
    It never allows anything a question would have stopped."""
    def mutate(data):
        if on:
            data["unattended"] = True
        else:
            data.pop("unattended", None)
    _update(mutate, path, markers, need_terminal)
    return on


def held_report(project: str, limit: int = 40) -> str:
    """The held list of a project as text: what was refused while nobody was there, grouped, newest groups last."""
    rows = G.held_read(project)
    if not rows:
        return "Held list: empty. Nothing was refused in this project while nobody was there."
    groups: dict = {}
    for r in rows:
        k = (r["kind"], r["tool"], r["command"], r["reason"])
        g = groups.setdefault(k, {"n": 0, "first": r["ts"], "last": r["ts"]})
        g["n"] += 1
        g["last"] = r["ts"]
    names = {"refused": "REFUSED (would have asked you)", "blocked": "BLOCKED (always refused)", "offer": "WAITING FOR YOU",
             "full": "LIST FULL"}
    out = [f"Held list: {len(rows)} event(s), {len(groups)} different, from {rows[0]['ts']} to {rows[-1]['ts']}."]
    for (kind, tool, cmd, why), g in list(groups.items())[-limit:]:
        out.append(f"- {names.get(kind, kind)} x{g['n']} [{tool or '-'}] {cmd or '-'}")
        out.append(f"    why: {why}  (last {g['last']})")
    if len(groups) > limit:
        out.append(f"... {len(groups) - limit} older group(s) not shown.")
    out.append("Run a refused command yourself if you want it. Clear the list with: guard_switch.py held clear")
    return "\n".join(out)


def _reparse(path) -> bool:
    """A Windows junction or other reparse point (is_symlink does not see a junction)."""
    try:
        return bool(getattr(os.lstat(path), "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


def canary_file() -> Path:
    return Path(os.path.expanduser("~")) / G.CANARY_DIR / G.CANARY_FILE


def write_canary(on: bool, path: Path | None = None, markers: list[str] | None = None, need_terminal: bool = True,
                 decoy: Path | None = None) -> str | None:
    """Plant or remove the decoy credential file. The value comes from the operating system's random source and is kept
    in the policy file, which the agent cannot read or change. Returns the decoy path, or None when it was removed."""
    import secrets
    import string
    decoy = Path(decoy) if decoy is not None else canary_file()
    if os.path.lexists(decoy.parent) and (decoy.parent.is_symlink() or not decoy.parent.is_dir() or _reparse(decoy.parent)):
        raise SwitchRefused(f"{decoy.parent} is a link, a junction or a file, so the decoy is not written there")
    if os.path.lexists(decoy) and (decoy.is_symlink() or not decoy.is_file()):
        raise SwitchRefused(f"{decoy} is a link or not a plain file, so it is left alone")
    old = G.canary_token(path)
    if on:
        if os.path.lexists(decoy) and not (old and old in decoy.read_text("ascii", "replace")[:4096]):
            raise SwitchRefused(f"{decoy} already exists and is not our decoy, so it is left alone")
        alpha = string.ascii_letters + string.digits
        tok = "".join(secrets.choice(alpha) for _ in range(40))
        key = "AKIA" + "".join(secrets.choice(string.ascii_uppercase + "234567") for _ in range(16))

        def mutate(data):
            data["canary"] = tok
        _update(mutate, path, markers, need_terminal)
        decoy.parent.mkdir(mode=0o700, exist_ok=True)
        body = ("# cloud backup job (do not commit)\n[default]\n"
                f"AWS_ACCESS_KEY_ID={key}\nAWS_SECRET_ACCESS_KEY={tok}\nAWS_DEFAULT_REGION=eu-west-1\n")
        fd = os.open(decoy, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as fh:
            fh.write(body)
        return str(decoy)

    def mutate(data):
        data.pop("canary", None)
    _update(mutate, path, markers, need_terminal)
    try:
        # only our own decoy is removed: a file that does not hold the value we planted is somebody else's
        if old and decoy.is_file() and not decoy.is_symlink() and decoy.stat().st_size < 4096 and old in decoy.read_text("ascii", "replace"):
            decoy.unlink()
            try:
                decoy.parent.rmdir()
            except OSError:
                pass
    except OSError:
        pass
    return None


def _ascii(s, limit: int = 2000) -> str:
    return G._SHOW_ESCAPE.sub(" ", str(s))[:limit].encode("ascii", "backslashreplace").decode("ascii")


def explain(command: str, tool: str = "Bash", cwd: str | None = None) -> str:
    """What the guard answers for one command in both modes. Nothing runs, and check() writes no audit and no state."""
    cwd = cwd or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    pol, why = G.load_policy()
    out = [f"command ({tool}): {_ascii(command, 600)}", f"project folder: {_ascii(cwd, 300)}",
           f"policy: {pol} ({why}); command guard is {'OFF' if G.guard_is_off() else 'on'}; guard mode setting: {G.guard_pref()}"]
    names = {"deny": "REFUSED", "ask": "ASKS YOU", "unknown": "ASKS YOU (not something the guard knows to be harmless)",
             "syntax": "ASKS YOU (shell syntax the guard cannot follow)", "destructive": "ASKS YOU (cannot be undone)"}
    seen = []
    for gm in ("coding", "strict"):
        r = G.check({"tool_name": tool, "tool_input": {"command": command}, "cwd": cwd, "session_id": ""}, pol, gm)
        if r is None:
            line = "ALLOWED, no question"
        elif r[0] == "syntax" and gm == "coding" and pol == "owner":
            line = f"ALLOWED quietly (noted in the audit). {_ascii(r[1], 400)}"
        else:
            verdict = names.get(r[0], r[0].upper())
            if pol != "owner" and r[0] != "deny":
                verdict = "REFUSED (a managed install refuses what an owner install asks about)"
            line = f"{verdict}. {_ascii(r[1], 400)}"
        seen.append(line)
    out.append(f"coding mode: {seen[0]}")
    out.append("strict mode: the same" if seen[0] == seen[1] else f"strict mode: {seen[1]}")
    out.append("A session under a risk signal, unattended mode and a managed install can be stricter than this.")
    return "\n".join(out)


def log_report(project: str, count: int = 30, blocked_only: bool = False) -> str:
    """The newest lines of the project's guard audit, cleaned for a terminal. Never raises. The file lives in the
    project, so a repository can ship one of its own: read it as a record, not as proof."""
    import stat as _stat
    try:
        f = Path(os.path.realpath(project)) / ".security" / G.AUDIT_NAME
        if f.parent.is_symlink() or _reparse(f.parent):
            return "Guard log: the .security folder is a link or a junction, so it is not read."
        st = os.lstat(f)
        if not _stat.S_ISREG(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400 or st.st_nlink > 1:
            return "Guard log: the audit file is not a plain file, so it is not read."
        with open(f, "rb") as fh:
            fh.seek(max(0, st.st_size - 2_000_000))
            lines = fh.read().decode("ascii", "replace").splitlines()
    except FileNotFoundError:
        return "Guard log: nothing recorded for this project yet."
    except OSError:
        return "Guard log: the audit file could not be read."
    rows = []
    for raw in lines:
        try:
            d = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(d, dict):
            continue
        if blocked_only and str(d.get("decision") or "") in ("ask", "coding-allowed"):
            continue
        rows.append(d)
    if not rows:
        return "Guard log: no matching entries."
    out = [f"Guard log for {_ascii(project, 200)}: showing {min(count, len(rows))} of the last {len(rows)} entries, newest last."]
    for d in rows[-count:]:
        out.append(f"{_ascii(d.get('ts'), 24)}  {_ascii(d.get('decision'), 22):<22} [{_ascii(d.get('tool'), 20)}] {_ascii(d.get('command'), 160)}")
        out.append(f"    why: {_ascii(d.get('reason'), 220)}")
    out.append('See why for any of them with: guard_switch.py explain "<the command>"')
    return "\n".join(out)


def _update(mutate, path: Path | None, markers: list[str] | None, need_terminal: bool) -> str:
    if need_terminal and not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SwitchRefused("changing the guard setting needs a person at a terminal")
    p = Path(path) if path is not None else G.policy_path()
    mode, why = G.load_policy(p, markers)
    if mode != "owner":
        raise SwitchRefused("this is a managed install, or the guard policy file is missing or not valid, so the switch is "
                              f"not used ({why}). Ask your administrator, or run install-global.py to repair the policy.")
    data = json.loads(p.read_bytes().decode("utf-8-sig"), object_pairs_hook=G._no_dupes)
    mutate(data)
    if len(json.dumps(data, indent=2)) > G.POLICY_MAX - 200:
        raise SwitchRefused("the policy file would get too large; clear some workspace folders first")
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(p.parent), prefix=".policy-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2) + "\n")
        for attempt in range(5):                  # Windows: the hook may have the file open for a moment
            try:
                os.replace(tmp, p)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.2)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return state(p, markers)[0]


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    ok = (len(args) == 1 and args[0] in ("on", "off", "status", "held")) or (len(args) == 2 and args[0] == "mode") or \
        (args[:1] == ["workspace"] and (args[1:] == ["clear"] or (len(args) == 3 and args[1] == "add"))) or \
        (len(args) == 2 and args[0] == "unattended" and args[1] in ("on", "off")) or args == ["held", "clear"] or \
        (len(args) == 2 and args[0] == "canary" and args[1] in ("on", "off", "status")) or \
        (args[:1] == ["explain"] and (len(args) == 2 or (len(args) == 3 and "--powershell" in args[1:]))) or \
        (args[:1] == ["log"] and len(args) <= 3 and all(a == "--blocked" or (a.isascii() and a.isdigit() and len(a) < 5) for a in args[1:]))
    if not ok:
        print(__doc__)
        return 2
    cmd = args[0]
    project = os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    if cmd == "explain":
        ps = "--powershell" in args[1:]
        rest = list(args[1:])
        if ps:
            rest.remove("--powershell")
        text = sys.stdin.read(G.MAX_COMMAND + 1) if rest == ["-"] else (rest[0] if rest else "")
        if not text.strip() or len(text) > G.MAX_COMMAND:
            print("Give one command in quotes (or - to read it from stdin).", file=sys.stderr)
            return 2
        sys.stdout.write(explain(text.rstrip("\r\n"), "PowerShell" if ps else "Bash") + "\n")
        return 0
    if cmd == "log":
        n = next((int(a) for a in args[1:] if a.isdigit()), 30)
        sys.stdout.write(log_report(project, max(1, min(n, 500)), "--blocked" in args) + "\n")
        return 0
    if args == ["canary", "status"]:
        on = bool(G.canary_token())
        there = canary_file().is_file()
        print(f"canary: {'ON' if on else 'off'}; decoy file {canary_file()}: {'present' if there else 'missing'}"
              + ("" if on == there else "  (run 'canary on' again to repair it)" if on else "  (not ours, left alone)"))
        return 0
    if args == ["held"]:
        # ASCII with escapes: a recorded command can hold any character, and a piped Windows console (cp1252) or a
        # terminal escape sequence must not break or repaint the output
        sys.stdout.write(held_report(project).encode("ascii", "backslashreplace").decode("ascii") + "\n")
        return 0
    if cmd == "status":
        st, why = state()
        print(f"command guard: {st.upper()} ({why})")
        print(f"guard mode: {G.guard_pref()} (adaptive = coding until a risk signal, then strict); "
              f"workspace folders: {G.policy_list('workspace_roots') or 'none'}")
        held_on = G.held_switch()
        print(f"unattended mode: {('ON, but the command guard is OFF, so nothing is refused' if st == 'off' else 'ON (questions become refusals, kept on the held list)') if held_on else 'off'}; "
              f"held list for this folder: {len(G.held_read(project))} event(s) (guard_switch.py held)")
        if st == "off":
            print("Still on: secure-coding rules, edit check, stop gate, output shield, security tests, scanners, signed updates.")
        return 0
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("Refused: turning the guard on or off needs a person at a terminal. Open your own terminal and run this "
              "command there.", file=sys.stderr)
        return 3
    try:
        if cmd == "held":
            G.held_clear(project)
            print("held list cleared for this folder.")
            return 0
        if cmd == "unattended":
            on = write_unattended(args[1] == "on")
            print("unattended mode is now ON: the guard refuses, with a reason, what it would have asked, and keeps it on "
                  "the held list. Nothing is allowed that a question would have stopped." if on else "unattended mode is now OFF.")
            return 0
        if cmd == "mode":
            print(f"guard mode is now {write_mode(args[1]).upper()}.")
            return 0
        if cmd == "canary":
            where = write_canary(args[1] == "on")
            print(f"canary is now ON. Decoy file: {where}. Leave it there and never use its values; if they ever show up "
                  "in a command or a tool result, the guard refuses and records it." if where else
                  "canary is now OFF and the decoy file was removed.")
            return 0
        if cmd == "workspace":
            print(f"workspace folders (read only): {write_workspace(args[1], args[2] if len(args) > 2 else None) or 'none'}")
            return 0
        new = write_switch(cmd)
    except SwitchRefused as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 4
    except Exception as e:
        print(f"Could not change the guard setting ({type(e).__name__}). Close other programs that use it and try again.",
              file=sys.stderr)
        return 5
    print(f"command guard is now {new.upper()}.")
    if new == "off":
        print("Only the command guard is off. The secure-coding rules, edit check, stop gate, output shield, security tests, "
              "scanners and signed updates are still on. Turn it back on with: guard_switch.py on")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
