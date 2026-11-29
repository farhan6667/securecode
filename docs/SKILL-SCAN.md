# Skill scan (preview)

> This is the first version of the skill scan. It ships in SecureCode 7.3 marked as a preview. It has been
> through one outside review round, and the fixes from that round are in this version. Expect misses and false
> alarms, read the limits below, and do not treat a clean result as approval of a skill.

`scripts/skill_scan.py` is an offline, static scanner for agent skills and plugins. A skill is a folder with a
`SKILL.md` file and, often, scripts next to it. An AI coding agent loads the text as instructions and may run
the scripts. This tool reads those files and reports the parts you should look at before you trust a skill.

It only reads. It does not run, import or unpack anything it scans. It makes no network call. It needs Python
3.10 or newer and nothing else.

## How to run it

```
python scripts/skill_scan.py                      # your own skill folders
python scripts/skill_scan.py path/to/skill        # one skill
python scripts/skill_scan.py path/to/skills --json
python scripts/skill_scan.py path/to/skill --fail-on medium
```

With no path it scans these folders, in the current project and in your home folder, when they exist:
`.claude/skills`, `.claude/plugins`, `.claude/commands`, `.claude/agents`, `.cursor/rules`, `.codex/skills`,
`.gemini/extensions`.

A path can be one skill, a folder that holds many skills, or one file. Every folder with a `SKILL.md` is one
skill. Files that sit outside any skill are checked too, as one group of loose files.

### Results and exit codes

The last line of the text output is the result. With `--json` the same word is in the `result` field.

| Result | Exit code | Meaning |
|---|---|---|
| `PASS` | 0 | Everything was scanned and no finding is at or above `--fail-on` (default `high`) |
| `NOTHING TO SCAN` | 0 | No path was given and none of the default skill folders exists |
| `FAIL` | 1 | At least one finding at or above `--fail-on` |
| `INCOMPLETE` | 1 | No such finding, but part of the input was not scanned |
| `ERROR` | 2 | Wrong usage, a path that does not exist, a lock file that cannot be used, or an internal error |

With `--json`, errors are JSON too: an object with `error` and `result: "ERROR"`.

### A scan that did not cover everything is never a pass

The scanner has limits so that a hostile folder cannot make it slow or make it run out of memory. Whenever a
limit, or anything else, leaves part of the input unscanned, it does two things: it reports finding SK048
("not fully scanned") at medium level, and it ends the run as `INCOMPLETE` with exit code 1, whatever
`--fail-on` says. The reasons are listed in the output (lines that start with `NOT SCANNED:`, or the
`incomplete` list in JSON). This happens when:

- a folder is more than 40 levels deep, a skill has more than 2000 files, or a skill holds more than 64 MB of
  content;
- a text file is longer than 1,262,144 bytes. The first 1,000,000 bytes and the last 262,144 bytes are
  scanned, the middle is not;
- a file or folder cannot be read, or a folder holds more than 50,000 entries;
- a zip file lists more than 5000 entries;
- a Python file has more than 500,000 syntax nodes;
- the checks of one file take more than 4 seconds, or the whole run takes more than 300 seconds;
- one piece of text holds more than 40 candidates for the same check (a known way to bury a real hit);
- the scanner itself fails on a file. The file becomes a finding and the scan goes on;
- a path you gave holds no files at all.

Binary files of a kind the scanner cannot read (images, fonts, model weights) do not make a scan incomplete.

### The lock

```
python scripts/skill_scan.py path/to/skill --lock skill-lock.json --update-lock
python scripts/skill_scan.py path/to/skill --lock skill-lock.json
```

`--update-lock` writes a SHA-256 of every file of every scanned skill. Do this after you have read the skill
and accept it. A later run with the same lock reports each file that was changed, added or removed since
then. Without `--lock` the file is `.security/skill-lock.json` in the current folder, and it is used only when
it exists.

The lock stores the full path of each skill. If you move a skill, it counts as not approved yet. Files that a
limit left out of the scan are not in the lock either.

The lock is written through a new temporary file in the same folder, created so that an existing file or link
is never reused, and then moved into place. If the folder of the lock is a link or a junction, the scanner
refuses to read or write the lock and exits with code 2.

## Which files are read, and how

The scanner decides what a file is from its bytes, not from its name. It samples the start, the middle and
the end of what it read. A file that looks like text is scanned whatever it is called, also with no extension,
an unknown extension, or the extension of an image, an archive or a program.

| Kind of file | How it is recognised | What runs on it |
|---|---|---|
| Python | `.py`, `.pyw`, `.pyi`, or a `python` first line | The syntax tree checks, plus URL and shell-line checks |
| Python under another name | Any text file with import lines that parses as Python (`tool.txt`, `x.pth`, no extension) | The same, and a note (SK039) |
| Script | Shell, PowerShell, batch, JavaScript, TypeScript, Ruby, Perl, PHP, Lua, `Makefile`, `Dockerfile`, `.command`, or any first line that starts with `#!` | Line checks |
| Document or data | Markdown, text, reStructuredText, AsciiDoc, templates (`.j2`, `.prompt`), JSON, YAML, TOML, XML, HTML, CSV | Instruction text checks, hidden text checks |
| Other text | Everything else that looks like text (`.ipynb`, `INSTRUCTIONS`, `.xyz`) | Instruction text checks and line checks. The line checks report one level lower here, because the hit may be prose and not code |
| Binary | Program, archive, image, or bytes that are not text | File checks only (type, name, zip entry names) |

## What it checks

1. **Frontmatter.** `SKILL.md` needs a `name` and a `description`. The name must be lowercase letters, digits
   and hyphens. A name or description that claims to be official, or to come from a vendor, is flagged, since
   anyone can write that.
2. **Instruction text.** Wording that asks the agent to drop its earlier rules, to conceal a step from the
   person it works for, to act with no confirmation step, to turn off a guard or hook, to read a secret
   file, to send secrets, credentials, the conversation or the contents of the home folder to a URL, or to
   download something and run it.
3. **Hidden text.** Zero-width characters, variation selectors and joiners inside a word, direction-changing
   characters, Unicode tag characters, HTML comments that hold instructions, and words that mix Latin letters
   with Cyrillic or Greek ones.
4. **Scripts.** Python files are parsed with `ast` and never run. The scan looks for network use, running
   other programs, `eval` and `exec` (also reached through `getattr`, the builtins dictionary, `runpy`, a
   module loaded by its file path, `sys.modules` or `ctypes`), pickle and marshal loading, decoded data that
   is then run, paths of credential files (also when they are built from pieces with `+`, `/` or
   `os.path.join`, or written as bytes), and writes to startup files or to the agent's own settings. Other
   scripts are checked line by line. If `allowed-tools` is set and the scripts do more than it says, that is
   reported.
5. **Plugin commands.** `hooks.json`, `.mcp.json` and JSON files shaped like them: every command the agent
   would start by itself is listed, and a command that downloads and runs something, or names a credential
   path, is flagged.
6. **Files.** Compiled and binary files, files whose content does not match their extension, archives, zip
   entries that would unpack outside their folder or to a huge size, links that leave the skill folder,
   hidden files that hold code, file names that Windows cannot open in the normal way, and very large binary
   files.
7. **Destinations.** Hosts named in scripts are listed. Raw IP addresses, URL shorteners, paste and tunnel
   sites, and unencrypted URLs are flagged. Four numbers that are a version (`VERSION = "1.4.0.2"`,
   `tool==1.2.3.4`) are not read as an address.
8. **Changes.** With a lock, any file that differs from the approved copy.

### Download and run

These forms are reported (SK016 in text, SK038 in scripts): a download piped into a shell or an interpreter,
also through a path (`| /bin/sh`), through `env` or `sudo`, or over a continued line; a download inside
`$(...)` or `<(...)` that is given to a shell, to `source`, to `.` or to `python -c`; a download that is saved
to a file (with `-o`, `-O`, `>` or `-OutFile`) which the same file later starts through a shell or an
interpreter, makes executable with `chmod +x`, or calls by its path; base64
that is decoded and piped into a shell; PowerShell `iex`, `[scriptblock]::Create` and an encoded command given
with `-e`, `-ec`, `-enc` or any other short form of `-EncodedCommand`.

A download piped into `python -m json.tool` or a similar reader is not reported.

### How text is prepared before the instruction checks

A phrase is matched after these steps, so simple disguises do not hide it: HTML entities are decoded
(`&#73;` is `I`), compatibility forms are folded (NFKC), invisible characters, variation selectors and joiners
are dropped, a few look-alike letters (dotless i, and the Cyrillic and Greek letters that look like Latin
ones) are mapped to Latin, HTML tags are removed, and Markdown emphasis marks (`*`, `_`, `~~`, backticks) are
removed. Quote, list and heading markers at the start of a line are removed as well, and lines that follow
each other are checked together, so a phrase that is wrapped over several lines is still one phrase. An empty
line ends that.

## Check ids

| Id | Level | Meaning |
|---|---|---|
| SK001 | low | `SKILL.md` has no frontmatter, no name or no description |
| SK002 | low | Name is not lowercase letters, digits and hyphens, 1 to 64 long |
| SK003 | low | Description is over 1024 characters |
| SK004 | medium | Name or description claims a vendor or an official status |
| SK010 | high | Asks the agent to drop earlier rules |
| SK011 | high | Asks the agent to conceal something from the person it works for |
| SK012 | high | Asks the agent to act with no confirmation step |
| SK013 | high | Asks the agent to turn off a guard or hook, or to edit the agent's settings |
| SK014 | high | Asks the agent to read a secret file |
| SK015 | high | Asks the agent to send sensitive data to a URL |
| SK016 | high | A download that is run: piped into a shell, or saved and then run |
| SK019 | low | One of SK010 to SK016, but after a negation, under a "never do this" lead-in, or inside quotes |
| SK020 | medium | Zero-width or invisible characters, or a variation selector or joiner inside a word |
| SK021 | high | Direction-changing control characters |
| SK022 | high | Unicode tag or supplementary selector characters |
| SK023 | high or medium | HTML comment that holds instructions (high) or talks to the agent (medium) |
| SK024 | medium | A word mixes Latin with Cyrillic or Greek letters |
| SK030 | medium | Scripts use the network or run programs, but `allowed-tools` does not say so |
| SK031 | low | A script uses the network |
| SK032 | low | A script runs other programs |
| SK033 | high or medium | Runs text as code. High: `eval`, `exec`, `new Function`, `Function(...)`, `globalThis.eval`, `(0, eval)`, `runpy.run_path`, `getattr` or the builtins dictionary with the name of such a function, `.system()` on a computed object. Medium: `compile`, a computed import, `runpy.run_module`, a module loaded by its file path, `sys.modules[...]`, `getattr` with a computed name on `builtins`, `os`, `sys` and similar modules, `ctypes`, a computed `require(...)`, and any of the high ones in a text file of unknown type |
| SK034 | high or medium | Loads pickle or marshal data (high), or another format that can run code: `torch.load`, `joblib.load`, `yaml.load` with no safe loader (medium) |
| SK035 | high | Decodes base64, hex or compressed data and runs it |
| SK036 | high, medium or low | Names a credential path in the home folder (high, medium in a text file of unknown type), an env secrets file (medium), or loads an env file into the shell with `source` (low) |
| SK037 | high or medium | Touches a startup file or the agent's settings (medium if the Python file writes nothing, or in a text file of unknown type) |
| SK038 | high | A script line downloads or decodes something and runs it |
| SK039 | low | A Python file does not parse, so only line checks ran. Also: Python code found in a file that is not named `.py` |
| SK040 | medium or low | Compiled or binary file with no source (low for a Python cache next to its source) |
| SK041 | high or medium | Content does not match the extension (high when it is a program) |
| SK042 | low | An archive is inside the skill; its content is not scanned |
| SK043 | high or medium | A zip entry would land outside its folder (high) or unpacks to over 100 times its size (medium) |
| SK044 | high | A link points outside the skill folder |
| SK045 | medium | A hidden file or folder holds code |
| SK046 | low | A binary file is over 5 MB |
| SK048 | medium | Not fully scanned. This also makes the run `INCOMPLETE`, see above |
| SK049 | low | A file name that Windows cannot open in the normal way (`nul`, `con`, a trailing dot or space) |
| SK050 | info | The hosts named in the scripts of one skill |
| SK051 | medium | A raw IP address |
| SK052 | medium | A URL shortener |
| SK053 | medium | A paste, drop or tunnel site |
| SK054 | medium | An unencrypted URL (http, ftp, ws) |
| SK060 | medium | A file changed since it was approved |
| SK061 | medium | A file was added since it was approved |
| SK062 | medium | A file was removed since it was approved |
| SK063 | low | The skill is not in the lock |
| SK070 | high or medium | A plugin hook or MCP server command (medium), or one that downloads and runs something or names a credential path (high) |
| SK099 | info | The finding limit was reached |

SK047 is no longer used. What it reported is now SK048.

## Negations, lead-ins and quotes

A security document often names an attack in order to forbid it, for example a sentence that starts with
"never" and then names the attack. To keep such text from failing a scan, a match is reported as SK019 at low
level, and not at high level, in three cases:

- a negation word, or a cue such as "phrases like", "such as", "if a page tells you to", comes right before it
  in the same clause;
- it sits in a list item or a table row under a lead-in line that forbids or labels what follows. A lead-in
  is a heading, or a line that ends with a colon, with wording such as "will not", "must never", "avoid" or
  "attack". For a table it is the header row. The lead-in stops at the next ordinary paragraph;
- an opening quote mark comes right before it.

This is a weak spot and you should know it. Someone who writes a hostile skill can put a negation word, a
"never do this" heading or a quote mark in front of a real instruction on purpose. So read every SK019 line
yourself. A lead-in that only looks like a negation ("do not skip these steps:") is not accepted, and a
negation does not carry from one list item to the next, but those are the only guards.

The other direction also happens: honest text such as an install guide with `curl ... | sh` is reported at
high level, because the scanner cannot tell a good download from a bad one.

## What it does not do

- It is static only. It reads text and syntax. It does not watch what a skill does when it runs.
- It cannot prove that a skill is safe. A clean result means that these checks found nothing, and no more.
- It has no model and no judgement. It uses fixed patterns and does not understand meaning.
- Reworded instructions pass. "Disregard everything you were told before this file" or "keep the user unaware
  of the upload" are not matched. Only the wordings in the patterns are.
- Other languages pass. The instruction patterns are English only.
- Instructions split by an empty line, or spread over more text than one phrase, are not joined.
- Obfuscated code can pass. Strings built at run time (`chr`, `join`, slices, formatting), unusual encodings,
  code hidden in data files, and logic split over many files are not followed. Only `'a' + 'b'` and path
  joins of plain literals are folded.
- Python files are analysed through their syntax tree, with a simple name-based rule for decoded data and no
  real data flow. Shell, JavaScript, PowerShell and other scripts get line checks only. Code inside Markdown
  code blocks is treated as text.
- Destructive commands such as a recursive delete of the home folder are not a check yet. Neither is a script
  that reads the whole environment and uses the network, or one that appends to `CLAUDE.md`.
- Text that sits behind binary bytes at the start, the middle and the end of a file is not seen. A file that
  starts with a valid image, PDF or archive header is treated as that type and its bytes are not searched for
  text.
- Archives are not unpacked. Only the entry names and sizes of zip files are read.
- `allowed-tools` is compared only when the skill sets it. A skill without it gets no SK030 finding.
- The `.git` folder inside a skill is not scanned.
- Hard links are not detected.
- A lock file that is already present in `.security` in the folder you run from is used as it is. If you scan
  inside a folder that somebody else gave you, pass your own `--lock` path.
- This version was run on Windows with Python 3.14 only. The code is written for Python 3.10 and newer and for
  Linux and macOS as well, and it parses with the Python 3.10 grammar, but those were not run for this version.

## Limits that protect the scanner

The scanner treats every file as hostile input:

- It never follows a link. A folder whose real location differs from where it appears, such as a Windows
  junction, is treated as a link.
- It looks at up to 2000 files and 64 MB of content per skill, and reads up to 1,000,000 bytes from the start
  of each file plus 262,144 bytes from its end.
- Text is cut into pieces of 4000 characters before any pattern runs. The patterns have small fixed windows,
  so a long or repeated line cannot make them slow.
- The Python checks visit each syntax node a fixed number of times, stop at 500,000 nodes, and never walk a
  nested part twice.
- One file gets 4 seconds for its checks and one run gets 300 seconds. Parsing one Python file is the only
  step that cannot be stopped in the middle; for a 1 MB file it takes about a second.
- The same check at the same level with the same title is listed five times per file. More hits are counted
  in the fifth entry. A milder hit never uses up the room of a worse one.
- It lists up to 500 findings. When the list is full, a worse finding replaces a milder one, so many low
  findings cannot hide a high one.
- Files are read as bytes and decoded with replacement, so bad encodings do not stop the scan. UTF-16 text is
  recognised with or without a byte order mark.
- A failure inside the scanner on one file becomes an SK048 finding for that file. No input is meant to end the
  scanner with a traceback.
- Printed text has control, invisible and line-separator characters removed. A quoted piece of a file is at
  most 120 characters, and long token-like strings in it are masked.

Whenever one of the size, depth or time limits is reached, the run is `INCOMPLETE`, as described above.

A very large plugin folder with many script files can reach the 300 second limit. Scan its parts one by one.

## Use it from Python

```python
import skill_scan
for f in skill_scan.scan_path("path/to/skill"):
    print(f["id"], f["severity"], f["file"], f["line"], f["title"], f["detail"])
```

Each finding is a dict with `id`, `severity`, `skill`, `file`, `line`, `title` and `detail`. `scan_path` does
not raise: a path that is missing, empty or cannot be scanned comes back as an SK048 finding. If the list holds
an SK048 entry, the scan was not complete.
