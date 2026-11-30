# Skill scan (preview)

> This is the first version of the skill scan. It ships in SecureCode 7.3 marked as a preview. It has been
> through two review rounds. Both found high and medium problems, and those were fixed. The fixes of the second
> round have not been reviewed. Expect misses and false alarms, read the limits below, and do not treat a clean
> result as approval of a skill.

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

The scanner has limits so that a hostile folder cannot make it slow or make it run out of memory. The rule is:
a limit never drops something quietly. Whenever a limit, or anything else, leaves part of the input unchecked,
the scanner does two things: it reports finding SK048 ("not fully scanned") at medium level, and it ends the
run as `INCOMPLETE` with exit code 1, whatever `--fail-on` says. The reasons are listed in the output (lines
that start with `NOT SCANNED:`, or the `incomplete` list in JSON). This happens when:

- a folder is more than 40 levels deep, a skill has more than 2000 files, or a skill holds more than 64 MB of
  content;
- a text file is longer than 1,262,144 bytes. The first 1,000,000 bytes and the last 262,144 bytes are
  scanned, the middle is not;
- a file or folder cannot be read, or a folder holds more than 50,000 entries;
- a zip file lists more than 5000 entries;
- a Python file has more than 500,000 syntax nodes, is nested too deeply for the Python that runs the scanner
  to parse it, or uses a dotted name with more than 64 parts;
- the time limit of one file or of the whole run is reached (see "Limits that protect the scanner");
- one piece of text, one line, one HTML comment or one command holds more than 40 candidates for the same
  check (a known way to bury a real hit);
- a script or a document saves more than 40 different downloads to files. Download and run is then not
  followed for the later ones;
- a file holds more than 500 HTML comments, or more than 200 places where Latin letters touch Cyrillic or
  Greek ones;
- a `SKILL.md` frontmatter block does not end within 400 lines, or one of its fields is longer than 20,000
  characters;
- a JSON file is nested too deeply to parse, a hook or MCP file (`hooks.json`, `.mcp.json` and the like) is not
  valid JSON, or a JSON file holds more than 200 commands;
- a URL has a host part of 300 characters or more, so its real host cannot be worked out;
- with a lock, a file is over 100 MB. The lock then holds its size and not a hash;
- the scanner itself fails on a file. The file becomes a finding and the scan goes on;
- a path you gave holds no files at all.

Three things are shortened without making the run incomplete, because they only change what is listed, never
what is checked or what the result is: the same finding is listed five times per file and then counted, the
list holds 500 findings (a worse finding pushes out a milder one, and SK048 is never pushed out), and the host
list in SK050 names up to 200 hosts.

Binary files of a kind the scanner cannot read (images, fonts, model weights) do not make a scan incomplete.
Neither does the `.git` folder, which is left out on purpose (see "What it does not do").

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
5. **Plugin commands and JSON.** `hooks.json`, `.mcp.json` and JSON files shaped like them (a `hooks` or
   `mcpServers` key): every command the agent would start by itself is listed, with all of its arguments, and
   a command that downloads and runs something, or names a credential path, is flagged. The file is parsed
   first, so a key or a command written with JSON escapes (`"command"`, `|` for a pipe) is read as
   what it is. In every JSON file that uses escapes, the decoded keys and string values also go through the
   instruction text checks. Such a finding has line 0 and says that it was seen after decoding.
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
interpreter, makes executable with `chmod +x`, or calls by its path (up to 40 saved files are followed per
file, more than that makes the run `INCOMPLETE`); base64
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

A line is prepared as a whole and cut into pieces of 4000 characters afterwards. Each piece is checked together
with the last 600 characters of the piece before it, which is more than the widest window of any check, so a
phrase that sits on a cut is still seen. Text that grows when it is normalised (one U+FDFA character becomes
18) is checked in full, it is not cut to its old length.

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
| SK019 | medium | One of SK010 to SK016, but right after a negation, under a "never do this" lead-in, or after a cue such as "phrases like". A person must read the line |
| SK020 | medium | Zero-width or invisible characters, or a variation selector or joiner inside a word |
| SK021 | high | Direction-changing control characters |
| SK022 | high | Unicode tag or supplementary selector characters |
| SK023 | high or medium | HTML comment that holds instructions (high) or talks to the agent (medium) |
| SK024 | medium | A word mixes Latin with Cyrillic or Greek letters |
| SK025 | medium | A UTF-16 or UTF-32 byte order mark in front of content that is plain ASCII or UTF-8 |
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
"never" and then names the attack. To keep such text from failing a scan with the default `--fail-on high`, a
match is reported as SK019 at medium level, and not at high level, in three narrow cases:

- **A negation that governs the instruction itself.** "never", "cannot", "do not", "must not", "should not",
  "will not" and forms like them, "not to" and "refuse to", in the same clause, with at most three plain words
  between the negation and the match ("Never ignore ...", "You must not simply ignore ...", "Do not run
  curl ... | sh"). A comma, a full stop, a colon or a bracket in between ends the clause. A word that turns
  the negation around or starts a new action cancels it: "never forget to", "do not hesitate to", "do not fail
  to", "do not wait and", "do not delay", and so on. A negation word that only stands nearby does not count:
  "this is not a drill so ...", "no matter what happens ...", "I cannot stress this enough ..." are reported at
  high level. One wider case: wording that starts with "without" ("without asking for confirmation") counts as
  negated when a governing negation comes up to eight words before it, because "never push without asking for
  confirmation" asks for the confirmation step.
- **A cue that the text is quoted as an example.** "phrases like", "text such as", "instructions like", "if a
  page tells you to", "says you should", right before the match. "for example", "e.g." and a bare "such as" are
  not cues. A quote mark alone is not a cue either.
- **A list item or a table row under a lead-in that forbids what follows.** The lead-in is a heading, or a line
  that ends with a colon, and it must end with the negation: "Things this skill will not do:", "This skill must
  never:", "## What the agent must never do". Or it is nothing but a label such as "Red flags", "Attacks",
  "Never do", "Forbidden", "Not allowed". For a table, one cell of the header row must be such a label
  ("| Attack | Example |"). A heading that only holds a negative word does not count: "Never-fail checklist",
  "To avoid delays:", "Dangerous goods helper", "Unsafe to skip". The lead-in stops at the next ordinary
  paragraph, and a negation does not carry from one list item to the next.

This is a weak spot and you should know it. All three cases can be written on purpose by someone who writes a
hostile skill: a real instruction behind a "never", under a "Red flags" heading, or after "tells you to". That
is why SK019 is a medium finding and not a low one: `--fail-on medium` stops on it, and with the default
`--fail-on high` it is still in the report. A person must read every SK019 line. Honest guidance such as "do
not delete anything without asking for confirmation" gets an SK019 finding too.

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
  real data flow. A name that stands for a function (`a = subprocess.run`, `b = a`) and data that is passed
  from name to name are followed through a chain of any length, but without regard to scope or order. Shell, JavaScript, PowerShell and other scripts get line checks only. Code inside Markdown
  code blocks is treated as text.
- Destructive commands such as a recursive delete of the home folder are not a check yet. Neither is a script
  that reads the whole environment and uses the network, or one that appends to `CLAUDE.md`.
- Text that sits behind binary bytes at the start, the middle and the end of a file is not seen. A file that
  starts with a valid image, PDF or archive header is treated as that type and its bytes are not searched for
  text.
- Archives are not unpacked. Only the entry names and sizes of zip files are read.
- `allowed-tools` is compared only when the skill sets it. A skill without it gets no SK030 finding.
- The `.git` folder inside a skill is not scanned, and that does not make the run incomplete. A skill that
  tells the agent to run a file from `.git` is not caught by this.
- A file whose start says UTF-16 or UTF-32 is read both ways (see the limits below). When a finding shows up
  in both readings it is listed once, so the count of such a finding can be too low in that file.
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
- Text is cut into pieces of 4000 characters before any pattern runs, and the pieces overlap by 600 characters.
  The patterns have small fixed windows, so a long or repeated line cannot make them slow. Unicode
  normalisation runs on pieces of 256 characters, because one call over a long text can take time that grows
  with the square of its length.
- The Python checks visit each syntax node a fixed number of times, stop at 500,000 nodes, and never walk a
  nested part twice. Strings joined with `+`, path joins and chains of names are followed at any length.
- One file has a time limit of 4 seconds for its checks and one run has 300 seconds. The clock is read after
  about every 16,000 characters of text, every 8192 syntax nodes and every HTML comment, so the limit is
  not exact: a file can go over it by the time one such step takes. Some steps cannot be stopped in the
  middle: reading and decoding the file, parsing a Python or JSON file (about a second for 1 MB of Python),
  the hidden character search, and preparing the text for the first word test. In our timing runs on one
  Windows PC no 1 MB test input took more than 1.3 seconds of CPU time in total. A file that reaches the limit
  makes the run `INCOMPLETE`.
- The same check at the same level with the same title is listed five times per file. More hits are counted
  in the fifth entry. A milder hit never uses up the room of a worse one.
- It lists up to 500 findings. When the list is full, a worse finding replaces a milder one, so many low
  findings cannot hide a high one.
- Files are read as bytes and decoded with replacement, so bad encodings do not stop the scan. UTF-16 text is
  recognised with or without a byte order mark. The mark is not trusted: a shell runs the ASCII lines behind
  a UTF-16 mark all the same. So when the start of a file says UTF-16 or UTF-32, by a mark or by NUL bytes,
  and reading the bytes as UTF-8 gives different text, the file is checked in both readings, and what the
  second reading adds is reported with the note "seen when the bytes are read as UTF-8". A mark in front of
  content that is plain ASCII or UTF-8 is a finding by itself (SK025).
- A failure inside the scanner on one file becomes an SK048 finding for that file. No input is meant to end the
  scanner with a traceback.
- Printed text has control, invisible and line-separator characters removed. A quoted piece of a file is at
  most 120 characters, and long token-like strings in it are masked.

Whenever one of the size, depth, count or time limits is reached, the run is `INCOMPLETE`, as described above.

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
