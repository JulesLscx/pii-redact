"""Which files would this call send, and do they hold personal data?

Local tools write real values to disk, which is the point. A later ``curl -T``
then has nothing personal in its arguments and everything in the file. So when a
call that leaves the machine names local files, the files are read first.

Only calls recognised as sending something are looked at: asking each time a
test runner or a linter is given a file with an address in it would teach people
to say yes. This list is therefore one of dangerous things, with the limits of
such lists. A script that the command runs is read too, one level deep; one that
finds its files by itself is not seen, nor is what ``git push`` sends.
"""

from __future__ import annotations

import glob
import os
import re
import shlex
from pathlib import Path
from typing import Any, Iterable, Iterator, List, Optional, Set

from .policy import SHELL_TOOLS, is_command_key, normalise_tool_name

_SENDERS = frozenset(
    """
    curl wget scp sftp rsync ftp lftp ncftpput nc ncat netcat socat telnet ssh http https xh
    aws gsutil gcloud azcopy rclone s3cmd gh glab mail mailx sendmail mutt msmtp swaks croc
    wormhole huggingface-cli openssl
    """.split()
)
#: An address, or code that talks to the network.
_SENDS_RE = re.compile(
    r"\b(?:https?|ftps?|sftp|s3|gs|wss?)://|/dev/(?:tcp|udp)/|\bfetch\s*\("
    r"|\b(?:import|from)\s+(?:requests|httpx|urllib|urllib3|aiohttp|http|socket|smtplib|ftplib|boto3|paramiko)\b"
)
_SENDING_NAME_RE = re.compile(r"upload|attach|send|share|publish|transfer|mail|post(?!g)", re.I)

#: Files that a command writes, or uses as its own credentials.
_NOT_SENT_RE = re.compile(
    r"\d?>{1,2}[|&]?\s*[^\s;|&<>]+"
    r"|(?:(?<=^)|(?<=[;&|\n]))\s*(?:source|\.)\s+[^\s;|&]+"
    r"|\btee\s+(?:-a\s+)?[^\s;|&<>]+"
    r"|\bgit\s+(?:clone|fetch|pull|remote)\b[^;|&\n]*"
    r"|\bjq\s+(?:-\S+\s+)*(?:'[^']*'|\"[^\"]*\"|\S+)"
    r"|\s--(?:output|output-document|key|cert|cacert|netrc-file|identity)[ =]\s*[^\s;|&]+"
)
_WRITTEN_RE = re.compile(r"(\b(?:curl|wget)\b[^;|&\n]*?)\s-(?:(?![FdTHXu])[a-zA-Z]*o|O)\s*(?![-/]*\w+://)[^\s;|&]+")
_IDENTITY_RE = re.compile(r"(\b(?:ssh|scp|sftp)\b[^;|&\n]*?)\s-i\s+[^\s;|&]+")

#: What follows the host runs over there, up to a redirection or a substitution.
_REMOTE_RE = re.compile(r"(\bssh\b)[^;|&\n<$`]*")
_HERE_RE = re.compile(r"\$PWD\b|\$\{PWD\}|\$\(pwd\)|`pwd`")
#: A script or a list of options that the command reads.
_SCRIPT_RE = re.compile(
    r"(?:(?:^|(?<=[\s;&|(/]))(?:bash|sh|zsh|dash|python3?|node|ruby|perl|source|-K|--config)\s+(?:-[a-z]\s+)?"
    r"|(?:^|(?<=[;&|\n(]))\s*(?:\.\s+|(?=\.{0,2}/)))([\w./~+\-]+)"
)

_PIECES_RE = re.compile(r"[\s'\"=@<>;|&(),`{}]+")
#: Formats whose text cannot be read as it is: gzip, zip (docx, xlsx), xz, bzip2,
#: zstd, 7z, PDF, SQLite.
_PACKED = (b"\x1f\x8b", b"PK\x03\x04", b"\xfd7zXZ", b"BZh", b"\x28\xb5\x2f\xfd", b"7z\xbc\xaf", b"%PDF", b"SQLite format 3")

MAX_BYTES = 1024 * 1024
_MAX_FILES = 200
_MAX_WORDS = 400
_MAX_SCRIPT = 64 * 1024
_MAX_SCRIPTS = 5
#: Splitting as a shell does goes character by character.
_MAX_SPLIT = 20_000
#: Values read here are shown to no conversation.
_NOBODY = "pii-redact:file-check"


def personal_uploads(redactor: Any, tool: str, args: Any, cwd: Optional[str] = None) -> List[str]:
    """Paths this call would send that hold, or may hold, personal data.

    The caller has established that the call leaves the machine.
    """
    if not redactor.settings.check_uploads or not isinstance(args, dict):
        return []
    base = Path(cwd or os.getcwd())
    if normalise_tool_name(tool) in SHELL_TOOLS:
        named = _named_in_commands(args, base)
    else:
        named = _named_in_args(tool, args, base)
    left = MAX_BYTES
    found: List[str] = []
    for count, path in enumerate(_files(named)):
        if count == _MAX_FILES:
            found.append(f"{path.parent} (too many files to check)")
            break
        try:
            with open(path, "rb") as handle:
                raw = handle.read(left + 1)
        except OSError:
            continue   # the command will not read it either
        if raw.startswith(_PACKED):
            found.append(f"{path} (cannot be read)")
            continue
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            text = raw.decode("utf-16", "replace")
        elif b"\0" in raw[:4096]:
            continue   # an image, a program
        else:
            text = raw.decode("utf-8", "replace")
        if len(raw) > left:
            found.append(f"{path} (too big to check)")
            break
        left -= len(raw)
        if redactor.redact(text, session=_NOBODY).changed:
            found.append(str(path))
    return found


def explain(redactor: Any, paths: List[str]) -> str:
    """One sentence that names the files and none of their content."""
    shown = ", ".join(paths[:3]) + (f" and {len(paths) - 3} more" if len(paths) > 3 else "")
    return redactor.redact(
        f"pii-redact: this call may send personal data in a file to another machine: {shown}",
        session=_NOBODY,
    ).text


def _files(named: Iterable[Path]) -> Iterator[Path]:
    seen: Set[str] = set()
    for path in named:
        inside = _walk(path) if path.is_dir() else [path]
        for file in inside:
            real = os.path.realpath(file)
            if real not in seen and os.path.isfile(real):
                seen.add(real)
                yield file


def _walk(folder: Path) -> Iterator[Path]:
    for root, folders, files in os.walk(folder):
        folders.sort()
        for name in sorted(files):
            yield Path(root) / name


def _existing(names: Iterable[str], bases: List[Path]) -> Iterator[Path]:
    seen: Set[str] = set()
    for name in names:
        name = name[7:] if name.startswith("file://") else name
        if not name or name in seen or len(name) > 1024 or "\0" in name:
            continue
        seen.add(name)
        name = os.path.expandvars(os.path.expanduser(name))
        for base in bases:
            try:
                path = base / name
                if path.exists():
                    yield path
                elif re.search(r"[*?\[]", name):
                    for index, match in enumerate(glob.iglob(str(path))):
                        if index > _MAX_FILES:
                            break
                        yield Path(match)
            except (OSError, ValueError, RuntimeError):
                continue


def _named_in_commands(args: dict, base: Path) -> Iterator[Path]:
    for key, value in args.items():
        if not is_command_key(key):
            continue
        texts = value if isinstance(value, (list, tuple)) else [value]
        command = "\n".join(text for text in texts if isinstance(text, str))
        command = _HERE_RE.sub(".", command)
        command += _scripts(command, base)
        words = _words(command)
        if not _SENDS_RE.search(command) and _SENDERS.isdisjoint(
            word.rpartition("/")[2] for word in words
        ):
            continue
        for pattern in (_WRITTEN_RE, _IDENTITY_RE, _REMOTE_RE):
            command = pattern.sub(r"\1 ", command)
        words = _words(_NOT_SENT_RE.sub(" ", _SCRIPT_RE.sub(" ", command)))
        folders = [base]
        for before, word in zip(words, words[1:]):
            if before in ("cd", "pushd") and (base / os.path.expanduser(word)).is_dir():
                folders.append(base / os.path.expanduser(word))
                words = [other for other in words if other != word]
        if len(words) > _MAX_WORDS:
            words = words[:_MAX_WORDS]
        yield from _existing(words, folders)


def _scripts(command: str, base: Path) -> str:
    """The text of the scripts that *command* runs."""
    texts: List[str] = []
    for match in _SCRIPT_RE.finditer(command[:_MAX_SPLIT]):
        try:
            path = base / os.path.expanduser(match.group(1))
            if not path.is_file() or path.stat().st_size > _MAX_SCRIPT:
                continue
            raw = path.read_bytes()
        except (OSError, ValueError, RuntimeError):
            continue
        if b"\0" not in raw:
            texts.append("\n" + raw.decode("utf-8", "replace"))
        if len(texts) == _MAX_SCRIPTS:
            break
    return "".join(texts)


def _words(command: str) -> List[str]:
    """Everything in *command* that may be a program or a path, however quoted."""
    words = _PIECES_RE.split(command)
    try:
        split = shlex.split(command[:_MAX_SPLIT].replace("\n", " ; "))
    except ValueError:
        split = []
    for word in split:
        words.append(word)
        if len(word) > 2 and word[0] == "-" != word[1]:
            words.append(word[2:])   # -Tout.csv
        # ``file=@my clients.txt;type=text/csv``, ``-d@out.csv``
        words.extend(re.split(r"[=@;,{}<>|()]+", word))
    return [word for word in dict.fromkeys(words) if word]


def _named_in_args(tool: str, args: dict, base: Path) -> Iterator[Path]:
    sends = _SENDING_NAME_RE.search(tool) is not None

    def leaves(node: Any, wanted: bool, depth: int = 0) -> Iterator[str]:
        if depth > 8:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                yield from leaves(value, wanted or bool(_SENDING_NAME_RE.search(str(key))), depth + 1)
        elif isinstance(node, (list, tuple)):
            for value in node:
                yield from leaves(value, wanted, depth + 1)
        elif wanted and isinstance(node, str) and "\n" not in node:
            yield node

    yield from _existing(leaves(args, sends), [base])
