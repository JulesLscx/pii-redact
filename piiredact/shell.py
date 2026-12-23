"""Does this command stay on the machine? Yes, or "cannot tell".

A command is local when every program it starts is on a short list of programs
that only touch files and text. The line is split the way a shell splits it, so
quotes cannot hide a name; anything that is decided when the command runs (a
program named by a variable or a wildcard, a script on disk, ``eval``) is
something this module cannot tell, and the answer is no.

This reads commands, it does not contain them. A shell sandbox without network
is the complete answer, and works well next to this.
"""

from __future__ import annotations

import re
import shlex
from typing import Callable, List, Optional, Sequence, Tuple, Union

#: Programs that read and write files and streams, and do nothing else.
_LOCAL = frozenset(
    """
    [ [[ test true false : echo printf cd pwd pushd popd read set unset shift export local
    declare return exit wait sleep cat tac head tail wc cut sort uniq tr paste column comm
    join nl rev fold fmt expand grep egrep fgrep rg ag sed gsed awk gawk mawk jq diff cmp
    patch tee touch mkdir rmdir rm cp mv ln chmod ls tree file stat du df basename dirname
    realpath readlink date seq shasum sha256sum md5 md5sum cksum base64 xxd od hexdump
    strings iconv dos2unix gzip gunzip zcat pdftotext which type whoami uname pbcopy xclip
    find sqlite3 git python python3 xargs bash sh zsh dash
    """.split()
)
_SHELLS = frozenset({"bash", "sh", "zsh", "dash"})
_PYTHONS = frozenset({"python", "python3"})
_AWKS = frozenset({"awk", "gawk", "mawk"})
_BIN_DIRS = ("/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/")

#: Words before a program that leave it the program.
_KEYWORDS = frozenset({"{", "}", "!", "if", "then", "elif", "else", "fi", "while", "until", "do", "done"})
_WRAPPERS = frozenset({"env", "nohup", "time", "nice", "sudo", "command", "builtin", "timeout", "stdbuf"})

_ASSIGN_RE = re.compile(r"([A-Za-z_]\w*)\+?=")
#: Variables that change what a program is or what it starts.
_LOADED_RE = re.compile(
    r"(?:PATH|IFS|ENV|SHELL|PS4|EDITOR|VISUAL|CDPATH|PROMPT_COMMAND|\w*PAGER)$"
    r"|BASH_|LD_|DYLD_|GIT_|PYTHON|LESS|RIPGREP_"
)
#: Options that make an ordinary program start another one.
_STARTS_RE = re.compile(r"--(?:compress-prog|pre(?:=|$)|hostname-bin|ext-diff|textconv|open-files|output=/dev)")
#: The same inside the small languages of awk, sed, jq and sqlite.
_AWK_RUNS_RE = re.compile(r"system|(?<!\|)\|(?!\|)|@(?:load|include)|@\w+\s*\(|/inet")
#: A shell variable in the program text: what it holds is not known here.
_VARIABLE_RE = re.compile(r"\$(?:\{|(?!N[FR]\b)[A-Za-z_])")
_SED_RUNS_RE = re.compile(r"(?:^|[;\n{}\d$/!])\s*e(?:\s|$)|[/|#,:][gpiIm\d]*e[gpiIm\d]*(?:\s*[;\n}]|$)")
_SQL_RUNS_RE = re.compile(r"^\s*\.|load_extension|edit\s*\(", re.I | re.M)

_GIT_LOCAL = frozenset(
    "status diff log show grep blame ls-files add checkout switch restore stash branch reset "
    "rev-parse mv rm".split()
)
_XARGS_VALUED = frozenset({"-I", "-n", "-P", "-L", "-d", "-s", "-E", "-a"})

_HEREDOC_RE = re.compile(
    r"(?<!<)<<-?[ \t]*(['\"]?)([A-Za-z_]\w*)\1(?=[\s;|&<>])([^\n]*)\n(.*?)^[ \t]*\2[ \t]*$", re.S | re.M
)
#: A comment holding a quote or a here-document: a shell skips it, a splitter
#: would take what follows for text.
_ODD_COMMENT_RE = re.compile(r"(?:^|[\s;|&()])#[^\n]*(?:['\"\\]|<<)")
_ARITHMETIC_RE = re.compile(r"\$\(\([^()$`]*\)\)")
_SUBSTITUTION_RE = re.compile(r"\$\(([^()`]*)\)|`([^`]*)`")
_REDIRECTS = frozenset({"<", ">", ">>", "<<", "<<-", "<<<", ">&", "<&", "&>", "&>>", "<>", ">|"})
_SAFE_DEVICES = re.compile(r"/dev/(?:null|stdin|stdout|stderr|tty|fd/\d)")
_TOKEN_RE = re.compile(r"\[[A-Z][A-Z_]*_\d{4,}\]")
_MAX_DEPTH = 4
#: Each one is checked against all that precedes it.
_MAX_HEREDOCS = 20

Trusted = Callable[[str], bool]


def shell_is_local(
    command: Union[str, Sequence[str]], trusted: Trusted = lambda _name: False, depth: int = 0
) -> bool:
    """True when *command*, a line or a list of words, only runs local programs."""
    if depth > _MAX_DEPTH:
        return False
    if not isinstance(command, str):
        return _program_is_local(list(command), [], trusted, depth)
    line = _TOKEN_RE.sub("TOKEN", command).replace("\\\n", " ")
    inner: List[str] = []

    def substitute(match: "re.Match[str]") -> str:
        inner.append(match.group(1) if match.group(1) is not None else match.group(2))
        return "$SUBSTITUTED"

    lifted = _lift_heredocs(line)
    if lifted is None:
        return False
    line, bodies = lifted
    if _ODD_COMMENT_RE.search(line):
        return False
    line = _ARITHMETIC_RE.sub("0", line)
    while True:
        line, count = _SUBSTITUTION_RE.subn(substitute, line)
        if not count:
            break
    if "$(" in line or "`" in line:
        return False
    segments = _segments(line)
    if segments is None:
        return False
    return all(
        _program_is_local(words, bodies if reads_body else [], trusted, depth)
        for words, reads_body in segments
    ) and all(shell_is_local(part, trusted, depth + 1) for part in inner)


def _lift_heredocs(line: str) -> Optional[Tuple[str, List[str]]]:
    """Take the text of here-documents out: it is data, not commands."""
    bodies: List[str] = []
    position = 0
    while match := _HEREDOC_RE.search(line, position):
        before = line[:match.start()]
        if len(bodies) == _MAX_HEREDOCS:
            return None
        # ``<<`` in a string, a comment or a sum starts no here-document.
        if "((" in before or _ODD_COMMENT_RE.search(before + "<<") or _segments(before) is None:
            return None
        if not match.group(1) and re.search(r"\$\(|`", match.group(4)):
            return None   # the shell runs what is in there
        bodies.append(match.group(4))
        head = f"{before}<< {match.group(2)}"
        line = f"{head}{match.group(3)}\n{line[match.end():]}"
        position = len(head)
    return line, bodies


def _segments(line: str) -> Optional[List[Tuple[List[str], bool]]]:
    """The simple commands of *line*, and whether each reads a here-document."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars="();<>|&\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""
    segments: List[Tuple[List[str], bool]] = []
    words: List[str] = []
    reads_body = False
    target = False
    try:
        for word in lexer:
            if target:
                target = False
                if not word.strip("();<>|&\n") or "$" in word or (word.startswith("/dev/") and not _SAFE_DEVICES.fullmatch(word)):
                    return None
            elif word in _REDIRECTS:
                target = word != "<<<"
                reads_body = reads_body or word in ("<<", "<<-")
            elif word and not word.strip("();<>|&\n"):
                segments.append((words, reads_body))
                words, reads_body = [], False
            else:
                words.append(word)
    except ValueError:   # an open quote: a shell would not read it as we do
        return None
    if target:
        return None
    segments.append((words, reads_body))
    return segments


def _program_is_local(words: List[str], bodies: List[str], trusted: Trusted, depth: int) -> bool:
    """Judge one simple command."""
    while words:
        assigned = _ASSIGN_RE.match(words[0])
        if assigned:
            if _LOADED_RE.match(assigned.group(1)):
                return False
        elif words[0] in _WRAPPERS:
            while len(words) > 1 and re.fullmatch(r"-.*|\d+[smhd]?", words[1]):
                del words[1]
        elif words[0] not in _KEYWORDS:
            break
        words = words[1:]
    if not words or words[0].startswith("#"):
        return True
    if words[0] == "for":
        return True   # a list of words; what runs comes after ``do``
    name, args = words[0], words[1:]
    if name.startswith(_BIN_DIRS):
        name = name.rpartition("/")[2]
    if trusted(name.rpartition("/")[2]):
        return True
    if name not in _LOCAL or any(_STARTS_RE.match(arg) for arg in args):
        return False
    if name in ("export", "declare", "local", "read", "set", "unset"):
        return not any(_LOADED_RE.match(arg.partition("=")[0]) for arg in args)
    if name in _SHELLS:
        # ``-c`` and the like; without it the commands come from somewhere else.
        return (
            len(args) >= 2 and re.fullmatch(r"-[a-z]*c", args[0]) is not None
            and shell_is_local(args[1], trusted, depth + 1)
        )
    if name in _PYTHONS:
        return _python_command(args, bodies, trusted)
    if name == "xargs":
        while args and args[0].startswith("-"):
            args = args[2:] if args[0] in _XARGS_VALUED else args[1:]
        if args[:1] in (["sed"], ["gsed"]) and len(args) < 2:
            return False
        # What xargs adds comes last, and must not become a program or a script.
        return bool(args) and args[0].rpartition("/")[2] not in (
            _SHELLS | _PYTHONS | _WRAPPERS | {"xargs", "find", "git", "sqlite3"} | _AWKS
        ) and _program_is_local(args, [], trusted, depth)
    if name == "find":
        return _find(args, trusted, depth)
    if name == "git":
        if args[:1] == ["-C"]:
            args = args[2:]
        return bool(args) and args[0] in _GIT_LOCAL
    if name in _AWKS | {"sed", "gsed", "sqlite3"} and any(map(_VARIABLE_RE.search, args[:-1] or args)):
        return False
    if name in _AWKS:
        return not any(
            arg.startswith(("-f", "--file", "-l", "-E", "-i", "--")) or _AWK_RUNS_RE.search(arg)
            for arg in args
        )
    if name in ("sed", "gsed"):
        return not any(
            re.match(r"-[a-zA-Z]*f|--file", arg) or _SED_RUNS_RE.search(arg) for arg in args
        )
    if name == "sqlite3":
        return bool(args) and not any(_SQL_RUNS_RE.search(text) for text in (*args[1:], *bodies)) \
            and not any(arg.startswith(("-init", "-cmd", "--init", "--cmd")) for arg in args)
    return True


def _find(args: List[str], trusted: Trusted, depth: int) -> bool:
    index = 0
    while index < len(args):
        if args[index] in ("-exec", "-execdir", "-ok", "-okdir"):
            stop = index + 1
            while stop < len(args) and args[stop] not in (";", "+", "\\;"):
                stop += 1
            if not _program_is_local(args[index + 1:stop], [], trusted, depth):
                return False
            index = stop
        index += 1
    return True


def _python_command(args: List[str], bodies: List[str], trusted: Trusted) -> bool:
    if args[:1] == ["-c"] and len(args) >= 2:
        return python_is_local(args[1])
    if args[:2] == ["-m", "json.tool"]:
        return True
    if not args or args[0] == "-":
        return bool(bodies) and all(python_is_local(body) for body in bodies)
    return trusted(args[0].rpartition("/")[2])   # a script: only the user can vouch for it


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

#: Not here because they open a URL as readily as a file: pandas, numpy, xml.
_MODULES = frozenset(
    """
    __future__ argparse base64 bisect calendar collections copy csv dataclasses datetime
    decimal difflib enum fractions functools glob gzip hashlib heapq html io itertools json
    math operator os pathlib pprint random re shutil sqlite3 statistics string struct sys
    tempfile textwrap time tomllib typing unicodedata uuid zipfile
    """.split()
)
#: Ways to run something, or to reach it by a name computed at run time.
_DYNAMIC_NAMES = frozenset(
    "eval exec compile getattr globals locals vars breakpoint".split()
)
_DYNAMIC_ATTRIBUTES = re.compile(
    r"system|popen|modules|meta_path|startfile|fork\w*|exec[lv]\w*|spawn\w*|posix_spawn\w*"
    r"|load_module|attrgetter|methodcaller|(?:enable_)?load_extension|get_type_hints|ForwardRef"
    r"|make_dataclass|\*"
)


def python_is_local(source: str) -> bool:
    """True when *source* only imports modules that work on files and data."""
    import ast   # half of the hook calls never need it

    try:
        tree = ast.parse(_TOKEN_RE.sub("TOKEN", source).strip())
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
            if not all(name.partition(".")[0] in _MODULES for name in names):
                return False
        elif isinstance(node, ast.ImportFrom):
            if node.level or (node.module or "").partition(".")[0] not in _MODULES:
                return False
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.Attribute):
            names = [node.attr]
        elif isinstance(node, ast.Name):
            names = [node.id]
            if node.id in _DYNAMIC_NAMES:
                return False
        else:
            continue
        for name in names:
            if _DYNAMIC_ATTRIBUTES.fullmatch(name):
                return False
            if name.startswith("__") and name not in ("__name__", "__file__", "__future__"):
                return False
    return True
