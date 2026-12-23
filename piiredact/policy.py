"""Which tools may receive real values back, and which must not.

Restoring tokens inside tool arguments is what preserves functionality: the
model reasons over ``[EMAIL_0001]``, the ``write_file`` call that follows lands
the *real* address on disk. But the same mechanism pointed at a search engine
would hand the real address to a third party — a worse outcome than the one
this plugin exists to prevent.

So a call gets real values only when it is **known to stay on the machine**:

* **file and search tools** of the hosts we know (``Read``, ``write_file``…);
* **shells**, command by command: every program of the line has to be a known
  local one (:mod:`.shell`), so ``sed`` gets real values, and ``curl``,
  ``./deploy.sh`` or a program nobody has heard of does not;
* whatever the user lists in ``[tools] local``: a tool, an MCP server
  (``mcp__notes__*``), a program or a script (``report.py``).

Everything else keeps its tokens: web tools, MCP servers, but also subagents,
whose prompt goes straight to a model, and tools that did not exist when this
was written. A list of what is dangerous always lacks an entry, and a missing
entry is a leak; a missing entry here is a token where a value was expected.

Names are compared without case or separators, so the same policy applies
whether the host says ``write_file``, ``WriteFile`` or ``write-file``.
"""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from typing import Any, FrozenSet, Iterable, List, Pattern

from .shell import python_is_local, shell_is_local

#: Tools that read, search or change local files, as the known hosts name them.
LOCAL_TOOLS: FrozenSet[str] = frozenset(
    """
    read write edit multiedit notebookedit notebookread grep glob find ls list
    readfile writefile editfile createfile deletefile movefile copyfile renamefile
    appendfile appendtofile readmanyfiles viewfile view replace patch applypatch
    applydiff searchfiles searchfile searchfilecontent filesearch grepsearch
    listdir listdirectory listfiles insertcontent searchandreplace searchreplace
    inserteditintofile replacestringinfile strreplaceeditor strreplacebasededittool
    texteditor gitstatus gitdiff gitlog askuserquestion memory
    """.split()
)

#: Tools that run the command they are given: judged on that command.
SHELL_TOOLS: FrozenSet[str] = frozenset(
    """
    bash shell terminal localshell execcommand runcommand runshellcommand
    runterminalcmd runterminalcommand runinterminal executecommand executecode
    """.split()
)

#: Argument names under which tools receive something to execute.
COMMAND_KEYS = ("command", "cmd", "script", "code", "commands", "commandline")

_NORMALISE_RE: Pattern[str] = re.compile(r"[^a-z0-9]+")


def normalise_tool_name(name: str) -> str:
    """Lowercase and strip separators so naming styles compare equal."""
    return _NORMALISE_RE.sub("", (name or "").lower())


def _listed(name: str, patterns: Iterable[str]) -> bool:
    """Exact name whatever the style, or a ``*`` pattern on the raw name."""
    normalised = normalise_tool_name(name)
    return any(
        fnmatchcase(name.lower(), pattern.lower())
        if "*" in pattern
        else normalise_tool_name(pattern) == normalised
        for pattern in patterns
    )


def is_command_key(key: Any) -> bool:
    """True for an argument whose content is going to be executed."""
    return str(key).lower() in COMMAND_KEYS


def _runs_locally(args: Any, trusted: Iterable[str], python: bool) -> bool:
    """True when everything *args* asks to execute is known to stay here."""
    if not isinstance(args, dict):
        return False

    def is_trusted(program: str) -> bool:
        return _listed(program, trusted)

    judged = False
    for key, value in args.items():
        if not is_command_key(key):
            continue
        judged = True
        texts: List[Any] = value if isinstance(value, (list, tuple)) else [value]
        if not texts or not all(isinstance(text, str) for text in texts):
            return False
        kind = str(key).lower()
        if kind == "code":
            local = python and all(python_is_local(text) for text in texts)
        elif isinstance(value, str) or kind == "commands":
            local = all(shell_is_local(text, is_trusted) for text in texts)
        else:   # one command, already split into words
            local = shell_is_local(texts, is_trusted)
        if not local:
            return False
    return judged


def is_egress_tool(
    name: str,
    extra_egress: Iterable[str] = (),
    forced_local: Iterable[str] = (),
    args: Any = None,
) -> bool:
    """True unless calling *name* with *args* is known to stay on the machine."""
    name = name or ""
    if _listed(name, extra_egress):
        return True
    if _listed(name, forced_local):
        return False
    normalised = normalise_tool_name(name)
    if normalised in SHELL_TOOLS:
        return not _runs_locally(args, forced_local, normalised == "executecode")
    return normalised not in LOCAL_TOOLS


def should_restore_args(
    name: str,
    egress_extra: FrozenSet[str] = frozenset(),
    local_extra: FrozenSet[str] = frozenset(),
    args: Any = None,
) -> bool:
    """True when a tool's arguments may be de-pseudonymised before it runs."""
    return not is_egress_tool(name, egress_extra, local_extra, args)
