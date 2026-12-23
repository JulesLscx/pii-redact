"""Which tools may receive real values back, and which must not.

Restoring tokens inside tool arguments is what preserves functionality: the
model reasons over ``[EMAIL_0001]``, the ``write_file`` call that follows lands
the *real* address on disk. But the same mechanism pointed at a search engine
would hand the real address to a third party — a worse outcome than the one
this plugin exists to prevent.

So restoration is scoped by destination:

* **local tools** (files, local search, notes) — restored, because the data
  never leaves the machine and the user is asking for real work on real data;
* **egress tools** (web search, fetch, browser, third-party APIs) — never
  restored; they run on tokens;
* **MCP tools** — treated as egress. An MCP server is third-party code that can
  do anything with its arguments, and its name says nothing about where they go.
  Servers you trust with real values are listed in ``[tools] local``
  (``mcp__gmail__*``);
* **shells** — decided per command: ``sed`` gets real values, ``curl`` does not.
  The same goes for any tool that takes a command or a script.

The names are matched word by word, so the same policy applies whether the host
says ``web_search`` (Hermes), ``WebSearch`` (Claude Code) or
``browser.navigate`` (OpenCode).
"""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from typing import Any, FrozenSet, Iterable, Pattern, Tuple

#: Substrings that mark a tool as sending data off the machine. Matched
#: case-insensitively against the tool name with underscores/dots/dashes
#: normalised away, so ``web_search``/``WebSearch``/``web.search`` all hit.
EGRESS_MARKERS: Tuple[str, ...] = (
    "websearch",
    "webfetch",
    "webread",
    "fetchurl",
    "httprequest",
    "httpget",
    "httppost",
    "browser",
    "playwright",
    "puppeteer",
    "firecrawl",
    "browserbase",
    "curl",
    "searchweb",
    "googlesearch",
    "ddgs",
    "duckduckgo",
    "brave",
    "tavily",
    "exa",
    "perplexity",
    "upload",
    "publish",
    "webhook",
    "slack",
    "discord",
    "telegram",
    "twitter",
    "linkedin",
    "notion",
    "jira",
    "github",
    "email",
    "gmail",
    "sendmessage",
    "sms",
    "gitlab",
)

#: Tools that are explicitly *local* even though their name looks like egress.
LOCAL_OVERRIDES: Tuple[str, ...] = (
    "git_status",
    "git_diff",
    "git_log",
)

#: Argument names under which tools receive something to execute.
COMMAND_KEYS: Tuple[str, ...] = ("command", "cmd", "script", "code", "commands")

#: Programs and library calls that talk to the network.
_NETWORK_RE: Pattern[str] = re.compile(
    r"""(?<![\w-])(?:
        curl|wget|aria2c|httpie|https?|xh|nc|ncat|netcat|socat|telnet|ftp|sftp|tftp|
        ssh|scp|rsync|rclone|dig|nslookup|host|ping|mail|mailx|mutt|sendmail|
        swaks|gh|glab|hub|aws|gcloud|gsutil|az|kubectl|heroku|vercel|netlify|
        flyctl|wrangler|s3cmd|ngrok|cloudflared|psql|mysql|mongosh|redis-cli|
        invoke-webrequest|invoke-restmethod|iwr|irm
      )(?:\.exe)?(?![\w-])
      |(?<![\w-])git\s+(?:-\S+\s+\S+\s+)*(?:push|clone|fetch|pull|remote|ls-remote|send-email)
      |(?<![\w-])(?:docker|podman)\s+(?:push|login)
      |(?<![\w-])(?:npm|pnpm|yarn|cargo|twine|gem)\s+(?:publish|upload|push)
      |s_client|/dev/(?:tcp|udp)/|osascript
      |\b(?:urllib|requests|httpx|aiohttp|http\.client|smtplib|socket|ftplib|paramiko|
           axios|XMLHttpRequest|WebSocket|LWP|Net::HTTP|fsockopen)\b
      |\bfetch\s*\(
      |[a-z][a-z0-9+.]{1,15}://(?!(?:localhost|127\.0\.0\.1|\[::1\])(?![\w.@-]))
    """,
    re.I | re.X,
)

#: Commands computed at run time: what they will do cannot be read here.
_COMPUTED_RE: Pattern[str] = re.compile(
    r"(?:^|[;&|\n(])\s*(?:\$|`)|(?<![\w-])(?:eval|xxd\s+-r)(?![\w-])"
    r"|(?<![\w-])base64\s+(?:-d|-D|--decode)|\|\s*(?:ba|z|da|k)?sh(?![\w-])"
)

_WORDS_RE: Pattern[str] = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_NORMALISE_RE: Pattern[str] = re.compile(r"[^a-z0-9]+")


def normalise_tool_name(name: str) -> str:
    """Lowercase and strip separators so naming styles compare equal."""
    return _NORMALISE_RE.sub("", (name or "").lower())


def is_mcp_tool(name: str) -> bool:
    return (name or "").lower().startswith(("mcp__", "mcp_", "mcp.", "mcp:", "mcp-"))


def _listed(name: str, patterns: Iterable[str]) -> bool:
    """Exact name whatever the style, or a ``*`` pattern on the raw name."""
    normalised = normalise_tool_name(name)
    return any(
        fnmatchcase(name.lower(), pattern.lower())
        if "*" in pattern
        else normalise_tool_name(pattern) == normalised
        for pattern in patterns
    )


def _has_marker(name: str, markers: Iterable[str]) -> bool:
    """A marker made of whole words of *name*: ``exa`` is not in ``example``."""
    words = [word.lower() for word in _WORDS_RE.findall(name)]
    runs = {
        "".join(words[i:j])
        for i in range(len(words))
        for j in range(i + 1, min(len(words), i + 3) + 1)
    }
    return any(normalise_tool_name(marker) in runs for marker in markers)


def is_command_key(key: Any) -> bool:
    """True for an argument whose content is going to be executed."""
    return str(key).lower() in COMMAND_KEYS


def commands_in(args: Any) -> str:
    """Everything in *args* that the tool is going to execute, as one string."""
    if not isinstance(args, dict):
        return ""
    found = []
    for key, value in args.items():
        if is_command_key(key):
            if isinstance(value, (list, tuple)):
                found.append(" ".join(str(item) for item in value))
            elif isinstance(value, str):
                found.append(value)
    return "\n".join(found)


def reaches_network(command: str) -> bool:
    """True when a shell command or script looks like it sends data out.

    So does a command that is only known when it runs (``$(… | base64 -d) host``).
    Quotes and backslashes are dropped first: ``c\\url`` and ``cu''rl`` run
    ``curl`` just as well.
    """
    if not command:
        return False
    return bool(
        _NETWORK_RE.search(command)
        or _COMPUTED_RE.search(command)
        or _NETWORK_RE.search(re.sub(r"[\\'\"]", "", command))
    )


def is_egress_tool(
    name: str,
    extra_egress: Iterable[str] = (),
    forced_local: Iterable[str] = (),
    args: Any = None,
) -> bool:
    """True when calling *name* with *args* may send data to a third party."""
    name = name or ""
    if _listed(name, extra_egress):
        return True
    if _listed(name, forced_local):
        return False
    if reaches_network(commands_in(args)):
        return True
    if _listed(name, LOCAL_OVERRIDES):
        return False
    if is_mcp_tool(name):
        return True
    return _has_marker(name, (*EGRESS_MARKERS, *extra_egress))


def should_restore_args(
    name: str,
    egress_extra: FrozenSet[str] = frozenset(),
    local_extra: FrozenSet[str] = frozenset(),
    args: Any = None,
) -> bool:
    """True when a tool's arguments may be de-pseudonymised before it runs."""
    return not is_egress_tool(name, egress_extra, local_extra, args)
