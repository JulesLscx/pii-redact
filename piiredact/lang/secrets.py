"""Credentials — always active, whatever ``language`` is set to.

Three kinds of evidence, strongest first: a format only one issuer uses
(``ghp_…``, ``AKIA…``, a PEM block), a header or option that carries nothing
else (``Authorization: Bearer``), and a name that says so (``DB_PASSWORD=…``,
"the wifi password is …"). The last kind is where code and secrets look alike,
so :func:`_is_value` rejects what is visibly an expression or a placeholder.

Weak values such as ``admin`` are masked where they are found but never become
known values — see :func:`piiredact.matcher.worth_knowing`.
"""

from __future__ import annotations

import re
from typing import Tuple

from ..rules import Priority, Rule, compile_pattern
from ..types import EntityType

LANG = "xx"

_ISSUED = (
    r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|glpat-[\w\-]{16,}"
    r"|sk-(?=[\w\-]{0,200}\d)[\w\-]{16,}|[sr]k_(?:live|test)_\w{16,}|whsec_\w{16,}"
    r"|xox[abeoprs]-[\w\-]{10,}|xapp-[\w\-]{10,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[\w\-]{30,}|ya29\.[\w\-]{20,}|GOCSPX-[\w\-]{20,}"
    r"|npm_[A-Za-z0-9]{30,}|pypi-[\w\-]{40,}|hf_[A-Za-z0-9]{20,}|dop_v1_[a-f0-9]{40,}"
    r"|SG\.[\w\-]{16,}\.[\w\-]{16,}|shp(?:at|ca|pa|ss)_[a-fA-F0-9]{24,}"
    r"|AGE-SECRET-KEY-1[0-9A-Z]{40,}"
    # The address of an incoming webhook is all it takes to post to it.
    r"|(?:(?<=hooks\.slack\.com/services/)|(?<=discord\.com/api/webhooks/))[\w/\-]{20,}"
)

#: One of these is in every key above. To be kept in step with it.
_ISSUED_PREFIXES = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "sk-", "k_live_", "k_test_",
    "whsec_", "xox", "xapp-", "AKIA", "ASIA", "AIza", "ya29.", "GOCSPX-", "npm_", "pypi-", "hf_",
    "dop_v1_", "SG.", "shpat_", "shpca_", "shppa_", "shpss_", "AGE-SECRET-KEY-1",
    "hooks.slack.com", "discord.com/api",
)

_PASSWORD = (
    r"pass(?:word|wd|phrase|code)|pwd|mot[ _]de[ _]passe|mdp|(?<![a-z])(?:pass|pw)(?![a-z])"
)
_KEY = (
    r"secret|token|api[ _\-]?key|access[_\-]?key|account[_\-]?key|private[_\-]?key|auth[_\-]?key|"
    r"cl[ée][ _](?:api|secr[èe]te)|jeton"
)
#: ``token_count`` and ``password_hint`` are not the token and the password.
_NOT_ABOUT = (
    r"(?!s(?![\w])|s?[ _\-]?(?:count|limit|type|name|url|uri|len|length|size|expir|ttl|field|"
    r"file|path|hint|policy|usage|budget|reset|manager|required|min|max|ids?(?![a-z])))"
)
#: ``=``, ``:``, ``=>``, ``:=``, or the XML way: ``key="ApiKey" value="…"``.
_ASSIGN = (
    r"[\w\-]{0,24}[\"'\]]{0,2}[ \t]{0,4}(?:=>?|:=?|(?<=[\"'][ \t])value[ ]?=)[ \t]{0,4}"
)
_VALUE = r"[\"'`]?((?<=[\"'`])[^\"'`\n]{4,200}(?=[\"'`])|[^\s\"'`,;&]{4,200})"

_PLACEHOLDERS = frozenset(
    """
    none null nil true false undefined empty default string text bytes boolean object
    required optional hidden secret password passwd token redacted masked example
    changeme placeholder unset missing invalid expired wrong incorrect obligatoire requis
    """.split()
)
_EXPRESSION_RE = re.compile(
    r"^[$<{\[(%*]|^(?:os|process|env|config|settings|self|this|secrets|request|args|"
    r"getpass)\.|\w\(|\)$|\*{3}|\.\.\.|x{4}", re.I
)
_CODE_NAME_RE = re.compile(r"[A-Za-z_][\w.]*")


#: What a text must contain for the rules below to be worth running.
_PASSWORD_LABELS = ("pass", "pwd", "mdp", "pw")
_KEY_LABELS = ("secret", "token", "key", "cl\u00e9", "cle", "jeton")


def _is_value(text: str, start: int, end: int) -> bool:
    value = text[start:end]
    if _EXPRESSION_RE.search(value):
        return False
    bare = value.strip(".,:!?|")
    return bare.lower() not in _PLACEHOLDERS


def _password(text: str, start: int, end: int) -> bool:
    """Any value will do, except a word that belongs to code or to a sentence."""
    if not _is_value(text, start, end):
        return False
    value = text[start:end]
    if text[start - 1] in "\"'`":
        return True
    if not value.replace("_", "").replace(".", "").isalpha() or not value.isascii():
        return not (value.isidentifier() and re.search(_PASSWORD, value, re.I))
    # Letters only: a password in ``PASSWORD=sunshine``, not in ``password: str``
    # nor in "password: minimum 12 characters".
    line_end = text[end:end + 1] in ("", "\n", "\r")
    return line_end and text[:start].endswith("=")


def _key(text: str, start: int, end: int) -> bool:
    """A generated value: long enough, and not something a person would name."""
    value = text[start:end]
    if len(value) < 8 or not _is_value(text, start, end):
        return False
    digits = any(char.isdigit() for char in value)
    if _CODE_NAME_RE.fullmatch(value) and not digits:
        return len(value) >= 20 and not value.islower() and "_" not in value and "." not in value
    return digits and not value.isdigit()


def _mixed(text: str, start: int, end: int) -> bool:
    value = text[start:end]
    return (
        re.search(r"[^\W\d_]", value) is not None
        and re.search(r"[\d!@#$%^&*+?]", value) is not None
        and re.search(r"[\[\](){}]", value) is None
        and _is_value(text, start, end)
    )


def _rule(pattern: str, group: int = 1, flags: int = re.I, **options) -> Rule:
    return Rule(
        EntityType.SECRET, compile_pattern(pattern, flags), group=group,
        priority=Priority.SECRET, lang=LANG, **options,
    )


RULES: Tuple[Rule, ...] = (
    _rule(
        # Up to the closing line, or to the end of a key that was cut.
        r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"
        r"(?:[^\-]|-(?!----))*(?:-----END [A-Z0-9 ]{0,40}-----)?",
        group=0, flags=0, needs=("PRIVATE KEY",),
    ),
    _rule(rf"(?<![\w\-])(?:{_ISSUED})(?![\w])", group=0, flags=0, needs=_ISSUED_PREFIXES),
    _rule(r"(?<![\w\-])eyJ[\w\-]{8,}\.[\w\-]{8,}\.[\w\-]*", group=0, flags=0, needs=("eyJ",)),
    _rule(r"(?<!\w)(?:bearer|basic)[ \t]+([\w.~+/=\-]{12,})", check=_key,
          labels=("bearer", "basic")),
    _rule(r"(?<!\S)(?:-u|--user)[ =][\"']?[^\s:\"']{1,64}:([^\s\"']{3,200})", check=_is_value,
          needs=("-u", "-U")),
    _rule(r"(?<!\S)--(?:password|token|api-key|secret)[ =][\"']?([^\s\"']{4,200})", check=_is_value,
          needs=("--",)),
    _rule(rf"(?:{_PASSWORD}){_NOT_ABOUT}{_ASSIGN}{_VALUE}", check=_password,
          labels=_PASSWORD_LABELS),
    _rule(rf"(?:{_KEY}){_NOT_ABOUT}{_ASSIGN}{_VALUE}", check=_key,
          labels=_KEY_LABELS),
    # "the wifi password is Mango!Falcon82, …", "password for the box: …"
    _rule(
        rf"(?:{_PASSWORD}|{_KEY})(?:[ \t]+[^\W\d_]{{1,15}}){{0,3}}?"
        r"(?:[ \t]*[:=]|[ \t]+(?:is|est|was|c['’]est)(?:[ \t]+[^\W\d_]{1,10})?)[ \t]+"
        r"[\"'`]?([^\s\"'`,;]{5,200}[^\s\"'`,;.:!?)])", check=_mixed,
        labels=(*_PASSWORD_LABELS, *_KEY_LABELS),
    ),
    _rule(
        r"(?<!\w)(?:(?:one[ \-]time|verification|security|login|confirmation|2fa|sms)[ \t]+"
        r"(?:pass)?code|code[ \t]+de[ \t]+(?:v[ée]rification|s[ée]curit[ée]|confirmation)|otp|"
        r"cv[vc]2?|pin(?:[ \t]+code)?|code[ \t]+pin)(?!\w)"
        r"[\"']?[ \t]*(?:is|est|:|=)?[ \t]*[\"']?(\d{3,8})(?!\w)",
        labels=("code", "otp", "cvv", "cvc", "pin"),
    ),
    # A signed link opens the file for whoever has it.
    _rule(r"[?&](?:X-Amz-Signature|X-Goog-Signature|sig)=([\w%+/=\-]{16,})", check=_key,
          needs=("ignature=", "sig=")),
    # A session cookie opens the account as well as the password does.
    _rule(r"sess(?:ion)?[_\-]?id=([^\s\"';,&]{12,200})", check=_key, labels=("sess",)),
)
