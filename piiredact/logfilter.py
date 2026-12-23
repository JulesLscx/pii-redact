"""Keep personal data out of logs.

The model is not the only reader of what an agent handles: every framework logs
prompts, tool arguments and stack traces, and logs are shipped, kept and
searched by people who should not see any of it.

For Python programs, on every handler of the root logger::

    from piiredact.logfilter import install
    install()

For anything else, in a pipe::

    my-agent 2>&1 | piiredact filter >> agent.log

Values become the same tokens as everywhere else, so a log stays useful: the
same customer has the same token on every line, and whoever owns the vault can
read the originals with ``piiredact restore``.
"""

from __future__ import annotations

import logging
import threading
from typing import Any, IO, Optional

from . import get_redactor
from .redactor import WITHHELD, Redactor

#: What every record has; anything else came in through ``extra=``.
_STANDARD = frozenset(vars(logging.makeLogRecord({}))) | {"message", "asctime"}
_FORMATTER = logging.Formatter()

_KEY_BEGIN = "-----BEGIN "
_KEY_END = "-----END "
#: Lines of a private key held back until its end; a longer block is not a key.
_MAX_BLOCK = 200


class RedactingFilter(logging.Filter):
    """Attach to a *handler*: filters on a logger miss its children's records."""

    def __init__(self, redactor: Optional[Redactor] = None) -> None:
        super().__init__()
        self._redactor = redactor
        self._busy = threading.local()

    def filter(self, record: logging.LogRecord) -> bool:
        if getattr(self._busy, "on", False):
            return True   # a record of our own, which never contains a value
        self._busy.on = True
        try:
            self._clean(record)
        finally:
            self._busy.on = False
        return True

    def _clean(self, record: logging.LogRecord) -> None:
        try:
            message = record.getMessage()
        except Exception:
            message = WITHHELD   # wrong number of arguments; do not print them
        record.msg, record.args = self._safe(message), ()
        if record.exc_info and not record.exc_text:
            record.exc_text = _FORMATTER.formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = self._safe(record.exc_text)
            record.exc_info = None   # some formatters would print it again
        if record.stack_info:
            record.stack_info = self._safe(record.stack_info)
        for name in vars(record).keys() - _STANDARD:
            setattr(record, name, self._safe(getattr(record, name)))

    def _safe(self, value: Any) -> Any:
        try:
            redactor = self._redactor or get_redactor()
            if not isinstance(value, (str, int, float, bool, dict, list, tuple, type(None))):
                value = str(value)
            return redactor.redact_obj(value)[0]
        except Exception:
            return WITHHELD


def install(logger: Optional[logging.Logger] = None, redactor: Optional[Redactor] = None) -> int:
    """Filter every handler of *logger* (the root one by default).

    Returns how many handlers are now covered. Call it after logging has been
    configured; a handler added later needs its own :class:`RedactingFilter`.
    """
    handlers = (logger or logging.getLogger()).handlers
    for handler in handlers:
        if not any(isinstance(item, RedactingFilter) for item in handler.filters):
            handler.addFilter(RedactingFilter(redactor))
    return len(handlers)


def filter_stream(source: IO[str], sink: IO[str], redactor: Optional[Redactor] = None) -> None:
    """Copy *source* to *sink* line by line, redacted, without holding it back."""
    clean = RedactingFilter(redactor)._safe
    block = ""
    for line in source:
        if block or _KEY_BEGIN in line:
            block += line
            if _KEY_END not in line and block.count("\n") < _MAX_BLOCK:
                continue
            line, block = block, ""
        text = line.rstrip("\r\n")
        sink.write(clean(text) + line[len(text):])
        sink.flush()
    if block:
        sink.write(clean(block))
        sink.flush()
