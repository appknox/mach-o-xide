"""Drop-in for the ``rizin`` Python bindings' ``RzCore``, for Mach-O analysis.

Code written against Rizin's bindings::

    import rizin

    core = rizin.RzCore()
    core.cmd_str("e analysis.timeout=60")
    core.file_open_load(path)
    core.cmd_str("aa")
    functions = json.loads(core.cmd_str("aflj"))

runs unchanged with ``from machoxide import rizin``. ``cmd_str`` answers the
JSON commands listed in ``COMMANDS`` with the text Rizin 0.9.0 prints for them
(compact JSON and a newline), and returns ``None`` where Rizin prints nothing.
Any other command raises ``NotImplementedError`` naming it, as does any other
``RzCore`` attribute.

The analysis level follows the session as in Rizin: function commands answer
``[]`` (or ``None``) until ``aa`` or ``aaa`` has run, then answer from that
level's function set. ``aaa`` after ``aa`` raises the level; ``aa`` after
``aaa`` keeps it.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from typing import Any, ClassVar

from ._machoxide import MachO, MachOError

__all__ = ["COMMANDS", "RzCore"]

#: The commands ``RzCore.cmd_str`` answers. ``@ <addr>`` takes a number
#: (``0x``-hex or decimal) or a function name.
COMMANDS = (
    "e <key>=<value>",
    "e <key>",
    "aa",
    "aaa",
    "aflj",
    "afbj @ <addr>",
    "afij @ <addr>",
    "pdfj @ <addr>",
    "axtj @ <addr>",
    "icj",
    "iij",
    "izzj",
)

_LEVELS = {"aa": 1, "aaa": 2}


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False) + "\n"


class RzCore:
    """One analysis session over one Mach-O, as ``rizin.RzCore`` is."""

    def __init__(self) -> None:
        self._bin: MachO | None = None
        self._level = 0
        self._config: dict[str, str] = {}

    # -- loading -----------------------------------------------------------

    def file_open_load(self, path: str | os.PathLike[str]) -> bool:
        """Open ``path`` as a Mach-O (thin or fat). Returns False when it can't
        be read as one; the session then answers as Rizin's does with no file."""
        self._level = 0
        try:
            self._bin = MachO.open(os.fspath(path))
        except (MachOError, OSError, ValueError):
            self._bin = None
            return False
        return True

    # -- commands ----------------------------------------------------------

    def cmd_str(self, cmd: str) -> str | None:
        """Run one Rizin command and return what Rizin prints for it."""
        text = cmd.strip()
        if text == "e" or text.startswith("e "):
            return self._eval(text[1:].strip())
        if text in _LEVELS:
            if self._bin is not None:
                self._level = max(self._level, _LEVELS[text])
            return ""
        name, _, at = text.partition("@")
        name, at = name.strip(), at.strip()
        handler = self._at_commands.get(name)
        if handler is not None and at:
            return handler(self, self._address(at))
        handler = self._plain_commands.get(name)
        if handler is not None and not at:
            return handler(self)
        raise NotImplementedError(f"machoxide.rizin: command not supported: {cmd!r} (supported: {', '.join(COMMANDS)})")

    def _eval(self, arg: str) -> str:
        key, sep, value = arg.partition("=")
        key = key.strip()
        if sep:
            self._config[key] = value.strip()
            return ""
        return self._config[key] + "\n" if key in self._config else ""

    def _profile(self) -> str:
        return "aaa" if self._level >= 2 else "aa"

    def _address(self, expr: str) -> int:
        try:
            return int(expr, 0)
        except ValueError:
            pass
        if self._bin is not None:
            table = self._bin.rz_functions()
            hits = table.named(expr)
            if hits:
                return table.rows_at(hits[:1])[0][0]
        raise ValueError(f"machoxide.rizin: cannot resolve address {expr!r} (a number or a function name)")

    # Each handler answers as Rizin does with no file loaded or no analysis run.

    def _aflj(self) -> str:
        if self._bin is None or not self._level:
            return "[]\n"
        return _json(self._bin.rz_aflj(profile=self._profile()))

    def _afbj(self, addr: int) -> str | None:
        if self._bin is None or not self._level:
            return None
        blocks = self._bin.rz_afbj(addr, profile=self._profile())
        return _json(blocks) if blocks else None

    def _afij(self, addr: int) -> str:
        if self._bin is None or not self._level:
            return "[]\n"
        return _json(self._bin.rz_afij(addr))

    def _pdfj(self, addr: int) -> str | None:
        if self._bin is None or not self._level:
            return None
        pdf = self._bin.rz_pdfj(addr, xrefs=True)
        return _json(pdf) if pdf is not None else None

    def _axtj(self, addr: int) -> str:
        if self._bin is None or not self._level:
            return "[]\n"
        return _json(self._bin.rz_axtj(addr))

    def _icj(self) -> str | None:
        return _json(self._bin.rz_icj()) if self._bin is not None else None

    def _iij(self) -> str | None:
        return _json(self._bin.rz_iij()) if self._bin is not None else None

    def _izzj(self) -> str | None:
        return _json(self._bin.rz_izzj()) if self._bin is not None else None

    _plain_commands: ClassVar[dict[str, Callable[[RzCore], str | None]]] = {
        "aflj": _aflj,
        "icj": _icj,
        "iij": _iij,
        "izzj": _izzj,
    }
    _at_commands: ClassVar[dict[str, Callable[[RzCore, int], str | None]]] = {
        "afbj": _afbj,
        "afij": _afij,
        "pdfj": _pdfj,
        "axtj": _axtj,
    }

    # -- everything else ---------------------------------------------------

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        raise NotImplementedError(f"machoxide.rizin: RzCore.{name} is not provided (only file_open_load and cmd_str)")
