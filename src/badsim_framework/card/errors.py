"""Errors of reading a physical card."""

from __future__ import annotations


class CardError(RuntimeError):
    """Raised when something went wrong reading the card.

    ``sw`` is the status word the card answered with when it was the card that refused
    (``6A 82`` for a file it does not have, for instance); it is ``None`` when the request
    never got that far: a device that did not answer, a broken answer, input that makes
    no sense.
    """

    def __init__(self, message: str, *, sw: bytes | None = None) -> None:
        super().__init__(message)
        self.sw = sw
