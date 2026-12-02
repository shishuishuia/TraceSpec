"""Read-only XML tree shared by detectors inspecting the current log record."""

from functools import lru_cache
from xml.etree.ElementTree import Element, fromstring


@lru_cache(maxsize=1)
def event_tree(text: str) -> Element:
    return fromstring(text)
