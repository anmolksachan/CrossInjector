"""Reflection contexts.

The context describes *where* in the response a reflection landed. It drives
which payloads can possibly work, so classifying it accurately is the single
biggest lever for reducing false positives and wasted requests.
"""
from __future__ import annotations

from enum import Enum


class Context(str, Enum):
    # HTML document contexts
    HTML_TEXT = "html_text"            # between tags: <div>HERE</div>
    HTML_COMMENT = "html_comment"      # <!-- HERE -->
    TAG_NAME = "tag_name"              # <HERE ...>
    ATTR_NAME = "attr_name"            # <div HERE=...>
    ATTR_DOUBLE = "attr_double"        # <div a="HERE">
    ATTR_SINGLE = "attr_single"        # <div a='HERE'>
    ATTR_UNQUOTED = "attr_unquoted"    # <div a=HERE>

    # <script> contexts
    SCRIPT_BLOCK = "script_block"      # <script> HERE </script> (raw JS)
    SCRIPT_STRING_DOUBLE = "script_string_double"   # var x = "HERE"
    SCRIPT_STRING_SINGLE = "script_string_single"   # var x = 'HERE'
    SCRIPT_TEMPLATE = "script_template"             # var x = `HERE`

    # event-handler attributes: <img onload="f('HERE')"> etc. The browser
    # HTML-decodes entities in an attribute value BEFORE the JS engine parses it,
    # so &#39; becomes a live ' here - an HTML-encoded quote still breaks out.
    EVENT_BLOCK = "event_block"                 # <img onload="HERE"> (bare JS)
    EVENT_STRING_SINGLE = "event_string_single" # <img onload="f('HERE')">
    EVENT_STRING_DOUBLE = "event_string_double" # <img onload='f("HERE")'>

    # style / url
    STYLE_BLOCK = "style_block"        # <style> HERE </style>

    # client-side only: a JS source flows into a JS sink (no server reflection)
    DOM = "dom"

    # not reflected / could not classify
    NONE = "none"
    UNKNOWN = "unknown"

    @property
    def in_script(self) -> bool:
        return self in {
            Context.SCRIPT_BLOCK,
            Context.SCRIPT_STRING_DOUBLE,
            Context.SCRIPT_STRING_SINGLE,
            Context.SCRIPT_TEMPLATE,
        }

    @property
    def in_event_handler(self) -> bool:
        """Reflection sits inside an on* attribute, i.e. a JS-executing context
        where the browser decodes HTML entities before JS parsing."""
        return self in {
            Context.EVENT_BLOCK,
            Context.EVENT_STRING_SINGLE,
            Context.EVENT_STRING_DOUBLE,
        }

    @property
    def in_attribute(self) -> bool:
        return self in {
            Context.ATTR_DOUBLE,
            Context.ATTR_SINGLE,
            Context.ATTR_UNQUOTED,
            Context.ATTR_NAME,
        }

    @property
    def quote_char(self) -> str | None:
        """The quote that must be broken out of to escape the current context."""
        return {
            Context.ATTR_DOUBLE: '"',
            Context.ATTR_SINGLE: "'",
            Context.SCRIPT_STRING_DOUBLE: '"',
            Context.SCRIPT_STRING_SINGLE: "'",
            Context.SCRIPT_TEMPLATE: "`",
        }.get(self)
