"""The untrusted-content wrapper's inert-tag rule.

Target-controlled text reaches a prompt inside the evidence part's
``<target_content>`` block. That text is never trusted to respect the block's
boundary: a closing spelling would end the untrusted region early and render
everything after it in instruction space. Every producer that re-inlines such
text neutralizes the wrapper's own tag spellings through this one function, so
the rule has a single home and a fix here reaches every path.

Neutralization is a literal rewrite of the tag's leading ``<`` to ``<\\`` —
case-insensitive, both the opening and the closing spelling, and nothing else.
The text stays readable as evidence; it simply can no longer be parsed as the
wrapper.
"""

from __future__ import annotations

import re

#: The evidence wrapper's own tag pair, in either casing a reader might write.
_TARGET_CONTENT_TAG = re.compile(r"<(/?)target_content>", re.IGNORECASE)


def neutralize_target_content_tags(value: str) -> str:
    """Make value-provided tag spellings inert; every other byte is untouched."""
    return _TARGET_CONTENT_TAG.sub(lambda match: f"<\\{match.group(1)}target_content>", value)
