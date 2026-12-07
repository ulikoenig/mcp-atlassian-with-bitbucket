"""Iterative nesting-depth guard shared by all privacy adapters.

The adapter walks recurse once per level, and ``json.loads`` raises
``RecursionError`` on very deep text. A hostile or broken response that nests
thousands of levels would therefore abort halfway through (a denial of service)
or, worse, tempt a caller into passing the raw content on. This module bounds
the depth before any recursive code sees the value, and it does so without
recursion itself.
"""

from __future__ import annotations

from typing import Any

#: Deepest nesting of dicts and lists the walks handle; legitimate responses
#: (ADF documents included) stay far below it, deeper subtrees are withheld.
MAX_DEPTH = 100
DEPTH_WITHHELD = "[withheld: nested too deeply]"


def bound_depth(value: Any) -> Any:
    """Replace every container nested deeper than ``MAX_DEPTH``.

    Both passes are iterative: the first measures, and only a too deep value
    is copied, with each subtree below ``MAX_DEPTH`` replaced by a placeholder
    (fail closed: nothing inside it is passed on). A value within the limit is
    returned as is.
    """
    stack: list[tuple[Any, int]] = [(value, 0)]
    too_deep = False
    while stack and not too_deep:
        item, depth = stack.pop()
        if depth > MAX_DEPTH:
            too_deep = True
            break
        if isinstance(item, dict):
            children: Any = item.values()
        elif isinstance(item, list | tuple):
            children = item
        else:
            continue
        stack.extend(
            (child, depth + 1)
            for child in children
            if isinstance(child, dict | list | tuple)
        )
    if not too_deep:
        return value
    root: Any = {} if isinstance(value, dict) else []
    pending: list[tuple[Any, Any, int]] = [(value, root, 0)]
    while pending:
        source, target, depth = pending.pop()
        entries = source.items() if isinstance(source, dict) else enumerate(source)
        for key, child in entries:
            if isinstance(child, dict | list | tuple):
                if depth + 1 > MAX_DEPTH:
                    copy: Any = DEPTH_WITHHELD
                else:
                    copy = {} if isinstance(child, dict) else []
                    pending.append((child, copy, depth + 1))
            else:
                copy = child
            if isinstance(target, dict):
                target[key] = copy
            else:
                target.append(copy)
    return root
