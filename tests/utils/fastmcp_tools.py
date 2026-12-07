"""Helpers for registering shared tool functions on throwaway FastMCP servers."""

from collections.abc import Callable
from typing import Any

from fastmcp import FastMCP


def register_renamed(server: FastMCP, func: Callable[..., Any], name: str) -> None:
    """Register ``func`` on ``server`` under ``name`` without renaming it globally.

    ``FastMCP.tool(func, name=...)`` overwrites the ``__fastmcp__`` metadata of
    the function itself, which drops its tags and name for every later server
    built from the same function. The metadata is restored once the tool is
    registered, because the server keeps its own tool object.
    """
    target: Any = getattr(func, "__func__", func)
    missing = object()
    saved = getattr(target, "__fastmcp__", missing)
    try:
        server.tool(func, name=name)
    finally:
        if saved is missing:
            delattr(target, "__fastmcp__")
        else:
            target.__fastmcp__ = saved
