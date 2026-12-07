"""Classify changelog items by whether the changed field holds a person.

A changelog item names the changed field only by display name (and field id).
Whether that field holds a user (assignee, a custom user picker, request
participants, approvers...) is a property of the field definition. The
response privacy guard needs that answer to replace the old and new values,
so the classification is computed here from the field metadata and carried on
the item as ``identity_kind`` until the guard consumes it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from .common import JiraChangelog

#: Field holds a person: the values are replaced by protected identifiers.
KIND_USER = "user"
#: Field is known to hold no person (text, select, date, version, ...).
KIND_OTHER = "other"
#: The field type could not be determined: the values are withheld.
KIND_UNKNOWN = "unknown"

IdentityFieldKinds = Mapping[str, str]

# System fields that always hold a person, whatever the metadata says.
_SYSTEM_USER_FIELDS = frozenset({"assignee", "reporter", "creator"})

# Schema types (or array item types) that never hold a person. Anything else,
# including the generic "any" used by many app fields, is treated as unknown.
_SAFE_SCHEMA_TYPES = frozenset(
    {
        "string",
        "number",
        "date",
        "datetime",
        "option",
        "option-with-child",
        "priority",
        "status",
        "resolution",
        "issuetype",
        "project",
        "version",
        "component",
        "securitylevel",
        "progress",
        "timetracking",
        "votes",
        "issuelinks",
        "issuelink",
        "attachment",
        "comments-page",
        "group",
    }
)
# Jira Software fields (sprint, epic link, rank...) never hold a person.
_SAFE_CUSTOM_PREFIX = "com.pyxis.greenhopper.jira:"
# Built-in custom field types. An app field of any other type can store a
# person in a plain string field, so its schema type alone proves nothing.
_CORE_CUSTOM_PREFIX = "com.atlassian.jira.plugin.system.customfieldtypes:"
# Custom type fragments that mark a person field even when the schema type is
# generic.
_USER_CUSTOM_HINTS = ("user", "participant", "approv")

_RESTRICTIVENESS = {KIND_OTHER: 0, KIND_UNKNOWN: 1, KIND_USER: 2}


def _normalize(name: str) -> str:
    return " ".join(name.lower().split())


def _schema_kind(schema: Any) -> str:
    if not isinstance(schema, dict):
        return KIND_UNKNOWN
    schema_type = str(schema.get("type") or "").lower()
    items = str(schema.get("items") or "").lower()
    custom = str(schema.get("custom") or "").lower()
    if (
        KIND_USER in (schema_type, items)
        or any(hint in custom for hint in _USER_CUSTOM_HINTS)
        or any(hint in schema_type for hint in _USER_CUSTOM_HINTS)
    ):
        return KIND_USER
    if custom.startswith(_SAFE_CUSTOM_PREFIX):
        return KIND_OTHER
    if custom and not custom.startswith(_CORE_CUSTOM_PREFIX):
        return KIND_UNKNOWN
    inner = items if schema_type == "array" else schema_type
    return KIND_OTHER if inner in _SAFE_SCHEMA_TYPES else KIND_UNKNOWN


def field_metadata_identity_kinds(fields: Iterable[Any]) -> dict[str, str]:
    """Map field ids and names to "user", "other" or "unknown".

    Args:
        fields: Field definitions from ``GET /rest/api/2/field``.

    Returns:
        Normalized field id and name to the identity kind. Two fields that
        share a display name keep the more restrictive kind.
    """
    kinds: dict[str, str] = {}
    for field in fields:
        if not isinstance(field, dict):
            continue
        kind = _schema_kind(field.get("schema"))
        for key in (field.get("id"), field.get("name")):
            if not isinstance(key, str) or not key.strip():
                continue
            normalized = _normalize(key)
            previous = kinds.get(normalized)
            if previous is None or _RESTRICTIVENESS[kind] > _RESTRICTIVENESS[previous]:
                kinds[normalized] = kind
    return kinds


def _is_custom(field_id: str, fieldtype: str) -> bool:
    return field_id.strip().lower().startswith("customfield_") or (
        fieldtype.strip().lower() == "custom"
    )


def mark_identity_changelogs(
    changelogs: Iterable[JiraChangelog],
    kinds: IdentityFieldKinds | None,
) -> None:
    """Set ``identity_kind`` on every item of ``changelogs``.

    Args:
        changelogs: Changelogs to mark in place.
        kinds: Result of :func:`field_metadata_identity_kinds`, or None when
            the field metadata could not be read. Without metadata, custom
            fields are "unknown" and system fields keep their built-in answer.
    """
    known = kinds or {}
    for changelog in changelogs:
        for item in changelog.items:
            name = _normalize(item.field or "")
            field_id = _normalize(item.field_id or "")
            kind: str | None = None
            if name in _SYSTEM_USER_FIELDS or field_id in _SYSTEM_USER_FIELDS:
                kind = KIND_USER
            else:
                custom = _is_custom(item.field_id or "", item.fieldtype)
                if field_id and field_id in known:
                    kind = known[field_id]
                elif name in known:
                    kind = known[name]
                    if custom and kind == KIND_OTHER:
                        # The historical name of a custom field proves nothing:
                        # the entry may come from a user field that was later
                        # renamed or deleted, and a current text or select
                        # field may carry that name now.
                        kind = KIND_UNKNOWN
            if kind is None:
                custom = _is_custom(item.field_id or "", item.fieldtype)
                kind = KIND_UNKNOWN if custom else KIND_OTHER
            item.identity_kind = kind
