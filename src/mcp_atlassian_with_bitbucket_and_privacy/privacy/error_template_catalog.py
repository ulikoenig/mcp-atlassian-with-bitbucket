"""Built-in templates of Atlassian core error messages.

Each entry is the wording of a message observed from Jira, Bitbucket or
Confluence (English or German profile), never a guess. Messages of plugins,
workflow validators and merge checks, which can carry names of a company or
its fields, belong in the operator's template file instead
(``MCP_ATLASSIAN_IDENTITY_ERROR_TEMPLATES_FILE``). See ``error_templates`` for
the syntax.
"""

from __future__ import annotations

_ISSUE_TYPE_HINT = (
    "issue type name not accepted; pass the id from jira_get_project_issue_types"
)
_SCREEN_HINT = (
    "the field is not on the screen of this operation; for a new issue see "
    "jira_get_create_fields, for a transition jira_get_transitions"
)

BUILTIN_TEMPLATES: tuple[dict[str, str], ...] = (
    # Jira: creating an issue.
    {
        "service": "jira",
        "template": "The issue type selected is invalid.",
        "hint": _ISSUE_TYPE_HINT,
    },
    {
        "service": "jira",
        "template": "Der ausgewählte Vorgangstyp ist ungültig.",
        "hint": _ISSUE_TYPE_HINT,
    },
    {
        "service": "jira",
        "template": (
            "Field '{value}' cannot be set. It is not on the appropriate screen, "
            "or unknown."
        ),
        "hint": _SCREEN_HINT,
    },
    # Jira: required fields of a transition.
    {"service": "jira", "template": "Lösungsversion(en) ist erforderlich."},
    # Jira: JQL queries.
    {
        "service": "jira",
        "template": (
            "Field '{value}' does not exist or you do not have permission to view it."
        ),
    },
    {"service": "jira", "template": "Feld '{value}' existiert nicht."},
    {
        "service": "jira",
        "template": "JQL-Funktion '{value}' kann nicht gefunden werden.",
    },
    {
        "service": "jira",
        "template": "The operator '{value}' is not supported by the '{value}' field.",
    },
    {
        "service": "jira",
        "template": (
            "Der Operator '{value}' wird nicht von dem '{value}' Feld unterstützt."
        ),
    },
    {
        "service": "jira",
        "template": "The value '{value}' does not exist for the field '{value}'.",
    },
    {
        "service": "jira",
        "template": "Der Wert '{value}' existiert nicht für das Feld '{value}'.",
    },
)
