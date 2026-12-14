class MCPAtlassianAuthenticationError(Exception):
    """Raised when Atlassian API authentication fails (401/403)."""

    pass


class ScopeViolationError(ValueError):
    """Raised when a tool targets a project or space outside the allowlist.

    ``JIRA_PROJECTS_FILTER`` and ``CONFLUENCE_SPACES_FILTER`` bound every tool,
    not only search. The message names only what the caller passed and does
    not say whether the target exists. The number of upstream requests and the
    time a denial takes can still differ between a missing target and one
    outside the allowlist.
    """


class IdentityFreeError(ValueError):
    """An error whose message names no person.

    The message is built only from values the caller passed, keys, ids, field
    ids, HTTP status codes and closed, identity-free error templates, so the
    identity privacy guard shows it to the caller unchanged.
    """


class JiraEpicLinkError(IdentityFreeError):
    """Raised when an issue cannot be linked to an epic."""


class ReadBackError(IdentityFreeError):
    """Raised when a write was applied but reading the object back failed.

    The caller must not repeat the write; it should read the object again.
    """


class UpstreamStatusError(Exception):
    """The HTTP status of a failed upstream answer, without any of its text.

    It stands as the cause of an error whose own chain was cut so that no
    upstream text reaches a log or a client. A status code names no person, so
    the identity privacy guard may name it.
    """

    def __init__(self, status_code: int, stage: str = "") -> None:
        """Keep the status and the step that got it.

        Args:
            status_code: HTTP status of the upstream answer.
            stage: Short identity-free phrase for the step, such as
                "while checking the credentials"; empty if none.
        """
        self.status_code = status_code
        self.stage = stage
        super().__init__(f"upstream answered HTTP {status_code} {stage}".strip())
