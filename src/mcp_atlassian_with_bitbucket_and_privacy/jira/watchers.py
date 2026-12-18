"""Module for Jira watcher operations."""

import logging
from typing import Any

from ..models.jira.common import JiraUser
from ..privacy.runtime import (
    is_identity_privacy_runtime_active,
    privacy_safe_value,
)
from ..utils.urls import single_segment_ids
from .client import JiraClient

logger = logging.getLogger("mcp-jira")


def _watcher_result(message: str, issue_key: str, user: str) -> dict[str, Any]:
    """Build the result of a watcher change.

    Under identity privacy the user the caller named is left out: the privacy
    filter would answer a typed login with that person's alias.
    """
    result: dict[str, Any] = {
        "success": True,
        "message": message,
        "issue_key": issue_key,
    }
    if not is_identity_privacy_runtime_active():
        result["user"] = user
    return result


class WatchersMixin(JiraClient):
    """Mixin for Jira issue watcher operations."""

    @single_segment_ids("issue_key")
    def get_issue_watchers(self, issue_key: str) -> dict[str, Any]:
        """Get watchers for a specific issue.

        Args:
            issue_key: The issue key (e.g. 'PROJ-123').

        Returns:
            Dictionary with watcher count, is_watching flag,
            and list of watchers.
        """
        result = self.jira.issue_get_watchers(issue_key)

        if not isinstance(result, dict):
            logger.error(
                "Unexpected response type from issue_get_watchers: %s",
                type(result),
            )
            return {
                "issue_key": issue_key,
                "watcher_count": 0,
                "is_watching": False,
                "watchers": [],
            }

        watchers = []
        for watcher_data in result.get("watchers", []):
            user = JiraUser.from_api_response(watcher_data)
            watchers.append(user.to_simplified_dict())

        return {
            "issue_key": issue_key,
            "watcher_count": result.get("watchCount", len(watchers)),
            "is_watching": result.get("isWatching", False),
            "watchers": watchers,
        }

    @single_segment_ids("issue_key")
    def add_watcher(self, issue_key: str, user_identifier: str) -> dict[str, Any]:
        """Add a user as a watcher to an issue.

        Args:
            issue_key: The issue key (e.g. 'PROJ-123').
            user_identifier: Account ID (Cloud) or username (Server/DC).

        Returns:
            Success confirmation dictionary.
        """
        self.jira.issue_add_watcher(issue_key, user_identifier)
        user_display = privacy_safe_value(user_identifier)
        return _watcher_result(
            f"User '{user_display}' added as watcher to {issue_key}",
            issue_key,
            user_identifier,
        )

    @single_segment_ids("issue_key")
    def remove_watcher(
        self,
        issue_key: str,
        username: str | None = None,
        account_id: str | None = None,
    ) -> dict[str, Any]:
        """Remove a user from watching an issue.

        Args:
            issue_key: The issue key (e.g. 'PROJ-123').
            username: Username to remove (Server/DC).
            account_id: Account ID to remove (Cloud).

        Returns:
            Success confirmation dictionary.

        Raises:
            ValueError: If neither username nor account_id is provided.
        """
        if not username and not account_id:
            raise ValueError("Either username or account_id must be provided")

        user_identifier = account_id or username
        user_display = privacy_safe_value(user_identifier)
        self.jira.issue_delete_watcher(issue_key, user=username, account_id=account_id)
        return _watcher_result(
            f"User '{user_display}' removed from watching {issue_key}",
            issue_key,
            user_identifier,
        )
