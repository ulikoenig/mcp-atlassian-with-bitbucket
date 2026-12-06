"""Module for Confluence permission operations."""

import logging
from typing import Any

from requests.exceptions import HTTPError

from ..privacy.runtime import privacy_safe_exception_detail
from ..utils.urls import path_segment, single_segment_ids
from .client import ConfluenceClient

logger = logging.getLogger("mcp-atlassian-with-bitbucket-and-privacy")


_SCALAR_TYPES = (str, int)


def _scalar_fields(source: object, keys: tuple[str, ...]) -> dict[str, Any]:
    """Copy the listed keys of ``source`` that hold a string or an integer."""
    if not isinstance(source, dict):
        return {}
    return {
        key: source[key]
        for key in keys
        if isinstance(source.get(key), _SCALAR_TYPES)
        and not isinstance(source[key], bool)
    }


def _permission_check_result(payload: object) -> dict[str, bool]:
    """Reduce a permission-check answer to its documented ``hasPermission``.

    Raises:
        ValueError: If the answer does not carry a boolean ``hasPermission``.
    """
    if not isinstance(payload, dict) or not isinstance(
        payload.get("hasPermission"), bool
    ):
        msg = "Unexpected response shape from the permission check"
        raise ValueError(msg)
    return {"hasPermission": payload["hasPermission"]}


def _space_permissions_result(payload: object) -> dict[str, Any]:
    """Reduce a space-permissions answer to the documented fields.

    Only the assignment ``id``, the ``principal`` (``type`` and ``id``), the
    ``operation`` (``key``, ``targetType``, ``target``) and the pagination link
    are kept, so an unexpected upstream answer cannot carry page content or
    other identifiers to the client.

    Raises:
        ValueError: If the answer has no ``results`` list of objects.
    """
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        msg = "Unexpected response shape from the space permissions endpoint"
        raise ValueError(msg)
    entries: list[dict[str, Any]] = []
    for item in results:
        entry = _scalar_fields(item, ("id",))
        principal = _scalar_fields(item.get("principal"), ("type", "id"))
        if principal:
            entry["principal"] = principal
        operation = _scalar_fields(
            item.get("operation"), ("key", "targetType", "target")
        )
        if operation:
            entry["operation"] = operation
        entries.append(entry)
    shaped: dict[str, Any] = {"results": entries}
    links = payload.get("_links") if isinstance(payload, dict) else None
    next_link = links.get("next") if isinstance(links, dict) else None
    if (
        isinstance(next_link, str)
        and next_link.startswith("/")
        and not next_link.startswith("//")
    ):
        shaped["_links"] = {"next": next_link}
    return shaped


class PermissionsMixin(ConfluenceClient):
    """Mixin for Confluence permission operations."""

    def _require_cloud_permissions_api(self) -> None:
        """Ensure the Cloud permissions APIs are available."""
        if not self.config.is_cloud:
            msg = (
                "Confluence permission inspection is only available for "
                "Confluence Cloud. Server/Data Center instances use different "
                "permission APIs."
            )
            raise ValueError(msg)

    def _permissions_rest_base_url(self) -> str:
        """Return the REST base URL for Cloud permission endpoints."""
        if self.config.auth_type == "oauth" and self.config.is_cloud:
            return str(self.confluence.url).rstrip("/")

        base_url = self.config.url.rstrip("/")
        if self.config.is_cloud and not base_url.endswith("/wiki"):
            base_url = f"{base_url}/wiki"
        return base_url

    @single_segment_ids("content_id")
    def check_content_permissions(
        self,
        content_id: str,
        user_identifier: str,
        operation: str,
        subject_type: str = "user",
    ) -> dict[str, Any]:
        """Check whether a user or group has a specific permission on content.

        Wraps POST /wiki/rest/api/content/{id}/permission/check.

        Args:
            content_id: The ID of the page, blog post, or other content.
            user_identifier: Account ID (for users) or group ID (for groups).
            operation: The operation to check, e.g. "read", "update", "delete".
            subject_type: Whether the subject is a "user" or "group".
                Defaults to "user".

        Returns:
            Dictionary with a "hasPermission" boolean key.

        Raises:
            ValueError: If the API call fails or returns an unexpected response.
            HTTPError: If authentication fails (401/403 are propagated).
        """
        self._require_cloud_permissions_api()
        url = (
            f"{self._permissions_rest_base_url()}"
            f"/rest/api/content/{path_segment(content_id)}/permission/check"
        )
        body = {
            "operation": operation,
            "subject": {
                "type": subject_type,
                "identifier": user_identifier,
            },
        }
        try:
            response = self.confluence._session.post(url, json=body)
            response.raise_for_status()
            return _permission_check_result(response.json())
        except HTTPError as e:
            detail = privacy_safe_exception_detail(e)
            if e.response is not None and e.response.status_code in (401, 403):
                raise
            logger.error(
                f"HTTP error checking content permissions for '{content_id}': {detail}"
            )
            msg = f"Failed to check permissions for content '{content_id}': {e}"
            raise ValueError(msg) from e
        except Exception as e:
            detail = privacy_safe_exception_detail(e)
            logger.error(
                f"Error checking content permissions for '{content_id}': {detail}"
            )
            msg = f"Failed to check permissions for content '{content_id}': {e}"
            raise ValueError(msg) from e

    @single_segment_ids("space_id")
    def get_space_permissions(
        self,
        space_id: str,
        limit: int = 25,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        """List all permission assignments for a Confluence space.

        Wraps GET /wiki/api/v2/spaces/{id}/permissions.

        Args:
            space_id: The numeric ID of the space.
            limit: Maximum number of permission entries to return. Defaults to 25.
            cursor: Optional pagination cursor from a previous response.

        Returns:
            Dictionary with a "results" list of permission assignment objects,
            each containing "id", "principal", and "operation" fields.

        Raises:
            ValueError: If the API call fails or returns an unexpected response.
            HTTPError: If authentication fails (401/403 are propagated).
        """
        self._require_cloud_permissions_api()
        url = (
            f"{self._permissions_rest_base_url()}"
            f"/api/v2/spaces/{path_segment(space_id)}/permissions"
        )
        params: dict[str, Any] = {"limit": limit}
        if cursor is not None:
            params["cursor"] = cursor
        try:
            response = self.confluence._session.get(url, params=params)
            response.raise_for_status()
            return _space_permissions_result(response.json())
        except HTTPError as e:
            detail = privacy_safe_exception_detail(e)
            if e.response is not None and e.response.status_code in (401, 403):
                raise
            logger.error(
                f"HTTP error fetching space permissions for space '{space_id}': "
                f"{detail}"
            )
            msg = f"Failed to get permissions for space '{space_id}': {e}"
            raise ValueError(msg) from e
        except Exception as e:
            detail = privacy_safe_exception_detail(e)
            logger.error(
                f"Error fetching space permissions for space '{space_id}': {detail}"
            )
            msg = f"Failed to get permissions for space '{space_id}': {e}"
            raise ValueError(msg) from e
