"""Schema-aware protection of standard Jira identity fields."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import unquote

from .alias_roundtrip import AliasRoundtripRegistry
from .bitbucket_scrub import IdentityScrub
from .classifier import IdentityClassifier
from .config import IdentityPrivacyConfig
from .current_user import CurrentIdentity
from .depth import bound_depth
from .git_identity_text import protect_git_identities
from .mentions import (
    begin_known_emails,
    collect_known_emails,
    mask_response_emails,
    neutral_adf_node,
    neutralise_adf_json,
    protect_jira_mentions,
    protect_mailto_links,
    reset_known_emails,
)
from .person_index import PersonIndex, known_person_alias
from .pseudonymizer import Pseudonymizer
from .registry import ToolResponsePolicy, ToolService
from .resolver import CanonicalIdentityResolver
from .transformer import PrivacyTransformationError
from .types import ActorType, IdentityClass, IdentitySource, PrivacyMode

_DISPLAY_KEYS = frozenset({"display_name", "displayName"})
_EXPLICIT_LOGIN_KEYS = ("username", "userName", "login")
_LOGIN_KEYS = frozenset({*_EXPLICIT_LOGIN_KEYS, "name"})
_LOCAL_ID_KEYS = (
    "account_id",
    "accountId",
    "user_key",
    "userKey",
    "key",
    "id",
    "uuid",
    "slug",
)
_EMAIL_KEYS = frozenset({"email", "emailAddress"})
_URL_KEYS = frozenset(
    {
        "avatar_url",
        "avatarUrl",
        "avatarUrls",
        "profile_url",
        "profileUrl",
        "self",
    }
)
#: Name fragments of keys that hold a link or picture of a person. Upstream
#: user objects name them differently (``avatar`` in dev-status, ``_links`` in
#: JSM), so a fixed list of exact names cannot cover them.
_LINK_KEY_MARKERS = (
    "avatar",
    "gravatar",
    "href",
    "icon",
    "image",
    "link",
    "photo",
    "picture",
    "profile",
    "thumb",
    "url",
)
#: Tools that answer with a bare list of projects. A project pairs a name with
#: an avatar like a person; its items are walked as the ``projects`` field, so
#: key and name stay readable while a nested lead is still protected.
_PROJECT_LIST_TOOLS = frozenset({"jira_get_all_projects", "jira_search_projects"})
#: Tools whose raw dev-status ``detail`` objects carry third-party shapes.
_DEVELOPMENT_INFO_TOOLS = frozenset(
    {
        "jira_get_issue_development_info",
        "jira_get_issues_development_info",
    }
)
_RAW_DEVELOPMENT_DETAIL_KEY = "detail"
#: Extracted dev-info lists and the keys of their items that hold a URL (or a
#: repository name) that can name the owner of a personal repository.
_DEVELOPMENT_LISTS = ("pullRequests", "branches", "commits", "repositories")
_DEVELOPMENT_URL_KEYS = (
    "url",
    "repositoryUrl",
    "avatar",
    "createPullRequestUrl",
    "repository",
)
#: Free text of dev-info items that can name people (see ``git_identity_text``).
_DEVELOPMENT_TEXT_KEYS = ("message",)
#: Login segment of a personal repository path: ``/users/<login>`` (Server/DC
#: and Cloud profile paths) or ``~<login>`` / ``%7E<login>`` (personal project
#: key). The tilde stays, only the login is replaced.
_PERSONAL_PATH_LOGIN = re.compile(
    r"(?:(?<=/users/)|(?<=/~)|(?<=[=&]~)|(?<=/%7E)|(?<=[=&]%7E))[^/?#&\s]+",
    re.IGNORECASE,
)
#: Scheme and authority of an absolute or protocol-relative URL.
_URL_AUTHORITY = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:)?//[^/?#]*")
#: Keys of an avatar or photo; with a ``name`` they make an object a user.
#: ``icon`` and ``image`` are left out: statuses, priorities and issue types
#: have a name and an icon and are not people.
_AVATAR_KEY_MARKERS = ("avatar", "gravatar", "photo", "picture", "portrait")
_USER_OBJECT_HINTS = (
    _DISPLAY_KEYS
    | _EMAIL_KEYS
    | frozenset(
        {
            "account_id",
            "accountId",
            "user_key",
            "userKey",
            "avatar_url",
            "avatarUrl",
            "avatarUrls",
        }
    )
)
_NON_USER_FIELDS = frozenset(
    {
        "project",
        "projects",
        "components",
        "issue_type",
        "issuetype",
        "status",
        "priority",
        "fixVersions",
        "fix_versions",
        "versions",
        # Dev-info repositories have a name and an avatar like a person does.
        "repositories",
        "repository",
    }
)
_STANDARD_USER_FIELDS = frozenset(
    {
        "assignee",
        "reporter",
        "creator",
        "author",
        "user",
        "lead",
    }
)
_LOGIN_SCALAR_FIELDS = frozenset(
    {
        "on_behalf_user",
        "onBehalfUser",
        "raiseOnBehalfOf",
        "reviewer",
        "leadUserName",
        "realAssignee",
    }
)
_DISPLAY_SCALAR_FIELDS = frozenset(
    {
        "transitioned_by",
        "transitionedBy",
    }
)
_STANDARD_USER_LIST_FIELDS = frozenset(
    {
        "users",
        "watchers",
        "reviewers",
        "approved_by",
        "approvedBy",
        "participants",
        "request_participants",
        "requestParticipants",
        "approvers",
    }
)
_CHANGELOG_IDENTITY_FIELDS = frozenset(
    {
        "assignee",
        "reporter",
        "creator",
    }
)
_CHANGELOG_VALUE_KEYS = frozenset(
    {
        "from_id",
        "from_string",
        "to_id",
        "to_string",
        "from",
        "fromString",
        "to",
        "toString",
    }
)
#: Marker the Jira models put on a changelog item: "user", "other", "unknown".
_CHANGELOG_KIND_KEY = "_identity_kind"
_CHANGELOG_USER = "user"
_CHANGELOG_WITHHOLD = "withhold"
_CHANGELOG_PLAIN = "plain"
_WITHHELD_CHANGELOG_VALUE = "[withheld]"
_USER_OBJECT_KEYS = (
    _LOGIN_KEYS
    | frozenset(_LOCAL_ID_KEYS)
    | _DISPLAY_KEYS
    | _EMAIL_KEYS
    | _URL_KEYS
    | frozenset({"identity_class", "is_current_user"})
)
_UNASSIGNED_LABELS = frozenset({"unassigned", "none"})
_CUSTOM_FIELD_SCHEMA_KEY = "_identity_schema"
#: Epic summary maps that use an assignee identity as dictionary key.
_ASSIGNEE_SUMMARY_COUNTS = "by_assignee"
_ASSIGNEE_SUMMARY_NAMES = "assignee_names"
_UNASSIGNED_BUCKET = "unassigned"
#: Compact child rows of the epic summary and the bucket key they carry.
_SUMMARY_CHILDREN = "children"
_SUMMARY_CHILD_KEY = "assignee_key"


class JiraIdentityAdapter:
    """Protect Jira user objects while preserving unrelated Jira structures."""

    def __init__(
        self,
        config: IdentityPrivacyConfig,
        *,
        instance: str | None = None,
        clock: Callable[[], datetime] | None = None,
        alias_roundtrip_registry: AliasRoundtripRegistry | None = None,
        person_index: PersonIndex | None = None,
    ) -> None:
        self._config = config
        self._instance = instance or os.getenv("JIRA_URL") or "jira-default-instance"
        self._classifier = IdentityClassifier(config.policy)
        self._resolver = CanonicalIdentityResolver(config.correlation_scope)
        self._alias_roundtrip_registry = alias_roundtrip_registry
        self._person_index = person_index
        self._pseudonymizer = (
            Pseudonymizer.from_config(config, clock=clock)
            if config.mode is PrivacyMode.PSEUDONYMIZE
            else None
        )

    def transform(
        self,
        *,
        tool_name: str,
        policy: ToolResponsePolicy,
        value: Any,
        current_identity: CurrentIdentity | None,
    ) -> Any:
        """Return a protected copy of standard Jira identity fields."""
        if policy.service is not ToolService.JIRA:
            raise ValueError("Jira adapter received a non-Jira policy")
        value = bound_depth(value)
        if tool_name in _DEVELOPMENT_INFO_TOOLS:
            value = self._scrub_development_urls(
                self._without_raw_development_detail(value)
            )
        token = begin_known_emails(
            collect_known_emails(
                value, current_identity.identifiers if current_identity else ()
            )
        )
        try:
            return self._walk(
                value,
                current_identity=current_identity,
                field_name="projects" if tool_name in _PROJECT_LIST_TOOLS else None,
            )
        finally:
            reset_known_emails(token)

    @classmethod
    def _without_raw_development_detail(cls, value: Any) -> Any:
        """Drop the raw dev-status objects, keep the fixed-shape extraction.

        The server forwards the upstream ``detail`` objects as they came from
        the connected dev tool: the shape belongs to a third party and holds
        authors and reviewers with avatar and profile links. Everything the
        tool documents is also in the extracted ``pullRequests``, ``branches``,
        ``commits`` and ``repositories`` lists, so the raw copy goes.
        """
        if isinstance(value, list):
            return [cls._without_raw_development_detail(item) for item in value]
        if isinstance(value, dict):
            return {
                key: item
                for key, item in value.items()
                if key != _RAW_DEVELOPMENT_DETAIL_KEY
            }
        return value

    def _walk(
        self,
        value: Any,
        *,
        current_identity: CurrentIdentity | None,
        field_name: str | None = None,
    ) -> Any:
        if isinstance(value, dict):
            if (adf_person := neutral_adf_node(value)) is not None:
                # A raw ADF mention node carries the user's account ID and
                # display name, whatever shape its attributes have. A smart
                # link or link text that points at a profile page names the
                # person too. None of it is passed on.
                return adf_person
            if self._is_assignee_summary(value):
                return self._transform_assignee_summary(
                    value,
                    current_identity=current_identity,
                )
            if self._is_custom_field_envelope(value, field_name):
                return self._transform_custom_field(
                    value,
                    field_name=field_name,
                    current_identity=current_identity,
                )
            changelog_treatment = self._changelog_treatment(value)
            if changelog_treatment is not None:
                return self._transform_changelog(
                    value,
                    treatment=changelog_treatment,
                    current_identity=current_identity,
                )
            if self._should_transform_user(value, field_name):
                return self._transform_user(
                    value,
                    current_identity=current_identity,
                )
            return {
                key: self._walk_field(
                    key,
                    item,
                    current_identity=current_identity,
                )
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [
                self._walk(
                    item,
                    current_identity=current_identity,
                    field_name=field_name,
                )
                for item in value
            ]
        if isinstance(value, str):
            # Imported here: the preprocessing package imports this package.
            from ..preprocessing.jira import scrub_profile_references

            return mask_response_emails(
                protect_mailto_links(
                    scrub_profile_references(
                        protect_jira_mentions(
                            neutralise_adf_json(value), self.alias_for_login
                        )
                    )
                )
            )
        return value

    def alias_for_login(self, login: str) -> str | None:
        """Return the Jira alias for a login, or None without a stable alias."""
        identity_class = self._classifier.classify(login)
        alias = self._protected_identifier(
            login=login,
            local_id=None,
            identity_class=identity_class,
        )
        return None if alias.startswith("anon:") else alias

    def _walk_field(
        self,
        key: str,
        value: Any,
        *,
        current_identity: CurrentIdentity | None,
    ) -> Any:
        if key in _STANDARD_USER_FIELDS and isinstance(value, str):
            if value.strip().casefold() in _UNASSIGNED_LABELS:
                # The placeholder for "no assignee" names nobody.
                return value
            return self._transform_scalar_identity(
                value,
                current_identity=current_identity,
                treat_as_login=key != "author",
            )
        if key in _LOGIN_SCALAR_FIELDS and isinstance(value, str):
            return self._transform_scalar_identity(
                value,
                current_identity=current_identity,
                treat_as_login=True,
            )
        if key in _DISPLAY_SCALAR_FIELDS and isinstance(value, str):
            return self._transform_scalar_identity(
                value,
                current_identity=current_identity,
                treat_as_login=False,
            )
        if key in _STANDARD_USER_LIST_FIELDS and isinstance(value, list):
            return [
                (
                    self._transform_scalar_identity(
                        item,
                        current_identity=current_identity,
                        treat_as_login=True,
                    )
                    if isinstance(item, str)
                    else self._walk(
                        item,
                        current_identity=current_identity,
                        field_name="user",
                    )
                )
                for item in value
            ]
        return self._walk(
            value,
            current_identity=current_identity,
            field_name=key,
        )

    @staticmethod
    def _is_assignee_summary(value: dict[str, Any]) -> bool:
        """Return True for an aggregate that groups by assignee identity."""
        return isinstance(value.get(_ASSIGNEE_SUMMARY_COUNTS), dict) or isinstance(
            value.get(_ASSIGNEE_SUMMARY_NAMES), dict
        )

    def _transform_assignee_summary(
        self,
        value: dict[str, Any],
        *,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        """Protect identities used as keys and names in an assignee aggregate.

        The epic summary buckets children by account ID (Cloud) or display
        name (Server/DC) and maps that key to the display name. The identity
        sits in dictionary keys and plain values that no user-object detection
        sees, so each key becomes the protected identifier and each name the
        protected display label. Buckets that share a protected identifier
        (anonymize mode) are merged by adding their counts. Only plain counts
        are copied: any other value (a custom field whose display name is
        ``by_assignee``) is withheld as ``None``, because it is never walked.
        """
        result: dict[str, Any] = {}
        for key, item in value.items():
            if key == _ASSIGNEE_SUMMARY_COUNTS and isinstance(item, dict):
                counts: dict[str, Any] = {}
                for bucket, raw_count in item.items():
                    alias = self._summary_bucket(
                        bucket, current_identity=current_identity
                    )
                    count = (
                        raw_count
                        if isinstance(raw_count, int)
                        and not isinstance(raw_count, bool)
                        else None
                    )
                    if count is None:
                        counts.setdefault(alias, None)
                        continue
                    previous = counts.get(alias)
                    if isinstance(previous, int) and isinstance(count, int):
                        counts[alias] = previous + count
                    else:
                        counts[alias] = count
                result[key] = counts
            elif key == _ASSIGNEE_SUMMARY_NAMES and isinstance(item, dict):
                result[key] = {
                    alias: (
                        "You"
                        if alias == "You"
                        else self._protected_display_label(IdentityClass(), alias)
                    )
                    for alias in (
                        self._summary_bucket(
                            bucket,
                            current_identity=current_identity,
                        )
                        for bucket in item
                    )
                }
            elif key == _SUMMARY_CHILDREN and isinstance(item, list):
                result[key] = [
                    self._transform_summary_child(
                        child, current_identity=current_identity
                    )
                    for child in item
                ]
            else:
                result[key] = self._walk_field(
                    key,
                    item,
                    current_identity=current_identity,
                )
        return result

    def _transform_summary_child(
        self,
        child: Any,
        *,
        current_identity: CurrentIdentity | None,
    ) -> Any:
        """Protect one compact child row of the epic summary.

        The row names its assignee by display name, which a plain walk would
        pseudonymize as a login and so give another alias than the bucket of
        the same person. ``assignee_key`` is the bucket key of the row: the
        assignee becomes the protected form of that key and the raw key is
        dropped.
        """
        if not isinstance(child, dict) or not isinstance(
            child.get(_SUMMARY_CHILD_KEY), str
        ):
            return self._walk(child, current_identity=current_identity)
        bucket = child[_SUMMARY_CHILD_KEY]
        rest = {
            key: item
            for key, item in child.items()
            if key not in {_SUMMARY_CHILD_KEY, "assignee"}
        }
        result = self._walk(rest, current_identity=current_identity)
        if "assignee" in child:
            result["assignee"] = (
                self._unassigned_label(child["assignee"])
                if bucket == _UNASSIGNED_BUCKET
                else self._summary_bucket(bucket, current_identity=current_identity)
            )
        return result

    @staticmethod
    def _unassigned_label(value: Any) -> str:
        """Return the assignee of an unassigned row without passing a value on.

        The producer writes ``Unassigned`` or the empty display name of an
        empty assignee object. Anything else (a user object or a name in a
        custom field shaped like the summary) is never walked, so it becomes
        ``Unassigned``.
        """
        if isinstance(value, str) and value.strip().casefold() in {"", "unassigned"}:
            return value
        return "Unassigned"

    def _summary_bucket(
        self,
        bucket: str,
        *,
        current_identity: CurrentIdentity | None,
    ) -> str:
        """Return the protected key for an assignee bucket of an aggregate."""
        if not isinstance(bucket, str) or bucket == _UNASSIGNED_BUCKET:
            return str(bucket)
        if current_identity is not None and current_identity.matches(bucket):
            return "You"
        return self._protected_identifier(
            login=None,
            local_id=bucket,
            identity_class=IdentityClass(),
        )

    @staticmethod
    def _is_custom_field_envelope(
        value: dict[str, Any],
        field_name: str | None,
    ) -> bool:
        field_id = value.get("field_id")
        return "value" in value and (
            _CUSTOM_FIELD_SCHEMA_KEY in value
            or (isinstance(field_name, str) and field_name.startswith("customfield_"))
            or (isinstance(field_id, str) and field_id.startswith("customfield_"))
        )

    def _transform_custom_field(
        self,
        value: dict[str, Any],
        *,
        field_name: str | None,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        result = dict(value)
        identity_schema = result.pop(_CUSTOM_FIELD_SCHEMA_KEY, None)
        field_id = self._custom_field_id(result, field_name)
        display_name = self._custom_field_name(result, field_name)
        raw_value = value.get("value")

        if identity_schema in {"user", "array:user"}:
            result["value"] = self._transform_custom_identity_value(
                raw_value,
                current_identity=current_identity,
            )
            return result

        transformed = self._walk(
            raw_value,
            current_identity=current_identity,
            field_name=None,
        )
        if isinstance(transformed, str):
            transformed = self._transform_configured_text(
                transformed,
                field_id=field_id,
                field_name=display_name,
                current_identity=current_identity,
            )
        result["value"] = transformed
        return result

    def _transform_custom_identity_value(
        self,
        value: Any,
        *,
        current_identity: CurrentIdentity | None,
    ) -> Any:
        if isinstance(value, dict):
            if value.get("type") == "mention":
                return self._walk(value, current_identity=current_identity)
            return self._transform_user(
                value,
                current_identity=current_identity,
            )
        if isinstance(value, str):
            return self._transform_scalar_identity(
                value,
                current_identity=current_identity,
                treat_as_login=True,
            )
        if isinstance(value, list):
            return [
                self._transform_custom_identity_value(
                    item,
                    current_identity=current_identity,
                )
                for item in value
            ]
        return value

    def _transform_configured_text(
        self,
        text: str,
        *,
        field_id: str | None,
        field_name: str | None,
        current_identity: CurrentIdentity | None,
    ) -> str:
        patterns = self._config.policy.jira_text_patterns_for(
            field_id,
            field_name,
        )
        replacements: list[tuple[int, int, str]] = []
        for pattern in patterns:
            for match in pattern.finditer(text):
                start, end = match.span("identity")
                if start == end:
                    raise PrivacyTransformationError(
                        "Jira identity text rule produced an empty match"
                    )
                raw_identity = match.group("identity")
                replacements.append(
                    (
                        start,
                        end,
                        self._transform_scalar_identity(
                            raw_identity,
                            current_identity=current_identity,
                            treat_as_login=True,
                        ),
                    )
                )

        replacements.sort(key=lambda item: (item[0], item[1]))
        previous_end = -1
        for start, end, _replacement in replacements:
            if start < previous_end:
                raise PrivacyTransformationError(
                    "Jira identity text rules produced overlapping matches"
                )
            previous_end = end

        transformed = text
        for start, end, replacement in reversed(replacements):
            transformed = transformed[:start] + replacement + transformed[end:]
        return transformed

    @staticmethod
    def _custom_field_id(
        value: dict[str, Any],
        field_name: str | None,
    ) -> str | None:
        explicit_id = value.get("field_id")
        if isinstance(explicit_id, str):
            return explicit_id
        if isinstance(field_name, str) and field_name.startswith("customfield_"):
            return field_name
        return None

    @staticmethod
    def _custom_field_name(
        value: dict[str, Any],
        field_name: str | None,
    ) -> str | None:
        explicit_name = value.get("name")
        if isinstance(explicit_name, str):
            return explicit_name
        if isinstance(field_name, str) and not field_name.startswith("customfield_"):
            return field_name
        return None

    @staticmethod
    def _changelog_treatment(value: dict[str, Any]) -> str | None:
        """Return how to protect a changelog item, or None for other dicts.

        A change of a field that holds a person carries that person's login,
        key or account ID and display name in its old and new values. System
        person fields are recognised by name. For every other field the Jira
        models add a marker derived from the field metadata. An item of a
        custom field without a usable marker has an unknown type and its
        values are withheld rather than passed through.
        """
        field = value.get("field")
        if not isinstance(field, str):
            return None
        marker = value.get(_CHANGELOG_KIND_KEY)
        has_values = bool(_CHANGELOG_VALUE_KEYS.intersection(value))
        if marker is None and not has_values:
            return None
        if field.strip().casefold() in _CHANGELOG_IDENTITY_FIELDS:
            return _CHANGELOG_USER
        if marker == _CHANGELOG_USER:
            return _CHANGELOG_USER
        if marker == "other":
            return _CHANGELOG_PLAIN
        if marker is not None:
            return _CHANGELOG_WITHHOLD
        field_id = value.get("fieldId", value.get("field_id"))
        fieldtype = value.get("fieldtype")
        if (
            isinstance(field_id, str)
            and field_id.strip().casefold().startswith("customfield_")
        ) or (isinstance(fieldtype, str) and fieldtype.strip().casefold() == "custom"):
            return _CHANGELOG_WITHHOLD
        return None

    def _transform_changelog(
        self,
        value: dict[str, Any],
        *,
        treatment: str,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        result = {
            key: self._walk(
                item,
                current_identity=current_identity,
                field_name=key,
            )
            for key, item in value.items()
            if key != _CHANGELOG_KIND_KEY
        }
        if treatment == _CHANGELOG_PLAIN:
            return result
        if treatment == _CHANGELOG_WITHHOLD:
            for key in _CHANGELOG_VALUE_KEYS:
                if key in result and result[key] is not None:
                    result[key] = _WITHHELD_CHANGELOG_VALUE
            return result
        variants = (
            (
                ("from_id", "from"),
                ("from_string", "fromString"),
            ),
            (
                ("to_id", "to"),
                ("to_string", "toString"),
            ),
        )
        for id_keys, display_keys in variants:
            raw_id = self._first_string(value, id_keys)
            raw_display = self._first_string(value, display_keys)
            if raw_id is None and raw_display is None:
                continue
            if current_identity is not None and current_identity.matches(
                raw_id,
                raw_display,
            ):
                protected = "You"
            else:
                protected = self._protected_identifier(
                    login=None,
                    local_id=raw_id or raw_display,
                    identity_class=IdentityClass(),
                )
            for key in (*id_keys, *display_keys):
                if key in result and result[key] is not None:
                    result[key] = protected
        for key in _CHANGELOG_VALUE_KEYS:
            # Jira sends strings; withhold any other shape rather than pass it.
            if key in result and not isinstance(result[key], str | None):
                result[key] = _WITHHELD_CHANGELOG_VALUE
        return result

    @staticmethod
    def _first_string(
        value: dict[str, Any],
        keys: tuple[str, ...],
    ) -> str | None:
        for key in keys:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate
        return None

    def _should_transform_user(
        self,
        value: dict[str, Any],
        field_name: str | None,
    ) -> bool:
        if self._is_unassigned(value):
            return False
        # Jira entities also have avatars/display names. Only explicit user
        # identifiers override their schema role; nested users are still walked.
        if field_name in _NON_USER_FIELDS and not set(value).intersection(
            _USER_OBJECT_HINTS - _URL_KEYS - _DISPLAY_KEYS
        ):
            return False
        if field_name in _STANDARD_USER_FIELDS:
            return bool(
                set(value).intersection(
                    _USER_OBJECT_HINTS | _LOGIN_KEYS | frozenset(_LOCAL_ID_KEYS)
                )
            )
        if set(value).intersection(_USER_OBJECT_HINTS):
            return True
        # Dev-status style person: ``{"name": ..., "avatar": ...}`` under a
        # field name nobody listed (committer, contributor, ...). Fail closed:
        # any other object that pairs a name with an avatar-like key is
        # protected as a person too (noise accepted, a leak is not); entities
        # known not to be people are excluded by field name above.
        if self._is_named_avatar_object(value):
            return True
        # A user object cut down to login and key still links to its profile.
        link = value.get("self")
        return isinstance(link, str) and "/user?" in link

    @staticmethod
    def _is_named_avatar_object(value: dict[str, Any]) -> bool:
        """Return True for an object with a non-empty name and an avatar link.

        The avatar key must hold a link or picture (a string or an object of
        URLs): ``avatarId`` of a Jira issue type is a number and no person.
        """
        name = value.get("name")
        if not isinstance(name, str) or not name.strip():
            return False
        return any(
            isinstance(key, str)
            and isinstance(item, str | dict)
            and any(marker in key.casefold() for marker in _AVATAR_KEY_MARKERS)
            for key, item in value.items()
        )

    def _scrub_development_urls(self, value: Any) -> Any:
        """Remove logins of personal repository owners from dev-info URLs.

        The URL, repository URL, avatar and create-pull-request URL of a
        personal repository embed its owner's login (``/users/<login>/``,
        ``~<login>``). Authors and reviewers of the same response are known
        identities, replaced by their protected identifier wherever they occur;
        a login segment behind a personal path marker is replaced even when no
        identity of the response owns it (the owner of a personal repository
        need not be its author). A path such as ``/users/<x>/`` on a host that
        does not mean a person by it is replaced as well (noise accepted).

        A commit message names people too: a squash commit lists each combined
        commit with an ``Author:`` line, trailers name co-authors. They become
        the alias of their name, as the ``author`` field of that name does,
        and the known authors and reviewers are replaced in the message as well.
        """
        scrub = IdentityScrub()
        self._collect_development_identities(value, scrub)
        return self._rewrite_development_urls(value, scrub)

    def _collect_development_identities(self, value: Any, scrub: IdentityScrub) -> None:
        if isinstance(value, list):
            for item in value:
                self._collect_development_identities(item, scrub)
            return
        if not isinstance(value, dict):
            return
        for key, item in value.items():
            if key not in _DEVELOPMENT_LISTS or not isinstance(item, list):
                self._collect_development_identities(item, scrub)
                continue
            for entry in item:
                if not isinstance(entry, dict):
                    continue
                # Same alias the field itself gets: ``author`` is read as a
                # display name, reviewers as logins (see ``_walk_field``).
                author = entry.get("author")
                if isinstance(author, str) and author.strip():
                    scrub.add(author, self._url_alias(author, as_login=False))
                reviewers = entry.get("reviewers")
                for reviewer in reviewers if isinstance(reviewers, list) else ():
                    if isinstance(reviewer, str) and reviewer.strip():
                        scrub.add(reviewer, self._url_alias(reviewer, as_login=True))

    def _rewrite_development_urls(self, value: Any, scrub: IdentityScrub) -> Any:
        if isinstance(value, list):
            return [self._rewrite_development_urls(item, scrub) for item in value]
        if not isinstance(value, dict):
            return value
        pattern = self._known_segment_pattern(scrub)
        result: dict[str, Any] = {}
        for key, item in value.items():
            if key not in _DEVELOPMENT_LISTS or not isinstance(item, list):
                result[key] = self._rewrite_development_urls(item, scrub)
                continue
            result[key] = [
                (
                    {
                        name: self._rewrite_development_text(name, text, pattern, scrub)
                        for name, text in entry.items()
                    }
                    if isinstance(entry, dict)
                    else entry
                )
                for entry in item
            ]
        return result

    def _rewrite_development_text(
        self,
        name: str,
        text: Any,
        pattern: re.Pattern[str] | None,
        scrub: IdentityScrub,
    ) -> Any:
        if not isinstance(text, str):
            return text
        if name in _DEVELOPMENT_URL_KEYS:
            return self._scrub_url_text(text, pattern, scrub)
        if name in _DEVELOPMENT_TEXT_KEYS:
            # Shapes first: a known name replaced before would leave its
            # address behind in ``Author: Name <address>``.
            return scrub.apply(
                protect_git_identities(
                    text, lambda person: self._url_alias(person, as_login=False)
                )
            )
        return text

    @staticmethod
    def _known_segment_pattern(scrub: IdentityScrub) -> re.Pattern[str] | None:
        """Match a known identifier that is a whole path segment (or ``~``-key)."""
        if not scrub.replacements:
            return None
        tokens = sorted(scrub.replacements, key=len, reverse=True)
        return re.compile(
            r"(?<=/)(~|%7E)?(" + "|".join(re.escape(token) for token in tokens) + ")"
            r"(?=[/?#&]|$)",
            re.IGNORECASE,
        )

    def _scrub_url_text(
        self,
        text: str,
        pattern: re.Pattern[str] | None,
        scrub: IdentityScrub,
    ) -> str:
        """Scrub the path of a URL, or the first segment of ``owner/name``.

        Only whole path segments of known identities are replaced, never a
        substring: a short login must not rewrite the host, ``repos`` or the
        repository name. The host is left alone; a plain name without a slash
        is no path and stays.
        """
        authority = _URL_AUTHORITY.match(text)
        head = authority.group(0) if authority else ""
        rest = text[len(head) :]
        if pattern is not None:
            virtual = not head and "/" in rest and not rest.startswith("/")
            body = "/" + rest if virtual else rest
            body = pattern.sub(
                lambda match: (
                    (match.group(1) or "")
                    + scrub.replacements[match.group(2).casefold()]
                ),
                body,
            )
            rest = body[1:] if virtual else body
        return head + _PERSONAL_PATH_LOGIN.sub(
            lambda match: self._personal_path_replacement(match.group(0)), rest
        )

    def _personal_path_replacement(self, segment: str) -> str:
        if segment.startswith(("pid:", "anon:")):
            return segment  # already replaced by the known-identity pass
        return self._url_alias(unquote(segment), as_login=True)

    def _url_alias(self, value: str, *, as_login: bool) -> str:
        login = value if as_login else None
        return self._protected_identifier(
            login=login,
            local_id=None if as_login else value,
            identity_class=self._classifier.classify(login),
        )

    def _is_unassigned(self, value: dict[str, Any]) -> bool:
        has_identifier = any(
            isinstance(value.get(key), str) and value[key].strip()
            for key in (*_EXPLICIT_LOGIN_KEYS, *_LOCAL_ID_KEYS, *_EMAIL_KEYS)
        )
        if has_identifier:
            return False
        display = next(
            (value[key] for key in _DISPLAY_KEYS if isinstance(value.get(key), str)),
            "",
        )
        return display.strip().casefold() in _UNASSIGNED_LABELS

    def _transform_user(
        self,
        value: dict[str, Any],
        *,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        login = self._extract_login(value)
        local_id = self._extract_local_id(value)
        has_login_key = self._has_login_key(value)
        # Without a real login the string is no basis for a human/service
        # verdict by length: the class stays unknown.
        identity_class = (
            self._classifier.classify(login) if has_login_key else IdentityClass()
        )
        is_current = current_identity is not None and current_identity.matches(
            login,
            local_id,
            *(value.get(key) for key in _EMAIL_KEYS),
        )
        if has_login_key and self._classifier.may_expose_service_display_name_and_login(
            identity_class
        ):
            return self._walk_free_text(
                self._service_user(
                    value,
                    identity_class=identity_class,
                    is_current=is_current,
                ),
                current_identity=current_identity,
            )

        protected_identifier = self._protected_identifier(
            login=login,
            local_id=local_id,
            identity_class=identity_class,
        )
        self._observe_person(
            value,
            login=login,
            local_id=local_id,
            protected_identifier=protected_identifier,
        )
        label = (
            "You"
            if is_current
            else self._protected_display_label(
                identity_class,
                protected_identifier,
            )
        )
        result = dict(value)
        for key in result:
            if key in _LOGIN_KEYS or key in _LOCAL_ID_KEYS:
                result[key] = protected_identifier
            elif key in _DISPLAY_KEYS:
                result[key] = label
            elif key in _EMAIL_KEYS or key in _URL_KEYS:
                result[key] = None
        if not set(result).intersection(_DISPLAY_KEYS):
            result["display_name"] = label
        result["identity_class"] = identity_class.to_dict()
        if is_current:
            result["is_current_user"] = True
        return self._walk_free_text(result, current_identity=current_identity)

    def _walk_free_text(
        self,
        result: dict[str, Any],
        *,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        """Protect mentions in the keys of a user-hinted dict not handled above.

        A dict with an avatar or display name is treated as a user object, but
        project-like dicts carry free text such as a description as well.

        Links and pictures of a person sit under keys no fixed list names, and
        their URLs embed the login, account ID or an e-mail hash. Keys that
        name a link are nulled, and so is every value of another key that is
        nothing but an absolute URL.
        """
        for key, item in result.items():
            if key in _USER_OBJECT_KEYS:
                continue
            if self._is_link_key(key):
                result[key] = None
                continue
            result[key] = self._without_url_values(
                self._walk_field(
                    key,
                    item,
                    current_identity=current_identity,
                )
            )
        return result

    @staticmethod
    def _is_link_key(key: str) -> bool:
        lowered = key.casefold()
        return any(marker in lowered for marker in _LINK_KEY_MARKERS)

    @classmethod
    def _without_url_values(cls, value: Any) -> Any:
        """Replace values that are a bare absolute URL by None, recursively."""
        if isinstance(value, str):
            stripped = value.strip().casefold()
            if stripped.startswith(("http://", "https://", "//")) and not any(
                char.isspace() for char in stripped
            ):
                return None
            return value
        if isinstance(value, dict):
            return {key: cls._without_url_values(item) for key, item in value.items()}
        if isinstance(value, list):
            return [cls._without_url_values(item) for item in value]
        return value

    def _service_user(
        self,
        value: dict[str, Any],
        *,
        identity_class: IdentityClass,
        is_current: bool,
    ) -> dict[str, Any]:
        result = dict(value)
        for key in result:
            if key in _LOCAL_ID_KEYS or key in _EMAIL_KEYS or key in _URL_KEYS:
                result[key] = None
        result["identity_class"] = identity_class.to_dict()
        if is_current:
            result["is_current_user"] = True
            for key in _DISPLAY_KEYS:
                if key in result:
                    result[key] = "You"
        return result

    def _transform_scalar_identity(
        self,
        value: str,
        *,
        current_identity: CurrentIdentity | None,
        treat_as_login: bool,
    ) -> str:
        # A bare string has no known type: it may be a login, a display name
        # or an account ID. The clear-text service exception needs a login
        # read from a structured user object, so it never applies here.
        login = value if treat_as_login else None
        identity_class = self._classifier.classify(login)
        if current_identity is not None and current_identity.matches(value):
            return "You"
        return self._protected_identifier(
            login=login,
            local_id=None if treat_as_login else value,
            identity_class=identity_class,
        )

    def person_alias(self, text: str) -> str | None:
        """Return the current alias of a person a whole text names, or None."""
        return known_person_alias(
            self._person_index,
            ToolService.JIRA.value,
            self._instance,
            text,
            self._alias_of_person,
        )

    def replace_known_persons(
        self, text: str, *, unresolved: str, all_callers: bool = False
    ) -> str:
        """Replace each known person a text names by the person's alias.

        ``all_callers`` also uses people seen by other callers; only for text
        that never reaches a caller.
        """
        if self._person_index is None:
            return text
        return self._person_index.replace(
            ToolService.JIRA.value,
            self._instance,
            text,
            self._alias_of_person,
            unresolved=unresolved,
            all_callers=all_callers,
        )

    def _alias_of_person(self, login: str | None, local_id: str | None) -> str | None:
        # Only derives the alias: a person named in an error text was not
        # shown to this caller, so the alias must not resolve for a write.
        alias = self._protected_identifier(
            login=login,
            local_id=local_id,
            identity_class=self._classifier.classify(login),
            register=False,
        )
        return alias if alias.startswith("pid:") else None

    def _observe_person(
        self,
        value: dict[str, Any],
        *,
        login: str | None,
        local_id: str | None,
        protected_identifier: str,
    ) -> None:
        """Record a protected person for the recognition of names in errors."""
        if self._person_index is None or not protected_identifier.startswith("pid:"):
            return
        self._person_index.observe(
            ToolService.JIRA.value,
            self._instance,
            login=login,
            local_id=local_id,
            display_names=[value.get(key) for key in (*_DISPLAY_KEYS,)],
            emails=[value.get(key) for key in _EMAIL_KEYS],
        )

    def _protected_identifier(
        self,
        *,
        login: str | None,
        local_id: str | None,
        identity_class: IdentityClass,
        register: bool = True,
    ) -> str:
        anonymous = (
            "anon:jira:user:"
            f"{identity_class.affiliation.value}:"
            f"{identity_class.actor_type.value}"
        )
        if self._config.mode is PrivacyMode.ANONYMIZE:
            return anonymous

        canonical = self._resolver.resolve(
            IdentitySource(
                connector=ToolService.JIRA.value,
                instance=self._instance,
                login=login,
                local_id=local_id,
            )
        )
        if canonical is None or self._pseudonymizer is None:
            return anonymous
        aliases = self._pseudonymizer.pseudonymize_candidates(canonical)
        alias = aliases[0]
        if register and self._alias_roundtrip_registry is not None:
            for candidate in aliases:
                self._alias_roundtrip_registry.register(
                    service=ToolService.JIRA,
                    instance=self._instance,
                    alias=candidate,
                    login=login,
                    local_id=local_id,
                )
        return alias

    @staticmethod
    def _protected_display_label(
        identity_class: IdentityClass,
        protected_identifier: str,
    ) -> str:
        affiliation = identity_class.affiliation.value.capitalize()
        actor = identity_class.actor_type.value
        if protected_identifier.startswith("pid:"):
            marker = {
                ActorType.HUMAN: "H",
                ActorType.SERVICE: "S",
                ActorType.UNKNOWN: "U",
            }[identity_class.actor_type]
            return f"{affiliation} {actor} {marker}-{protected_identifier[-6:].upper()}"
        return f"{affiliation} {actor}"

    @staticmethod
    def _has_login_key(value: dict[str, Any]) -> bool:
        """Return True when the user object carries a real login.

        An explicit login key counts. A ``name`` key counts only without an
        account ID and when it differs from the display name: the Jira user
        model fills ``name`` with the display name when the API sent no
        username, and a display name must not pass for a login.
        """
        if any(
            isinstance(value.get(key), str) and value[key].strip()
            for key in _EXPLICIT_LOGIN_KEYS
        ):
            return True
        name = value.get("name")
        if not isinstance(name, str) or not name.strip():
            return False
        if any(
            isinstance(value.get(key), str) and value[key].strip()
            for key in ("account_id", "accountId")
        ):
            return False
        return not any(
            isinstance(value.get(key), str)
            and value[key].strip().casefold() == name.strip().casefold()
            for key in _DISPLAY_KEYS
        )

    @staticmethod
    def _extract_login(value: dict[str, Any]) -> str | None:
        for key in _EXPLICIT_LOGIN_KEYS:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate

        has_cloud_account_id = any(
            isinstance(value.get(key), str) and value[key].strip()
            for key in ("account_id", "accountId")
        )
        candidate = value.get("name")
        if (
            not has_cloud_account_id
            and isinstance(candidate, str)
            and candidate.strip()
        ):
            return candidate
        return None

    @staticmethod
    def _extract_local_id(value: dict[str, Any]) -> str | None:
        for key in _LOCAL_ID_KEYS:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate
        return None
