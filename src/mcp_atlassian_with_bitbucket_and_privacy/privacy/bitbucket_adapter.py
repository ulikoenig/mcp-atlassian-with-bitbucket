"""Schema-aware protection of structured Bitbucket identities."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any

from ..utils.url_redaction import scrub_url_userinfo
from .alias_roundtrip import AliasRoundtripRegistry
from .bitbucket_scrub import (
    PERSONAL_PROJECT_NAME_PLACEHOLDER,
    PERSONAL_WORKSPACE_NAME_PLACEHOLDER,
    IdentityScrub,
)
from .classifier import IdentityClassifier
from .config import IdentityPrivacyConfig
from .current_user import CurrentIdentity
from .depth import bound_depth
from .git_identity_text import protect_git_identities
from .person_index import PersonIndex, known_person_alias
from .personal_space import (
    is_personal_space_key,
    is_personal_space_mapping,
    looks_like_url,
)
from .pseudonymizer import Pseudonymizer
from .registry import ToolResponsePolicy, ToolService
from .resolver import CanonicalIdentityResolver
from .types import (
    ActorType,
    Affiliation,
    IdentityClass,
    IdentitySource,
    PrivacyMode,
)

_DISPLAY_KEYS = frozenset({"display_name", "displayName"})
_LOGIN_KEYS = ("username", "userName", "name", "nickname")
_LOCAL_ID_KEYS = (
    "uuid",
    "account_id",
    "accountId",
    "id",
    "slug",
    "key",
)
_EMAIL_KEYS = frozenset({"email", "emailAddress"})
_URL_KEYS = frozenset(
    {
        "links",
        "self",
        "avatar",
        "avatar_url",
        "avatarUrl",
        "html",
        "profile_url",
        "profileUrl",
    }
)
_USER_SIGNATURE_KEYS = (
    _DISPLAY_KEYS
    | _EMAIL_KEYS
    | frozenset(
        {
            "account_id",
            "accountId",
            "nickname",
            "avatarUrl",
        }
    )
)
_IDENTITY_FIELDS = frozenset(
    {
        "author",
        "committer",
        "owner",
        "creator",
        "actor",
        "user",
        "closed_by",
        "closedBy",
        "tagger",
        "reviewer",
    }
)
_IDENTITY_LIST_FIELDS = frozenset(
    {
        "reviewers",
        "participants",
        "approved_by",
        "approvedBy",
        "users",
        "members",
        "approvers",
        "default_reviewers",
        "defaultReviewers",
    }
)
_COMMIT_IDENTITY_FIELDS = frozenset({"author", "committer", "tagger"})
#: Alias kind of a free-text git identity (name and address set by the
#: committer), so that its alias never equals the alias of an account.
_GIT_IDENTITY_KIND = "git_identity"
_TEXT_BODY_KEYS = frozenset({"markup", "html"})
#: Free text that can name people by git identity or trailer (commit message,
#: pull-request description, comment); see ``git_identity_text``.
_FREE_TEXT_KEYS = frozenset(
    {"message", "description", "text", "previousDescription", "reason"}
)
#: Bitbucket Cloud renders free text as ``{raw, markup, html}`` (``summary``,
#: ``rendered.*``, comment ``content``). The HTML repeats ``raw`` in a form
#: the git identity rules cannot read, so it is withheld.
HTML_WITHHELD = "[withheld under identity privacy: see raw]"
# A whole string of the form ``Name <user@host>`` (a git identity).
_GIT_IDENTITY = re.compile(r"[^<>]*<[^<>@\s]+@[^<>\s]+>\s*")
_ENTROPY_KEYS = ("uuid", "account_id", "accountId")
_OWNER_TOKEN_KEYS = (
    *_LOGIN_KEYS,
    "slug",
    "key",
    *_ENTROPY_KEYS,
    *_DISPLAY_KEYS,
)
# Strings under these keys carry a login, slug or key in clear text.
_IDENTIFIER_KEYS = frozenset({"key", "project_key", "projectKey"})
_FULL_NAME_KEYS = frozenset({"full_name", "fullName"})
# Plain ``workspace/repo`` strings of compact output (a pull request's
# ``source.repo``) and a group's ``full_slug`` carry the workspace in clear text.
_WORKSPACE_STRING_KEYS = frozenset({"repo", "full_slug"})
_KEY_PREFIX = re.compile(r"^(?:~|%7e)", re.IGNORECASE)


def _strip_url_userinfo(value: Any) -> Any:
    """Return a copy of ``value`` whose URL strings carry no userinfo."""
    if isinstance(value, str):
        return scrub_url_userinfo(value) if "://" in value and "@" in value else value
    if isinstance(value, list):
        return [_strip_url_userinfo(item) for item in value]
    if isinstance(value, dict):
        return {key: _strip_url_userinfo(item) for key, item in value.items()}
    return value


def _strip_tilde(key: Any) -> str:
    """Return the login part of a personal project key (``~login``)."""
    return _KEY_PREFIX.sub("", key.strip()) if isinstance(key, str) else ""


class BitbucketIdentityAdapter:
    """Protect Cloud/DC user objects without touching repository content."""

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
        self._instance = (
            instance or os.getenv("BITBUCKET_URL") or "bitbucket-default-instance"
        )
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
        """Return a protected copy of structured Bitbucket identities."""
        if policy.service is not ToolService.BITBUCKET:
            raise ValueError("Bitbucket adapter received a non-Bitbucket policy")
        value = bound_depth(value)
        result = self._walk(value, current_identity=current_identity)
        scrub = IdentityScrub()
        self._collect_personal(value, scrub, current_identity=current_identity)
        if scrub:
            result = self._scrub(result, scrub)
        result = self._protect_free_text(result, current_identity=current_identity)
        # A clone link carries the caller's login as ``<login>@`` whether or
        # not anything was collected, so the userinfo goes in every response.
        return _strip_url_userinfo(result)

    def _protect_free_text(
        self,
        value: Any,
        *,
        current_identity: CurrentIdentity | None,
        field_name: str | None = None,
    ) -> Any:
        """Replace git identities in commit messages, descriptions and comments.

        A squash commit lists the authors of the commits it combines, trailers
        name co-authors; neither need appear in a structured field of the
        response. Each becomes the alias of its name, like a git author string.
        A Cloud text body ``{raw, markup, html}`` is free text under any key:
        its ``raw`` is protected and its ``html`` withheld.
        """
        if isinstance(value, dict) and self._is_text_body(value, field_name):
            return {
                key: (
                    HTML_WITHHELD
                    if key == "html" and isinstance(item, str) and item
                    else self._protect_free_text(
                        item,
                        current_identity=current_identity,
                        field_name="text" if key == "raw" else key,
                    )
                )
                for key, item in value.items()
            }
        if isinstance(value, str):
            if field_name not in _FREE_TEXT_KEYS:
                return value
            return protect_git_identities(
                value,
                lambda person: self._transform_scalar_identity(
                    person,
                    current_identity=current_identity,
                    treat_as_login=False,
                ),
            )
        if isinstance(value, list):
            return [
                self._protect_free_text(
                    item, current_identity=current_identity, field_name=field_name
                )
                for item in value
            ]
        if isinstance(value, dict):
            return {
                key: self._protect_free_text(
                    item, current_identity=current_identity, field_name=key
                )
                for key, item in value.items()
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
            if self._is_artifact_metadata(value):
                return self._transform_artifact_metadata(
                    value,
                    current_identity=current_identity,
                )
            if self._is_owned_resource(value):
                return self._transform_owned_resource(
                    value,
                    current_identity=current_identity,
                )
            if self._is_commit_identity_wrapper(value, field_name):
                return self._transform_commit_identity_wrapper(
                    value,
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
        return value

    def _walk_field(
        self,
        key: str,
        value: Any,
        *,
        current_identity: CurrentIdentity | None,
    ) -> Any:
        if key in _IDENTITY_FIELDS and isinstance(value, str):
            return self._transform_scalar_identity(
                value,
                current_identity=current_identity,
                treat_as_login=key not in _COMMIT_IDENTITY_FIELDS,
            )
        if key in _IDENTITY_FIELDS and isinstance(value, list):
            # e.g. a list of tagger or author strings
            return [
                (
                    self._transform_scalar_identity(
                        item,
                        current_identity=current_identity,
                        treat_as_login=key not in _COMMIT_IDENTITY_FIELDS,
                    )
                    if isinstance(item, str)
                    else self._walk(
                        item,
                        current_identity=current_identity,
                        field_name=key,
                    )
                )
                for item in value
            ]
        if key in _IDENTITY_LIST_FIELDS and isinstance(value, list):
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
    def _is_artifact_metadata(value: dict[str, Any]) -> bool:
        return isinstance(value.get("file_path"), str)

    def _transform_artifact_metadata(
        self,
        value: dict[str, Any],
        *,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        raw_path = value["file_path"]
        filename = self._path_name(raw_path)
        result = {
            key: self._walk(
                item,
                current_identity=current_identity,
                field_name=key,
            )
            for key, item in value.items()
            if key != "file_path"
        }
        result["file_path"] = None
        result.setdefault("file_name", filename)
        message = result.get("message")
        if isinstance(message, str):
            result["message"] = message.replace(
                raw_path,
                "<server-local-path-redacted>",
            )
        return result

    @staticmethod
    def _path_name(path: str) -> str:
        if "\\" in path or re.match(r"^[A-Za-z]:", path):
            return PureWindowsPath(path).name
        return PurePosixPath(path).name

    @staticmethod
    def _is_owned_resource(value: dict[str, Any]) -> bool:
        return isinstance(value.get("owner"), dict) and any(
            key in value for key in ("full_name", "fullName", "key", "links")
        )

    @staticmethod
    def _full_name_head(value: dict[str, Any]) -> str:
        for key in _FULL_NAME_KEYS:
            full_name = value.get(key)
            if isinstance(full_name, str) and "/" in full_name:
                return full_name.partition("/")[0]
        return ""

    @classmethod
    def _is_ownerless_repository(cls, value: dict[str, Any]) -> bool:
        """Return whether a dict is a Cloud repository object without owner."""
        return (
            not isinstance(value.get("owner"), dict)
            and bool(cls._full_name_head(value).strip())
            and (value.get("type") == "repository" or "links" in value)
        )

    def _transform_owned_resource(
        self,
        value: dict[str, Any],
        *,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        owner = value["owner"]
        raw_login = self._extract_login(owner)
        transformed_owner = self._transform_user(
            owner,
            current_identity=current_identity,
        )
        safe_login = self._safe_user_identifier(transformed_owner)
        result: dict[str, Any] = {}
        for key, item in value.items():
            if key == "owner":
                result[key] = transformed_owner
            elif raw_login and key in {"full_name", "fullName", "key", "links"}:
                result[key] = self._replace_identity_in_strings(
                    item,
                    raw_login,
                    safe_login,
                )
            else:
                result[key] = self._walk(
                    item,
                    current_identity=current_identity,
                    field_name=key,
                )
        return result

    @classmethod
    def _replace_identity_in_strings(
        cls,
        value: Any,
        raw_identity: str,
        safe_identity: str,
    ) -> Any:
        if isinstance(value, str):
            return value.replace(raw_identity, safe_identity)
        if isinstance(value, list):
            return [
                cls._replace_identity_in_strings(
                    item,
                    raw_identity,
                    safe_identity,
                )
                for item in value
            ]
        if isinstance(value, dict):
            return {
                key: cls._replace_identity_in_strings(
                    item,
                    raw_identity,
                    safe_identity,
                )
                for key, item in value.items()
            }
        return value

    def _collect_personal(
        self,
        value: Any,
        scrub: IdentityScrub,
        *,
        current_identity: CurrentIdentity | None,
    ) -> None:
        """Collect the identifiers of personal owners of one response.

        Covers the owner of every owned resource (Server/DC personal project,
        Cloud repository), the key of a personal project without an owner
        object, every account UUID or id (they appear in membership links),
        and the Cloud workspace of a protected person. The result drives
        :meth:`_scrub` over the whole response, because the identifiers also
        sit in the enclosing repository and pull-request objects.
        """
        workspaces: list[dict[str, Any]] = []
        self._collect(
            value,
            scrub,
            workspaces,
            current_identity=current_identity,
        )
        for workspace in workspaces:
            slug = workspace["slug"].strip().casefold()
            protected = scrub.logins.get(slug)
            if protected is not None:
                self._add_workspace(scrub, workspace, protected)
        for head in scrub.stub_heads:
            self._protect_stub_workspace(head, scrub)

    def _protect_stub_workspace(self, head: str, scrub: IdentityScrub) -> None:
        """Hide the workspace of a repository object that carries no owner.

        A repository stub (the fork source of a pull request, the repository
        of a pipeline or webhook) names its workspace in ``full_name`` and its
        links, but has no ``owner`` to tell whether that workspace is a
        person's. It is hidden when another object of the response names the
        same person (a login, nickname or slug), or when the deployment policy
        classifies it as a person's login. A team workspace stays readable. The
        service-account exception never applies: a bare workspace name is no
        login read from an account object, and its length gives no verdict.

        A head with a ``~`` or ``%7E`` prefix is a Server/DC personal project
        key (compact pull-request output flattens it to ``~login/slug``). Its
        login is protected like the key of a personal project object: with the
        replacement the same login got elsewhere in the response, or else by
        the policy, which keeps only a service account readable.
        """
        if is_personal_space_key(head):
            login = _strip_tilde(head)
            protected = scrub.logins.get(login.casefold())
            if protected is None:
                self._collect_ownerless_project({"key": head}, scrub)
            else:
                self._add_token(scrub, login, protected)
            return
        key = head.strip().casefold()
        protected = scrub.logins.get(key)
        if protected is None:
            identity_class = IdentityClass(
                affiliation=self._classifier.classify(head).affiliation
            )
            if identity_class.affiliation is Affiliation.UNKNOWN:
                return
            protected = self._protected_identifier(
                login=head,
                local_id=None,
                identity_class=identity_class,
            )
            scrub.logins.setdefault(key, protected)
        self._add_token(scrub, head, protected)

    def _collect(
        self,
        value: Any,
        scrub: IdentityScrub,
        workspaces: list[dict[str, Any]],
        *,
        current_identity: CurrentIdentity | None,
        field_name: str | None = None,
    ) -> None:
        if isinstance(value, list):
            for item in value:
                self._collect(
                    item,
                    scrub,
                    workspaces,
                    current_identity=current_identity,
                    field_name=field_name,
                )
            return
        if not isinstance(value, dict):
            return
        if self._is_owned_resource(value):
            self._collect_owned_resource(
                value,
                scrub,
                current_identity=current_identity,
            )
        elif is_personal_space_mapping(value):
            self._collect_ownerless_project(value, scrub)
        elif self._is_ownerless_repository(value):
            scrub.stub_heads.append(self._full_name_head(value))
        elif self._should_transform_user(value, field_name):
            self._collect_user(value, scrub, current_identity=current_identity)
        compact_repo = value.get("repo")
        if "branch" in value and isinstance(compact_repo, str) and "/" in compact_repo:
            # Compact pull-request output: the same workspace as a bare string.
            scrub.stub_heads.append(compact_repo.partition("/")[0])
        if value.get("type") == "workspace" and isinstance(value.get("slug"), str):
            workspaces.append(value)
        for key, item in value.items():
            self._collect(
                item,
                scrub,
                workspaces,
                current_identity=current_identity,
                field_name=key,
            )

    def _collect_user(
        self,
        user: dict[str, Any],
        scrub: IdentityScrub,
        *,
        current_identity: CurrentIdentity | None,
    ) -> None:
        transformed = self._transform_user(user, current_identity=current_identity)
        for key in _ENTROPY_KEYS:
            self._add_token(scrub, user.get(key), transformed.get(key))
        self._register_logins(scrub, user, transformed)

    def _collect_owned_resource(
        self,
        resource: dict[str, Any],
        scrub: IdentityScrub,
        *,
        current_identity: CurrentIdentity | None,
    ) -> None:
        owner = resource["owner"]
        transformed = self._transform_user(owner, current_identity=current_identity)
        for key in _OWNER_TOKEN_KEYS:
            self._add_token(scrub, owner.get(key), transformed.get(key))
        self._register_logins(scrub, owner, transformed)
        raw_login = self._extract_login(owner)
        protected = self._safe_user_identifier(transformed)
        if not raw_login or protected.casefold() == raw_login.casefold():
            return  # a service account stays readable
        for name_key in _FULL_NAME_KEYS:
            full_name = resource.get(name_key)
            if isinstance(full_name, str) and "/" in full_name:
                # Cloud: the first segment is the workspace slug, which can
                # differ from the owner's login.
                head = full_name.partition("/")[0]
                self._add_token(scrub, head, protected)
                scrub.logins.setdefault(head.strip().casefold(), protected)
        raw_key = resource.get("key")
        if is_personal_space_key(raw_key):
            self._add_token(scrub, _strip_tilde(raw_key), protected)
        workspace = resource.get("workspace")
        if isinstance(workspace, dict):
            self._add_workspace(scrub, workspace, protected)

    def _collect_ownerless_project(
        self,
        project: dict[str, Any],
        scrub: IdentityScrub,
    ) -> None:
        login = _strip_tilde(project.get("key"))
        if not login:
            return
        identity_class = self._classifier.classify(login)
        if self._classifier.may_expose_service_display_name_and_login(identity_class):
            return
        protected = self._protected_identifier(
            login=login,
            local_id=None,
            identity_class=identity_class,
        )
        scrub.add(login, protected)
        scrub.logins.setdefault(login.casefold(), protected)

    @staticmethod
    def _add_token(scrub: IdentityScrub, raw: Any, replacement: Any) -> None:
        if (
            isinstance(raw, str)
            and raw.strip()
            and isinstance(replacement, str)
            and replacement.casefold() != raw.strip().casefold()
        ):
            scrub.add(raw, replacement)

    @staticmethod
    def _register_logins(
        scrub: IdentityScrub,
        user: dict[str, Any],
        transformed: dict[str, Any],
    ) -> None:
        for key in (*_LOGIN_KEYS, "slug"):
            raw = user.get(key)
            protected = transformed.get(key)
            if (
                isinstance(raw, str)
                and raw.strip()
                and isinstance(protected, str)
                and protected.casefold() != raw.strip().casefold()
            ):
                scrub.logins.setdefault(raw.strip().casefold(), protected)

    def _add_workspace(
        self,
        scrub: IdentityScrub,
        workspace: dict[str, Any],
        protected: str,
    ) -> None:
        slug = workspace.get("slug")
        if isinstance(slug, str) and slug.strip():
            scrub.workspace_slugs.add(slug.strip().casefold())
            scrub.logins.setdefault(slug.strip().casefold(), protected)
        for key in ("slug", "uuid", "name"):
            self._add_token(scrub, workspace.get(key), protected)

    def _scrub(
        self,
        value: Any,
        scrub: IdentityScrub,
        *,
        field_name: str | None = None,
        in_links: bool = False,
    ) -> Any:
        """Replace collected identifiers in URLs and identifier fields."""
        if isinstance(value, str):
            if field_name in _FULL_NAME_KEYS:
                return scrub.apply_full_name(value)
            if (
                in_links
                or field_name in _IDENTIFIER_KEYS
                or field_name in _WORKSPACE_STRING_KEYS
                or looks_like_url(value)
            ):
                return scrub.apply(value)
            return value
        if isinstance(value, list):
            return [
                self._scrub(
                    item,
                    scrub,
                    field_name=field_name,
                    in_links=in_links,
                )
                for item in value
            ]
        if not isinstance(value, dict):
            return value
        result = {
            key: self._scrub(
                item,
                scrub,
                field_name=key,
                in_links=in_links or key == "links",
            )
            for key, item in value.items()
        }
        if is_personal_space_mapping(value) and "name" in result:
            result["name"] = PERSONAL_PROJECT_NAME_PLACEHOLDER
        slug = value.get("slug")
        if (
            value.get("type") == "workspace"
            and isinstance(slug, str)
            and slug.strip().casefold() in scrub.workspace_slugs
        ):
            if "name" in result:
                result["name"] = PERSONAL_WORKSPACE_NAME_PLACEHOLDER
            for key in ("slug", "uuid"):
                if isinstance(result.get(key), str):
                    result[key] = scrub.apply(result[key])
        return result

    @staticmethod
    def _is_text_body(value: dict[str, Any], field_name: str | None) -> bool:
        """Return whether ``value`` is a Cloud ``{raw, markup, html}`` text."""
        if field_name in _COMMIT_IDENTITY_FIELDS or value.get("type") == "author":
            # A git identity wrapper keeps its own handling in ``_walk``.
            return False
        if value.get("type") == "rendered":
            return True
        # ``raw`` may be null; a bare ``{html: url}`` is a compact link instead.
        return "raw" in value and bool(_TEXT_BODY_KEYS.intersection(value))

    @staticmethod
    def _is_commit_identity_wrapper(
        value: dict[str, Any],
        field_name: str | None,
    ) -> bool:
        if "raw" not in value:
            return False
        if not ("user" in value or not set(value).intersection(_DISPLAY_KEYS)):
            return False
        # Cloud wraps a git identity ("Name <email>") as ``{type: author,
        # raw, user?}`` under author, committer, tagger or any other key.
        if field_name in _COMMIT_IDENTITY_FIELDS or value.get("type") == "author":
            return True
        raw = value["raw"]
        if not isinstance(raw, str) or _TEXT_BODY_KEYS.intersection(value):
            # A ``{raw, markup, html}`` object is comment or summary text.
            return False
        return isinstance(value.get("user"), dict) or bool(_GIT_IDENTITY.match(raw))

    def _transform_commit_identity_wrapper(
        self,
        value: dict[str, Any],
        *,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        result = dict(value)
        user = value.get("user")
        transformed_user: dict[str, Any] | None = None
        if isinstance(user, dict):
            transformed = self._transform_user(
                user,
                current_identity=current_identity,
            )
            transformed_user = transformed
            result["user"] = transformed

        raw = value.get("raw")
        if isinstance(raw, str):
            if transformed_user is not None:
                result["raw"] = self._safe_user_label(transformed_user)
            else:
                result["raw"] = self._transform_scalar_identity(
                    raw,
                    current_identity=current_identity,
                    treat_as_login=False,
                )
        elif raw is not None:
            result["raw"] = None
        return result

    def _should_transform_user(
        self,
        value: dict[str, Any],
        field_name: str | None,
    ) -> bool:
        if set(value).intersection(_USER_SIGNATURE_KEYS):
            return True
        if field_name not in _IDENTITY_FIELDS:
            return False
        return any(
            isinstance(value.get(key), str) and value[key].strip()
            for key in (*_LOGIN_KEYS, *_LOCAL_ID_KEYS)
        )

    def _transform_user(
        self,
        value: dict[str, Any],
        *,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        result = self._transform_user_keys(value, current_identity=current_identity)
        if "raw" in result:
            # A user object may carry the git identity ("Name <email>") too.
            result["raw"] = (
                self._safe_user_label(result)
                if isinstance(result["raw"], str)
                else None
            )
        return result

    def _transform_user_keys(
        self,
        value: dict[str, Any],
        *,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        login = self._extract_login(value)
        local_id = self._extract_local_id(value)
        has_login = self._has_account_login(value)
        identity_class = self._classifier.classify(login)
        if not has_login and identity_class.actor_type is ActorType.SERVICE:
            # A free-text name (unmapped git identity, Cloud nickname) is no
            # basis for a service verdict by length: the type stays unknown.
            identity_class = IdentityClass(affiliation=identity_class.affiliation)
        # A Cloud nickname is chosen by its owner and not unique: another
        # account can take the same one. Where the object has a stable id,
        # that id alone names the person for the alias and the "You" match.
        subject_login = login if has_login else None
        # Without an account login or id the object is a git identity
        # (``{name, emailAddress}``): its name and address are whatever the
        # committer set. They never name the caller, and their alias is of a
        # kind of its own, so it cannot equal the alias of an account.
        free_text = not has_login and local_id is None
        is_current = (
            not free_text
            and current_identity is not None
            and current_identity.matches(
                subject_login,
                *(value.get(key) for key in _LOCAL_ID_KEYS),
                *(value.get(key) for key in _EMAIL_KEYS),
            )
        )
        if has_login and self._classifier.may_expose_service_display_name_and_login(
            identity_class
        ):
            return self._service_user(
                value,
                identity_class=identity_class,
                is_current=is_current,
            )

        protected_identifier = (
            self._protected_identifier(
                login=None,
                local_id=login,
                identity_class=identity_class,
                entity_kind=_GIT_IDENTITY_KIND,
                register=False,
            )
            if free_text
            else self._protected_identifier(
                login=subject_login,
                local_id=local_id,
                identity_class=identity_class,
            )
        )
        if not free_text:
            self._observe_person(
                value,
                login=subject_login,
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
        return result

    def _service_user(
        self,
        value: dict[str, Any],
        *,
        identity_class: IdentityClass,
        is_current: bool,
    ) -> dict[str, Any]:
        result = dict(value)
        login_key = self._login_key(value)
        for key in result:
            if (
                key in _LOCAL_ID_KEYS or key in _EMAIL_KEYS or key in _URL_KEYS
            ) and key != login_key:
                result[key] = None
            elif key in _LOGIN_KEYS and key != login_key:
                # Only the selected login stays clear: a further name key
                # (nickname, free-text name) is not vetted as a login.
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
        # A bare string may be a login, a display name or a git author name.
        # The clear-text service exception needs a login read from a
        # structured account object, so it never applies here, and the length
        # of the string gives no human or service verdict either.
        login = value if treat_as_login else None
        identity_class = IdentityClass(
            affiliation=self._classifier.classify(login).affiliation
        )
        # A free-text name (git author) can be anyone's: it never names the
        # caller.
        if (
            treat_as_login
            and current_identity is not None
            and current_identity.matches(value)
        ):
            return "You"
        if treat_as_login:
            return self._protected_identifier(
                login=login,
                local_id=None,
                identity_class=identity_class,
            )
        return self._protected_identifier(
            login=None,
            local_id=value,
            identity_class=identity_class,
            entity_kind=_GIT_IDENTITY_KIND,
            register=False,
        )

    def person_alias(self, text: str) -> str | None:
        """Return the current alias of a person a whole text names, or None."""
        return known_person_alias(
            self._person_index,
            ToolService.BITBUCKET.value,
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
            ToolService.BITBUCKET.value,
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
            ToolService.BITBUCKET.value,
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
        entity_kind: str = "user",
    ) -> str:
        anonymous = (
            "anon:bitbucket:user:"
            f"{identity_class.affiliation.value}:"
            f"{identity_class.actor_type.value}"
        )
        if self._config.mode is PrivacyMode.ANONYMIZE:
            return anonymous
        canonical = self._resolver.resolve(
            IdentitySource(
                connector=ToolService.BITBUCKET.value,
                instance=self._instance,
                entity_kind=entity_kind,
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
                    service=ToolService.BITBUCKET,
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
    def _safe_user_label(value: dict[str, Any]) -> str:
        for key in (*_DISPLAY_KEYS, *_LOGIN_KEYS, *_LOCAL_ID_KEYS):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate:
                return candidate
        return "Protected identity"

    @staticmethod
    def _safe_user_identifier(value: dict[str, Any]) -> str:
        for key in (*_LOGIN_KEYS, *_LOCAL_ID_KEYS, *_DISPLAY_KEYS):
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate:
                return candidate
        return "protected-identity"

    @staticmethod
    def _has_account_login(value: dict[str, Any]) -> bool:
        """Return True when the object carries the login of a real account.

        An explicit ``username`` (Cloud workspace or team) counts. A ``name``
        counts only beside an account ``slug`` or ``id`` (Server/DC user
        object): an unmapped git identity is just ``{name, emailAddress}``
        with a free-text name. The Cloud ``nickname`` is user-editable and
        never counts.
        """
        if any(
            isinstance(value.get(key), str) and value[key].strip()
            for key in ("username", "userName")
        ):
            return True
        name = value.get("name")
        if not isinstance(name, str) or not name.strip():
            return False
        if any(value.get(key) for key in ("uuid", "account_id", "accountId")):
            # Cloud objects (workspace, team) have a free-text name.
            return False
        slug = value.get("slug")
        if isinstance(slug, str) and slug.strip():
            return True
        account_id = value.get("id")
        return isinstance(account_id, int | str) and not (
            isinstance(account_id, bool)
            or (isinstance(account_id, str) and not account_id.strip())
        )

    @staticmethod
    def _login_key(value: dict[str, Any]) -> str | None:
        for key in _LOGIN_KEYS:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return key
        return None

    @classmethod
    def _extract_login(cls, value: dict[str, Any]) -> str | None:
        key = cls._login_key(value)
        candidate = value.get(key) if key is not None else None
        return candidate if isinstance(candidate, str) else None

    @staticmethod
    def _extract_local_id(value: dict[str, Any]) -> str | None:
        for key in _LOCAL_ID_KEYS:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate
        return None
