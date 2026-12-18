"""Schema-aware protection of structured Confluence identities."""

from __future__ import annotations

import os
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import unquote

from .alias_roundtrip import AliasRoundtripRegistry
from .classifier import IdentityClassifier
from .config import IdentityPrivacyConfig
from .current_user import CurrentIdentity
from .depth import bound_depth
from .mentions import (
    begin_known_emails,
    collect_known_emails,
    mask_response_emails,
    reset_known_emails,
)
from .person_index import PersonIndex, known_person_alias
from .personal_space import (
    PERSONAL_SPACE_KEY_PLACEHOLDER,
    PERSONAL_SPACE_NAME_PLACEHOLDER,
    is_personal_space_key,
    is_personal_space_mapping,
    is_resolved_space_key,
    protect_personal_space_mapping,
    scrub_personal_space_url,
    title_names_space,
)
from .pseudonymizer import Pseudonymizer
from .registry import ToolResponsePolicy, ToolService
from .resolver import CanonicalIdentityResolver
from .types import ActorType, IdentityClass, IdentitySource, PrivacyMode

_DISPLAY_KEYS = frozenset({"display_name", "displayName"})
_LOGIN_KEYS = ("username", "name", "user_key", "userKey")
_LOCAL_ID_KEYS = ("account_id", "accountId", "key", "id", "uuid")
_EMAIL_KEYS = frozenset({"email", "emailAddress"})
_URL_KEYS = frozenset(
    {
        "profile_picture",
        "profilePicture",
        "profile_url",
        "profileUrl",
        "avatar",
        "links",
        "_links",
        "self",
        "url",
    }
)
_USER_SIGNATURE_KEYS = (
    _DISPLAY_KEYS
    | _EMAIL_KEYS
    | frozenset(
        {
            "account_id",
            "accountId",
            "user_key",
            "userKey",
            "profile_picture",
            "profilePicture",
        }
    )
)
_IDENTITY_FIELDS = frozenset(
    {
        "author",
        "by",
        "createdBy",
        "ownedBy",
        "user",
        "subject",
        "creator",
        "owner",
        "lastOwner",
        "lastModifier",
        "modifier",
        "lastModifiedBy",
        "modifiedBy",
        "updatedBy",
        "lastUpdatedBy",
        "resolvedBy",
        "assignee",
        "reporter",
        "resolutionLastModifier",
    }
)


def _key_form(key: str) -> str:
    """Return a key without case, underscores and hyphens for set lookups."""
    return key.replace("_", "").replace("-", "").casefold()


# Keys (in :func:`_key_form`) under which a response names a person by a bare
# string: a display name, a login or an account ID, so the value has no known
# type.
_PERSON_SCALAR_KEYS = frozenset(
    {
        "author",
        "versionauthor",
        "authordisplayname",
        "createdby",
        "lastmodifiedby",
        "modifiedby",
        "updatedby",
        "lastupdatedby",
        "resolvedby",
        "creator",
        "owner",
        "lastowner",
        "lastmodifier",
        "modifier",
        "assignee",
        "reporter",
        "resolutionlastmodifier",
    }
)
# Cloud v2 responses name a person by a bare account-ID string under these
# keys (page, comment, attachment and version objects); no display name or
# other signature key travels with it.
_ACCOUNT_ID_SCALAR_KEYS = frozenset(
    {
        "authorid",
        "ownerid",
        "lastownerid",
        "creatorid",
        "resolutionlastmodifierid",
        "userid",
        "assigneeid",
        "reporterid",
        "createdbyid",
        "lastmodifiedbyid",
        "modifiedbyid",
        "lastmodifierid",
        "modifierid",
        "updatedbyid",
        "lastupdatedbyid",
        "resolvedbyid",
        "requesterid",
    }
)
# Lists of bare logins.
_LOGIN_LIST_KEYS = frozenset({"users", "members", "usernames"})
# Lists of bare IDs, keys or display names of people.
_PERSON_LIST_KEYS = frozenset(
    {
        "accountids",
        "userkeys",
        "userids",
        "authors",
        "owners",
        "creators",
        "assignees",
        "watchers",
        "contributors",
        "reviewers",
        "approvers",
    }
)
# Principal types of a space permission that name no person.
_NON_USER_PRINCIPAL_TYPES = frozenset({"group", "role"})
# Content types an object under a person key can have when it is no person
# (a space, page or group that a response calls ``owner`` or ``creator``).
_NON_USER_OBJECT_TYPES = frozenset(
    {"space", "page", "blogpost", "group", "role", "template", "folder"}
)
# Display-name-like keys of a raw Cloud user object that the model layer does
# not rename.
_PUBLIC_NAME_KEYS = frozenset({"publicName", "public_name", "nickname"})
_EXPLICIT_LOGIN_KEYS = ("username",)
# Fields that can carry a space key; "id" does for a space-type search hit
# that Confluence returned without a numeric space id.
_SPACE_KEY_FIELDS = frozenset(
    {
        "id",
        "space",
        "space_key",
        "spaceKey",
        "target_space_key",
        "destination_space_key",
    }
)


def _is_fallback_space_name(space: dict[str, Any]) -> bool:
    """Return whether a space name is only derived from the key.

    Partial space objects carry no real name (the page model fills in
    ``Space <key>``), so the owner's home-page title cannot be compared with
    it and every title in that personal space is masked.
    """
    name = space.get("name")
    key = space.get("key")
    if not isinstance(name, str) or not name.strip():
        return True
    return (
        name.strip() in {key, f"Space {key}"}
        or is_personal_space_key(name)
        or (name.startswith("Space ~"))
    )


#: Content types whose title a personal space can name after its owner.
_PAGE_CONTENT_TYPES = frozenset({"page", "blogpost"})


def _unexpanded_space_key(value: dict[str, Any]) -> str | None:
    """Return the space key of a content object whose space is not expanded.

    A v1 content object names its space as a key string or only by the path
    ``_expandable.space`` (``/rest/api/space/<key>``); a space object without
    a key counts as not expanded.
    """
    space = value.get("space")
    if isinstance(space, str):
        return space.strip() or None
    expandable = value.get("_expandable")
    if not isinstance(expandable, dict):
        return None
    path = expandable.get("space")
    if not isinstance(path, str):
        return None
    segment = path.split("?", 1)[0].split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    return unquote(segment).strip() or None


class ConfluenceIdentityAdapter:
    """Protect Confluence identities without scanning content bodies."""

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
            instance or os.getenv("CONFLUENCE_URL") or "confluence-default-instance"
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
        """Return a protected copy of structured Confluence identities."""
        if policy.service is not ToolService.CONFLUENCE:
            raise ValueError("Confluence adapter received a non-Confluence policy")
        value = bound_depth(value)
        token = begin_known_emails(
            collect_known_emails(
                value, current_identity.identifiers if current_identity else ()
            )
        )
        try:
            return self._walk(value, current_identity=current_identity)
        finally:
            reset_known_emails(token)

    def _walk(
        self,
        value: Any,
        *,
        current_identity: CurrentIdentity | None,
        field_name: str | None = None,
    ) -> Any:
        if isinstance(value, str):
            return mask_response_emails(scrub_personal_space_url(value))
        if isinstance(value, dict):
            original = value
            if is_personal_space_mapping(value):
                value = protect_personal_space_mapping(value)
            if self._is_user_search_wrapper(value):
                return self._transform_user_search(
                    value,
                    current_identity=current_identity,
                )
            if self._should_transform_user(value, field_name):
                return self._transform_user(
                    value,
                    current_identity=current_identity,
                )
            return self._protect_space_titles(
                original,
                field_name,
                {
                    key: self._walk_field(
                        key,
                        item,
                        current_identity=current_identity,
                    )
                    for key, item in value.items()
                },
            )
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
        if key in _SPACE_KEY_FIELDS and is_personal_space_key(value):
            return PERSONAL_SPACE_KEY_PLACEHOLDER
        form = _key_form(key)
        if form in _ACCOUNT_ID_SCALAR_KEYS or form in _PERSON_SCALAR_KEYS:
            return self._protect_person_value(
                value,
                current_identity=current_identity,
                treat_as_login=False,
            )
        if form in _LOGIN_LIST_KEYS and isinstance(value, list):
            return self._protect_person_list(
                value,
                current_identity=current_identity,
                treat_as_login=True,
                item_field="user",
            )
        if form in _PERSON_LIST_KEYS and isinstance(value, list):
            return self._protect_person_list(
                value,
                current_identity=current_identity,
                treat_as_login=False,
                item_field="user",
            )
        if form == "principals" and isinstance(value, list):
            return self._protect_person_list(
                value,
                current_identity=current_identity,
                treat_as_login=False,
                item_field="principal",
            )
        return self._walk(
            value,
            current_identity=current_identity,
            field_name=key,
        )

    def _protect_person_value(
        self,
        value: Any,
        *,
        current_identity: CurrentIdentity | None,
        treat_as_login: bool,
    ) -> Any:
        """Protect the value under a person key, whatever its type.

        A bare string or number is an identity of unknown type. A nested
        object is a user object; a list holds either.
        """
        if isinstance(value, str):
            return self._transform_scalar_identity(
                value,
                current_identity=current_identity,
                treat_as_login=treat_as_login,
            )
        if isinstance(value, int | float) and not isinstance(value, bool):
            return self._transform_scalar_identity(
                str(value),
                current_identity=current_identity,
                treat_as_login=False,
            )
        if isinstance(value, list):
            return self._protect_person_list(
                value,
                current_identity=current_identity,
                treat_as_login=treat_as_login,
                item_field="user",
            )
        if isinstance(value, dict):
            return self._walk(
                value, current_identity=current_identity, field_name="user"
            )
        return value

    def _protect_person_list(
        self,
        value: list[Any],
        *,
        current_identity: CurrentIdentity | None,
        treat_as_login: bool,
        item_field: str,
    ) -> list[Any]:
        return [
            (
                self._walk(
                    item,
                    current_identity=current_identity,
                    field_name=item_field,
                )
                if isinstance(item, dict)
                else self._protect_person_value(
                    item,
                    current_identity=current_identity,
                    treat_as_login=treat_as_login,
                )
            )
            for item in value
        ]

    @staticmethod
    def _protect_space_titles(
        original: dict[str, Any],
        field_name: str | None,
        result: dict[str, Any],
    ) -> dict[str, Any]:
        """Mask titles that a personal space names after its owner.

        The name of a personal space, the title of its home page and a
        space-type search hit are the owner's name by default. The home page
        is the first ancestor of every page below it and the depth-0 root of a
        page tree.
        """
        space = original.get("space")
        if (
            isinstance(space, dict)
            and not is_personal_space_mapping(space)
            and "key" in space
            and not is_resolved_space_key(space.get("key"))
            and isinstance(original.get("title"), str)
            and "title" in result
        ):
            # The space lookup failed (the key is the numeric space ID or
            # ``unknown``): the page may be a personal home page titled after
            # its owner, so the title is not shown.
            result["title"] = PERSONAL_SPACE_NAME_PLACEHOLDER
        if isinstance(space, dict) and is_personal_space_mapping(space):
            if (
                original.get("type") == "space"
                or _is_fallback_space_name(space)
                or title_names_space(original.get("title"), space.get("name"))
            ) and "title" in result:
                result["title"] = PERSONAL_SPACE_NAME_PLACEHOLDER
            ancestors = result.get("ancestors")
            if isinstance(ancestors, list) and ancestors:
                first = ancestors[0]
                if isinstance(first, dict) and "title" in first:
                    ancestors[0] = {
                        **first,
                        "title": PERSONAL_SPACE_NAME_PLACEHOLDER,
                    }
        if (
            not (isinstance(space, dict) and "key" in space)
            and original.get("type") in _PAGE_CONTENT_TYPES
            and isinstance(original.get("title"), str)
            and "title" in result
        ):
            # A raw v1 page without an expanded space (the ``container`` of an
            # attachment, for example) names its space only by key: the space
            # name is unknown, so the title is shown only when the space is
            # known and not personal. A container that names no space at all
            # is masked too.
            unexpanded_key = _unexpanded_space_key(original)
            if (
                field_name == "container"
                if unexpanded_key is None
                else is_personal_space_key(unexpanded_key)
                or not is_resolved_space_key(unexpanded_key)
            ):
                result["title"] = PERSONAL_SPACE_NAME_PLACEHOLDER
        pages = result.get("pages")
        if is_personal_space_key(original.get("space_key")) and isinstance(pages, list):
            result["pages"] = [
                (
                    {**page, "title": PERSONAL_SPACE_NAME_PLACEHOLDER}
                    if isinstance(page, dict)
                    and page.get("depth") == 0
                    and "title" in page
                    else page
                )
                for page in pages
            ]
        return result

    @staticmethod
    def _is_user_search_wrapper(value: dict[str, Any]) -> bool:
        return value.get("entity_type") == "user" and isinstance(
            value.get("user"), dict
        )

    def _transform_user_search(
        self,
        value: dict[str, Any],
        *,
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        raw_user = value["user"]
        transformed_user = self._transform_user(
            raw_user,
            current_identity=current_identity,
        )
        result = {
            key: self._walk(
                item,
                current_identity=current_identity,
                field_name=key,
            )
            for key, item in value.items()
            if key not in {"user", "title", "url"}
        }
        result["user"] = transformed_user
        result["title"] = self._safe_user_label(transformed_user)
        if "url" in value:
            result["url"] = None
        return result

    def _should_transform_user(
        self,
        value: dict[str, Any],
        field_name: str | None,
    ) -> bool:
        if set(value).intersection(_USER_SIGNATURE_KEYS):
            return True
        if field_name == "principal":
            # A space permission principal is ``{type, id}``; ``id`` is an
            # account ID unless the principal is a group or a role.
            principal_type = value.get("type")
            if (
                isinstance(principal_type, str)
                and principal_type.strip().casefold() in _NON_USER_PRINCIPAL_TYPES
            ):
                return False
            return isinstance(value.get("id"), str) and bool(value["id"].strip())
        if field_name not in _IDENTITY_FIELDS:
            return False
        object_type = value.get("type")
        if (
            isinstance(object_type, str)
            and object_type.strip().casefold() in _NON_USER_OBJECT_TYPES
        ):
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
        login = self._extract_login(value)
        local_id = self._extract_local_id(value)
        real_login = self._real_login(value)
        # Without a real login the string is no basis for a human/service
        # verdict by length: the class stays unknown.
        identity_class = (
            self._classifier.classify(real_login)
            if real_login is not None
            else IdentityClass()
        )
        is_current = current_identity is not None and current_identity.matches(
            login,
            local_id,
            *(value.get(key) for key in _EMAIL_KEYS),
        )
        if (
            real_login is not None
            and self._classifier.may_expose_service_display_name_and_login(
                identity_class
            )
        ):
            return self._service_user(
                value,
                identity_class=identity_class,
                is_current=is_current,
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
            elif key in _DISPLAY_KEYS or key in _PUBLIC_NAME_KEYS:
                result[key] = label
            elif key in _EMAIL_KEYS or key in _URL_KEYS:
                result[key] = None
            else:
                result[key] = self._walk_user_extra(
                    key,
                    result[key],
                    current_identity=current_identity,
                )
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
        current_identity: CurrentIdentity | None,
    ) -> dict[str, Any]:
        result = dict(value)
        login_key = self._login_key(value)
        for key in result:
            if (
                key in _LOGIN_KEYS
                or key in _LOCAL_ID_KEYS
                or key in _EMAIL_KEYS
                or key in _URL_KEYS
                or key in _PUBLIC_NAME_KEYS
            ) and key != login_key:
                result[key] = None
            elif key not in _DISPLAY_KEYS and key != login_key:
                result[key] = self._walk_user_extra(
                    key,
                    result[key],
                    current_identity=current_identity,
                )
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
        # read from a structured user object, so it never applies here, and
        # the length of the string gives no human or service verdict.
        login = value if treat_as_login else None
        identity_class = IdentityClass(
            affiliation=self._classifier.classify(login).affiliation
        )
        if current_identity is not None and current_identity.matches(value):
            return "You"
        return self._protected_identifier(
            login=login,
            local_id=None if treat_as_login else value,
            identity_class=identity_class,
        )

    def alias_for_login(self, login: str) -> str | None:
        """Return the pseudonymous alias for a login, or None without a stable alias."""
        identity_class = self._classifier.classify(login)
        alias = self._protected_identifier(
            login=login,
            local_id=None,
            identity_class=identity_class,
        )
        return None if alias.startswith("anon:") else alias

    def person_alias(self, text: str) -> str | None:
        """Return the current alias of a person a whole text names, or None."""
        return known_person_alias(
            self._person_index,
            ToolService.CONFLUENCE.value,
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
            ToolService.CONFLUENCE.value,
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
            ToolService.CONFLUENCE.value,
            self._instance,
            login=login,
            local_id=local_id,
            display_names=[
                value.get(key) for key in (*_DISPLAY_KEYS, *_PUBLIC_NAME_KEYS)
            ],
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
            "anon:confluence:user:"
            f"{identity_class.affiliation.value}:"
            f"{identity_class.actor_type.value}"
        )
        if self._config.mode is PrivacyMode.ANONYMIZE:
            return anonymous
        canonical = self._resolver.resolve(
            IdentitySource(
                connector=ToolService.CONFLUENCE.value,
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
                    service=ToolService.CONFLUENCE,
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

    def _walk_user_extra(
        self,
        key: str,
        value: Any,
        *,
        current_identity: CurrentIdentity | None,
    ) -> Any:
        """Protect the extra keys of a raw user object.

        Covers nested objects (a personal space) and the scalars under person
        keys: a service user keeps its clear-text login, but not a further
        account ID or name.
        """
        return self._walk_field(key, value, current_identity=current_identity)

    @staticmethod
    def _real_login(value: dict[str, Any]) -> str | None:
        """Return the login of a user object, or None when it has no real one.

        An explicit ``username`` counts. A ``name`` counts only without an
        account ID and when it differs from the display name: a Cloud user has
        no login, and a display name must not pass for one.
        """
        for key in _EXPLICIT_LOGIN_KEYS:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate
        name = value.get("name")
        if not isinstance(name, str) or not name.strip():
            return None
        if any(
            isinstance(value.get(key), str) and value[key].strip()
            for key in ("account_id", "accountId")
        ):
            return None
        if any(
            isinstance(value.get(key), str)
            and value[key].strip().casefold() == name.strip().casefold()
            for key in (*_DISPLAY_KEYS, *_PUBLIC_NAME_KEYS)
        ):
            return None
        return name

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
