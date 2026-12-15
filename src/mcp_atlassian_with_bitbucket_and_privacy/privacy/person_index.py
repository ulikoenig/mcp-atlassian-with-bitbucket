"""People the server pseudonymized recently, to recognize them in error texts.

An upstream error text can name a person in plain words, for example "Max
Mustermann has not approved yet". Whenever an adapter protects a person in a
response, it records the person's display name (in both orders, "Max
Mustermann" and "Mustermann, Max"), login, mail addresses and local id here.
A placeholder value that equals one of them, or a whole word sequence of a
text, can then be replaced by that person's alias.

The index keeps no alias: the adapter derives it again in the current rotation
epoch, so a replacement never outlives the daily alias rotation. Entries live
only in memory, 24 hours after a person was last seen and at most 10,000
people (the least recently seen go first). A name that belongs to two people
is ambiguous: it is recognized as a person but resolved to no alias.
"""

from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

DEFAULT_TTL_SECONDS = 24 * 60 * 60
DEFAULT_MAX_PERSONS = 10_000
#: Shorter names and logins would match ordinary words.
MIN_KEY_LENGTH = 3

_PersonId = tuple[str, str]
_Scope = tuple[str, str]
#: Result of a lookup: the login and local id the alias derives from.
Person = tuple[str | None, str | None]
AliasFor = Callable[[str | None, str | None], str | None]


def normalize_name(text: str) -> str:
    """Return ``text`` case-folded, every whitespace run as one space."""
    return " ".join(text.split()).casefold()


def name_variants(display_name: str) -> set[str]:
    """Return a display name in both orders: "first last" and "last, first"."""
    name = normalize_name(display_name)
    variants = {name}
    if "," in name:
        last, _, first = name.partition(",")
        if last.strip() and first.strip():
            variants.add(f"{first.strip()} {last.strip()}")
    else:
        parts = name.split(" ")
        if len(parts) >= 2:
            variants.add(f"{parts[-1]}, {' '.join(parts[:-1])}")
    return {variant for variant in variants if len(variant) >= MIN_KEY_LENGTH}


@dataclass
class _Person:
    login: str | None
    local_id: str | None
    scope: _Scope
    keys: set[str] = field(default_factory=set)
    last_seen: float = 0.0


class PersonIndex:
    """Bounded, expiring index of recently protected people."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] | None = None,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        max_persons: int = DEFAULT_MAX_PERSONS,
    ) -> None:
        if max_persons < 1:
            raise ValueError("PersonIndex max_persons must be positive")
        self._clock = clock or time.monotonic
        self._ttl = ttl_seconds
        self._max_persons = max_persons
        self._persons: OrderedDict[tuple[_Scope, _PersonId], _Person] = OrderedDict()
        self._keys: dict[_Scope, dict[str, tuple[_Scope, _PersonId] | None]] = {}
        # Keys of two people, and when they were last seen ambiguous.
        self._ambiguous: OrderedDict[tuple[_Scope, str], float] = OrderedDict()
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            self._expire(self._clock())
            return len(self._persons)

    def observe(
        self,
        service: str,
        instance: str,
        *,
        login: str | None,
        local_id: str | None,
        display_names: Iterable[object] = (),
        emails: Iterable[object] = (),
    ) -> None:
        """Record a person whose alias derives from ``login`` and ``local_id``.

        Args:
            service: ``jira``, ``bitbucket`` or ``confluence``.
            instance: The service instance the person belongs to.
            login: The login the alias derives from, if any.
            local_id: The local id the alias derives from, if any.
            display_names: Display names of the person.
            emails: Mail addresses of the person.
        """
        login = login.strip() if isinstance(login, str) and login.strip() else None
        local_id = (
            local_id.strip() if isinstance(local_id, str) and local_id.strip() else None
        )
        if login is None and local_id is None:
            return
        keys: set[str] = set()
        for name in display_names:
            if isinstance(name, str):
                keys |= name_variants(name)
        for value in (login, local_id, *emails):
            if isinstance(value, str):
                key = normalize_name(value)
                if len(key) >= MIN_KEY_LENGTH:
                    keys.add(key)
        if not keys:
            return
        scope: _Scope = (service, instance.strip().rstrip("/").casefold())
        person_id: _PersonId = ((login or "").casefold(), local_id or "")
        now = self._clock()
        with self._lock:
            self._expire(now)
            entry_key = (scope, person_id)
            person = self._persons.pop(entry_key, None)
            if person is None:
                person = _Person(login=login, local_id=local_id, scope=scope)
            person.last_seen = now
            self._persons[entry_key] = person
            scoped = self._keys.setdefault(scope, {})
            for key in keys:
                owner = scoped.get(key, entry_key)
                if owner == entry_key and (scope, key) not in self._ambiguous:
                    scoped[key] = entry_key
                    person.keys.add(key)
                else:
                    scoped[key] = None
                    self._ambiguous.pop((scope, key), None)
                    self._ambiguous[(scope, key)] = now
            while len(self._persons) > self._max_persons:
                _, oldest = self._persons.popitem(last=False)
                self._forget(oldest)
            while len(self._ambiguous) > self._max_persons:
                (old_scope, old_key), _ = self._ambiguous.popitem(last=False)
                self._keys.get(old_scope, {}).pop(old_key, None)

    def lookup(self, service: str, instance: str, text: str) -> Person | None:
        """Return the person a whole text names, or None.

        An ambiguous name gives None as well; use ``is_person`` to tell it
        from a text that names no known person.
        """
        found = self._find(service, instance, text)
        return found if isinstance(found, tuple) else None

    def is_person(self, service: str, instance: str, text: str) -> bool:
        """Return whether a whole text names a known person, ambiguous or not."""
        return self._find(service, instance, text) is not False

    def replace(
        self,
        service: str,
        instance: str,
        text: str,
        alias_for: AliasFor,
        *,
        unresolved: str,
    ) -> str:
        """Replace each known person named in ``text`` as a whole word sequence.

        Args:
            service: The service of the text.
            instance: The service instance of the text.
            text: The text.
            alias_for: Derives the alias from a login and a local id.
            unresolved: Replacement for an ambiguous name or one without alias.

        Returns:
            The text with every known person replaced.
        """
        folded = normalize_name(text)
        scope: _Scope = (service, instance.strip().rstrip("/").casefold())
        with self._lock:
            self._expire(self._clock())
            candidates = [
                (key, self._persons.get(owner) if owner is not None else None)
                for key, owner in self._keys.get(scope, {}).items()
                if key in folded
            ]
        if not candidates:
            return text
        people = dict(candidates)
        # One pass over the text, longest names first, so that an inserted
        # alias is never searched again.
        spelled = "|".join(
            re.escape(key).replace("\\ ", "\\s+")
            for key in sorted(people, key=len, reverse=True)
        )
        pattern = re.compile(rf"(?<![\w.@-])(?:{spelled})(?![\w@-])", re.IGNORECASE)

        def replacement(match: re.Match[str]) -> str:
            person = people.get(normalize_name(match.group(0)))
            alias = (
                alias_for(person.login, person.local_id) if person is not None else None
            )
            return alias or unresolved

        return pattern.sub(replacement, text)

    def _find(self, service: str, instance: str, text: str) -> Person | None | bool:
        """Return the person, None if ambiguous, or False if unknown."""
        key = normalize_name(text)
        if len(key) < MIN_KEY_LENGTH:
            return False
        scope: _Scope = (service, instance.strip().rstrip("/").casefold())
        with self._lock:
            self._expire(self._clock())
            scoped = self._keys.get(scope, {})
            if key not in scoped:
                return False
            owner = scoped[key]
            if owner is None:
                return None
            person = self._persons.get(owner)
            if person is None:
                return False
            return (person.login, person.local_id)

    def _expire(self, now: float) -> None:
        while self._persons:
            person = next(iter(self._persons.values()))
            if now - person.last_seen < self._ttl:
                break
            self._persons.popitem(last=False)
            self._forget(person)
        while self._ambiguous:
            (scope, key), seen = next(iter(self._ambiguous.items()))
            if now - seen < self._ttl:
                break
            self._ambiguous.popitem(last=False)
            self._keys.get(scope, {}).pop(key, None)

    def _forget(self, person: _Person) -> None:
        scoped = self._keys.get(person.scope, {})
        for key in person.keys:
            owner = scoped.get(key)
            if owner is not None and self._persons.get(owner) is None:
                scoped.pop(key, None)


def known_person_alias(
    index: PersonIndex | None,
    service: str,
    instance: str,
    text: str,
    alias_for: AliasFor,
) -> str | None:
    """Return the alias of the person a whole text names, or None."""
    if index is None:
        return None
    found = index.lookup(service, instance, text)
    if found is None:
        return None
    return alias_for(*found)
