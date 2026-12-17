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

The upstream decides which names it reports, so the index is bounded
independently of them: a key longer than ``MAX_KEY_LENGTH`` is not recorded
(nor a person whose login or local id is longer), a person keeps at most
``MAX_KEYS_PER_PERSON`` keys (further ones are refused), and all scopes
together hold at most ``max_keys`` keys (the least recently seen people go
first). ``replace`` looks a text up word sequence by word sequence instead of
scanning the index, so its work depends on the text alone; a text longer than
``MAX_REPLACE_TEXT_LENGTH``, naming more than ``MAX_CANDIDATES`` keys or
needing more than ``MAX_LOOKUPS`` lookups is withheld as a whole.

Each entry belongs to the caller binding of the tool call that saw it: the
caller's credentials and the upstream they were sent to. A lookup only finds
people seen by the same caller binding, so one caller can neither learn nor
change what the index holds for another.
"""

from __future__ import annotations

import re
import threading
import time
from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .alias_roundtrip import current_alias_caller_key

DEFAULT_TTL_SECONDS = 24 * 60 * 60
DEFAULT_MAX_PERSONS = 10_000
#: Shorter names and logins would match ordinary words.
MIN_KEY_LENGTH = 3
#: Longer names, logins and mail addresses are not recorded.
MAX_KEY_LENGTH = 128
#: Further keys of a person are refused.
MAX_KEYS_PER_PERSON = 16
#: Keys of all people in all scopes together.
DEFAULT_MAX_KEYS = 100_000
#: A longer text is withheld by ``replace`` as a whole.
MAX_REPLACE_TEXT_LENGTH = 1_000
#: A text naming more keys is withheld by ``replace`` as a whole.
MAX_CANDIDATES = 64
#: A text needing more lookups of word sequences is withheld by ``replace``.
MAX_LOOKUPS = 10_000

#: A character before a key that makes it part of a longer word or address.
_BEFORE_KEY = re.compile(r"[\w.@-]")
#: A character after a key that makes it part of a longer word or address.
_AFTER_KEY = re.compile(r"[\w@-]")

_PersonId = tuple[str, str]
#: Service, instance and the caller binding of the tool call.
_Scope = tuple[str, str, str]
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
    return {
        variant
        for variant in variants
        if MIN_KEY_LENGTH <= len(variant) <= MAX_KEY_LENGTH
    }


def _key_spans(text: str) -> tuple[str, list[int], list[int]]:
    """Return the normalized text and where a key may start and end in it.

    The normalized text equals ``normalize_name(text)``. A key may start
    where the original character before it is no word, ``.``, ``@`` or ``-``
    character, and end where the original character after it is no word,
    ``@`` or ``-`` character, as the pattern in ``PersonIndex.replace``
    requires.
    """
    parts: list[str] = []
    starts: list[int] = []
    ends: list[int] = []
    position = 0
    space = False
    last = len(text) - 1
    for index, char in enumerate(text):
        if char.isspace():
            space = bool(parts)
            continue
        if space:
            parts.append(" ")
            position += 1
            space = False
        if index == 0 or not _BEFORE_KEY.match(text[index - 1]):
            starts.append(position)
        folded = char.casefold()
        parts.append(folded)
        position += len(folded)
        if index == last or not _AFTER_KEY.match(text[index + 1]):
            ends.append(position)
    return "".join(parts), starts, ends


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
        max_keys: int = DEFAULT_MAX_KEYS,
        caller_key: Callable[[str, str], str] | None = None,
    ) -> None:
        if max_persons < 1:
            raise ValueError("PersonIndex max_persons must be positive")
        if max_keys < MAX_KEYS_PER_PERSON:
            message = f"PersonIndex max_keys must be at least {MAX_KEYS_PER_PERSON}"
            raise ValueError(message)
        self._clock = clock or time.monotonic
        self._caller_key = caller_key or current_alias_caller_key
        self._ttl = ttl_seconds
        self._max_persons = max_persons
        self._max_keys = max_keys
        self._key_count = 0
        self._persons: OrderedDict[tuple[_Scope, _PersonId], _Person] = OrderedDict()
        self._keys: dict[_Scope, dict[str, tuple[_Scope, _PersonId] | None]] = {}
        # Keys of two people, and when they were last seen ambiguous.
        self._ambiguous: OrderedDict[tuple[_Scope, str], float] = OrderedDict()
        # How many keys of a scope begin with each first MIN_KEY_LENGTH
        # characters; ``replace`` only looks further where one does.
        self._heads: dict[_Scope, Counter[str]] = {}
        self._lock = threading.Lock()

    def _scope(self, service: str, instance: str) -> _Scope:
        """Return the scope of the running tool call's caller binding."""
        return (
            service,
            instance.strip().rstrip("/").casefold(),
            self._caller_key(service, instance),
        )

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
        if len(login or "") > MAX_KEY_LENGTH or len(local_id or "") > MAX_KEY_LENGTH:
            return
        # Ordered, so that the keys a person keeps at the limit do not depend
        # on hashing: login, local id and mail addresses first.
        keys: dict[str, None] = {}
        for value in (login, local_id, *emails):
            if isinstance(value, str):
                key = normalize_name(value)
                if MIN_KEY_LENGTH <= len(key) <= MAX_KEY_LENGTH:
                    keys[key] = None
        for name in display_names:
            if isinstance(name, str):
                keys.update(dict.fromkeys(sorted(name_variants(name))))
        if not keys:
            return
        scope = self._scope(service, instance)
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
                if key not in person.keys and len(person.keys) >= MAX_KEYS_PER_PERSON:
                    continue
                owner = scoped.get(key, entry_key)
                if owner == entry_key and (scope, key) not in self._ambiguous:
                    self._set_key(scope, key, entry_key)
                    if key not in person.keys:
                        person.keys.add(key)
                        self._key_count += 1
                else:
                    self._set_key(scope, key, None)
                    self._ambiguous.pop((scope, key), None)
                    self._ambiguous[(scope, key)] = now
            while len(self._persons) > self._max_persons or (
                self._key_count > self._max_keys and len(self._persons) > 1
            ):
                _, oldest = self._persons.popitem(last=False)
                self._forget(oldest)
            while len(self._ambiguous) > self._max_persons:
                (old_scope, old_key), _ = self._ambiguous.popitem(last=False)
                self._drop_key(old_scope, old_key)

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
        all_callers: bool = False,
    ) -> str:
        """Replace each known person named in ``text`` as a whole word sequence.

        Args:
            service: The service of the text.
            instance: The service instance of the text.
            text: The text.
            alias_for: Derives the alias from a login and a local id.
            unresolved: Replacement for an ambiguous name or one without alias.
            all_callers: Also use the people every other caller saw; a name
                two of them know as different people is ambiguous. Only for
                text that never reaches a caller.

        Returns:
            The text with every known person replaced, or ``unresolved``
            for a text longer than ``MAX_REPLACE_TEXT_LENGTH``, naming more than
            ``MAX_CANDIDATES`` keys or needing more than ``MAX_LOOKUPS``
            lookups.
        """
        if len(text) > MAX_REPLACE_TEXT_LENGTH:
            return unresolved
        folded, starts, ends = _key_spans(text)
        scope = self._scope(service, instance)
        people: dict[str, _Person | None] = {}
        lookups = 0
        with self._lock:
            self._expire(self._clock())
            scopes = (
                [other for other in self._keys if other[:2] == scope[:2]]
                if all_callers
                else [scope]
            )
            for other in scopes:
                scoped = self._keys.get(other)
                if not scoped:
                    continue
                heads = self._heads.get(other, Counter())
                for start in starts:
                    if folded[start : start + MIN_KEY_LENGTH] not in heads:
                        continue
                    first = bisect_left(ends, start + MIN_KEY_LENGTH)
                    stop = bisect_right(ends, start + MAX_KEY_LENGTH)
                    lookups += stop - first
                    if lookups > MAX_LOOKUPS:
                        return unresolved
                    for end in ends[first:stop]:
                        key = folded[start:end]
                        if key not in scoped:
                            continue
                        owner = scoped[key]
                        person = self._persons.get(owner) if owner is not None else None
                        if key in people:
                            # A name two callers know as different people
                            # (or one that is ambiguous) resolves to no one.
                            known = people[key]
                            same = (
                                known is not None
                                and person is not None
                                and (known.login, known.local_id)
                                == (person.login, person.local_id)
                            )
                            if not same:
                                people[key] = None
                            continue
                        if len(people) >= MAX_CANDIDATES:
                            return unresolved
                        people[key] = person
        if not people:
            return text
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
        scope = self._scope(service, instance)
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
            self._drop_key(scope, key)

    def _forget(self, person: _Person) -> None:
        self._key_count -= len(person.keys)
        scoped = self._keys.get(person.scope, {})
        for key in person.keys:
            owner = scoped.get(key)
            if owner is not None and self._persons.get(owner) is None:
                self._drop_key(person.scope, key)

    def _set_key(
        self, scope: _Scope, key: str, owner: tuple[_Scope, _PersonId] | None
    ) -> None:
        scoped = self._keys.setdefault(scope, {})
        if key not in scoped:
            self._heads.setdefault(scope, Counter())[key[:MIN_KEY_LENGTH]] += 1
        scoped[key] = owner

    def _drop_key(self, scope: _Scope, key: str) -> None:
        """Remove a key, and the scope with its last key."""
        scoped = self._keys.get(scope)
        if scoped is None or key not in scoped:
            return
        del scoped[key]
        heads = self._heads[scope]
        head = key[:MIN_KEY_LENGTH]
        heads[head] -= 1
        if heads[head] <= 0:
            del heads[head]
        if not scoped:
            # Each caller has a scope of its own; an empty one must not stay.
            del self._keys[scope]
            self._heads.pop(scope, None)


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
