# Structured Identity Privacy

The server can protect structured Jira, Confluence, and Bitbucket identities
before a tool response leaves the FastMCP boundary. The feature is opt-in:
`MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE=off` is the default and preserves existing
behavior.

The implementation supports two active modes:

- `anonymize`: replace identities with stable category labels for the response;
- `pseudonymize`: emit HMAC-based aliases that are stable within a configured
  UTC-aligned rotation period.

Pseudonymization reduces direct identity exposure, but it is not a guarantee
that data is legally anonymous. Classification rules, stable aliases, response
content, and deployment context may still permit re-identification.

## Quick Start

Generate a random key as Base64 text and keep the file outside version control:

```bash
python -c "import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())" \
  > identity-privacy.key
chmod 600 identity-privacy.key
```

Create a private policy file:

```json
{
  "human_username_max_length": 8,
  "expose_service_display_name_and_login": false,
  "internal_logins": ["employee1"],
  "external_login_patterns": ["^customer-"],
  "jira_identity_text_rules": [
    {
      "field_id": "customfield_12345",
      "patterns": ["owner=(?P<identity>[a-z0-9._-]+)"]
    }
  ]
}
```

Enable pseudonymization:

```env
MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE=pseudonymize
MCP_ATLASSIAN_IDENTITY_POLICY_FILE=/run/secrets/identity-policy.json
MCP_ATLASSIAN_PSEUDONYM_KEY_FILE=/run/secrets/identity-privacy.key
MCP_ATLASSIAN_PSEUDONYM_CORRELATION_SCOPE=deployment
MCP_ATLASSIAN_PSEUDONYM_CORRELATION_DOMAIN=my-mcp-deployment
MCP_ATLASSIAN_PSEUDONYM_ROTATION_HOURS=24
MCP_ATLASSIAN_IDENTITY_SELF_IDENTIFICATION_ENABLED=true
MCP_ATLASSIAN_IDENTITY_ALIAS_ROUNDTRIP_ENABLED=false
MCP_ATLASSIAN_UNSTRUCTURED_CONTENT_POLICY=allow
MCP_ATLASSIAN_IDENTITY_UPSTREAM_ERROR_DETAILS_ENABLED=true
MCP_ATLASSIAN_IDENTITY_ERROR_TEMPLATES_FILE=/run/secrets/error-templates.json
MCP_ATLASSIAN_IDENTITY_UNMATCHED_ERROR_STORE=/home/app/data/unmatched-errors.sqlite
```

`anonymize` mode does not require a key or correlation domain.
`pseudonymize` mode requires exactly one of
`MCP_ATLASSIAN_PSEUDONYM_KEY` and
`MCP_ATLASSIAN_PSEUDONYM_KEY_FILE`, or a versioned
`MCP_ATLASSIAN_PSEUDONYM_KEYRING_FILE`.

## Configuration

| Variable | Default | Behavior |
|----------|---------|----------|
| `MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE` | `off` | `off`, `anonymize`, or `pseudonymize` |
| `MCP_ATLASSIAN_IDENTITY_POLICY_FILE` | none | Validated JSON policy; invalid policies stop startup |
| `MCP_ATLASSIAN_PSEUDONYM_KEY` | none | Base64 key that decodes to at least 32 bytes |
| `MCP_ATLASSIAN_PSEUDONYM_KEY_FILE` | none | Path to a file containing the Base64 key |
| `MCP_ATLASSIAN_PSEUDONYM_KEYRING_FILE` | none | Versioned JSON keyring; mutually exclusive with direct and single-file keys |
| `MCP_ATLASSIAN_PSEUDONYM_CORRELATION_SCOPE` | `deployment` | `deployment`, `connector`, or `instance` |
| `MCP_ATLASSIAN_PSEUDONYM_CORRELATION_DOMAIN` | none | Required when pseudonymizing at deployment scope |
| `MCP_ATLASSIAN_PSEUDONYM_ROTATION_HOURS` | `24` | Unix-aligned UTC periods from 1 to 24 hours in `pseudonymize` mode, so that no alias reaching a caller stays stable for longer than a day; a longer period stops startup |
| `MCP_ATLASSIAN_IDENTITY_SELF_IDENTIFICATION_ENABLED` | `true` | Marks the caller without restoring raw identity data |
| `MCP_ATLASSIAN_IDENTITY_ALIAS_ROUNDTRIP_ENABLED` | `false` | Resolve caller- and tenant-bound aliases in supported writes; requires `pseudonymize` |
| `MCP_ATLASSIAN_UNSTRUCTURED_CONTENT_POLICY` | `allow` | `allow` or `deny` explicitly registered raw outputs |
| `MCP_ATLASSIAN_IDENTITY_UPSTREAM_ERROR_DETAILS_ENABLED` | `true` | Pass the error texts of a failed upstream answer on, each only through a closed template as described in [Upstream Errors](#upstream-errors); `false` names only the HTTP status |
| `MCP_ATLASSIAN_IDENTITY_ERROR_TEMPLATES_FILE` | none | JSON file with error templates in addition to the built-in ones; an invalid file stops startup |
| `MCP_ATLASSIAN_IDENTITY_UNMATCHED_ERROR_STORE` | none | SQLite file that records upstream error texts without template, protected, for the operator; none logs them |

Aliases do not include the tool name. At deployment scope, the same exact
normalized login can therefore receive the same alias across Jira, Confluence,
and Bitbucket during one rotation period. If no login is available, the
fallback identity is connector- and instance-local.

The user search tools `jira_search_assignable_users` and
`confluence_search_user` match free text against real names, logins and
email addresses. Together with stable aliases they would reveal which alias
belongs to which person, so both refuse every query while identity privacy is
active. Use the aliases returned by other tools instead.
The refusal is enforced twice: in the tool and in the Confluence client, so
neither the Server/DC group scan nor the Cloud CQL user search can be
reached with a name fragment in this mode.

Changing a single master key changes aliases immediately. A versioned keyring
supports a controlled transition:

```json
{
  "version": 1,
  "active": {
    "id": "2026-10",
    "key": "<base64 key>"
  },
  "previous": [
    {
      "id": "2026-09",
      "key": "<base64 predecessor key>"
    }
  ]
}
```

Key IDs must contain 1-32 ASCII letters, digits, dots, underscores, or hyphens.
At most four predecessor keys are accepted. Keyring-based output uses
`pid:v2:<key-id>:<token>`, making the active key version observable without
revealing key material.

To rotate:

1. generate a new random active key and key ID;
2. move the previous active entry into `previous`;
3. deploy the same keyring to every replica;
4. keep the predecessor only for the approved transition period;
5. remove it to make its aliases fail closed.

Daily UTC alias epochs are still calculated independently. A predecessor key
does not add grace around the daily boundary. For alias roundtrip, a predecessor
alias is accepted only after the current process has observed and registered
the corresponding identity.

## Alias Roundtrip for Identity Writes

`MCP_ATLASSIAN_IDENTITY_ALIAS_ROUNDTRIP_ENABLED=true` allows aliases returned
by a read tool to be used in supported writes:

- Jira issue assignee fields and dedicated assignment;
- Jira watcher add/remove;
- Bitbucket pull-request reviewers and default reviewers.

The resolver stores the real writable identifier only in process memory until
the current alias epoch ends. Each entry is bound to:

- the Atlassian service;
- the effective instance/tenant;
- a one-way caller fingerprint derived from request credentials or the
  validated current identity.

An alias observed by another caller or tenant, an unknown alias, and an alias
from an expired rotation epoch are rejected fail closed. Raw identifiers are
never returned by the resolver or written to logs.

The cache is intentionally not persisted or shared between replicas. A write
that lands on a different replica from the preceding read is rejected rather
than resolved from another caller's state. Deployments that enable roundtrip
must use request affinity or a single replica until a dedicated shared,
encrypted alias store is configured.

## Policy File

The policy separates two classifications:

- affiliation: `internal`, `external`, or `unknown`;
- actor type: `human`, `service`, or `unknown`.

Supported policy fields:

| Field | Purpose |
|-------|---------|
| `human_username_max_length` | Logins at or below the threshold are human; longer logins are service accounts |
| `expose_service_display_name_and_login` | Allow only a classified service account's display name and selected login to remain clear |
| `internal_logins` / `external_logins` | Exact, case-insensitive normalized logins |
| `internal_login_patterns` / `external_login_patterns` | Case-insensitive regular expressions |
| `jira_identity_text_rules` | Explicit Jira custom text fields whose selected identity spans are protected |

The secure defaults leave both classifications `unknown` and do not expose
service names or logins. A length threshold is a deployment-specific heuristic:
if it classifies a human as a service account while the clear-text exception is
enabled, that human login and display name may be exposed.

In Jira, the clear-text exception applies only to a structured user object that carries
a real login key (`username`, `userName`, `login`, or a `name` that differs from
the display name and has no account ID next to it). A bare string such as an
assignee, reviewer or watcher value, a custom-field value or a text-rule match
has an unknown type: it may be a login, a display name or an account ID, so it
is always protected, whatever its length. A Cloud service account has an
account ID but no login, so the exception does not reach it.

In Bitbucket, the clear-text exception applies only to the login of a real
account: a Cloud workspace or team `username`, or a Server/DC `name` that sits
beside an account `slug` or `id` and without a Cloud `uuid` or account ID (a
Cloud workspace has a free-text `name`). Only the selected login stays clear;
other name keys of the object are nulled. An unmapped Server/DC git identity
(`{name, emailAddress}` in a commit `author` or `committer`) carries a free-text
name, and the Cloud `nickname` is user-editable; neither is a login, so both
are pseudonymised whatever their length and never labelled `service`. Bare
strings (`author`, `reviewers`) never use the exception and get no human or
service label from their length. A list of identity strings under `tagger`,
`author`, `committer` or another identity key is protected like `reviewers`.

A Cloud repository object without `owner` (the fork source of a pull request,
the repository of a pipeline or a webhook) has its workspace hidden in
`full_name` and in its links when another object of the same response names the
same person (login, nickname or slug) or when the policy lists the workspace
as a person's login. A workspace that neither the response nor the policy ties
to a person stays readable, because a stub alone cannot tell a team workspace
from a personal one; a personal workspace whose slug differs from every other
name in the response and is not in the policy is therefore not recognised.

The Cloud git-identity wrapper (`{type: "author", raw: "Name <email>", user}`)
is protected under `author`, `committer`, `tagger` and any other key (also
inside lists): its `raw` string is replaced by the pseudonymised label of
`user`, or pseudonymised itself when `user` is absent. Under other keys it is
recognised by `type: "author"`, a `user` object beside `raw`, or a `raw` of the
form `Name <user@host>`. An object that carries `markup` or `html` beside `raw`
under another key is comment or summary text and is not touched.

In Confluence, the exception applies only to a structured user object with a
real login: a `username`, or a `name` that has no account ID beside it and
differs from the display name. Bare strings (restriction `users`, account IDs)
are always protected. Cloud account IDs are also protected where they travel
without a user object: the `id` of a space-permission `principal` of type user
(group and role principals stay readable) and the v2 scalars `authorId`,
`ownerId`, `lastOwnerId`, `creatorId` and `resolutionLastModifierId`, for
example in `version` objects of attachment listings. They get the same alias as
a user object of the same account.

The same holds for the other person keys of a Confluence response, compared
without case, underscores and hyphens: the ID scalars `userId`, `assigneeId`,
`reporterId`, `createdById`, `lastModifiedById` and their relatives; the name
scalars `createdBy`, `lastModifiedBy`, `modifiedBy`, `updatedBy`, `resolvedBy`,
`creator`, `owner`, `lastOwner`, `assignee` and `reporter` (a string there is an
identity of unknown type); objects under these keys (read as user objects,
unless their `type` is `space`, `page`, `group` or similar); and
the lists `accountIds`, `userKeys`, `userIds`, `usernames`, `watchers`,
`contributors`, `principals` (user principals only) and similar. A number or a
nested object under an ID key is protected like a string. A bare string never
gets a human or service label from its length (`anon:...:unknown` in anonymize
mode). A service user object keeps its clear-text login, but a further person
scalar inside it is protected like anywhere else.

Each Jira text rule must select exactly one `field_id` or
`field_name_pattern`. Every replacement regex must contain a named
`(?P<identity>...)` group. Exact field IDs take precedence over name patterns.
Invalid rules fail startup; overlapping identity spans block the response.
Unconfigured free-text fields are not scanned.

## Response Contract

When active, the final response guard:

- transforms structured identity objects and identity-bearing lists;
- removes or replaces email addresses, account IDs, keys, UUIDs, profile URLs,
  avatar URLs, and identity links;
- adds `identity_class` with affiliation and actor type;
- can mark the authenticated caller as `is_current_user: true` and `You`;
- applies the same transformed value to MCP text and structured response
  channels;
- leaves tool inputs and internal Atlassian API requests unchanged.

Registered raw and mixed tools follow an explicit policy. Bitbucket blame and
compare responses are JSON: author, committer, and other identity fields are
pseudonymized, while source lines and diff content stay unchanged. The same holds
for `bitbucket_get_pull_request_diff` and `bitbucket_search_code` on Server/DC,
whose JSON (search hits with repository owners, the `save_to_file` metadata with its
server-local path) is parsed and protected; the Server/DC diff is requested without
embedded comments, and a plain-text diff is returned unchanged. Confluence page
mentions, profile macros, and Jira `[~login]` mentions are replaced by the alias for
the login; without a stable alias, or for mentions that carry only an internal key,
they become the neutral placeholder `@Nutzer`. Jira mentions are rewritten in every
string of every Jira tool response (search, board, sprint and queue results, created
and moved issues, environment, worklog and custom text fields, changelog values), not
only in the text of `jira_get_issue`; `[~...]` forms that carry a colon or a different
letter case are replaced as well. Rendered (view format) mention markup is
replaced too: user-link anchors and profile cards (`confluence-userlink`,
`user-mention`, user data attributes, profile links) in Confluence HTML become
the alias or `@Nutzer` with their text, href and data attributes, and ADF
mention nodes in Jira comments, worklogs and raw ADF values become `@Nutzer`. So do
smart links (`inlineCard`) and link texts that point at a profile page, and an ADF
document that a string field carries as JSON text is inspected the same way, also when
the JSON follows prose (every ADF-looking `{"type":...` or `[{"type":...` start is tried,
at most 64 failed tries per string, after which the rest of the text becomes `@Nutzer`;
JSON escaped inside another string literal after prose is not found). A smart link that declares a person (`data["@type"]` such as `Person`) or that
shows only `data.name` without any URL becomes `@Nutzer` too (fail closed: an unresolved
card with only a title is hidden as well). Jira text cleaning also replaces rendered user anchors and links to profile pages
(`ViewProfile.jspa` with `name`, `key` or `userkey`, Cloud `/people/<account ID>` and
`/jira/people/...`; HTML, Markdown, wiki link or bare URL) by the alias or `@Nutzer`;
plain `@name` text without a link cannot be recognised and stays.
E-mail addresses in text follow the same line as names: free text is not scanned, so
a bare address in prose stays unless it is tied to an identity. Two structured cases
are protected. First, the target of a `mailto:` link is an address by definition: a
rendered anchor in Jira and Confluence text, a Markdown or wiki link, an autolink, a
bare `mailto:` URL, an ADF link mark and an ADF smart link (`inlineCard`, `blockCard`,
`embedCard`) lose the address, further recipients and query (subject, cc) and show
`[E-Mail-Adresse]`; the label of the link stays, except an address that the target
names, which is replaced wherever it appears in the same text. Second, an address
that the same Jira or Confluence response gives as the `email` or `emailAddress` of a
user (or that is an identifier of the caller) is replaced by `[E-Mail-Adresse]` in
every string of that response, whatever the letter case; an address that merely
contains it (`joann@...` for `ann@...`) is not touched. The set belongs to one
response and is not kept between calls. Not covered: bare addresses of other people
in prose, addresses written with HTML entities or spelled out, Bitbucket text, and
the raw Confluence storage format (`convert_to_markdown=false`), except for the
known-address replacement above.
A Jira user object loses every link or picture of the person, whatever the key is
called: a key whose name holds `avatar`, `link`, `href`, `url`, `profile`, `photo`, `icon`, `image`, `thumb`
or `picture` (dev-status `avatar`, JSM `_links`) becomes `null`, and so does any
other value that is nothing but an absolute URL. Those URLs embed the login, the
account ID or an e-mail hash. `jira_get_issue_development_info` and
`jira_get_issues_development_info` also omit the raw `detail` objects of the
connected dev tool; the extracted `pullRequests`, `branches`, `commits` and
`repositories` lists carry the same information. In those lists the `url`,
`repositoryUrl`, `avatar`, `createPullRequestUrl` and `repository` values of a
personal repository can still name its owner: every author and reviewer of the
response is replaced there by the same alias the field gets, wherever it is a whole
path segment (never inside the host or a longer word; a repository that happens to be
named like an author is replaced too; the first segment of an `owner/name` repository
value counts), and the login behind
`/users/<login>`, `~<login>` or `%7E<login>` is replaced even when no identity of the
response owns it (a personal repository need not be authored by its owner; a
`/users/<x>/` path on a host that means no person by it is replaced too, noise accepted).
Not covered: an owner login without a `users`/`~` marker (`github.com/<login>/repo`,
`bitbucket.org/<login>/repo`) when that person is neither author nor reviewer in the
same response.
Any object with a non-empty `name` and a key holding `avatar`, `gravatar`, `photo`,
`picture` or `portrait` is protected as a user under any field name (`committer`,
`contributor`, ...); this is a fail-closed guess, so other entities with such a shape
become pseudonymized persons. Project, status-like and dev-info repository entries are
excluded by field name. Responses nested deeper than 100 levels of objects and lists
have the deeper subtrees replaced by `[withheld: nested too deeply]`; this guard
(`privacy/depth.py`) runs for Jira, Confluence and Bitbucket results alike. JSON
text that is too deep for the parser, and a structured channel nested too deeply,
are withheld as a whole (the text and the structured channel both carry the same
marker); the raw content is never returned.
The `epic_summary` section of `jira_get_issue` groups child issues by
assignee: its `by_assignee` and `assignee_names` maps are keyed by the protected
identifier (or `You` for the caller) instead of the account ID or display name,
and `assignee_names` carries the protected display label; the `unassigned` bucket
is unchanged. In anonymize mode buckets that share one placeholder are merged by
adding their counts. The compact `children` rows (`include_children`) carry the
bucket key as `assignee_key`; the adapter replaces the row's `assignee` by the
protected form of that key (so it equals the bucket key of the same person, or
`You`) and drops `assignee_key`. Changelog items (`jira_get_issue` with `changelog`, `jira_search` and
board results with `expand=changelog`, `jira_batch_get_changelogs`) follow the field
definition: the old and new values of every user-typed field (assignee, reporter,
creator, custom user pickers, multi-user pickers, request participants, approvers)
are replaced by the protected identifier. Items of a custom field whose type is
unknown, or whose field metadata cannot be read, are returned as `[withheld]`
instead of their values; text, select, date and group fields keep their values. Every
issue read, including board and sprint issues, requests the field schema so user
pickers are recognised; a custom field value that holds a user object but has no
schema is kept as the object (not reduced to its login) so the structural
detection still protects it. Personal Confluence spaces (key `~username` on Server/Data Center, `~accountId` on
Cloud) identify their owner, so every Confluence tool response replaces the key by
`~personal-space` and the space name (the owner's name by default) by
`Personal space`. Titles that name the owner are replaced the same way: a page
title that contains the space name (or every title when only a fallback name is
known), the first ancestor, the depth-0 page of a space tree, a space-type search
hit, and the title in `confluence_get_page_diff` and `confluence_get_page_views`
for a page in a personal space. In URL-shaped values the space-key position
(`/display/~user`, `/spaces/~id/pages/...`, `/rest/api/space/~user`,
`spaceKey=~user`) becomes the key placeholder. Global spaces are unchanged. Page
and comment body text, including links inside it, are not scanned for names (mail
links excepted, see below). The title of a comment (`Re: <page title>`, or the
title of its container) is shown only when the space is known and global: a
comment in a personal space, and a comment whose response carries no space
information (an unexpanded container), get `Personal space` instead (fail
closed). The fetcher passes the key of the page's space where it has read the
page; the Cloud v2 add, reply and inline comment paths read the page once for
this while privacy is active, and keep the placeholder when that read fails. The `title` of a user search hit is never
copied from the display name; the privacy adapter derives it from the protected
user object (user search itself is refused while privacy is active). No REST name lookup runs in privacy
mode. The raw Confluence storage format (`convert_to_markdown=false`) is unchanged. Code, diff,
log, snippet, page body, Storage-format, comment body, and other general free
text are not scanned in this release. Confluence search excerpts are rendered text in which a mention is a plain
display name, so `confluence_search` and user search return no excerpt while privacy
is active. `MCP_ATLASSIAN_UNSTRUCTURED_CONTENT_POLICY=deny`
blocks registered raw outputs instead of returning them.

Bitbucket personal projects and workspaces identify their owner as well. On
Server/DC a personal project (`type` `PERSONAL`, key `~LOGIN`) is named after
its owner: its key, its name and every login, slug or display name in the
`links` of the project and of the repository or pull request around it (clone,
browse and self URLs) are replaced, in any letter case and percent-encoded, by
the owner's protected identifier (`Personal project` for the name). On Cloud,
account UUIDs and account IDs of all users disappear from URL-shaped values
such as workspace-membership `links`, and the workspace of a repository owned
by a protected person (name, slug, uuid) and its `full_name` are protected. A
Cloud workspace is recognised as personal only through a user or repository
owner in the same response; a workspace returned alone is unchanged. Free text
(titles, descriptions, comments) is not scanned.

A caller cannot address a personal project or workspace by its owner's login
while identity privacy is active, because the owner's alias in the answer would
tell it which alias belongs to that login. A personal project key (`~LOGIN`, in
any letter case and percent-encoding) is refused before any request, in
`project_key`, `target_project_key`, `workspace`, `target_workspace`, a
`PROJECT/repository` slug and the `project:` and `repo:` modifiers of
`bitbucket_search_code`. A Cloud workspace cannot be recognised as personal
before the request: an answer in which the workspace the caller named (slug or
uuid) turns out to be a protected person's is withheld. This includes the
caller's own personal project and workspace. The answer shows this only
through a repository owner, the workspace object or a user whose nickname
equals the slug, and only repository answers (`bitbucket_list_repositories`,
`bitbucket_get_repository`, forks) carry the owner. Every other Cloud read
tool for a repository (branches, tags, commits and comparisons, file history,
blame, pull requests and their comments) names the repository without owner,
so for a personal Cloud workspace named by its slug its answer is not
withheld and shows the owner's alias, for example as commit author, next to
the slug the caller typed; closing this would need a separate lookup of the
workspace owner before each such call. On Cloud, the `query` of
`bitbucket_list_repositories` matches the repository name only (no BBQL), and
the `query` of `bitbucket_list_branches` is escaped, so caller text cannot add
predicates on person fields.

See [Free-text PII/NER Evaluation](free-text-pii-evaluation.md) for measured
German/English precision, recall, false positives, resource cost, and the
decision not to enable general scanning.

## Upstream Errors

When Jira, Bitbucket or Confluence refuses a call, the tool error names
the HTTP status and the reason the upstream gave, so a caller can fix
its call: Jira `errorMessages` and field errors (for example a field a
workflow validator requires on a transition), Bitbucket messages,
exception names and merge vetoes, Confluence messages. The message ends
with the same fields as JSON after `upstream_error:`, and the server
log names them as well.

An upstream text reaches the caller only if it matches a closed
template: the fixed wording of one product message, with placeholders
for its variable parts. Its fixed text is shown as it is, and each
placeholder value is checked:

- `{person}` becomes the alias of an identifier that a caller's alias
  resolved to in this call; what the caller typed itself stays as typed;
  a known person (below) becomes that person's current alias; anything
  else becomes `<redacted>`;
- `{value}` stays only if it names no one new: an alias, a number, an
  issue key, a field id, punctuation, or something the caller passed; a
  known person becomes that person's current alias; anything else
  becomes `<redacted>`.

What the caller typed stays as typed even when it names a known person:
showing the alias for it would tell the caller which alias belongs to
that name.

### Known People

Whenever an adapter protects a person in a response, it records the
person's display name in both orders ("Max Mustermann" and "Mustermann,
Max"), login, mail addresses and local id in a person index in memory.
A placeholder value that equals one of them as a whole is replaced by
that person's alias, derived again in the current rotation epoch; the
index keeps no alias. Parts of a name are not recorded, as surnames such
as Koch or Klein are ordinary words. Names and logins shorter than three
characters and service accounts shown in clear are not recorded either.
An entry lives 24 hours after the person was last seen, at most 10,000
people per process (the least recently seen go first), and nothing is
written to disk. A name that belongs to two people is recognized as a
person but resolved to no alias, so it becomes `<redacted>`. The index
exists only in `pseudonymize` mode.

Each entry belongs to the caller that saw the person: the credentials of
the tool call and the upstream URL they were sent to. An error text shown
to a caller only names people from that caller's own responses; a person
only another caller saw becomes `<redacted>`, and one caller's responses
cannot change what the index tells another. An alias shown in an error
text is not registered for alias round-trip: a write accepts it only if
the caller got the same alias from a protected response.

A text without a template becomes `<withheld: no template>`. Field keys
of Jira field errors and Bitbucket exception names stay, so the caller
still learns which field or check failed. Bodies that are not JSON or
carry none of these fields, and any failure on the way, leave only the
HTTP status. Set `MCP_ATLASSIAN_IDENTITY_UPSTREAM_ERROR_DETAILS_ENABLED=false`
to name only the HTTP status; the closed Jira query and create messages
are still shown then, as before.

### Error Templates

The built-in templates cover core messages of Jira and Bitbucket in
English and German, each the wording of a message observed with made-up
values; Confluence messages have no built-in template yet. Messages
of plugins, workflow validators and merge checks can carry names of a
company or its fields; they belong in an operator file, set with
`MCP_ATLASSIAN_IDENTITY_ERROR_TEMPLATES_FILE`:

```json
{
  "version": 1,
  "templates": [
    {
      "service": "bitbucket",
      "template": "Requires {value} approvals from the default reviewers",
      "hint": "ask a default reviewer for approval"
    }
  ]
}
```

- `service` is `jira`, `bitbucket` or `confluence`; `hint` is optional
  and is added to the tool error when the template matches; `target` and
  `note` are free notes for people.
- Placeholders are `{person}` and `{value}`; `{{` and `}}` stand for
  literal braces. Two placeholders in a row are refused, and the fixed
  text needs a word of three letters.
- Whitespace runs count as one space and a final period is optional.
  When several templates match, the one with the most fixed text wins,
  and on a tie the entry of the file.
- The fixed text and the hint may not contain an alias, `<redacted>`,
  `<withheld`, a mail address, an account id or a user key. An invalid
  file stops startup, like an invalid policy file.

### Texts Without Template

So that a template can be written for a withheld text later, the server
records it, never in its raw form: the text passes the identity adapter,
the identifier and quoted-part rules (also for what the caller typed, as
it varies) and the person index. With
`MCP_ATLASSIAN_IDENTITY_UNMATCHED_ERROR_STORE` set to a file, for example
on a volume at `/home/app/data/unmatched-errors.sqlite`, each text is a
row of an SQLite file (readable by its owner only) with a template
proposal, service, tool, status, kind, field, exception names, a counter,
the first and the last occurrence. A text keeps its row for 90 days after
its last occurrence, the file holds at most 5,000 rows (the oldest go
first), and at startup rows that a template now matches are deleted. The
log names each new fingerprint once a day without the text. Without the
setting the log names the protected text and the proposal instead, once a
day. Nothing is recorded with
`MCP_ATLASSIAN_IDENTITY_UPSTREAM_ERROR_DETAILS_ENABLED=false`, and the
record never reaches a caller. As it never does, the record uses the
people of every caller from the person index and registers no alias for
round-trip.

A recorded text can still hold a name that no rule recognized. Evaluate
the record only with a processor approved for such data:

```bash
mcp-atlassian-with-bitbucket-and-privacy --error-template-report > prompts.txt
mcp-atlassian-with-bitbucket-and-privacy --check-error-templates answer.json
```

`--error-template-report` reads the store without changing it and prints
prompts, no model involved: texts with the same proposal are grouped,
texts that differ in one span only are aligned with `{?}` for the span,
and each part (`--report-part-size`, 12,000 characters by default) holds
the instructions and as many groups as fit. The answer is a template
file. `--check-error-templates` checks it like the server does at startup
and, with a store, that each template matches at least one recorded text,
so an invented template is an error; a possible name in fixed text is a
warning. A person reviews the answer before it goes into the operator
file, or, for a core product message, into the built-in catalog.
`--error-store` names a store other than the configured one.

## Fail-closed Behavior

With privacy enabled, the server does not return the original response when:

- a tool has no response policy;
- a protected response has an unsupported shape;
- an adapter or serialization step fails;
- configured Jira identity spans overlap.

The client receives a generic tool error, and runtime diagnostics avoid raw
exception details. This protects structured outputs but does not retroactively
remove identities from historical logs created before the feature was enabled.

See
[Historical Identity-bearing Logs Assessment](historical-identity-logs-assessment.md)
for storage sources, safe inventory steps, cleanup options, and the required
approval record.

## Docker

Mount both files read-only. Do not bake the policy or key into the image:

```bash
docker run --rm -p 9000:9000 \
  -e MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE=pseudonymize \
  -e MCP_ATLASSIAN_IDENTITY_POLICY_FILE=/run/secrets/identity-policy.json \
  -e MCP_ATLASSIAN_PSEUDONYM_KEY_FILE=/run/secrets/identity-privacy.key \
  -e MCP_ATLASSIAN_PSEUDONYM_CORRELATION_SCOPE=deployment \
  -e MCP_ATLASSIAN_PSEUDONYM_CORRELATION_DOMAIN=my-mcp-deployment \
  -e MCP_ATLASSIAN_PSEUDONYM_ROTATION_HOURS=24 \
  -v "$PWD/identity-policy.json:/run/secrets/identity-policy.json:ro" \
  -v "$PWD/identity-privacy.key:/run/secrets/identity-privacy.key:ro" \
  <image> --transport streamable-http --stateless --port 9000
```

## Kubernetes and Helm

Create an existing Kubernetes Secret containing the Base64 text key and policy:

```bash
kubectl create secret generic mcp-atlassian-with-bitbucket-and-privacy-identity-privacy \
  --from-file=identity-policy.json=identity-policy.json \
  --from-file=identity-keyring.json=identity-keyring.json
```

The chart supports the deployment through `extraEnv`, `volumes`, and
`volumeMounts`:

```yaml
extraEnv:
  - name: MCP_ATLASSIAN_IDENTITY_PRIVACY_MODE
    value: pseudonymize
  - name: MCP_ATLASSIAN_IDENTITY_POLICY_FILE
    value: /run/secrets/identity-privacy/identity-policy.json
  - name: MCP_ATLASSIAN_PSEUDONYM_KEYRING_FILE
    value: /run/secrets/identity-privacy/identity-keyring.json
  - name: MCP_ATLASSIAN_PSEUDONYM_CORRELATION_SCOPE
    value: deployment
  - name: MCP_ATLASSIAN_PSEUDONYM_CORRELATION_DOMAIN
    value: my-mcp-deployment
  - name: MCP_ATLASSIAN_PSEUDONYM_ROTATION_HOURS
    value: "24"
  - name: MCP_ATLASSIAN_IDENTITY_SELF_IDENTIFICATION_ENABLED
    value: "true"
  - name: MCP_ATLASSIAN_IDENTITY_ALIAS_ROUNDTRIP_ENABLED
    value: "false"

volumes:
  - name: identity-privacy
    secret:
      secretName: mcp-atlassian-with-bitbucket-and-privacy-identity-privacy

volumeMounts:
  - name: identity-privacy
    mountPath: /run/secrets/identity-privacy
    readOnly: true
```

Keep the policy private when it contains real account mappings or
organization-specific classification rules.
