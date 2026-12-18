# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased] — Bitbucket Integration

### Added

**Templates for upstream errors under identity privacy**

- Upstream error texts without template are recorded protected, with a
  template proposal, in an SQLite file
  (`MCP_ATLASSIAN_IDENTITY_UNMATCHED_ERROR_STORE`, 90 days, 5,000 rows,
  owner-only), else logged once a day; the record never reaches a caller
- `--error-template-report` prints prompts that derive templates from the
  record (grouped, aligned, in parts) for a processor approved for personal
  data, and `--check-error-templates` checks the answer, including that
  each template matches a recorded text
- The container image has `/home/app/data` as mount point for the store
- Built-in templates for observed Jira messages (a missing summary, an
  invalid component, version, priority, resolution, date or issue type, an
  issue that does not exist) and the Bitbucket message for a project that
  does not exist

**Jira without a side channel to the REST API**

- `description_format` (`markdown` default, or `wiki`) on `jira_create_issue`,
  `jira_update_issue`, `jira_get_issue`, `jira_add_comment` and
  `jira_edit_comment`: `wiki` writes and returns the text unchanged, so wiki
  markup and literal underscores survive a read-modify-write
- Uploaded attachments report `stored_filename`, the name `!name.png!` must use
- `return_fields` on `jira_create_issue`
- `jira_create_issue_link` names how Jira reads the new link (`reads`, for
  example "PROJ-1 blocks PROJ-2"), and its description explains the direction

### Changed

- **Breaking:** in `pseudonymize` mode `MCP_ATLASSIAN_PSEUDONYM_ROTATION_HOURS`
  above 24 stops startup, so that no alias reaching a caller stays stable for
  longer than a day; lower the value to 24 or less
- Under identity privacy a failed call names the reason the upstream gave,
  not only the HTTP status: Jira `errorMessages` and field errors (such as
  a field a workflow validator requires on a transition), Bitbucket
  messages, exception names and merge vetoes, Confluence messages. A text
  is shown only if it matches a closed template; its `{person}` values
  become aliases or `<redacted>`, its `{value}` values stay only if they
  name no one new, and a text without template becomes
  `<withheld: no template>` while field keys and exception names stay. The
  message ends with the fields as JSON (`upstream_error`), and the server
  log names them. `MCP_ATLASSIAN_IDENTITY_UPSTREAM_ERROR_DETAILS_ENABLED=false`
  keeps the status only
- The closed Jira messages for creating issues, for queries and for tool
  read-backs are one catalog of templates now, extended by an operator file
  (`MCP_ATLASSIAN_IDENTITY_ERROR_TEMPLATES_FILE`) for plugin, validator and
  merge-check messages; an invalid file stops startup. A value in a query
  error is shown when the caller's own query holds it
- Atlassian Server/DC user keys of 32 hex digits and UUIDs without braces
  count as identifiers in upstream error texts
- A Jira failure reported inside a result, such as a partial
  `jira_update_issue`, names the field key of each reason
  (`HTTP 400: customfield_10100: ...`), and its texts without template are
  recorded too
- `jira_transition_issue` and `jira_update_issue` with an unknown transition
  name the available transitions under identity privacy as well, as
  `jira_get_transitions` shows them anyway
- A person the server protected in a response within the last 24 hours is
  recognized in an upstream error by display name (both orders), login,
  mail address or local id and shown as the person's current alias; the
  index lives in memory only, holds at most 10,000 people and no alias, and
  a name the caller typed stays as typed
- `jira_create_issue` returns only `key`, `summary` and `status` unless
  `return_fields` asks for more (`'*all'` for the whole issue), so the
  description sent is not echoed back
- `bitbucket_list_pull_requests` with `compact=true` returns one short row per
  pull request: branches with head commit and the number of comments, tasks,
  reviewers and approvals instead of the description and reviewer objects

### Fixed

- The index of recently protected people, used to recognize names in upstream
  error texts, is bounded independently of upstream content: keys longer than
  128 characters (and people with a longer login or id) are not recorded, a
  person keeps at most 16 keys and the index at most 100,000. Names in an
  error text are looked up word sequence by word sequence instead of compiling
  one pattern from the whole index, and a text that is too long, names too
  many keys or needs too many lookups is withheld from the record
- Jira error reasons of read-back, epic link and partial-update failures, the
  create validation detail and the JQL error detail read the error answer
  within the same bounds as the main path (64 KiB body, 20 items, 500
  characters per text); a larger answer gives only the HTTP status. Every
  text noted for the operator's record is cut to 500 characters, and a cut
  text drops the word the cut runs through, so no rest of a mail address
  escapes the identifier rules. The mail address shape of these rules bounds
  local part and domain, so a long run of address characters without `@`
  takes linear instead of quadratic time
- A URL with `user:password@` in a Bitbucket `message`, `description` or
  `text`, or in a Jira development-info commit message, loses its whole
  userinfo again under identity privacy (`scheme://<redacted>@host`);
  the mail address rule had taken the tail of the userinfo for an address
  and left the login and part of the password in clear
- Trailers such as `Signed-off-by:` or `Reviewed-by:` in commit messages,
  pull-request descriptions and comments are protected under identity privacy
  for every line ending (`\r\n`, a lone `\r`, the other line separators or a
  mix), not only for `\n`; the line endings stay as they were
- Bitbucket Cloud text bodies (`summary`, `rendered.*`, comment `content`)
  under identity privacy get the same protection as `message`,
  `description` and `text`: their `raw` text names no one in a trailer, a
  `Name <address>` pair or a mail address, and their `html` is withheld
- The protection of git identities in commit messages, pull-request texts and
  comments takes time linear in the text: a long token or a long run of
  blanks next to a single `<`, or a trailer line with a long blank run, no
  longer stalls the server for seconds or longer. The identities recognized
  are unchanged; a text longer than 256 KiB is withheld instead
- The people the server recognizes in upstream error texts under identity
  privacy are kept per caller: a name, login or mail address is only known
  from responses of the same credentials and upstream URL, so one caller can
  no longer test for or skew the people seen by another. An alias shown for a
  person named in an error text is not registered for alias round-trip; it
  resolves only where the caller got it from a protected response
- An Epic alias of `jira_create_issue` (`epic_name`, `epicName`, `epic_color`,
  `epicColor`, `epic_colour`) never writes the Sprint, comment, worklog or
  issue link field, and a well-known Epic field id is taken only while that
  field has no other type. Before, an id guess could pick the Sprint field
  and set a sprint although sprint changes were not allowed
- Under identity privacy the server log no longer carries what the privacy
  layer hides from callers. The failure paths of the Jira mixins and tools,
  the credential check, one Confluence branch, the Bitbucket client and the
  shared date, attachment and host lookup helpers log the exception type
  instead of its text, withhold upstream answers and attach no traceback while
  error redaction is active; with `IDENTITY_PRIVACY_REDACT_ERRORS=false` the
  detail is still logged. A traceback written during a tool call by any
  logger is reduced to the exception types in that mode. A real login, key,
  account id or UUID an alias resolved to in the call, and the login or
  account id Jira maps it to, is written as that alias in every log record of
  the call, the request lines of the Bitbucket client and the HTTP libraries
  included, also in the doubly escaped request body the Jira library logs.
  The response bodies that library logs at DEBUG are withheld under identity
  privacy, and the user lookup of Jira logs identifiers and the logins they
  map to as `<redacted>`
- `jira_create_customer_request` under identity privacy no longer copies
  Jira's error text into the `warnings` of a request created as the agent or
  with a failed attachment: each message passes the closed error templates
  that apply to tool failures, else it reads `<redacted>`
- Commit messages under identity privacy no longer name people in clear text:
  the `Author:` lines a squash commit lists for each combined commit,
  trailers such as `Co-authored-by:`, `Signed-off-by:` or `Reviewed-by:`, a
  `Name <address>` pair anywhere in the text and the remaining mail addresses.
  A person becomes the alias of their name, the same one an `author` field of
  that name gets. This covers `message` in the Jira development-info tools
  (where the known authors and reviewers are replaced in the text as well) and
  `message`, `description` and `text` in Bitbucket responses. A name in
  running text without such a shape stays as it is
- Compact Bitbucket Server/DC pull requests under identity privacy no longer
  show the login of a personal project owner: the `~login` head of
  `source.repo` and `destination.repo` and the `/users/<login>/` segment of
  `links.html` get the pseudonym the same person has elsewhere in the response
- A Sprint, issue link, comment or worklog field written through
  `jira_update_issue`, `jira_transition_issue` (`fields` and `update_data`),
  `jira_create_issue`, `jira_batch_create_issues` or
  `jira_create_customer_request` follows the toolset and `ENABLED_TOOLS`
  decision of its own tool for every spelling of the field (`customfield_`
  id, display name, any casing); the decision uses the resolved Jira field.
  `jira_update_issue` drops such a field and names it in `operations_failed`,
  the other tools refuse the call. Without readable (or with empty) field
  metadata a `customfield_` key counts as a possible Sprint field
- A tool whose credential check fails under identity privacy names the
  upstream HTTP status of that check (for example 403 or 503 while Jira is in
  maintenance) instead of only "failed while identity privacy was enabled";
  the upstream text stays withheld
- `jira_search_projects` and `jira_get_all_projects` under identity privacy
  keep project keys and names readable; a project lead is still protected
- Compact Bitbucket Server/DC pull requests name their source and destination
  branch (`fromRef`/`toRef`) and count approvals given by reviewers
- Parallel calls with the same request URL wait for its running address
  check instead of answering "Server busy checking request URLs"
- A Jira attachment path that does not exist on the MCP server says that
  paths are read on the server and points to `attachments_base64`
- `jira_link_to_epic` on Server/DC sets the Epic Link field and reads it back
  instead of reporting success for an ignored `parent` update
- `jira_create_issue` on Server/DC sets the Epic Link right after creation,
  because it is often not on the create screen
- `jira_create_issue` on Server/DC keeps the Epic Link in the create request
  when the create metadata of the project and issue type lists the field, so
  issue types whose edit screen lacks it are created and linked in one call
- `jira_link_to_epic` on Server/DC falls back to the Jira Software epic API
  (`POST /rest/agile/1.0/epic/{epic}/issue`) when the Epic Link field is not
  on the edit screen, and still reports success only after reading the epic
  back; the issue and the epic are checked against `JIRA_PROJECTS_FILTER`
  before any write
- Epic link failures under identity privacy name the HTTP status and the
  identity-free Jira reason of each way tried (such as "not on the appropriate
  screen"), and `jira_create_issue` says that the issue was created, instead
  of only "failed while identity privacy was enabled"; `jira_update_issue`
  names the same reasons in `operations_failed`
- Epic children on Server/DC are found by the Epic Link field type (`cf[N]`),
  independent of the localized field name, so `epic_summary` counts them
- `jira_search` failures under identity privacy name the HTTP status and
  identity-free JQL errors instead of only "failed while identity privacy was
  enabled"
- `jira_search` under identity privacy also shows "value does not exist",
  unsupported operators and JQL syntax errors; a value is withheld unless its
  field never holds a person, and quoted pieces of a syntax error are withheld
- Tool failures under identity privacy name the upstream HTTP status (for
  example 404 for an unknown Bitbucket commit), invalid tool arguments by
  parameter name, and allowlist denials; upstream text stays withheld
- `jira_create_issue`, `jira_update_issue` and `jira_transition_issue` say
  that the write was applied when only reading the issue back failed, instead
  of reporting the write as failed; a response withheld by the privacy filter
  says whether the tool itself completed
- `bitbucket_create_pull_request` and `bitbucket_update_pull_request` accept
  `reviewers` as a list, a JSON array or a comma-separated string
- A write cut off by a lost connection reports that its outcome is unknown

**Client header check (opt-in)**

- Optional ASGI middleware for the HTTP transports that counts or enforces a
  client identification header (`MCP_CLIENT_HEADER_NAME`, `_MODE`, `_PATTERN`,
  `_REJECT_MESSAGE`); disabled by default, `count` mode only logs the value,
  `enforce` answers with HTTP 426; `/healthz` is exempt

**Structured Identity Privacy (opt-in)**

- Final FastMCP response guard for Jira, Confluence, and Bitbucket structured
  identities, disabled by default
- Configurable anonymization or UTC-rotating HMAC pseudonymization with
  deployment-, connector-, or instance-scoped correlation
- Private policy file for affiliation, human/service classification, service
  clear-text exceptions, and selected Jira custom text fields
- Request-local self-identification, explicit raw/mixed response policies, and
  fail-closed transformation behavior
- Optional caller- and tenant-bound alias roundtrip for Jira assignee/watcher
  and Bitbucket reviewer writes, with epoch expiry and fail-closed rejection
- Versioned pseudonym keyring with one active key, bounded predecessor
  acceptance, `pid:v2` key IDs, and controlled key retirement
- Reproducible German/English free-text PII/NER evaluation and public synthetic
  Golden Set; general text scanning remains disabled because measured
  precision/recall did not meet the release gates
- Historical identity-log inventory and controlled retention/purge runbook;
  no production deletion is performed without CISO/DPO and operations approval

**Bitbucket Cloud & Server/DC Support (64 tools)**

- **Bitbucket client** (`bitbucket/client.py`) — Unified client supporting both Cloud (API 2.0) and Server/Data Center (API 1.0) with automatic platform detection
- **Authentication** — App passwords (Cloud), Personal Access Tokens (Server/DC), OAuth 2.0, and basic auth
- **Retry middleware** — Exponential backoff (3 attempts) for 429 rate limits and 5xx server errors with `Retry-After` header support
- **Connection pooling** — httpx with configurable limits (20 max connections, 10 keepalive)

**Repository Tools (7)**
- `list_repositories`, `get_repository`, `create_repository`, `update_repository`, `delete_repository`, `fork_repository`, `list_forks`

**Pull Request Tools (15)**
- `list_pull_requests` with server-side filtering (state, author, reviewer, branch)
- `get_pull_request`, `get_pull_request_diff` (paginated), `create_pull_request`
- `update_pull_request`, `merge_pull_request`, `decline_pull_request`
- `approve_pull_request`, `unapprove_pull_request`, `request_changes_pull_request`
- `get_pull_request_commits`, `list_pull_request_comments`, `list_pull_request_statuses`
- `add_pull_request_comment`, `add_inline_comment`

**PR Comment Tools (3)**
- `reply_to_comment`, `update_comment`, `delete_comment`

**Branch Tools (5)**
- `list_branches`, `create_branch`, `delete_branch`, `get_branching_model`, `list_branch_restrictions`

**Commit Tools (6)**
- `list_commits`, `get_commit`, `compare_commits`, `list_commit_statuses`, `create_commit_status`, `add_commit_comment`

**Source Browsing Tools (5)**
- `get_file_content` (with line range support), `browse_directory`, `search_code`, `get_file_blame`, `get_file_history`

**Tag Tools (3)**
- `list_tags`, `create_tag`, `delete_tag`

**Webhook Tools (4)**
- `list_webhooks`, `create_webhook`, `update_webhook`, `delete_webhook`

**Pipeline Tools — Cloud only (8)**
- `list_pipelines`, `get_pipeline`, `trigger_pipeline`, `stop_pipeline`
- `get_pipeline_step_log`, `list_pipeline_variables`, `create_pipeline_variable`, `get_pipeline_config`

**Deployment Tools — Cloud only (3)**
- `list_environments`, `get_deployment`, `list_deployment_releases`

**Workspace Tools (5)**
- `list_workspaces`, `get_workspace`, `list_workspace_members`, `get_default_reviewers`, `add_default_reviewer`

**Toolset System**
- 12 Bitbucket toolsets (5 default, 7 opt-in) integrated into existing toolset filtering
- Total: 33 toolsets across Jira (15), Confluence (6), and Bitbucket (12)
- Cloud-only toolsets (`bitbucket_pipelines`, `bitbucket_deployments`) with clear Server/DC error messages

### Fixed

- `jira_get_field_options` now lists the child options of cascading select
  fields on Jira Server/Data Center. Their createmeta `allowedValues` name the
  children `children`, not `cascadingOptions` as the Cloud option API does, so
  the children were dropped and callers could not see that a parent value needs
  a child (Jira then rejects the create with the field reported as required).
- The JQL scope check under `JIRA_PROJECTS_FILTER` now reads the `FROM` and `TO`
  operands of `CHANGED` (`parent CHANGED FROM SECRET-1`) as values of the changed
  field and checks the arguments of functions nested in function arguments
  (`linkedIssues(parentEpic("SECRET-1"))`, also inside a parenthesised group) by
  their own issue positions; both were passed to Jira unchecked, so a query could
  select in-scope issues by their relation to an out-of-scope one. The nesting is
  tracked iteratively, so a very deep query cannot exhaust the recursion limit.
  A value in a known issue position that holds a control character (from the
  escapes `\b` or `\f`, whose decoding by Jira is not confirmed) is refused. A numeric
  operand of a number field of an app (`schema.type` `number`) is no longer
  refused as a possible issue ID.
- Jira write guard under `JIRA_PROJECTS_FILTER`: a bare number (an issue or
  sprint ID) in a custom field of an app type that the field list does not
  describe is now refused even when the field list is readable, not only when it
  is not; this includes a `{"id": ...}` option object in such a field (number
  fields, `schema.type` `number`, are plain and unaffected, which trusts the
  app's declared field type). The
  Epic Link lookup no longer turns a failure into "no Epic Link field": the
  scope check raises internally and falls back to the field list and the shape
  of the value, and a returned issue drops custom field values that name an
  issue of another project when the field cannot be determined, instead of
  returning them unfiltered (a number in an issue reference field counts as
  such a value). `get_field_ids_to_epic` picks the Epic Link by its field type
  (`gh-epic-link`) before any name, no longer by the substring "epic link" in a
  field name, so an app field called "My Epic Link Notes" cannot take its
  place; a field named exactly "Epic Link" or "Epic" is taken only when no field
  has that type, and the well-known `customfield_10014` counts only while it
  has no other type. `create_issue` no longer wraps a `{"key": ...}`
  parent object a second time and refuses a parent of another shape.
- A `JIRA_ISSUE_KEY_PATTERN` or `JIRA_PROJECT_KEY_PATTERN` override is no longer
  accepted just because it compiles. It is run, by the engine that enforces it
  on the tool arguments, against values that could change a REST path (`..`,
  `A-1/x`, `A-1?x`, `A-1%2Fx`, whitespace, a comma, ...) and against each
  unsafe character in each position of a key; a pattern such as `.+`, an
  unanchored pattern, or one that allows any such character is refused with an
  error log and the default is kept. A pattern is tested against those samples
  only, the library methods check every ID again. Overrides that only widen the key format,
  such as `^[A-Z0-9][A-Z0-9_]*-\d+(?:-\d+)*$`, are unaffected.
- The Jira library methods that hand an issue key, board ID, sprint ID or
  project key to `atlassian-python-api` (which places it in the URL path
  unencoded) now refuse a value that is not one plain path segment before any
  request is made, as the Confluence library methods already did. Until now only
  the tool schemas limited those values, so a loosened
  `JIRA_ISSUE_KEY_PATTERN` or a direct library call could reach another
  endpoint through `get_issue`, the watcher, attachment, sprint and board
  calls. A key with surrounding whitespace is refused by these methods too. The
  comment path checks the key after the internal-only guard, which keeps
  reporting odd spellings itself, and only on the ordinary comment path (the
  Service Desk calls encode the key).
- A failed connection to a request-supplied or allowlisted host (refused,
  reset, timed out) no longer shows the socket error (`[Errno 111] ...`), which
  allowed probing ports of the server's network. The pinned connection of the
  requests adapter and of the Bitbucket backend answers with the constant
  `SSRF blocked: connection to <host> refused` and logs only the host and the
  error type; the operator's own services keep the real error, and a stopped
  call still raises its own error (without the socket error as its context).
  The refusal log of the URL validator no longer carries the address a name
  resolved to, and header URLs are no longer logged with their user info.
- Proxy URL credentials no longer reach logs or tool errors through code paths
  other than the PAC loader. The sensitive-config log line (`HTTP_PROXY` and
  friends) shows only scheme, host, port and path instead of the first and last
  four characters, which exposed the password of short URLs. The log handler
  removes `user:password@` from every record (message, traceback and stack),
  and the tool error boundary (`handle_tool_errors`, the Atlassian API error
  decorator and the privacy exception detail) scrubs it from the error text and
  the traceback it logs; `requests` echoes a malformed proxy URL verbatim in
  `InvalidURL`. The userinfo scrubber runs in linear time and also removes a
  password that contains an unencoded `/` or `@`.
- Very deeply nested JSON in a tool result (thousands of levels) no longer
  raises `RecursionError` inside the identity privacy guard for Confluence and
  Bitbucket results or for JSON text that does not parse any more. The Jira
  depth guard moved to a shared helper (`privacy/depth.py`) that all three
  adapters and the response guard use: subtrees below 100 levels are replaced
  by `[withheld: nested too deeply]`; JSON text too deep for the parser, and a
  structured channel nested too deeply, are withheld as a whole in both the
  text and the structured channel. The raw content is never returned.
- A body with thousands of user mentions no longer takes minutes to convert
  while identity privacy is active with the alias roundtrip enabled. Every
  alias registration scanned all stored records for expiry, which made one
  body quadratic (10,000 records are kept at most); the registry now scans only
  once a record is due. The preprocessor also looks up each mentioned login
  once per pass instead of once per mention. The output is unchanged.
- Bitbucket Cloud annotated tags (`bitbucket_list_tags`, `bitbucket_create_tag`)
  no longer return the real name and e-mail address of the tagger in
  `tagger.raw`. The `{type: author, raw, user?}` git-identity wrapper is now
  protected under `tagger` and under any other key (also in lists), whenever it
  has `type: author`, a `user` object beside `raw`, or a `raw` of the form
  `Name <user@host>`. A `raw` inside a user object is protected as well. A
  `{raw, markup, html}` text object (comment, summary) under another key is not
  an identity and stays unchanged.
- Server-side file paths (attachment uploads and downloads, `content_file`)
  that name a UNC, WebDAV or device location (`\\host\share`, `//host/share`,
  `\\?\`, `\\.\`, `\??\`) are refused from the path text alone, before the
  path is resolved. Resolving such a path on Windows made the server connect
  to the named host and send the service account's credentials. On Windows,
  drive-relative paths (`C:name`), paths on a drive other than the file root's
  and alternate data streams (`file:stream`) are refused the same way.
  `content_file` no longer expands `~name` (another user's home).
- With the OAuth proxy enabled (`ATLASSIAN_OAUTH_PROXY_ENABLE=true`), the
  upstream access token is only sent to the Jira or Confluence service that
  shares the proxy upstream's authorization domain (one Data Center application,
  or Atlassian Cloud). A tool call for any other service is refused before a
  network call, and the proxy's own session token is no longer forwarded as a
  PAT to a service without OAuth configuration. The proxy's upstream URL and
  client credentials must come from the same source (explicit
  `ATLASSIAN_OAUTH_*` settings or one service); a mix is refused at start-up,
  and configured services outside the upstream's domain are logged as errors.
- `jira_update_issue` no longer transitions (including through a `status`
  field), comments or logs work when the `jira_transitions`, `jira_comments` or
  `jira_worklog` toolset is disabled or `jira_transition_issue`,
  `jira_add_comment` or `jira_add_worklog` is missing from `ENABLED_TOOLS`; the
  result lists the skipped operation under `operations_failed`. `jira_get_issue`
  applies the same check to the `remote_links`, `transitions`, `watchers` and
  `worklogs` include sections and drops the embedded `worklog` field without
  `jira_worklog`; `jira_update_issue` drops it from the returned issue.
- Synced Jira and Confluence fixes through upstream `29518e3`, including Cloud
  OAuth API compatibility, attachment size limits and project/space filtering.
- Converting Markdown with many paragraphs to Confluence storage no longer
  shifts all remaining blocks for each paragraph.
- Hardened request handling and content conversion, and close request-scoped
  Atlassian sessions after use.
- Bitbucket over HTTP now requires caller credentials unless the operator
  explicitly enables `ALLOW_GLOBAL_CRED_FALLBACK`; stdio is unchanged.
- Jira creation resolves project issue type names case-insensitively to IDs and
  accepts numeric IDs while retaining Epic and Subtask alias handling
- Identity privacy preserves project and other Jira entity metadata, including
  avatars, while continuing to protect nested users such as project leads
- Jira creation exposes known identity-free HTTP 400 validation messages with
  actionable hints; unknown error text remains redacted. `get_issue` no longer
  includes worklogs when the `jira_worklog` toolset is disabled
- Identity privacy: Bitbucket blame and compare responses are parsed, so author
  and committer identities are pseudonymized instead of passing through as text
- Identity privacy: Confluence page mentions, profile macros, and Jira mentions use
  the pseudonymous alias or a neutral placeholder; no REST name lookup in privacy mode
- Identity privacy: ADF smart links and link texts that point at a profile page,
  and ADF documents carried as JSON text in a string field, no longer pass a
  person's name, account ID or profile URL; ADF mention nodes were already neutral
- Identity privacy: the title of a Confluence comment (`Re: <page title>`, or the
  container title as fallback) showed the owner's real name for a comment on the
  home page of a personal space, and `ConfluenceUserSearchResult.title` copied the
  display name of a user hit. Under privacy a comment title is kept only when the
  space is known and global; for a personal space, or when the response carries
  no space information (Cloud v2 add, reply and inline responses), it becomes
  `Personal space` (fail closed). The user search hit title is no longer copied
  from the display name; the adapter derives it from the protected user. Output
  without privacy is unchanged
- Identity privacy: Jira text cleaning (descriptions, comments, worklogs, rendered
  fields) replaced only `[~...]` mentions; rendered user anchors and links to
  profile pages (`ViewProfile.jspa` with `name`, `key` or `userkey`, Cloud
  `/people/<account ID>`, `/jira/people/...`), as HTML, Markdown or wiki link or as
  bare URL, kept the display name and identifier. They now become the alias or
  `@Nutzer`; output without privacy is unchanged
- Identity privacy: the compact `children[].assignee` of the epic summary was
  pseudonymized as a login while its bucket in `by_assignee` used the account ID
  (or display name), so the two aliases of one person differed. Each child row now
  carries `assignee_key` (the bucket key; new field in the plain output), and under
  privacy the assignee becomes the alias of that key, equal to the bucket
- Identity privacy: `{name, avatar}` objects (also `gravatar`, `photo`, `picture`,
  `portrait`) under a field name that is not a standard user field (`committer`, ...)
  were not recognised as users and kept their name. They are protected as users now
  (fail closed; project, status-like and dev-info repository entries are excluded by
  field name). The URL lists of the development-info tools (`url`, `repositoryUrl`,
  `avatar`, `createPullRequestUrl`, `repository`) lose the login of personal
  repositories: authors and reviewers of the response everywhere, and any login behind
  `/users/<login>`, `~<login>` or `%7E<login>`
- Identity privacy: a Person smart link with only `data.name` (or a declared
  `@type` of person) was rendered by name in the plain text; ADF JSON that follows
  prose in a string was not inspected (now tried at every ADF-looking start, at most
  64 failed tries per string, then the rest of the text is replaced); responses nested deeper than 100 levels failed with
  `RecursionError` and now have the deeper subtrees withheld. `jira_add_comment`
  returning the author's display name was verified as protected (regression test only)
- Identity privacy: `mailto:` links and addresses of known identities stayed in
  comment and description text. Under privacy the target of a `mailto:` link
  (rendered HTML anchor in Jira and Confluence text, Markdown or wiki link,
  autolink, bare URL, ADF link mark or smart link) becomes `[E-Mail-Adresse]`,
  and so does an address that the same Jira or Confluence response gives as the
  `email`/`emailAddress` of a user, wherever it occurs in a string. A bare
  address in prose that no identity of the response owns stays (free text, see
  docs/identity-privacy.md); output without privacy is unchanged
- Identity privacy: `jira_get_board_issues` and `jira_get_sprint_issues` (and every
  other caller of the shared issue search) now request the field schema, so
  user-picker and multi-user-picker custom fields are protected; a custom field
  that holds a user object but has no schema is no longer flattened to the login
- Identity privacy: `bitbucket_get_pull_request_diff` and `bitbucket_search_code`
  return serialised Server/DC JSON, which is now parsed and protected instead of
  passing as opaque text (comment authors, repository owners, `save_to_file`
  path); plain-text diffs stay unchanged. The Server/DC diff request no longer
  asks for embedded comments (`withComments=false`)
- Identity privacy: Jira component lead and real assignee logins are pseudonymized
- Identity privacy: /healthz reports identity_privacy (off, anonymize or pseudonymize); the startup log shows mode, correlation scope and rotation without key material
- Confluence tools only accept numeric content, comment and space IDs (an `att`
  prefix is allowed for attachments). An ID with `/`, `?`, `#`, a dot segment or
  its percent-encoded form is rejected before any request, so it can no longer
  reach other REST endpoints; `get_page` applies the same check after resolving
  a URL or tiny link. Optional parent IDs may still be empty. Attachment IDs
  are limited to 32 ASCII digits, template IDs to one plain path segment. Library
  code encodes every ID as one path segment as well, and a lone `.` or `..` is
  refused instead of kept literal.
- Identity privacy: Confluence tools that answer a failed upstream call with a
  normal result (`get_page`, `get_page_children`, `delete_page`, `add_comment`,
  `reply_to_comment`, `get_inline_comments`, `add_inline_comment`,
  `get_page_history`, `get_page_diff`, `get_page_views`, `download_attachment`,
  and the failure and comment-warning texts of the attachment upload, list and
  delete tools) now reduce the `error`/`details`/`warning` text to the
  exception type, like raised tool errors, unless
  `IDENTITY_PRIVACY_REDACT_ERRORS=false`; the log lines of these paths follow
  the same setting. A non-JSON upstream answer to `get_page` or
  `get_page_history` is no longer quoted (first 500 characters) in the error;
  only its length is reported, with or without privacy.
- `get_space_permissions` and `check_content_permissions` return only the
  documented fields (`hasPermission`; assignment `id`, `principal`, `operation`
  and the pagination link) and fail with an error on an unexpected answer.
- Jira tools accept only plain IDs for board, sprint and service desk IDs
  (digits), form IDs, project keys of `get_project_fields` and `get_field_options`,
  attachment IDs, and the issue keys of the ProForma and development tools.
  Several unencoded Jira REST paths (service desk requests, remote links,
  sprint issues, worklogs, transitions, attachment upload) now encode each ID as
  one path segment, and the keys in a list argument (`issue_keys`) are checked
  for being one plain segment before the scope guard or the development lookup
  puts them into a request path.
- With `JIRA_PROJECTS_FILTER` set, an issue reference in `parent`, the Epic Link
  field or `issuelinks` is checked for every identifier it carries (`key` and
  `id`), and a reference with any other member is refused. `jira_update_issue`
  refuses the field names `fields`, `issue_key`, `return_fields`, `attachments`
  and `attachments_base64` inside `fields` or `additional_fields`, and other
  spellings of `parent` are handled like `parent` (only the key is sent).
  Spellings of `parent` such as `Parent` are checked in transitions too.
- With `JIRA_PROJECTS_FILTER` set, the write guard finds reference fields by
  field metadata instead of one Epic Link id: every custom field of the Epic
  Link or Parent Link type must name an allowed issue, and every Sprint field
  value must be a sprint of an allowed board, in create, batch create, update,
  transition and the post-creation Epic update. A custom field of an unknown
  type is checked when its value is a key-shaped string. When the field
  metadata cannot be read, a custom field holding a number or an issue key is
  refused instead of the check being skipped.
- With `JIRA_PROJECTS_FILTER` set, the JQL issue-reference check reads a query
  as Jira does: backslash escapes (unicode escapes, `\-`) are decoded in unquoted words as well
  as in quoted strings, a quoted function name (`"linkedIssues"(...)`) is a call,
  and whitespace in `cf [N]` is accepted, so none of them hides a reference to
  an out-of-allowlist issue. `issueLink` is an issue field, and a key-shaped or
  numeric operand of any field that is not known to hold no issue (such as an
  issue-link alias or a custom field of an unknown type) is refused.
- Identity privacy: the Jira clear-text service-account exception
  (`expose_service_display_name_and_login`) applies only to a structured user
  object with a real login key. A bare string (assignee, reviewers, watcher
  `user`, custom-field or text-rule values) is of unknown type, so a display
  name or account ID is always protected whatever its length. A `name` that only
  repeats the display name (the user model's fallback) or that sits beside an
  account ID is not a login.
- Identity privacy: the Bitbucket clear-text service-account exception now
  applies only to the login of a real account: a Cloud workspace `username`, or
  a Server/DC `name` that sits beside an account `slug` or `id`. An unmapped DC
  git identity (`{name, emailAddress}`, as in commit `author`/`committer`) and
  the user-editable Cloud `nickname` no longer count as logins, so a long
  personal name is pseudonymised and not labelled a service account. Bare
  strings (`author`, `reviewers`, ...) never use the exception.
- Identity privacy: Confluence Cloud account IDs no longer pass through
  `confluence_get_space_permissions` and `confluence_get_attachments`. A user
  `principal` (`{type, id}`) is pseudonymised (group and role principals stay),
  and the v2 scalars `authorId`, `ownerId`, `lastOwnerId`, `creatorId` and
  `resolutionLastModifierId` on any Confluence response are replaced by the
  same alias a user object gets. A raw user object also loses `publicName`,
  `nickname` and `_links`, and its nested objects (such as `personalSpace`) are
  protected. The Confluence clear-text service-account exception now needs a
  real login (`username`, or a `name` without account ID that differs from the
  display name); bare strings, such as restriction `users` entries and long
  Cloud account IDs, are always pseudonymised.
- Identity privacy: Bitbucket personal projects and workspaces no longer name
  their owner. On Server/DC a personal project (`type` PERSONAL, key `~LOGIN`)
  has its key (any letter case, also percent-encoded), its name (the owner's
  display name) and the login, slug and display name in the `links` of the
  project and of every enclosing repository or pull request (clone, browse and
  self URLs) replaced by the owner's protected identifier or a neutral
  `Personal project`; a personal project without an owner object is handled
  by its key. On Cloud the account UUID and account ID of every user object
  are removed from URL-shaped values too (workspace-membership `links`), the
  `workspace` of a repository owned by a protected person (name, slug, uuid)
  and `full_name` are protected, and a workspace whose slug equals the login of
  a user in the same response becomes `Personal workspace`. A standalone Cloud
  workspace that is not tied to a user in the response cannot be recognised as
  personal and is returned unchanged.
- Identity privacy: a Jira user object no longer keeps links or pictures under
  keys the adapter did not list. A key naming an avatar, link, href, URL,
  profile, photo, picture, icon, image or thumbnail (dev-status `avatar`, JSM `_links`) and any other
  value that is a bare absolute URL is nulled, for human and service accounts.
  `jira_get_issue_development_info` and `jira_get_issues_development_info`
  omit the raw dev-status `detail` objects when privacy is on; the extracted
  `pullRequests`, `branches`, `commits` and `repositories` remain.

- `bitbucket_get_pull_request_diff` with `save_to_file=true` no longer writes to
  the shared system temp directory under a name that depends only on the pull
  request ID. The diff goes to a `bitbucket-diffs` directory under the
  configured file root (`MCP_ATLASSIAN_FILES_DIR`, so confined on HTTP/SSE
  transports too), is created exclusively with a random name (owner-only
  `0700`/`0600` on POSIX, inherited access rules on Windows), is never written
  through an existing file or link, and files older than 24 hours are removed on
  the next save. A symlinked, junctioned or (POSIX) foreign-owned
  `bitbucket-diffs` directory is refused.
- Identity privacy: the remaining Confluence log lines of failure paths (the
  mixins, the v2 adapter, the template tools, the siteSearch fallback and the
  content preprocessing) no
  longer write the raw exception, the upstream answer (`e.response.text`) or a
  full traceback into the log while error redaction is active; they follow
  `IDENTITY_PRIVACY_REDACT_ERRORS` like the tool wrappers. A test over the
  source rejects a new log line in an `except` block that does otherwise.
- `delete_attachment` no longer answers "Attachment deleted successfully" when
  the deletion failed; it returns `success: false` with the (privacy-reduced)
  error.
- Identity privacy: the Confluence adapter protects more person keys (`userId`,
  `assigneeId`, `reporterId`, `createdBy`/`lastModifiedBy`/`modifiedBy`/
  `updatedBy`/`resolvedBy` as strings, `creator`/`owner`/`lastOwner`/`assignee`
  as strings or objects, the lists `accountIds`, `userKeys`, `userIds`,
  `usernames`, `watchers`, `contributors`, `principals`), matches key names
  without case, underscores and hyphens, and also protects a number or nested
  object under an ID key such as `authorId`. A service user object no longer
  keeps a further person scalar under an unlisted key. A bare string gets no
  human or service verdict from its length any more; in anonymize mode it is
  `anon:confluence:user:<affiliation>:unknown`.
- Identity privacy: Bitbucket Cloud repository objects without `owner` (fork
  source of a pull request, pipeline or webhook repository) no longer show a
  workspace that the response ties to a person (another object's login,
  nickname or slug) or that the policy lists as a person's login, in
  `full_name` and in their links. A list of identity strings under `tagger`,
  `author` or another identity key is protected like `reviewers`. A bare
  identity string gets no human or service label from its length any more (in
  anonymize mode it is `anon:bitbucket:user:<affiliation>:unknown`); the
  service-account exception never applied to it.
- `get_page` under a space allowlist also checks the page that a URL or tiny
  link resolves to (the scope guard only saw the reference as given). The
  `check_content_permissions` reduction to `hasPermission` is kept on purpose:
  Atlassian documents `errors` (`translation`, `args`) and `_links` as well, and
  the error reasons can quote user, group and space names.
- Identity privacy: the comment tools on Confluence Cloud v2 paths
  (`add_comment`, `reply_to_comment`, `add_inline_comment`,
  `get_inline_comments`) show the comment title (`Re: <page title>`) again for
  pages in global spaces. They read the page's space (one extra read, only
  while privacy is active) instead of masking every title; a personal space or
  an unreadable page, or a space lookup that falls back to the numeric space
  ID, still gives the placeholder. Under a space allowlist the
  comment ID is resolved to its space before the tool runs, so a title always
  belongs to an allowed space.

### Changed

- Identity privacy: arbitrary tool error text is redacted by default. Setting
  `IDENTITY_PRIVACY_REDACT_ERRORS=false` exposes diagnostic log details, not raw
  client errors. Jira create validation uses a closed set of safe messages;
  response identities remain protected
- Renamed distribution, CLI, and Python import package to
  `mcp-atlassian-with-bitbucket-and-privacy`; retained the existing GitHub
  repository identity
- Existing OAuth tokens remain readable from the pre-rename keyring service
  and fallback directory
- Added `httpx` dependency for Bitbucket API communication
- Extended `MainAppContext` to include `BitbucketConfig`
- Updated `ALL_TOOLSETS` count from 21 to 33
- Updated `DEFAULT_TOOLSETS` count from 6 to 11

---

*Based on [sooperset/mcp-atlassian](https://github.com/sooperset/mcp-atlassian) — original Jira and Confluence functionality preserved.*
