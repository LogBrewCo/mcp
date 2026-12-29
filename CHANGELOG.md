# Changelog

This file lists the changes in each version of the hosted LogBrew MCP server
at `https://logbrew.co/mcp`. Versions follow
[Semantic Versioning](https://semver.org/).

## 0.6.2 (2026-12-29)

### Added

- Four static read-only MCP prompts (`debug_production_issue`,
  `investigate_slow_trace`, `verify_release_health`, and
  `analyze_product_funnel`) served through `prompts/list` and `prompts/get`
  without sign-in across protocol versions `2026-07-28`, `2025-11-25`, and
  `2025-06-18`.
- Compact Draft 2020-12 `outputSchema` definitions on all 40 listed tools,
  wrapping each operation's output root type in the `{data, error, provenance}`
  envelope while keeping the full JSON-RPC `tools/list` response under 9,500
  estimated tokens (37,796 bytes, 9,449 estimated tokens).
- `issues.ownership.v2` catalog operation returning `auto_assign` alongside a
  project's ownership rules, CODEOWNERS text, and unresolved owners. The
  existing `issues_ownership` tool now calls `issues.ownership.v2` while
  keeping 40 listed tools.
- RFC 9728 protected resource metadata for `/mcp/readonly` at
  `/.well-known/oauth-protected-resource/mcp/readonly` with
  `resource: "<origin>/mcp/readonly"` and `scopes_supported: ["read"]`, plus
  `WWW-Authenticate` challenges on `/mcp/readonly` pointing to that document
  with `scope="read"`. Tokens scoped strictly to `<origin>/mcp/readonly` are
  accepted on `/mcp/readonly` and rejected on `/mcp`.
- Pathless well-known discovery routes at
  `/.well-known/oauth-protected-resource` and
  `/.well-known/mcp/server-card.json` with cacheable cross-origin headers.
- Hybrid SEP-2127 and SEP-1649 MCP Server Card metadata on `/mcp/server-card`
  and `/.well-known/mcp/server-card.json`, adding `repository`,
  `protocolVersion`, `supportedProtocolVersions`, `serverInfo`, `capabilities`,
  per-host OAuth `authentication`, and compact `tools` definitions (without
  `outputSchema` or `_meta`) while preserving `remotes` and omitting `$schema`.

### Changed

- Synced the compiled-in LogBrew agent skills (`debug-production`,
  `instrument-app`, `product-analytics`, and `verify-release`) to
  `LogBrewCo/observability` `main` (`aad75081`), adding structured skill
  frontmatter metadata, metrics and distributed trace guidance, current MCP
  prompt, `outputSchema`, and Server Card references, CLI auto-JSON and
  confirmation references, and updated SDK peer installs and versions.
- Updated `server.json`, `initialize`, the MCP Server Card, and the Microsoft
  Copilot manifest description and `websiteUrl` to
  `https://logbrew.co/en/mcp-server`, omitted the unresolved `$schema` field
  from the Server Card, updated the Copilot privacy policy link to its
  canonical URL, and updated `/robots.txt` to allow public discovery routes.
- Added explicit human-readable titles to read operations, removed duplicate
  `annotations.title` fields and wire-only validation metadata from listed
  tools, tightened tool and parameter descriptions, and removed write-only tool
  references from `initialize` server instructions.
- Improved the layout and readability of inline MCP Apps views
  (`issue-detail`, `trace-waterfall`, `analytics-summary`, and `setup-verify`).
- Updated the server to `rmcp 3.16.0` and refreshed core dependencies.

### Fixed

- Return compliant JSON-RPC 2.0 protocol errors: always include `id: null` when
  no valid request ID is present, and return standard `-32700`, `-32600`, and
  `-32601` errors for unauthenticated malformed or unknown requests while
  keeping RFC 9728 HTTP `401` challenges on protected operations.
- Validate `tools/call` parameters at the HTTP boundary so malformed inputs
  return a redacted JSON-RPC `-32602` error without echoing client data.
- Preserve MCP Apps `_meta` bindings when setting
  `_meta["anthropic/alwaysLoad"]: true` on upfront entry tools.

## 0.6.1 (2026-12-17)

### Added

- Read-only endpoint URL filtering through `/mcp/readonly`, `?readonly=true`,
  and `?readonly=1`. These routes hide write tools from `tools/list` and
  `search`, and reject write calls in-band with `permission_denied` before
  contacting the upstream API.
- Toolset query filtering through `?toolsets=<comma-separated groups>`
  validated against the canonical operation groups in `catalog/operations.json`.
  `tools/list`, `search`, and `execute` return only operations in the requested
  groups. Unknown groups or malformed query strings return HTTP 400.

## 0.6.0 (2026-12-14)

### Added

- Read-only MCP Apps views (`SEP-1865`, `text/html;profile=mcp-app`) at
  `ui://logbrew/issue-detail`, `ui://logbrew/trace-waterfall`,
  `ui://logbrew/analytics-summary`, and `ui://logbrew/setup-verify`, bound to
  their matching read tools with strict read-only CSP metadata, plus light and
  dark SVG and PNG icons in `server.json`, `initialize`, and the Server Card.
- New catalog operations: `issues.investigate.v18` (affected subjects by
  kind), `issues.list.v8` (compact issue rows), `issues.similar_events.v1`
  (message pattern suggestion and 7-day counts), and `analytics.lifecycle.v3`
  and `analytics.retention.v4` (returning anonymous browsers).
- The Microsoft 365 and Copilot app package in `microsoft/`, including
  `manifest.json`, icons, and `mcptools.json`.
- W3C `traceparent` and `tracestate` propagation across LogBrew API calls.
- A client on MCP protocol `2026-07-28` can subscribe to new, regressed, and
  reopened issues and fired alert rules of 1 project through the Events
  extension (`io.modelcontextprotocol/events`, SEP-3415). `events/poll` serves
  clients without a callback URL. `events/subscribe` sends each event to a
  public `https` callback, signed with Standard Webhooks, after the endpoint
  echoes a signed challenge, and never follows redirects or retries after `410`
  or `413`. A subscription gets events only from projects that its token can
  read and ends when that access ends. `server/discover` declares the
  extension when the catalog includes `projects.activity.v1`. Clients on
  `2025-11-25` and `2025-06-18` see no change.
- A client on MCP protocol `2026-07-28` gets the 4 LogBrew agent skills
  (`debug-production`, `instrument-app`, `product-analytics`, and
  `verify-release`) from the server through the Skills extension
  (`io.modelcontextprotocol/skills`, SEP-2640), so there is no plugin to
  install. `server/discover` declares the extension, `skills/list` and
  `skills/get` return each skill with the SHA-256 digest and size of its
  files, and `resources/read` returns each file. A client can list and read
  the skills before sign-in. Clients on `2025-11-25` and `2025-06-18` see no
  change.
- `projects_list`, `issues_list`, `issues_investigate`, and `logs_list` now
  set `_meta["anthropic/alwaysLoad"]: true`, so clients with tool search load
  them upfront while keeping all other read and write tools deferred.
- The `/mcp` endpoint now accepts `?auth=required` to require a valid bearer
  token on every method, including `initialize` and `tools/list`. Requests to
  `/mcp?auth=required` without a token return HTTP 401 with the RFC 9728
  `WWW-Authenticate` challenge, while requests to `/mcp` without the query
  parameter keep anonymous discovery unchanged.
- The server answers `GET /mcp/server-card` with its MCP Server Card
  (SEP-2127): the registry name, title, version, description, icon, and the
  server address on that host. An agent can read what the server is before it
  connects. The card needs no sign-in and holds no account data.
- The `initialize` result has `instructions`: what LogBrew holds, which tool
  to start with, how volume, error, log, trace, release, and product analytics
  tools fit together, filtering before paging with `next_cursor`, read-only
  tool filtering, and which tools need the write scope or a confirming second
  call. An agent reads them before it picks a tool.

### Changed

- Every read-only tool now declares `idempotentHint: true` alongside
  `readOnlyHint: true`, `destructiveHint: false`, and `openWorldHint: false`.
  Static public discovery responses (`GET /.well-known/oauth-protected-resource/mcp`
  and `GET /mcp/server-card`) now return
  `Cache-Control: public, max-age=300, s-maxage=3600`, while all `/mcp`
  requests and error responses keep `Cache-Control: no-store`. HTTP `401`,
  `403` scope, and malformed `/mcp` request rejections (`400`, `406`, `413`,
  `415`) now return structured `application/json` bodies with `error`,
  `message`, and `next` while keeping `WWW-Authenticate` intact.
- Every tool input parameter, top-level and nested, now carries a description
  so agents know what each field accepts and which tool returns each required
  ID. Listed operation tools omit the repeated result envelope `outputSchema`
  and compact their advertised Draft 2020-12 `inputSchema` (removing redundant
  headers, internal type titles, constant `oneOf` wrappers, `null` defaults on
  optional fields, and single-use `$defs`) so the full 40-tool `tools/list`
  response fits under 10,000 tokens.
- With a token that has no `write` scope, `tools/list` leaves out the tools
  that change data. Before, the agent saw these tools, and each call got HTTP
  403 that a client without step-up authorization showed as an error. The 401
  challenge now asks for `read write`, so every client can offer `write` when
  the user signs in. The user still grants `write` only if they allow it.
- A client can send `initialize`, `server/discover`, and `tools/list`
  without a token, so it can show the tools before the user signs in. These
  requests return only the public tool list and server details, and they count
  against the limit for requests without a token. Every tool call still needs
  an OAuth token, and a call without one gets HTTP 401 with the OAuth
  challenge that starts sign-in.
- The tool list has 1 tool for each operation, such as `issues_list` for
  `issues.list.v8`, with the operation's input schema and explicit
  `readOnlyHint`, `destructiveHint`, and `openWorldHint` annotations. A call
  runs the newest version of the operation with the same authorization, limits,
  and result as `execute`. The `search` and `execute` tools are not in the list,
  but calls to them work as before. Directory reviews that do not accept a
  generic executor, such as the OpenAI plugin review, require this list.
- 22 tool descriptions say when to use the tool and which tool to use
  instead, such as `issues_owners` for one issue and `issues_ownership` for a
  project's rules. They also say what the annotations cannot: which call needs
  the write scope, how the confirmation of an archive, revocation, or removal
  works, which retries are safe, and which tool gives each required ID.
  `issues_investigate` says how it picks an occurrence and how to pick another.
- An unhandled exception from outside production now reads at most `error`,
  not `warning`, so a crash in staging or development stays visible. A handled
  exception from outside production, a CI run, and a handled request failure
  still read at most `warning`. The `effective_severity` description in issue
  results says so.
- The `environment`, `release`, and `service_name` filters of `issues_list`
  return each issue with an occurrence that matches, also when its latest
  occurrence came from somewhere else. The issue's counts, first and last seen
  times, and latest occurrence then cover only the matching occurrences. The
  filter descriptions say so.
- Each tool error has a `message` that tells the agent how to fix its next
  call with a tool from the tool list. A refused project points to the
  `projects_list` tool, which lists the projects the connection can read. No
  error message tells the agent to call `search`.
- The `execute` description tells agents to list the approved projects first
  and to ask the user to reconnect for write access instead of retrying.
- The `search` description lists the newest version of every operation, so an
  agent sees what LogBrew can do before its first call. It also says when to
  skip `search`, how paging and `all_versions` work, and that `search` lists
  write operations a read-only connection cannot run.
- Both tool descriptions are split into short labeled lines, and the `execute`
  input description says that `error.fields` names each field that failed.
- The `issues.resolve` summary says that the next event of a resolved issue
  reopens it as a regression within about a minute. Resolving without a
  release no longer keeps the issue resolved.
- Tool descriptions say what each tool returns, which inputs it needs and
  which tool gives them, how to get the next page, and which tool to use
  instead, such as `analytics_properties` rather than `analytics_overview` for
  sessions per traffic source. A description names other tools by their tool
  names, not by versioned operation names.

### Fixed

- `search` lists the operations whose ID or tool name contains every query
  word first, then the operations that match only in their summary. A search
  for `issues list` or `issues_list` lists `issues.list.v8` first, also when
  another summary names `issues_list`. A query can now be a tool name. An
  `after` value must name an operation that the same search lists; any other
  value gets `invalid_input`.
- `search` without `query` lists all operations, as its input schema allows.
  It returned `invalid_input` before.
- `search` now sets `destructiveHint: false` in its tool annotations, so every
  tool states `readOnlyHint`, `destructiveHint`, and `openWorldHint` explicitly.
  Clients that read an omitted `destructiveHint` as `true` no longer flag
  `search` as able to delete data.

### Security

- The server uses release 3.12.1 of rmcp, the MCP Rust SDK. Release 3.9.0
  fixed 3 published advisories: RUSTSEC-2026-0457, RUSTSEC-2026-0461, and
  RUSTSEC-2026-0462. Release 3.12.0 no longer needs chrono, so the server
  drops that unmaintained crate (RUSTSEC-2026-0543).
- The server uses rustix 1.1.6, which fixes RUSTSEC-2026-0486. In rustix
  1.1.5, the xattr functions mark unwritten bytes as initialized when the
  buffer is empty.
- The server uses url 2.5.9, which fixes RUSTSEC-2026-0592.
- The server uses serde_json 1.0.157, which fixes RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650, and jsonschema 0.65.0, which builds with it. In
  serde_json 1.0.154, untrusted input could give a `RawValue` that is not 1
  valid JSON value, or nest past the depth limit and overflow the stack.
- A request body that has the object key `$serde_json::private::RawValue` at
  any depth gets HTTP 400 with JSON-RPC error -32600, the same as a body with
  a duplicate key. serde_json uses this key to carry raw JSON text, and
  serde_json 1.0.157 refuses it as the first key of an object. The server
  refuses it in every position, so the result does not depend on key order.
  Before, the server read the key as ordinary data.

## 0.5.0 (2026-11-07)

### Changed

- The server URL is `https://logbrew.co/mcp`. The earlier URL,
  `https://mcp.logbrew.co/mcp`, keeps working. Each URL publishes its own
  protected resource metadata, and a token works only at the URL it was
  issued for.

## 0.4.0 (2026-10-31)

### Added

- Analytics reads that compare each rate with the previous period, give the
  sample size and a test of each change, and link example sessions and users
  to their actions and traces: `analytics.overview.v4`,
  `analytics.properties.v3`, `analytics.funnel.v2`, `analytics.retention.v3`,
  `analytics.paths.v2` and `analytics.segments.compare.v3`.
- `actions.list.v1` accepts `session_id` to read one example session.
- The registry entry has the LogBrew icon.

### Changed

- `execute` describes which operations change data, which changes need a
  confirming call, and which calls are safe to repeat. `search` says that it
  never changes data. Every argument of both tools has a description.
- The operation reference is now part of the README.
- The server keeps one copy of the bearer token for each request.

## 0.3.0 (2026-10-29)

### Added

- `issues.investigate.v17` adds suspect commits from the deploy where an issue
  first appeared, and links each in-app frame to its source file and line.

## 0.2.0 (2026-10-29)

### Added

- Write operations under the separately granted `write` scope: resolve,
  reopen, archive, prioritize and assign issues, create projects and project
  keys, revoke keys, send a test event, and load or remove sample data.
  Archiving, key revocation and sample-data removal need a second, confirming
  call.
- A read that lists the projects a connection can read.
- `issues.investigate.v16` lists related issues from the same crash site or
  trace.
- Human-readable titles for `search` and `execute`.
- A description of how issue priority is derived.

### Changed

- Any MCP client that completes LogBrew authorization can connect.

## 0.1.0 (2026-10-26)

The first version of the hosted server.

### Added

- The `search` tool finds read operations and returns the contract of one
  operation.
- The `execute` tool runs an operation that `search` found and returns
  structured data, or an error with a stable code and a next action.
- OAuth authorization. Every request needs the `read` scope.
- Protected resource metadata at `/.well-known/oauth-protected-resource`.
- MCP protocol versions `2026-07-28`, `2025-11-25` and `2025-06-18`, served
  without sessions.
- A per-client limit on requests that have not proven authority. Over the
  limit, the server answers HTTP 429 with `Retry-After`.
