## LogBrew

LogBrew collects the errors, logs, traces, metrics, releases and product
analytics of your applications. The LogBrew MCP server gives your agent the
same data, so it can find why a release broke and which users it affected.
LogBrew has a generous free tier, no card needed. Start at
[logbrew.co](https://logbrew.co).

## Publisher

LogBrew

## Prerequisites

- A LogBrew account. Sign up free at [logbrew.co](https://logbrew.co).
- At least 1 LogBrew project that receives data.

## Supported operations

The server has 2 tools.

### Search LogBrew Operations

Finds the LogBrew operations that the execute tool runs, and returns the input
contract of one operation. This tool reads only.

### Run a LogBrew Operation

Runs 1 operation that search returned. Read operations return projects,
issues, logs, traces, spans, metrics, releases and product analytics. With
the write scope, operations also resolve, reopen, archive, prioritize and
assign issues, create projects and project keys, and send a test event.

## Obtaining credentials

You do not create credentials. When you connect, LogBrew opens its sign-in
page. Sign in, then select the projects that the agent can read. The `read`
scope lets the agent read. To let the agent change issues and projects, also
allow the `write` scope.

## Getting started

1. Add the LogBrew server to your agent.
2. Sign in to LogBrew and select your projects.
3. Ask the agent about your application, for example "Which errors started
   after the last release?"

The full guide is at
[docs.logbrew.co/guides/mcp](https://docs.logbrew.co/guides/mcp).

## Known issues and limitations

- The agent reads only the projects that you selected when you connected.
  A call on another project returns `permission_denied`.
- Archiving an issue, revoking a project key and removing sample data change
  nothing until the agent sends a second call that confirms the change.
- Operation input is limited to 4 KiB and output data to 2 MiB.
- An access token is valid for 1 hour. The connection ends after 1 year
  without use, or when you revoke it in LogBrew under Settings > MCP
  connections.
