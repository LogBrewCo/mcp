//! One tool per catalog operation, plus the unlisted `search` and `execute`,
//! behind request-bound authorization and host checks.

use alloc::{borrow::Cow, sync::Arc};

use axum::{
    Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse as _, Response},
    routing::{any, get},
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CustomRequest, CustomResult, ErrorCode,
        GetPromptRequestParams, GetPromptResponse, GetSkillRequestMethod, GetSkillRequestParams,
        GetSkillResult, Icon, IconTheme, InitializeRequestParams, InitializeResult, JsonObject,
        ListPromptsResult, ListResourceTemplatesResult, ListResourcesResult,
        ListSkillsRequestMethod, ListSkillsResult, ListToolsResult, PaginatedRequestParams,
        ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult,
        Resource as McpResource, ServerCapabilities, ServerConfig, Skill, Tool, ToolAnnotations,
    },
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

mod agent_skills;
mod apps;
mod authority;
mod boundary;
mod compact;
mod events;
mod prompts;
mod tools;

use boundary::boundary;
use tools::{definition, envelope, operation_definition};

use crate::{
    Failure, REQUEST_BYTES,
    admission::{Admission, Limiter},
    catalog::{Catalog, OperationFilter, ToolsetFilter},
    error::Kind,
    telemetry::{IncomingTrace, Outcome, SpanContext, Stage, Telemetry, TraceHeaders},
    upstream::{Principal, READ_SCOPE, Upstream, WRITE_SCOPE, canonical_https},
    webhooks::Webhooks,
};

// 2025-06-18 and 2025-11-25 clients use the `initialize` handshake and are served
// statelessly, without sessions. Older versions lack the OAuth resource indicator
// and structured tool results, so they stay unsupported.
const SUPPORTED_PROTOCOL_VERSIONS: &[ProtocolVersion] = &[
    ProtocolVersion::V_2026_07_28,
    ProtocolVersion::V_2025_11_25,
    ProtocolVersion::V_2025_06_18,
];

// Request extensions are cloned while the SDK dispatches a request, so every
// clone shares the one zeroized token buffer instead of copying the secret.
#[derive(Clone)]
struct Authority {
    principal: Principal,
    token: Arc<Zeroizing<String>>,
}

#[derive(Clone)]
struct OriginalArguments(Value);

#[derive(Clone)]
struct CursorSupplied;

#[derive(Clone)]
struct RequestTrace {
    span: SpanContext,
    incoming: IncomingTrace,
}

/// `WWW-Authenticate` header values for one protected resource endpoint.
struct Challenges {
    challenge: header::HeaderValue,
    invalid_token: header::HeaderValue,
    invalid_request: header::HeaderValue,
    insufficient_scope: header::HeaderValue,
}

impl Challenges {
    fn new(metadata_url: &str, scope: &str) -> Result<Self, Failure> {
        let challenge = format!("Bearer resource_metadata=\"{metadata_url}\", scope=\"{scope}\"");
        let value = |text: &str| {
            header::HeaderValue::from_str(text).map_err(Failure::redact(Kind::Configuration))
        };
        Ok(Self {
            invalid_token: value(&format!("{challenge}, error=\"invalid_token\""))?,
            invalid_request: value(&format!("{challenge}, error=\"invalid_request\""))?,
            insufficient_scope: value(&format!("{challenge}, error=\"insufficient_scope\""))?,
            challenge: value(&challenge)?,
        })
    }
}

/// One protected resource identifier, the host that serves it, and the
/// challenges that name its own metadata (RFC 9728 sections 3 and 5.1).
struct Resource {
    identifier: String,
    readonly_identifier: String,
    metadata_url: String,
    origin: header::HeaderValue,
    authority: authority::HttpsAuthority,
    challenges: Challenges,
    readonly_challenges: Challenges,
    write_scope_challenge: header::HeaderValue,
}

struct Shared {
    catalog: Arc<Catalog>,
    /// The listed tools: one per operation family, built once from the catalog.
    tools: Vec<Tool>,
    /// Toolset index aligned with `tools`.
    tool_toolsets: Vec<u8>,
    /// The read-only subset of `tools`, built once from the catalog.
    read_only_tools: Vec<Tool>,
    /// Toolset index aligned with `read_only_tools`.
    read_only_toolsets: Vec<u8>,
    /// Canonical toolsets that have at least one callable (non-internal) operation.
    callable_toolsets: ToolsetFilter,
    /// Actionable `next` guidance for invalid MCP endpoint query parameters,
    /// including the active catalog's valid toolset names.
    invalid_query_next: String,
    /// Static read-only MCP Apps (`ui://`) resources advertised by `resources/list`.
    ui_resources: Vec<McpResource>,
    /// The published agent skills that clients on 2026-07-28 and later list.
    skills: Vec<Skill>,
    upstream: Upstream,
    /// The client for Events webhook deliveries and its live subscriptions.
    webhooks: Webhooks,
    subscriptions: events::Subscriptions,
    /// Distinct hosts that share one path; the request's host selects one.
    resources: Vec<Resource>,
    issuer: String,
    path: String,
    readonly_path: String,
    metadata_path: String,
    readonly_metadata_path: String,
    server_card_path: String,
    robots_body: String,
    slots: Arc<Semaphore>,
    limiter: Limiter,
    telemetry: Telemetry,
}

#[derive(Clone)]
struct Tools(Arc<Shared>);

impl ServerHandler for Tools {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(SUPPORTED_PROTOCOL_VERSIONS)
    }

    // Only `server/discover`, on 2026-07-28 and later, reports these.
    fn get_info(&self) -> ServerConfig {
        let mut capabilities = ServerCapabilities::builder()
            .enable_prompts()
            .enable_resources()
            .enable_tools()
            .enable_skills()
            .build();
        if self.0.catalog.contains(events::ACTIVITY) {
            events::declare(&mut capabilities);
        }
        ServerConfig::new(capabilities)
            .with_server_info(server_info())
            .with_instructions(INSTRUCTIONS)
    }

    // `initialize` agrees only on versions before 2026-07-28, which predate the
    // Skills extension, so its answer keeps the capabilities those clients know.
    fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl core::future::Future<Output = Result<InitializeResult, ErrorData>>
    + rmcp::service::MaybeSendFuture
    + '_ {
        context.peer.set_peer_info(request.clone());
        core::future::ready(self.negotiate_initialize(&request).map(|mut info| {
            info.capabilities = ServerCapabilities::builder()
                .enable_prompts()
                .enable_resources()
                .enable_tools()
                .build();
            info
        }))
    }

    fn list_prompts(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl core::future::Future<Output = Result<ListPromptsResult, ErrorData>>
    + rmcp::service::MaybeSendFuture
    + '_ {
        if has_cursor(request.as_ref(), &context) {
            return core::future::ready(Err(ErrorData::invalid_params(
                "invalid prompt cursor",
                None,
            )));
        }
        core::future::ready(Ok(prompts::list()))
    }

    fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> impl core::future::Future<Output = Result<GetPromptResponse, ErrorData>>
    + rmcp::service::MaybeSendFuture
    + '_ {
        core::future::ready(prompts::get(&request).map(Into::into))
    }

    fn list_skills(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl core::future::Future<Output = Result<ListSkillsResult, ErrorData>>
    + rmcp::service::MaybeSendFuture
    + '_ {
        let result = if !serves_skills(&context) {
            Err(ErrorData::method_not_found::<ListSkillsRequestMethod>())
        } else if has_cursor(request.as_ref(), &context) {
            Err(ErrorData::invalid_params("invalid skill cursor", None))
        } else {
            Ok(agent_skills::list(&self.0.skills))
        };
        core::future::ready(result)
    }

    fn get_skill(
        &self,
        request: GetSkillRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl core::future::Future<Output = Result<GetSkillResult, ErrorData>>
    + rmcp::service::MaybeSendFuture
    + '_ {
        let result = if serves_skills(&context) {
            agent_skills::get(&self.0.skills, &request.uri)
                .ok_or_else(|| ErrorData::invalid_params("unknown skill", None))
        } else {
            Err(ErrorData::method_not_found::<GetSkillRequestMethod>())
        };
        core::future::ready(result)
    }

    fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl core::future::Future<Output = Result<ListToolsResult, ErrorData>>
    + rmcp::service::MaybeSendFuture
    + '_ {
        if has_cursor(request.as_ref(), &context) {
            return core::future::ready(Err(ErrorData::invalid_params(
                "invalid tool cursor",
                None,
            )));
        }
        // A token without `write`, or a read-only URL, gets only read-only tools.
        // A client without a token on the default endpoint sees every tool before sign-in.
        let filter = request_filter(&context);
        let token_read_only = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<Authority>())
            .is_some_and(|authority| !authority.principal.write);
        let read_only = filter.read_only || token_read_only;
        let (base_tools, base_toolsets) = if read_only {
            (&self.0.read_only_tools, &self.0.read_only_toolsets)
        } else {
            (&self.0.tools, &self.0.tool_toolsets)
        };
        let tools = match filter.toolsets {
            None => base_tools.clone(),
            Some(toolsets) => base_tools
                .iter()
                .zip(base_toolsets)
                .filter(|&(_, &index)| toolsets.contains(index))
                .map(|(tool, _)| tool.clone())
                .collect(),
        };
        core::future::ready(Ok(ListToolsResult::with_all_items(tools)))
    }

    fn list_resources(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl core::future::Future<Output = Result<ListResourcesResult, ErrorData>>
    + rmcp::service::MaybeSendFuture
    + '_ {
        if has_cursor(request.as_ref(), &context) {
            return core::future::ready(Err(ErrorData::invalid_params(
                "invalid resource cursor",
                None,
            )));
        }
        core::future::ready(Ok(ListResourcesResult::with_all_items(
            self.0.ui_resources.clone(),
        )))
    }

    fn list_resource_templates(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> impl core::future::Future<Output = Result<ListResourceTemplatesResult, ErrorData>>
    + rmcp::service::MaybeSendFuture
    + '_ {
        if has_cursor(request.as_ref(), &context) {
            return core::future::ready(Err(ErrorData::invalid_params(
                "invalid resource cursor",
                None,
            )));
        }
        core::future::ready(Ok(ListResourceTemplatesResult::with_all_items(Vec::new())))
    }

    fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl core::future::Future<Output = Result<ReadResourceResponse, ErrorData>>
    + rmcp::service::MaybeSendFuture
    + '_ {
        let contents = apps::read(&request.uri).or_else(|| {
            serves_skills(&context)
                .then(|| agent_skills::read(&request.uri))
                .flatten()
        });
        let result = contents.map_or_else(
            || Err(ErrorData::resource_not_found("unknown resource", None)),
            |contents| Ok(ReadResourceResult::new(vec![contents]).into()),
        );
        core::future::ready(result)
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        if matches!(name, "search" | "execute") {
            return Some(definition(name, &self.0.catalog));
        }
        if let Some(tool) = self.0.tools.iter().find(|tool| tool.name == name) {
            return Some(tool.clone());
        }
        self.0
            .callable_tool_operation(name)
            .and_then(|id| self.0.catalog.operation(id))
            .map(|operation| operation_definition(name, operation))
    }

    async fn on_custom_request(
        &self,
        request: CustomRequest,
        context: RequestContext<RoleServer>,
    ) -> Result<CustomResult, ErrorData> {
        if let Some(method) = request.method.strip_prefix("events/")
            && serves_skills(&context)
            && self.0.catalog.contains(events::ACTIVITY)
        {
            let authority = context
                .extensions
                .get::<axum::http::request::Parts>()
                .and_then(|parts| parts.extensions.get::<Authority>())
                .cloned();
            return events::handle(Arc::clone(&self.0), method, request.params, authority)
                .await
                .map(CustomResult);
        }
        // The SDK routes malformed typed requests through this fallback too.
        let known = match request.method.as_str() {
            "initialize"
            | "server/discover"
            | "tools/list"
            | "tools/call"
            | "resources/list"
            | "resources/templates/list"
            | "resources/read"
            | "prompts/list"
            | "prompts/get"
            | "ping" => true,
            "skills/list" | "skills/get" => serves_skills(&context),
            _ => false,
        };
        Err(if known {
            ErrorData::invalid_params("invalid method parameters", None)
        } else {
            ErrorData::new(ErrorCode::METHOD_NOT_FOUND, "unknown method", None)
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let arguments = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<OriginalArguments>())
            .map_or_else(
                || Value::Object(request.arguments.unwrap_or_default()),
                |arguments| arguments.0.clone(),
            );
        // An operation tool runs as `execute` with its newest operation, so both
        // share authorization, limits, validation and the result envelope.
        let (stage, arguments) = match request.name.as_ref() {
            "search" => (Stage::Search, arguments),
            "execute" => (Stage::Execute, arguments),
            name => {
                let operation = self
                    .0
                    .callable_tool_operation(name)
                    .ok_or_else(|| ErrorData::invalid_params("unknown tool", None))?;
                (
                    Stage::Execute,
                    json!({"operation":operation,"input":arguments}),
                )
            }
        };
        let request_trace = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<RequestTrace>());
        let mut measurement = request_trace.map_or_else(
            || self.0.telemetry.begin(stage),
            |trace| self.0.telemetry.begin_child(stage, trace.span),
        );
        let operation_measurement = arguments
            .get("operation")
            .and_then(Value::as_str)
            .and_then(|id| measurement.operation(id));
        let filter = request_filter(&context);
        let finished = if stage == Stage::Execute {
            let trace = measurement.outbound_trace(request_trace.map(|trace| &trace.incoming));
            let execution = self.execute(&arguments, &context, filter, trace);
            context.ct.run_until_cancelled(execution).await
        } else {
            Some(self.0.catalog.search_filtered(&arguments, filter))
        };
        let outcome = finished
            .as_ref()
            .map_or(Outcome::Cancelled, Outcome::result);
        let result = finished.unwrap_or_else(|| Err(Kind::Unavailable.into()));
        let invalid_input = result
            .as_ref()
            .is_err_and(|failure| failure.kind == Kind::InvalidInput);
        let fields = if invalid_input && stage == Stage::Execute {
            self.0.catalog.input_problems(&arguments)
        } else {
            Vec::new()
        };
        let response = envelope(result, &fields, Some(&self.0.catalog.provenance()));
        let outcome = if outcome == Outcome::Completed && response.is_error == Some(true) {
            Outcome::Unavailable
        } else {
            outcome
        };
        if let Some(operation_measurement) = operation_measurement {
            operation_measurement.finish(outcome);
        }
        measurement.finish(outcome);
        Ok(response.into())
    }
}

impl Tools {
    /// Execute one discovered contract with current-request authority.
    ///
    /// # Errors
    /// Rejects invalid arguments, unknown operations, missing authority, upstream
    /// failures and results that violate the operation's output contract.
    async fn execute(
        &self,
        arguments: &Value,
        context: &RequestContext<RoleServer>,
        filter: OperationFilter,
        trace: TraceHeaders,
    ) -> Result<Value, Failure> {
        let fields = arguments.as_object().ok_or(Kind::InvalidInput)?;
        if fields.len() != 2 {
            return Err(Kind::InvalidInput.into());
        }
        let operation = fields
            .get("operation")
            .and_then(Value::as_str)
            .ok_or(Kind::InvalidInput)?;
        let input = fields.get("input").ok_or(Kind::InvalidInput)?;
        self.0.catalog.check_filter(operation, filter)?;
        self.0.catalog.input(operation, input)?;
        let authority = context
            .extensions
            .get::<axum::http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<Authority>())
            .ok_or(Kind::Unavailable)?;
        // The HTTP boundary already answers this with a scope challenge; keep the
        // check beside the API call so no other path can run a write operation.
        if self.0.catalog.needs_write(operation) && (filter.read_only || !authority.principal.write)
        {
            return Err(Kind::PermissionDenied.into());
        }
        let data = self
            .0
            .upstream
            .execute_traced(
                &authority.principal,
                &authority.token,
                operation,
                input,
                trace,
            )
            .await?;
        self.0.catalog.output(operation, &data)?;
        Ok(data)
    }
}

/// The unlisted `search` and `execute` tools. Clients that call them keep
/// working, but a list without a generic executor passes directory reviews
/// that require each operation as its own tool.
#[must_use]
pub fn compatibility_tools(catalog: &Catalog) -> [Tool; 2] {
    [
        definition("search", catalog),
        definition("execute", catalog),
    ]
}

/// Allow public discovery metadata while keeping runtime MCP endpoints
/// disallowed. RFC 9309 section 2.3.1.3 lets a crawler fetch every URL when
/// robots.txt answers 4xx, so it is served explicitly.
const ROBOTS_PATH: &str = "/robots.txt";
pub(crate) const PATHLESS_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
pub(crate) const WELL_KNOWN_SERVER_CARD_PATH: &str = "/.well-known/mcp/server-card.json";
/// The MCP Registry name in `server.json`.
const SERVER_CARD_NAME: &str = "co.logbrew/mcp";
/// The repository metadata matching `server.json`.
const SERVER_CARD_REPOSITORY_URL: &str = "https://github.com/LogBrewCo/mcp";
const SERVER_CARD_REPOSITORY_SOURCE: &str = "github";
const SERVER_CARD_REPOSITORY_ID: &str = "1360177980";

impl Resource {
    const fn challenges(&self, path_readonly: bool) -> &Challenges {
        if path_readonly {
            &self.readonly_challenges
        } else {
            &self.challenges
        }
    }

    /// Parse one resource identifier into its host, path and challenges.
    ///
    /// # Errors
    /// Rejects invalid resource locations and root, robots.txt, and fixed
    /// well-known discovery paths.
    fn parse(identifier: String) -> Result<(Self, String, String), Failure> {
        let url = canonical_https(&identifier)?;
        if matches!(
            url.path(),
            "/" | ROBOTS_PATH | PATHLESS_METADATA_PATH | WELL_KNOWN_SERVER_CARD_PATH
        ) {
            return Err(Kind::Configuration.into());
        }
        let host = identifier
            .strip_prefix("https://")
            .and_then(|rest| rest.split('/').next())
            .ok_or(Kind::Configuration)?
            .to_owned();
        let path = url.path().to_owned();
        let readonly_path = format!("{}/readonly", path.trim_end_matches('/'));
        let readonly_identifier = format!("{}/readonly", identifier.trim_end_matches('/'));
        let authority = authority::HttpsAuthority::parse(&host).ok_or(Kind::Configuration)?;
        let origin = header::HeaderValue::from_str(&format!("https://{host}"))
            .map_err(Failure::redact(Kind::Configuration))?;
        let metadata_url = format!("https://{host}/.well-known/oauth-protected-resource{path}");
        let readonly_metadata_url =
            format!("https://{host}/.well-known/oauth-protected-resource{readonly_path}");
        // Ask for both scopes up front on the default endpoint: many clients
        // never ask again after a 403, so this is their only chance to offer
        // `write`. The consent page shows `write` unticked, so the user still
        // grants only `read` unless they tick it. On `/readonly`, ask only for
        // `read` and point to the read-only resource metadata document.
        let challenges = Challenges::new(&metadata_url, &format!("{READ_SCOPE} {WRITE_SCOPE}"))?;
        let readonly_challenges = Challenges::new(&readonly_metadata_url, READ_SCOPE)?;
        let write_scope_challenge = header::HeaderValue::from_str(&format!(
            "Bearer error=\"insufficient_scope\", scope=\"{READ_SCOPE} {WRITE_SCOPE}\", \
             resource_metadata=\"{metadata_url}\", \
             error_description=\"This operation needs the {WRITE_SCOPE} scope.\""
        ))
        .map_err(Failure::redact(Kind::Configuration))?;
        let resource = Self {
            identifier,
            readonly_identifier,
            metadata_url,
            origin,
            authority,
            challenges,
            readonly_challenges,
            write_scope_challenge,
        };
        Ok((resource, host, path))
    }
}

impl Shared {
    /// The resource whose host, and origin when present, the request names.
    fn resource(&self, request: &Request) -> Option<&Resource> {
        self.resources
            .iter()
            .find(|resource| resource.authority.allows(request))
    }

    /// The operation a tool name runs, resolving unlisted and aliased tools
    /// while excluding internal-only operations.
    pub(super) fn callable_tool_operation(&self, name: &str) -> Option<&str> {
        self.catalog
            .tool_operation(name)
            .filter(|&id| id != events::ACTIVITY)
    }

    /// Canonical toolset index for a callable toolset name in the active catalog.
    pub(super) fn toolset_index(&self, name: &str) -> Option<u8> {
        self.catalog
            .toolset_index(name)
            .filter(|&index| self.callable_toolsets.contains(index))
    }
}

/// Construct a stateless router without contacting any service or opening a listener.
/// Each resource is served at its own host; the first is canonical by convention.
///
/// # Errors
/// Rejects an empty resource list, invalid resource locations, root and
/// robots.txt resource paths, resources on different paths or on the same
/// host and port, issuers with a trailing slash and admission limits outside
/// their ranges.
pub fn router(
    catalog: Arc<Catalog>,
    upstream: Upstream,
    webhooks: Webhooks,
    resources: Vec<String>,
    issuer: String,
    admission: Admission,
) -> Result<Router, Failure> {
    let limiter = Limiter::new(admission)?;
    let upstream = upstream.with_rejected_token_ttl(admission.rejected_token_ttl());
    drop(canonical_https(&issuer)?);
    // Introspection compares `iss` byte for byte, and issuers omit the slash.
    if issuer.ends_with('/') {
        return Err(Kind::Configuration.into());
    }
    let mut parsed: Vec<Resource> = Vec::with_capacity(resources.len());
    let mut hosts = Vec::with_capacity(resources.len());
    let mut shared_path: Option<String> = None;
    for identifier in resources {
        let (resource, host, path) = Resource::parse(identifier)?;
        // One path keeps every request on the authenticated route of the
        // resource its host selects; a shared host would make selection ambiguous.
        if shared_path.as_ref().is_some_and(|shared| *shared != path)
            || parsed
                .iter()
                .any(|other| other.authority.same(&resource.authority))
        {
            return Err(Kind::Configuration.into());
        }
        shared_path = Some(path);
        hosts.push(host);
        parsed.push(resource);
    }
    let path = shared_path.ok_or(Kind::Configuration)?;
    let readonly_path = format!("{}/readonly", path.trim_end_matches('/'));
    let metadata_path = format!("/.well-known/oauth-protected-resource{path}");
    let readonly_metadata_path = format!("/.well-known/oauth-protected-resource{readonly_path}");
    let server_card_path = format!("{path}/server-card");
    let robots_body = format!(
        "User-agent: *\nAllow: /.well-known/\nAllow: {server_card_path}\nAllow: {ROBOTS_PATH}\nDisallow: /\n"
    );
    let origins: Vec<String> = hosts.iter().map(|host| format!("https://{host}")).collect();
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_max_request_body_bytes(REQUEST_BYTES)
        .with_allowed_hosts(hosts)
        .with_allowed_origins(origins);
    let telemetry = upstream.telemetry();
    telemetry.register_catalog(&catalog);
    let mut tools = Vec::new();
    let mut tool_toolsets = Vec::new();
    let mut read_only_tools = Vec::new();
    let mut read_only_toolsets = Vec::new();
    for (name, operation) in catalog
        .tools()
        .filter(|(_, operation)| operation.id != events::ACTIVITY)
    {
        let toolset = catalog
            .operation_toolset_index(&operation.id)
            .ok_or(Kind::Configuration)?;
        let tool = operation_definition(name, operation);
        if !catalog.needs_write(&operation.id) {
            read_only_tools.push(tool.clone());
            read_only_toolsets.push(toolset);
        }
        tools.push(tool);
        tool_toolsets.push(toolset);
    }
    let mut callable_toolsets = ToolsetFilter::default();
    for id in catalog.operation_ids().filter(|&id| id != events::ACTIVITY) {
        if let Some(index) = catalog.operation_toolset_index(id) {
            callable_toolsets.insert(index);
        }
    }
    let valid_toolsets: Vec<&str> = catalog
        .toolsets()
        .iter()
        .enumerate()
        .filter(|&(index, _)| {
            u8::try_from(index).is_ok_and(|index| callable_toolsets.contains(index))
        })
        .map(|(_, name)| name.as_str())
        .collect();
    let invalid_query_next = format!(
        "Use only auth=required, readonly=true, readonly=1, or toolsets=<comma-separated groups> with valid catalog toolset names: {}.",
        valid_toolsets.join(", ")
    );
    let shared = Arc::new(Shared {
        tools,
        tool_toolsets,
        read_only_tools,
        read_only_toolsets,
        callable_toolsets,
        invalid_query_next,
        ui_resources: apps::resources(),
        skills: agent_skills::skills()?,
        catalog,
        upstream,
        webhooks,
        subscriptions: events::Subscriptions::default(),
        resources: parsed,
        issuer,
        path: path.clone(),
        readonly_path: readonly_path.clone(),
        metadata_path: metadata_path.clone(),
        readonly_metadata_path: readonly_metadata_path.clone(),
        server_card_path: server_card_path.clone(),
        robots_body,
        slots: Arc::new(Semaphore::new(64)),
        limiter,
        telemetry,
    });
    let session_manager = Arc::new(LocalSessionManager::default());
    let captured = Arc::clone(&shared);
    let service = StreamableHttpService::new(
        move || Ok(Tools(Arc::clone(&captured))),
        Arc::clone(&session_manager),
        config.clone(),
    );
    let readonly_captured = Arc::clone(&shared);
    let readonly_service = StreamableHttpService::new(
        move || Ok(Tools(Arc::clone(&readonly_captured))),
        session_manager,
        config,
    );
    Ok(Router::new()
        .route_service(&path, service)
        .route_service(&readonly_path, readonly_service)
        .route(&metadata_path, any(metadata))
        .route(&readonly_metadata_path, any(metadata))
        .route(PATHLESS_METADATA_PATH, any(metadata))
        .route(&server_card_path, any(server_card))
        .route(WELL_KNOWN_SERVER_CARD_PATH, any(server_card))
        .route(ROBOTS_PATH, get(robots))
        .fallback(async || (StatusCode::NOT_FOUND, "not found"))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&shared),
            boundary,
        ))
        .with_state(shared))
}

/// What `initialize` tells an agent before it picks a tool: where to start and
/// how the tools fit together. Every tool it names is in the shipped catalog.
pub const INSTRUCTIONS: &str = "LogBrew holds each project's errors, logs, traces, metrics, \
releases, and product analytics. Start with projects_list to get a project_id. Use summary_volume \
to spot spikes. For errors, call issues_list, then issues_investigate on one issue. For logs, call \
logs_list. For one request, call traces_investigate with its trace_id. For releases, call \
releases_list or releases_investigate. For product analytics, start with analytics_overview. \
Filter list calls with project_id, environment, service_name, since, or until before paging with \
next_cursor. Read-only connections list only read tools. Write tools need the write scope, and \
destructive write actions require a confirming second call.";

/// URL filter attached by the HTTP boundary middleware, defaulting to unfiltered.
fn request_filter(context: &RequestContext<RoleServer>) -> OperationFilter {
    context
        .extensions
        .get::<axum::http::request::Parts>()
        .and_then(|parts| parts.extensions.get::<OperationFilter>())
        .copied()
        .unwrap_or(OperationFilter::NONE)
}

/// Whether a list request supplied a pagination cursor, valid or malformed.
fn has_cursor(
    request: Option<&PaginatedRequestParams>,
    context: &RequestContext<RoleServer>,
) -> bool {
    let supplied = context
        .extensions
        .get::<axum::http::request::Parts>()
        .is_some_and(|parts| parts.extensions.get::<CursorSupplied>().is_some());
    supplied || request.is_some_and(|params| params.cursor.is_some())
}

/// Whether the request's protocol version has the Skills extension.
fn serves_skills(context: &RequestContext<RoleServer>) -> bool {
    agent_skills::served(
        context
            .protocol_version()
            .as_ref()
            .map(ProtocolVersion::as_str),
    )
}

/// The identity `initialize` reports and the Server Card repeats.
fn server_info() -> rmcp::model::Implementation {
    rmcp::model::Implementation::new("logbrew-mcp", env!("CARGO_PKG_VERSION"))
        .with_title("LogBrew")
        .with_description(
            "Query LogBrew errors, logs, traces, metrics, OpenTelemetry, and analytics from any AI coding agent.",
        )
        .with_icons(vec![
            Icon::new("https://logbrew.co/brand/logbrew-icon-light.svg")
                .with_mime_type("image/svg+xml")
                .with_sizes(vec!["any".to_owned()])
                .with_theme(IconTheme::Light),
            Icon::new("https://logbrew.co/brand/logbrew-icon-dark.svg")
                .with_mime_type("image/svg+xml")
                .with_sizes(vec!["any".to_owned()])
                .with_theme(IconTheme::Dark),
            Icon::new("https://logbrew.co/favicon-512x512.png")
                .with_mime_type("image/png")
                .with_sizes(vec!["512x512".to_owned()])
                .with_theme(IconTheme::Light),
            Icon::new("https://logbrew.co/icons/icon-512x512.png")
                .with_mime_type("image/png")
                .with_sizes(vec!["512x512".to_owned()])
                .with_theme(IconTheme::Dark),
        ])
        .with_website_url("https://logbrew.co/en/mcp-server")
}

/// Compact tool entry for the MCP Server Card (omits `outputSchema` and `_meta`).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerCardTool<'tool> {
    name: &'tool str,
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<&'tool str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'tool str>,
    input_schema: &'tool JsonObject,
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<&'tool ToolAnnotations>,
}

/// Hybrid SEP-2127 and SEP-1649 MCP Server Card at `<server URL>/server-card`
/// and `/.well-known/mcp/server-card.json`: the registry entry and this host's
/// remote, plus protocol versions, `serverInfo`, `capabilities`, OAuth
/// `authentication`, and compact `tools`.
async fn server_card(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let Some(resource) = shared.resource(&request) else {
        return (StatusCode::FORBIDDEN, "invalid host or origin").into_response();
    };
    if request.method() != axum::http::Method::GET || request.uri().query().is_some() {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET")],
            "method not allowed",
        )
            .into_response();
    }
    let info = server_info();
    let Ok(Value::Object(mut card)) = serde_json::to_value(&info) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "server card unavailable").into_response();
    };
    let tools: Vec<ServerCardTool<'_>> = shared
        .tools
        .iter()
        .map(|tool| ServerCardTool {
            name: tool.name.as_ref(),
            title: tool.title.as_deref(),
            description: tool.description.as_deref(),
            input_schema: tool.input_schema.as_ref(),
            annotations: tool.annotations.as_ref(),
        })
        .collect();
    let Ok(tools_value) = serde_json::to_value(tools) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "server card unavailable").into_response();
    };
    let supported_versions: Vec<&str> = SUPPORTED_PROTOCOL_VERSIONS
        .iter()
        .map(ProtocolVersion::as_str)
        .collect();
    for (field, value) in [
        ("name", json!(SERVER_CARD_NAME)),
        (
            "repository",
            json!({
                "url": SERVER_CARD_REPOSITORY_URL,
                "source": SERVER_CARD_REPOSITORY_SOURCE,
                "id": SERVER_CARD_REPOSITORY_ID,
            }),
        ),
        (
            "remotes",
            json!([{"type": "streamable-http", "url": resource.identifier}]),
        ),
        (
            "protocolVersion",
            json!(ProtocolVersion::V_2026_07_28.as_str()),
        ),
        ("supportedProtocolVersions", json!(supported_versions)),
        (
            "serverInfo",
            json!({
                "name": info.name,
                "title": info.title,
                "version": info.version,
            }),
        ),
        (
            "capabilities",
            json!({
                "tools": {"listChanged": false},
                "resources": {"subscribe": false, "listChanged": false},
                "prompts": {"listChanged": false},
            }),
        ),
        (
            "authentication",
            json!({
                "required": true,
                "schemes": ["oauth2", "bearer"],
                "oauthProtectedResource": resource.metadata_url,
                "authorizationServers": [shared.issuer],
                "scopesSupported": [READ_SCOPE, WRITE_SCOPE],
            }),
        ),
        ("tools", tools_value),
    ] {
        drop(card.insert(field.to_owned(), value));
    }
    axum::Json(card).into_response()
}

/// Crawler policy at `/robots.txt`: allow public discovery metadata while
/// keeping runtime MCP endpoints disallowed.
async fn robots(State(shared): State<Arc<Shared>>) -> String {
    shared.robots_body.clone()
}

/// RFC 9728 section 3.3: `resource` equals the identifier this metadata URL was
/// formed from, so each host answers with its own resource.
async fn metadata(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let Some(resource) = shared.resource(&request) else {
        return (StatusCode::FORBIDDEN, "invalid host or origin").into_response();
    };
    if request.method() != axum::http::Method::GET || request.uri().query().is_some() {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET")],
            "method not allowed",
        )
            .into_response();
    }
    let readonly = request.uri().path() == shared.readonly_metadata_path;
    let (identifier, scopes): (&str, &[&str]) = if readonly {
        (&resource.readonly_identifier, &[READ_SCOPE])
    } else {
        (&resource.identifier, &[READ_SCOPE, WRITE_SCOPE])
    };
    axum::Json(
        json!({"resource":identifier,"authorization_servers":[shared.issuer],
        "bearer_methods_supported":["header"],"scopes_supported":scopes}),
    )
    .into_response()
}
