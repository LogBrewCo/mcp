//! Static read-only MCP Apps (`ui://`) resources and tool UI bindings.
//!
//! Each resource is a self-contained HTML5 document served with the SEP-1865
//! `text/html;profile=mcp-app` MIME type and locked-down read-only CSP metadata
//! for both MCP Apps (`_meta.ui.csp`) and `ChatGPT` (`_meta["openai/widgetCSP"]`).

use rmcp::model::{JsonObject, MetaObject, Resource, ResourceContents};
use serde_json::{Value, json};

/// Standard SEP-1865 MIME type for HTML MCP Apps views.
const MCP_APP_MIME_TYPE: &str = "text/html;profile=mcp-app";

/// Issue investigation view URI.
const ISSUE_DETAIL_URI: &str = "ui://logbrew/issue-detail";
/// Distributed trace waterfall view URI.
const TRACE_WATERFALL_URI: &str = "ui://logbrew/trace-waterfall";
/// Product analytics overview and funnel view URI.
const ANALYTICS_SUMMARY_URI: &str = "ui://logbrew/analytics-summary";
/// First-event setup verification view URI.
const SETUP_VERIFY_URI: &str = "ui://logbrew/setup-verify";

const SHELL_CSS: &str = include_str!("apps/shell.css");
const BRIDGE_JS: &str = include_str!("apps/bridge.js");
const ISSUE_DETAIL_JS: &str = include_str!("apps/issue_detail.js");
const TRACE_WATERFALL_JS: &str = include_str!("apps/trace_waterfall.js");
const ANALYTICS_SUMMARY_JS: &str = include_str!("apps/analytics_summary.js");
const SETUP_VERIFY_JS: &str = include_str!("apps/setup_verify.js");

/// Defense-in-depth document CSP header matching the strict resource metadata.
const DOCUMENT_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; \
style-src 'unsafe-inline'; img-src data:; connect-src 'none'; frame-src 'none'; \
object-src 'none'; base-uri 'none'; form-action 'none';";

struct AppSpec {
    uri: &'static str,
    name: &'static str,
    title: &'static str,
    description: &'static str,
    script: &'static str,
}

const APPS: [AppSpec; 4] = [
    AppSpec {
        uri: ISSUE_DETAIL_URI,
        name: "issue-detail",
        title: "LogBrew Issue Investigation",
        description: "Read-only issue detail view with severity, counts, stack frames, breadcrumbs, tags, and a LogBrew link.",
        script: ISSUE_DETAIL_JS,
    },
    AppSpec {
        uri: TRACE_WATERFALL_URI,
        name: "trace-waterfall",
        title: "LogBrew Trace Waterfall",
        description: "Read-only distributed trace waterfall with root-to-leaf timing bars, error markers, and span details.",
        script: TRACE_WATERFALL_JS,
    },
    AppSpec {
        uri: ANALYTICS_SUMMARY_URI,
        name: "analytics-summary",
        title: "LogBrew Product Analytics",
        description: "Read-only product analytics overview and conversion funnel view with comparison bars and tables.",
        script: ANALYTICS_SUMMARY_JS,
    },
    AppSpec {
        uri: SETUP_VERIFY_URI,
        name: "setup-verify",
        title: "LogBrew Setup Verification",
        description: "Read-only project setup verification card showing first-event arrival status and next check steps.",
        script: SETUP_VERIFY_JS,
    },
];

/// Return the strict read-only CSP metadata shared by every `ui://` resource.
fn resource_meta() -> MetaObject {
    let mut map = JsonObject::new();
    drop(map.insert(
        "ui".to_owned(),
        json!({
            "csp": {
                "connectDomains": [],
                "resourceDomains": [],
                "frameDomains": [],
                "baseUriDomains": []
            },
            "prefersBorder": true
        }),
    ));
    drop(map.insert(
        "openai/widgetCSP".to_owned(),
        json!({
            "connect_domains": [],
            "resource_domains": [],
            "frame_domains": [],
            "redirect_domains": ["https://logbrew.co"]
        }),
    ));
    MetaObject(map)
}

/// Assemble a self-contained HTML5 MCP App document for one specification.
fn render_html(spec: &AppSpec) -> String {
    let mut html = String::with_capacity(
        SHELL_CSS
            .len()
            .saturating_add(BRIDGE_JS.len())
            .saturating_add(spec.script.len())
            .saturating_add(512),
    );
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    html.push_str("<meta name=\"color-scheme\" content=\"light dark\">\n");
    html.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"");
    html.push_str(DOCUMENT_CSP);
    html.push_str("\">\n<title>");
    html.push_str(spec.title);
    html.push_str("</title>\n<style>\n");
    html.push_str(SHELL_CSS);
    html.push_str("\n</style>\n</head>\n<body>\n<div id=\"root\"></div>\n<script>\n");
    html.push_str(BRIDGE_JS);
    html.push('\n');
    html.push_str(spec.script);
    html.push_str("\n</script>\n</body>\n</html>\n");
    html
}

/// All static `ui://` MCP App resource descriptors advertised by `resources/list`.
pub(super) fn resources() -> Vec<Resource> {
    let meta = resource_meta();
    APPS.iter()
        .map(|spec| {
            let size = u64::try_from(render_html(spec).len()).unwrap_or(u64::MAX);
            Resource::new(spec.uri, spec.name)
                .with_title(spec.title)
                .with_description(spec.description)
                .with_mime_type(MCP_APP_MIME_TYPE)
                .with_size(size)
                .with_meta(meta.clone())
        })
        .collect()
}

/// Resolve one `ui://` resource URI into its HTML5 content and strict CSP metadata.
pub(super) fn read(uri: &str) -> Option<ResourceContents> {
    let spec = APPS.iter().find(|entry| entry.uri == uri)?;
    Some(
        ResourceContents::text(render_html(spec), spec.uri)
            .with_mime_type(MCP_APP_MIME_TYPE)
            .with_meta(resource_meta()),
    )
}

/// The `ui://` resource URI bound to a read-only listed tool, when one applies.
pub(super) fn tool_resource_uri(tool_name: &str) -> Option<&'static str> {
    match tool_name {
        "issues_investigate" => Some(ISSUE_DETAIL_URI),
        "traces_investigate" => Some(TRACE_WATERFALL_URI),
        "analytics_overview" | "analytics_funnel" => Some(ANALYTICS_SUMMARY_URI),
        "projects_list" | "projects_sample_data" => Some(SETUP_VERIFY_URI),
        _ => None,
    }
}

/// Build the minimal `_meta.ui.resourceUri` map for a UI-bound read-only tool.
pub(super) fn tool_meta(tool_name: &str) -> Option<MetaObject> {
    let uri = tool_resource_uri(tool_name)?;
    let mut map = JsonObject::new();
    let _previous: Option<Value> = map.insert("ui".to_owned(), json!({"resourceUri": uri}));
    Some(MetaObject(map))
}
