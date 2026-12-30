//! The shipped operation catalog matches its pinned digest and the README operation reference.

extern crate alloc;

use alloc::{collections::BTreeSet, sync::Arc};
use std::{fs, path::Path, sync::OnceLock};

use logbrew_mcp::{catalog::Catalog, error::Kind, protocol::INSTRUCTIONS};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

type TestResult<T> = Result<T, Box<dyn core::error::Error + Send + Sync>>;
static SHIPPED: OnceLock<Arc<Catalog>> = OnceLock::new();

/// Load the verified shipped catalog once for read-only contract assertions.
///
/// # Panics
/// Panics if the shipped catalog or its pinned digest fails to load.
fn shipped_catalog() -> &'static Catalog {
    SHIPPED
        .get_or_init(|| {
            let bytes = read("catalog/operations.json").expect("catalog");
            Catalog::load(&bytes, &pinned().expect("pin")).expect("pinned catalog")
        })
        .as_ref()
}

/// # Errors
/// Returns an error if the shipped file cannot be read.
fn read(path: &str) -> TestResult<Vec<u8>> {
    Ok(fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))?)
}

/// Decode the pinned `sha256sum` line for `operations.json`.
///
/// # Errors
/// Returns an error unless the pin is one line with 64 hexadecimal digits.
fn pinned() -> TestResult<[u8; 32]> {
    let line = String::from_utf8(read("catalog/operations.json.sha256")?)?;
    let hex = line
        .strip_suffix("  operations.json\n")
        .filter(|hex| hex.len() == 64)
        .ok_or("one sha256sum line")?;
    let mut digest = [0; 32];
    for (byte, pair) in digest.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(core::str::from_utf8(pair)?, 16)?;
    }
    Ok(digest)
}

/// Collect every operation through bounded discovery pages.
///
/// # Errors
/// Returns an error if a discovery page is rejected or malformed.
fn discovered(catalog: &Catalog) -> TestResult<Vec<Value>> {
    let mut operations = Vec::new();
    let mut after = String::new();
    loop {
        let page = catalog
            .search(&json!({"query":"","after":after,"limit":10_u32,"all_versions":true}))?;
        operations.extend(
            page.get("operations")
                .and_then(Value::as_array)
                .ok_or("operations")?
                .iter()
                .cloned(),
        );
        page.get("next_cursor")
            .and_then(Value::as_str)
            .ok_or("cursor")?
            .clone_into(&mut after);
        if after.is_empty() {
            return Ok(operations);
        }
    }
}

#[test]
/// # Panics
///
/// Panics if the shipped catalog does not match its pin, loads under a wrong
/// digest or after a one-byte change, or differs from the operation reference.
fn shipped_catalog_matches_its_pin_and_the_operation_reference() {
    let bytes = read("catalog/operations.json").expect("catalog");
    let digest = pinned().expect("pin");
    assert_eq!(Sha256::digest(&bytes).as_slice(), digest);
    let catalog = Catalog::load(&bytes, &digest).expect("pinned catalog");
    let mut wrong = digest;
    if let Some(first) = wrong.first_mut() {
        *first ^= 1;
    }
    let mut changed = bytes.clone();
    changed.push(b' ');
    for (artifact, expected) in [(&bytes, &wrong), (&changed, &digest)] {
        let failure = Catalog::load(artifact, expected).err().expect("rejected");
        assert_eq!(failure.kind, Kind::Configuration);
    }
    let operations = discovered(&catalog).expect("operations");
    for operation in &operations {
        let effects = (
            operation.pointer("/info/permission"),
            operation.pointer("/info/safety"),
        );
        if operation.pointer("/info/hints/readOnlyHint") == Some(&json!(false)) {
            assert_eq!(effects, (Some(&json!("write")), Some(&json!("write"))));
            assert!(
                operation
                    .pointer("/info/title")
                    .is_some_and(Value::is_string)
            );
        } else {
            assert_eq!(effects, (Some(&json!("read")), Some(&json!("read_only"))));
        }
    }
    let ids: BTreeSet<&str> = operations
        .iter()
        .filter_map(|operation| operation.get("id").and_then(Value::as_str))
        .collect();
    let readme = String::from_utf8(read("README.md").expect("README")).expect("UTF-8");
    let (_, after) = readme
        .split_once("\n## Operation reference\n")
        .expect("operation reference section");
    let reference = after
        .split_once("\n## ")
        .map_or(after, |(section, _)| section);
    let documented: BTreeSet<&str> = reference
        .lines()
        .filter_map(|line| line.strip_prefix("| `")?.split_once('`'))
        .map(|(id, _)| id)
        .collect();
    assert_eq!(ids.len(), operations.len());
    assert_eq!(ids, documented);
}

#[test]
/// # Panics
///
/// Panics unless a search for an operation's ID, or for its tool name with `_`
/// or spaces between words, lists that operation first, and unless family
/// queries list only the newest version on their first page.
fn shipped_search_lists_the_named_operation_first() {
    let catalog = shipped_catalog();
    let operations = discovered(catalog).expect("operations");
    let first = |query: &str| {
        catalog
            .search(&json!({"query":query}))
            .expect(query)
            .pointer("/operations/0/id")
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    for operation in &operations {
        let id = operation.get("id").and_then(Value::as_str).expect("id");
        assert_eq!(first(id).as_deref(), Some(id), "{id}");
    }
    for (name, operation) in catalog.tools() {
        for query in [name.to_owned(), name.replace('_', " ")] {
            assert_eq!(
                first(&query).as_deref(),
                Some(operation.id.as_str()),
                "{query}"
            );
        }
    }
    for (query, family) in [
        ("issues list", "issues.list.v"),
        ("issues investigate", "issues.investigate.v"),
    ] {
        let current = operations
            .iter()
            .filter_map(|operation| operation.get("id").and_then(Value::as_str))
            .filter_map(|id| Some((id, id.strip_prefix(family)?.parse::<u64>().ok()?)))
            .max_by_key(|&(_, version)| version)
            .map(|(id, _)| id)
            .expect(family);
        let page = catalog.search(&json!({"query":query})).expect(query);
        let ids: Vec<&str> = page
            .get("operations")
            .and_then(Value::as_array)
            .expect("operations")
            .iter()
            .filter_map(|operation| operation.get("id").and_then(Value::as_str))
            .collect();
        let listed: Vec<&str> = ids
            .iter()
            .copied()
            .filter(|id| id.starts_with(family))
            .collect();
        assert_eq!(listed, [current], "{query}");
        if query == "issues list" {
            assert_eq!(ids.first().copied(), Some(current));
        }
    }
}

#[test]
/// # Panics
///
/// Panics if the default contract of an issue operation no longer fits a small
/// tool result, or if `issues.list.v8` rows carry more than the triage fields.
fn shipped_issue_contracts_fit_a_small_tool_result() {
    let catalog = shipped_catalog();
    for operation in discovered(catalog).expect("operations") {
        let id = operation.get("id").and_then(Value::as_str).expect("id");
        if !id.starts_with("issues.") {
            continue;
        }
        let contract = catalog.search(&json!({"operation":id})).expect(id);
        let result = json!({"data":contract,"error":null,"provenance":catalog.provenance()});
        let length = result.to_string().chars().count();
        assert!(length < 3_000, "{id} contract has {length} characters");
    }
    let list = catalog
        .search(&json!({"operation":"issues.list.v8","output_schema":true}))
        .expect("issues.list.v8");
    let row = list
        .pointer("/output_schema/$defs/NativeIssueV8Response/properties")
        .and_then(Value::as_object)
        .expect("row properties");
    let fields: BTreeSet<&str> = row.keys().map(String::as_str).collect();
    assert_eq!(
        fields,
        BTreeSet::from([
            "id",
            "last_seen_at",
            "next_action",
            "occurrence_count",
            "priority",
            "project_id",
            "severity",
            "status",
            "title",
        ])
    );
}

#[test]
/// # Panics
///
/// Panics if shipped input contracts accept unknown fields, pinned contract
/// fields, or path identifiers that could change the selected resource.
fn shipped_input_contracts_reject_smuggled_fields() {
    let catalog = shipped_catalog();
    let operations = discovered(catalog).expect("operations");
    for operation in &operations {
        let id = operation.get("id").and_then(Value::as_str).expect("id");
        let failure = catalog
            .input(id, &json!({"unexpected_field":"x"}))
            .expect_err("unknown field");
        assert_eq!(failure.kind, Kind::InvalidInput, "{id}");
    }
    let log = "0b9f7c4e-2f2a-4a8e-9a65-2d2a7e8f1c11";
    let investigation = operations
        .iter()
        .filter_map(|operation| operation.get("id").and_then(Value::as_str))
        .filter_map(|id| {
            Some((
                id,
                id.strip_prefix("issues.investigate.v")?
                    .parse::<u64>()
                    .ok()?,
            ))
        })
        .max_by_key(|&(_, version)| version)
        .map(|(id, _)| id)
        .expect("issues.investigate");
    let bad_investigation =
        json!({"operation":investigation,"input":{"issue_id":log,"project_id":log}});
    assert!(
        catalog
            .input(
                investigation,
                bad_investigation.get("input").expect("input")
            )
            .is_err()
    );
    let problems: Vec<(String, &str)> = catalog
        .input_problems(&bad_investigation)
        .into_iter()
        .map(|problem| (problem.field, problem.problem))
        .collect();
    assert_eq!(problems, [("/project_id".to_owned(), "unknown_field")]);
    catalog
        .input("logs.investigate.v1", &json!({"log_id":log}))
        .expect("path identifier");
    for (id, input) in [
        ("logs.investigate.v1", json!({})),
        ("logs.investigate.v1", json!({"log_id":"../usage"})),
        ("logs.investigate.v1", json!({"log_id":"a?project_ids=x"})),
        ("logs.investigate.v1", json!({"log_id":"a/b"})),
        (
            "issues.investigate.v13",
            json!({"issue_id":log,"response_version":1_u32}),
        ),
        (
            "issues.investigate.v14",
            json!({"issue_id":log,"response_version":13_u32}),
        ),
        (
            "issues.investigate.v15",
            json!({"issue_id":log,"response_version":14_u32}),
        ),
        (
            "issues.investigate.v16",
            json!({"issue_id":log,"response_version":15_u32}),
        ),
        (
            "issues.investigate.v17",
            json!({"issue_id":log,"response_version":16_u32}),
        ),
        (
            "issues.investigate.v18",
            json!({"issue_id":log,"response_version":17_u32}),
        ),
        ("issues.list.v5", json!({"response_version":4_u32})),
        ("logs.list.v1", json!({"pagination":"offset"})),
        ("issues.list.v2", json!({"response_version":1_u32})),
        ("issues.list.v2", json!({"priority":null})),
        ("issues.list.v3", json!({"response_version":2_u32})),
        ("issues.list.v3", json!({"assignee":null})),
        ("issues.owners.v1", json!({})),
        ("issues.owners.v1", json!({"issue_id":log,"limit":5_u32})),
        (
            "issues.activity.v1",
            json!({"issue_id":log,"limit":201_u32}),
        ),
        (
            "issues.activity.v1",
            json!({"issue_id":log,"pagination":"cursor"}),
        ),
        ("issues.ownership.v1", json!({})),
        ("issues.ownership.v2", json!({})),
    ] {
        let failure = catalog.input(id, &input).expect_err("smuggled field");
        assert_eq!(failure.kind, Kind::InvalidInput, "{id} {input}");
    }
}

#[test]
/// # Panics
///
/// Panics if a shipped query input accepts `null`, which the API cannot send
/// in a query string, a list `limit` outside the API's 1 to 500 range, or a
/// list rejects a bounded `since` and `until` range.
fn shipped_query_inputs_match_backend_validation() {
    let catalog = shipped_catalog();
    for id in [
        "logs.list.v1",
        "issues.list.v1",
        "issues.list.v2",
        "issues.list.v3",
        "issues.list.v4",
        "issues.list.v5",
        "traces.list.v1",
        "actions.list.v1",
        "metrics.list.v1",
        "releases.list.v1",
    ] {
        for limit in [1_u32, 500_u32] {
            catalog
                .input(id, &json!({"limit":limit}))
                .expect("limit in range");
        }
        catalog
            .input(
                id,
                &json!({"since":"2026-05-01T00:00:00Z","until":"2026-06-01T00:00:00Z"}),
            )
            .expect("bounded time range");
        for input in [
            json!({"limit":0_u32}),
            json!({"limit":501_u32}),
            json!({"limit":null}),
            json!({"since":null}),
            json!({"until":null}),
        ] {
            let failure = catalog.input(id, &input).expect_err("rejected input");
            assert_eq!(failure.kind, Kind::InvalidInput, "{id} {input}");
        }
    }
    catalog
        .input(
            "issues.list.v2",
            &json!({"status":"archived","priority":"high"}),
        )
        .expect("archived status and priority filters");
    for assignee in ["me", "none", "00000000-0000-4000-8000-000000000001"] {
        catalog
            .input("issues.list.v3", &json!({"assignee":assignee}))
            .expect("assignee filter");
    }
    let issue = "0b9f7c4e-2f2a-4a8e-9a65-2d2a7e8f1c11";
    catalog
        .input("issues.owners.v1", &json!({"issue_id":issue}))
        .expect("issue owners");
    catalog
        .input(
            "issues.activity.v1",
            &json!({"issue_id":issue,"limit":200_u32,"cursor_time":"2026-10-19T00:00:00Z","cursor_id":issue}),
        )
        .expect("activity page");
    catalog
        .input("issues.ownership.v1", &json!({"project_id":issue}))
        .expect("project ownership");
    catalog
        .input("issues.ownership.v2", &json!({"project_id":issue}))
        .expect("project ownership v2");
    catalog
        .output(
            "issues.ownership.v2",
            &json!({
                "project_id": issue,
                "rules": "path:src/* @team",
                "codeowners": "",
                "updated_at": null,
                "unresolved_owners": [],
                "auto_assign": true
            }),
        )
        .expect("project ownership v2 output");
    let missing_auto_assign = catalog
        .output(
            "issues.ownership.v2",
            &json!({
                "project_id": issue,
                "rules": "",
                "codeowners": "",
                "updated_at": null,
                "unresolved_owners": []
            }),
        )
        .expect_err("v2 requires auto_assign");
    assert_eq!(missing_auto_assign.kind, Kind::InvalidOutput);
    for assignee in ["my_teams", "team:0b9f7c4e-2f2a-4a8e-9a65-2d2a7e8f1c11"] {
        catalog
            .input("issues.list.v4", &json!({"assignee":assignee}))
            .expect("team filters");
    }
    catalog
        .input("issues.owners.v2", &json!({"issue_id":issue}))
        .expect("team owners");
    catalog
        .input(
            "issues.activity.v2",
            &json!({"issue_id":issue,"limit":10_u32}),
        )
        .expect("team activity");
    catalog
        .input(
            "issues.activity.v3",
            &json!({"issue_id":issue,"limit":10_u32}),
        )
        .expect("archive activity");
    catalog
        .input("issues.investigate.v15", &json!({"issue_id":issue}))
        .expect("archived investigation");
    catalog
        .input("issues.investigate.v16", &json!({"issue_id":issue}))
        .expect("related issue investigation");
    catalog
        .input("issues.investigate.v17", &json!({"issue_id":issue}))
        .expect("suspect commit investigation");
    catalog
        .input("issues.investigate.v18", &json!({"issue_id":issue}))
        .expect("affected subjects investigation");
    assert_analysis_units_and_similar_events(catalog, issue);
}

/// Check analysis-unit enums and similar-event query inputs against the shipped catalog.
///
/// # Panics
/// Panics if valid inputs are rejected or invalid inputs are accepted.
fn assert_analysis_units_and_similar_events(catalog: &Catalog, id_value: &str) {
    for id in ["analytics.retention.v4", "analytics.lifecycle.v3"] {
        for unit in ["identified_user", "anonymous_subject"] {
            catalog
                .input(
                    id,
                    &json!({"project_id":id_value,"since":"30d","analysis_unit":unit}),
                )
                .expect("analysis unit");
        }
        let failure = catalog
            .input(
                id,
                &json!({"project_id":id_value,"since":"30d","analysis_unit":"everyone"}),
            )
            .expect_err("unknown analysis unit");
        assert_eq!(failure.kind, Kind::InvalidInput, "{id}");
    }
    for input in [
        json!({"issue_id":id_value}),
        json!({"issue_id":id_value,"pattern":"Order * failed: timeout after ?s"}),
    ] {
        catalog
            .input("issues.similar_events.v1", &input)
            .expect("similar events");
    }
    for input in [
        json!({}),
        json!({"issue_id":"../issues"}),
        json!({"issue_id":id_value,"pattern":null}),
    ] {
        let failure = catalog
            .input("issues.similar_events.v1", &input)
            .expect_err("rejected input");
        assert_eq!(failure.kind, Kind::InvalidInput, "{input}");
    }
}

/// Every shipped write operation: identifier, whether it asks for
/// confirmation first, and whether it takes an idempotency key.
const WRITES: [(&str, bool, bool); 12] = [
    ("issues.archive.v1", true, false),
    ("issues.assign.v1", false, false),
    ("issues.reopen.v1", false, false),
    ("issues.resolve.v1", false, false),
    ("issues.set_priority.v1", false, false),
    ("issues.unassign.v1", false, false),
    ("projects.create.v1", false, true),
    ("projects.keys.create.v1", false, true),
    ("projects.keys.revoke.v1", true, false),
    ("projects.sample_data.load.v1", false, false),
    ("projects.sample_data.remove.v1", true, false),
    ("projects.test_event.send.v1", false, false),
];

#[test]
/// # Panics
///
/// Panics if a write operation is missing, declares the wrong hints, offers a
/// confirmation or idempotency key it does not use, a confirmation answers an
/// operation that changes data at once, or its output contract rejects a
/// result the API returns.
fn shipped_write_contracts_confirm_destructive_changes() {
    let catalog = shipped_catalog();
    let writes: Vec<Value> = discovered(catalog)
        .expect("operations")
        .into_iter()
        .filter(|operation| operation.pointer("/info/permission") == Some(&json!("write")))
        .collect();
    let ids: Vec<&str> = writes
        .iter()
        .filter_map(|operation| operation.get("id").and_then(Value::as_str))
        .collect();
    assert_eq!(ids, WRITES.map(|(id, _, _)| id));
    let outputs: Value =
        serde_json::from_slice(&read("tests/write_outputs.json").expect("outputs")).expect("JSON");
    let confirmation = outputs.get("confirmation").expect("confirmation");
    for (id, destructive, keyed) in WRITES {
        let contract = catalog.search(&json!({"operation":id})).expect(id);
        assert_eq!(
            contract.pointer("/info/hints/destructiveHint"),
            Some(&json!(destructive)),
            "{id}"
        );
        let title = contract.pointer("/info/title").and_then(Value::as_str);
        assert!(title.is_some_and(|title| title.len() <= 64), "{id}");
        let properties = contract
            .pointer("/input_schema/properties")
            .and_then(Value::as_object)
            .expect(id);
        assert_eq!(properties.contains_key("confirmation"), destructive, "{id}");
        assert_eq!(properties.contains_key("idempotency_key"), keyed, "{id}");
        assert_eq!(
            catalog.output(id, confirmation).is_ok(),
            destructive,
            "{id}"
        );
        // A result recorded from the API, with synthetic names and secrets.
        let result = outputs.get(id).expect(id);
        catalog
            .output(id, result)
            .unwrap_or_else(|_| panic!("{id} result"));
    }
}

#[test]
/// # Panics
///
/// Panics if a write input accepts a missing required field, a field another
/// operation sets, a confirmation where none is asked, or an idempotency key
/// on an operation that cannot create twice.
fn shipped_write_inputs_take_only_their_own_fields() {
    let catalog = shipped_catalog();
    let issue = "0b9f7c4e-2f2a-4a8e-9a65-2d2a7e8f1c11";
    for (id, input) in [
        ("issues.resolve.v1", json!({"issue_id":issue})),
        ("issues.archive.v1", json!({"issue_id":issue})),
        (
            "issues.archive.v1",
            json!({"issue_id":issue,"archive":{"until":"time","duration":"24h"},"confirmation":"a.b.c"}),
        ),
        (
            "issues.set_priority.v1",
            json!({"issue_id":issue,"priority":"high"}),
        ),
        (
            "issues.assign.v1",
            json!({"issue_id":issue,"assignee":"me"}),
        ),
        (
            "issues.assign.v1",
            json!({"issue_id":issue,"assignee":format!("team:{issue}")}),
        ),
        (
            "projects.create.v1",
            json!({"name":"Checkout","runtime":"node","source":"sdk"}),
        ),
        (
            "projects.keys.create.v1",
            json!({"project_id":issue,"label":"CI","kind":"server","idempotency_key":"ci-1"}),
        ),
        (
            "projects.keys.revoke.v1",
            json!({"project_id":issue,"key_id":issue}),
        ),
        (
            "projects.test_event.send.v1",
            json!({"project_id":issue,"ingest_key":"lbw_ingest_example"}),
        ),
        ("projects.test_event.send.v1", json!({"project_id":issue})),
        ("projects.sample_data.load.v1", json!({"project_id":issue})),
        (
            "projects.sample_data.remove.v1",
            json!({"project_id":issue,"confirmation":"a.b.c"}),
        ),
    ] {
        catalog
            .input(id, &input)
            .unwrap_or_else(|_| panic!("{id} {input}"));
    }
    for (id, input) in [
        (
            "issues.resolve.v1",
            json!({"issue_id":issue,"status":"archived"}),
        ),
        (
            "issues.resolve.v1",
            json!({"issue_id":issue,"confirmation":"a.b.c"}),
        ),
        (
            "issues.resolve.v1",
            json!({"issue_id":issue,"idempotency_key":"k"}),
        ),
        (
            "issues.unassign.v1",
            json!({"issue_id":issue,"assignee":"me"}),
        ),
        ("issues.set_priority.v1", json!({"issue_id":issue})),
        (
            "issues.set_priority.v1",
            json!({"issue_id":issue,"priority":"urgent"}),
        ),
        (
            "issues.assign.v1",
            json!({"issue_id":issue,"assignee":"everyone"}),
        ),
        (
            "issues.archive.v1",
            json!({"issue_id":issue,"archive":{"until":"later"}}),
        ),
        (
            "projects.create.v1",
            json!({"name":"Checkout","source":"sdk"}),
        ),
        (
            "projects.create.v1",
            json!({"name":"Checkout","runtime":"node","source":"sdk","idempotency_key":"line\nbreak"}),
        ),
        (
            "projects.keys.create.v1",
            json!({"project_id":issue,"label":"CI"}),
        ),
        ("projects.keys.revoke.v1", json!({"project_id":issue})),
    ] {
        let failure = catalog.input(id, &input).expect_err("rejected input");
        assert_eq!(failure.kind, Kind::InvalidInput, "{id} {input}");
    }
}

#[test]
/// # Panics
///
/// Panics if the `initialize` instructions are empty, non-ASCII, over budget,
/// omit primary workflow entry points, or name a tool or field absent from the
/// shipped catalog.
fn instructions_name_only_shipped_tools_and_fields() {
    assert_ne!(INSTRUCTIONS, "");
    assert!(INSTRUCTIONS.is_ascii());
    assert!(
        INSTRUCTIONS.len() <= 1_024,
        "instructions length {} exceeds 1024 bytes",
        INSTRUCTIONS.len()
    );
    let bytes = read("catalog/operations.json").expect("catalog");
    let catalog = shipped_catalog();
    let tools: BTreeSet<&str> = catalog.tools().map(|tool| tool.0).collect();
    let write_tools: BTreeSet<&str> = catalog
        .tools()
        .filter(|(_, operation)| operation.info.permission == "write")
        .map(|(name, _)| name)
        .collect();
    let text = String::from_utf8(bytes).expect("UTF-8 catalog");
    let names: Vec<&str> = INSTRUCTIONS
        .split(|character: char| !(character.is_ascii_lowercase() || character == '_'))
        .filter(|word| word.contains('_'))
        .collect();
    for expected in [
        "projects_list",
        "summary_volume",
        "issues_list",
        "issues_investigate",
        "logs_list",
        "traces_investigate",
        "releases_list",
        "analytics_overview",
        "next_cursor",
    ] {
        assert!(
            names.contains(&expected),
            "instructions missing workflow entry point {expected}: {names:?}"
        );
    }
    for name in names {
        assert!(
            !write_tools.contains(name),
            "instructions must not reference write-only tool {name}"
        );
        assert!(
            tools.contains(name) || text.contains(&format!("\"{name}\"")),
            "{name}"
        );
    }
}

#[test]
/// # Panics
///
/// Panics if `metrics.investigate.v2` or `analytics.segments.compare.v3` omits
/// backend-required fields from `input_schema.required`, allows `null` for
/// required scope parameters, or rejects valid required inputs.
fn metrics_investigate_and_segment_compare_require_backend_parameters() {
    let catalog = shipped_catalog();
    let project_id = "0b9f7c4e-2f2a-4a8e-9a65-2d2a7e8f1c11";
    let required_set = |operation: &str| -> BTreeSet<String> {
        catalog
            .search(&json!({"operation": operation}))
            .expect(operation)
            .pointer("/input_schema/required")
            .and_then(Value::as_array)
            .expect("required array")
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect()
    };

    assert_eq!(
        required_set("metrics.investigate.v2"),
        BTreeSet::from([
            "name".to_owned(),
            "project_id".to_owned(),
            "since".to_owned()
        ])
    );
    catalog
        .input(
            "metrics.investigate.v2",
            &json!({"project_id": project_id, "name": "http.server.duration", "since": "24h"}),
        )
        .expect("valid metrics.investigate.v2");
    for invalid in [
        json!({"name": "http.server.duration", "since": "24h"}),
        json!({"project_id": project_id, "since": "24h"}),
        json!({"project_id": project_id, "name": "http.server.duration"}),
        json!({"project_id": null, "name": "http.server.duration", "since": "24h"}),
        json!({"project_id": project_id, "name": "http.server.duration", "since": null}),
    ] {
        let failure = catalog
            .input("metrics.investigate.v2", &invalid)
            .expect_err("missing or null required field");
        assert_eq!(failure.kind, Kind::InvalidInput, "{invalid}");
    }

    for op in [
        "analytics.segments.compare.v2",
        "analytics.segments.compare.v3",
    ] {
        let segments_contract = catalog.search(&json!({"operation": op})).expect(op);
        assert_eq!(
            required_set(op),
            BTreeSet::from([
                "project_id".to_owned(),
                "segments".to_owned(),
                "since".to_owned(),
                "target".to_owned(),
            ]),
            "{op}"
        );
        assert_eq!(
            segments_contract.pointer("/input_schema/properties/project_id/type"),
            Some(&json!("string")),
            "{op}"
        );
        assert_eq!(
            segments_contract.pointer("/input_schema/properties/since/type"),
            Some(&json!("string")),
            "{op}"
        );
        let target = json!({"kind": "interaction", "event_name": "checkout_completed"});
        let segments = json!([
            {"key": "web", "label": "Web"},
            {"key": "ios", "label": "iOS"},
        ]);
        for interval in [json!("auto"), json!("1h"), Value::Null] {
            catalog
                .input(
                    op,
                    &json!({
                        "project_id": project_id,
                        "since": "7d",
                        "interval": interval,
                        "target": target,
                        "segments": segments,
                    }),
                )
                .unwrap_or_else(|_| panic!("valid {op} with interval {interval}"));
        }
        for invalid in [
            json!({"since": "7d", "target": target, "segments": segments}),
            json!({"project_id": project_id, "target": target, "segments": segments}),
            json!({"project_id": null, "since": "7d", "target": target, "segments": segments}),
            json!({"project_id": project_id, "since": null, "target": target, "segments": segments}),
            json!({
                "project_id": project_id,
                "since": "7d",
                "interval": "2h",
                "target": target,
                "segments": segments,
            }),
        ] {
            let failure = catalog
                .input(op, &invalid)
                .expect_err("missing, null, or invalid enum field");
            assert_eq!(failure.kind, Kind::InvalidInput, "{op} {invalid}");
        }
    }
}

#[test]
/// # Panics
///
/// Panics if closed-vocabulary filter inputs omit backend `enum` constraints
/// or if `projects.test_event.send.v1` drifts from `Verify Project Setup`
/// metadata.
fn shipped_closed_set_filter_enums_and_setup_verify_metadata() {
    let catalog = shipped_catalog();
    let project_id = "0b9f7c4e-2f2a-4a8e-9a65-2d2a7e8f1c11";
    let intervals = json!(["auto", "1m", "5m", "15m", "1h", "6h", "1d"]);
    let group_by = json!(["none", "service_name", "release", "environment"]);
    let severities = json!(["info", "warning", "error", "critical"]);
    let priorities = json!(["high", "medium", "low"]);
    let issue_statuses = json!(["unresolved", "resolved", "archived"]);
    let log_statuses = json!(["active", "ignored", "all"]);
    let trace_statuses = json!(["error", "ok"]);

    for (op, field, expected_enum, valid, invalid) in [
        (
            "analytics.overview.v3",
            "interval",
            &intervals,
            json!({"project_id": project_id, "since": "24h", "interval": "15m"}),
            json!({"project_id": project_id, "since": "24h", "interval": "2h"}),
        ),
        (
            "analytics.overview.v4",
            "interval",
            &intervals,
            json!({"project_id": project_id, "since": "24h", "interval": "6h"}),
            json!({"project_id": project_id, "since": "24h", "interval": "2h"}),
        ),
        (
            "summary.volume.v1",
            "interval",
            &intervals,
            json!({"project_id": project_id, "since": "24h", "interval": "1d"}),
            json!({"project_id": project_id, "since": "24h", "interval": "30m"}),
        ),
        (
            "metrics.investigate.v2",
            "interval",
            &intervals,
            json!({"project_id": project_id, "name": "http.server.duration", "since": "24h", "interval": "5m"}),
            json!({"project_id": project_id, "name": "http.server.duration", "since": "24h", "interval": "2h"}),
        ),
        (
            "metrics.investigate.v2",
            "group_by",
            &group_by,
            json!({"project_id": project_id, "name": "http.server.duration", "since": "24h", "group_by": "service_name"}),
            json!({"project_id": project_id, "name": "http.server.duration", "since": "24h", "group_by": "host"}),
        ),
        (
            "metrics.series.v1",
            "interval",
            &intervals,
            json!({"project_id": project_id, "name": "http.server.duration", "since": "24h", "interval": "1m"}),
            json!({"project_id": project_id, "name": "http.server.duration", "since": "24h", "interval": "2m"}),
        ),
        (
            "metrics.series.v1",
            "group_by",
            &group_by,
            json!({"project_id": project_id, "name": "http.server.duration", "since": "24h", "group_by": "environment"}),
            json!({"project_id": project_id, "name": "http.server.duration", "since": "24h", "group_by": "region"}),
        ),
        (
            "issues.list.v8",
            "priority",
            &priorities,
            json!({"priority": "medium"}),
            json!({"priority": "urgent"}),
        ),
        (
            "issues.list.v8",
            "severity",
            &severities,
            json!({"severity": "critical"}),
            json!({"severity": "severe"}),
        ),
        (
            "issues.list.v8",
            "status",
            &issue_statuses,
            json!({"status": "archived"}),
            json!({"status": "closed"}),
        ),
        (
            "logs.list.v1",
            "level",
            &severities,
            json!({"level": "warning"}),
            json!({"level": "verbose"}),
        ),
        (
            "logs.list.v1",
            "severity",
            &severities,
            json!({"severity": "error"}),
            json!({"severity": "verbose"}),
        ),
        (
            "logs.list.v1",
            "status",
            &log_statuses,
            json!({"status": "all"}),
            json!({"status": "archived"}),
        ),
        (
            "traces.list.v1",
            "status",
            &trace_statuses,
            json!({"status": "error"}),
            json!({"status": "failed"}),
        ),
    ] {
        let contract = catalog.search(&json!({"operation": op})).expect(op);
        assert_eq!(
            contract.pointer(&format!("/input_schema/properties/{field}/enum")),
            Some(expected_enum),
            "{op}.{field}"
        );
        catalog
            .input(op, &valid)
            .unwrap_or_else(|_| panic!("{op}.{field} valid {valid}"));
        let failure = catalog.input(op, &invalid).expect_err("invalid enum value");
        assert_eq!(failure.kind, Kind::InvalidInput, "{op}.{field} {invalid}");
    }

    let verify = catalog
        .search(&json!({"operation": "projects.test_event.send.v1"}))
        .expect("projects.test_event.send.v1");
    let title = verify
        .pointer("/info/title")
        .and_then(Value::as_str)
        .expect("title");
    let summary = verify
        .pointer("/info/summary")
        .and_then(Value::as_str)
        .expect("summary");
    assert_eq!(title, "Verify Project Setup");
    assert!(!title.to_ascii_lowercase().contains("send"), "{title}");
    assert!(!summary.to_ascii_lowercase().contains("send"), "{summary}");
}
