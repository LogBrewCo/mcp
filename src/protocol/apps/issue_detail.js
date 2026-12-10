(function () {
  "use strict";

  var ui = window.LogBrewApp;
  var el = ui.el;

  function extractFrames(data) {
    var event = ui.asObj(data.event);
    if (event) {
      if (Array.isArray(event.stack_frames) && event.stack_frames.length > 0) {
        return event.stack_frames;
      }
      var chain = ui.asObj(event.exception_chain);
      var entries = chain ? ui.asArr(chain.entries) : [];
      for (var i = 0; i < entries.length; i += 1) {
        var entry = ui.asObj(entries[i]);
        if (entry && Array.isArray(entry.stack_frames) && entry.stack_frames.length > 0) {
          return entry.stack_frames;
        }
      }
    }
    return ui.asArr(data.stack_frames);
  }

  function extractException(data, subject) {
    var event = ui.asObj(data.event);
    var exc = event ? ui.asObj(event.exception) : null;
    var type = ui.asStr(exc && exc.type);
    var msg = ui.asStr(subject && subject.message);
    var chain = event ? ui.asObj(event.exception_chain) : null;
    var entries = chain ? ui.asArr(chain.entries) : [];
    if (entries.length > 0) {
      var first = ui.asObj(entries[0]);
      if (first) {
        if (!type) {
          type = ui.asStr(first.type);
        }
        if (!msg) {
          msg = ui.asStr(first.message);
        }
      }
    }
    var handled = exc && ui.asObj(exc.mechanism) ? exc.mechanism.handled : null;
    return { type: type, message: msg, handled: handled };
  }

  function extractTags(data) {
    var out = [];
    var event = ui.asObj(data.event);
    var ctx = event ? ui.asObj(event.context) : null;
    var rawTags = (ctx && ctx.tags) || data.tags;
    if (Array.isArray(rawTags)) {
      for (var i = 0; i < rawTags.length; i += 1) {
        var item = ui.asObj(rawTags[i]);
        if (item && ui.asStr(item.key)) {
          out.push([ui.asStr(item.key), ui.asStr(item.value, String(item.value))]);
        }
      }
    } else if (ui.asObj(rawTags)) {
      var keys = Object.keys(rawTags).sort();
      for (var j = 0; j < keys.length; j += 1) {
        var val = rawTags[keys[j]];
        if (val !== null && val !== undefined && val !== "") {
          out.push([keys[j], typeof val === "string" ? val : JSON.stringify(val)]);
        }
      }
    }
    return out;
  }

  function extractContextPairs(data) {
    var pairs = [];
    var event = ui.asObj(data.event);
    var ctx = event ? ui.asObj(event.context) : null;
    var resource = ctx ? ui.asObj(ctx.resource) : null;
    var dep = resource ? ui.asObj(resource.deployment) : null;
    var svc = resource ? ui.asObj(resource.service) : null;
    var runtime = resource ? ui.asObj(resource.runtime) : null;
    var framework = resource ? ui.asObj(resource.framework) : null;
    var os = resource ? ui.asObj(resource.operating_system) : null;
    var trace = ctx ? ui.asObj(ctx.trace) : null;
    var req = event ? ui.asObj(event.request) : null;
    var sdk = event ? ui.asObj(event.sdk) : null;

    function add(label, value) {
      var s = ui.asStr(value);
      if (s) {
        pairs.push([label, s]);
      }
    }

    add("Environment", dep && dep.environment);
    add("Release", dep && dep.release);
    add("Service", svc && svc.name);
    add("Runtime", runtime && (ui.asStr(runtime.name) + (ui.asStr(runtime.version) ? " " + runtime.version : "")));
    add("Framework", framework && (ui.asStr(framework.name) + (ui.asStr(framework.version) ? " " + framework.version : "")));
    add("OS", os && (ui.asStr(os.name) + (ui.asStr(os.version) ? " " + os.version : "")));
    add("Trace ID", trace && trace.trace_id);
    add("Span ID", trace && trace.span_id);
    add("Request", req && ((ui.asStr(req.method) ? req.method + " " : "") + ui.asStr(req.url || req.route)));
    add("SDK", sdk && (ui.asStr(sdk.name) + (ui.asStr(sdk.version) ? " " + sdk.version : "")));
    return pairs;
  }

  function extractAffectedUsers(data) {
    var impact = ui.asObj(data.impact);
    if (!impact) {
      return { value: "Unknown", note: "" };
    }
    var userImpact = ui.asObj(impact.user_impact);
    if (userImpact && ui.asNum(userImpact.known_affected_users) !== null) {
      var status = ui.asStr(userImpact.status);
      return {
        value: ui.fmtNum(userImpact.known_affected_users),
        note: status && status !== "complete" ? status.replace(/_/g, " ") : ""
      };
    }
    var subjects = ui.asObj(impact.affected_subjects);
    if (subjects) {
      var kinds = ui.asArr(subjects.kinds);
      for (var i = 0; i < kinds.length; i += 1) {
        var entry = ui.asObj(kinds[i]);
        if (entry && entry.kind === "user" && ui.asNum(entry.distinct_subjects) !== null) {
          return { value: ui.fmtNum(entry.distinct_subjects), note: "identified users" };
        }
      }
      if (ui.asStr(subjects.status) === "not_captured") {
        return { value: "Not captured", note: "" };
      }
    }
    if (ui.asNum(impact.affected_users) !== null) {
      return { value: ui.fmtNum(impact.affected_users), note: "" };
    }
    return { value: "Not captured", note: "" };
  }

  function formatBreadcrumbData(crumb) {
    var data = ui.asObj(crumb.data);
    if (!data) {
      return "";
    }
    var parts = [];
    if (ui.asStr(data.method)) {
      parts.push(data.method);
    }
    if (ui.asStr(data.url)) {
      parts.push(data.url);
    }
    if (ui.asNum(data.status_code) !== null) {
      parts.push("HTTP " + data.status_code);
    }
    if (ui.asStr(data.from) || ui.asStr(data.to)) {
      parts.push(ui.asStr(data.from, "?") + " -> " + ui.asStr(data.to, "?"));
    }
    if (ui.asStr(data.logger)) {
      parts.push("logger: " + data.logger);
    }
    return parts.join(" | ");
  }

  function renderStackPanel(frames, exc, state, rerender) {
    var inAppCount = 0;
    for (var i = 0; i < frames.length; i += 1) {
      if (frames[i] && frames[i].in_app === true) {
        inAppCount += 1;
      }
    }
    var libCount = frames.length - inAppCount;
    var visible = state.showLibrary || inAppCount === 0
      ? frames
      : frames.filter(function (f) { return f && f.in_app === true; });

    var children = [];
    if (exc.type || exc.message) {
      var excNodes = [];
      if (exc.type) {
        var head = [el("span", { className: "exception-type", text: exc.type })];
        if (exc.handled === false) {
          head.push(el("span", { className: "badge badge-danger", text: "unhandled" }));
        } else if (exc.handled === true) {
          head.push(el("span", { className: "badge", text: "handled" }));
        }
        excNodes.push(el("div", { className: "brand-row" }, head));
      }
      if (exc.message) {
        excNodes.push(el("p", { className: "exception-message", text: exc.message }));
      }
      children.push(el("div", { className: "exception-box" }, excNodes));
    }

    var headChildren = [el("h2", { text: "Stack frames (" + visible.length + " of " + frames.length + ")" })];
    if (libCount > 0 && inAppCount > 0) {
      headChildren.push(
        el("button", {
          type: "button",
          className: "btn",
          "aria-pressed": state.showLibrary ? "true" : "false",
          onClick: function () {
            state.showLibrary = !state.showLibrary;
            rerender();
          },
          text: state.showLibrary ? "Hide library frames (" + libCount + ")" : "Show library frames (" + libCount + ")"
        })
      );
    }
    children.push(el("div", { className: "panel-head" }, headChildren));

    if (visible.length === 0) {
      children.push(el("p", { className: "state-detail", text: "No stack frames were captured for this occurrence." }));
      return el("section", { className: "panel", "aria-label": "Stack trace" }, children);
    }

    var listItems = [];
    for (var j = 0; j < visible.length; j += 1) {
      var frame = ui.asObj(visible[j]);
      if (!frame) {
        continue;
      }
      var fnName = ui.asStr(frame.function, "<anonymous>");
      var file = ui.asStr(frame.file || frame.module, "unknown file");
      var loc = file;
      if (ui.asNum(frame.line) !== null) {
        loc += ":" + frame.line;
        if (ui.asNum(frame.column) !== null) {
          loc += ":" + frame.column;
        }
      }
      var itemChildren = [
        el("div", { className: "frame-head" }, [
          el("span", { className: "frame-fn", text: fnName }),
          frame.in_app === true ? el("span", { className: "badge badge-accent", text: "in-app" }) : null
        ]),
        el("div", { className: "frame-loc", text: loc })
      ];
      var src = ui.asObj(frame.source);
      var contextLine = src ? ui.asStr(src.context_line || src.line_text) : ui.asStr(frame.source);
      if (contextLine) {
        itemChildren.push(el("pre", { className: "code-snippet", text: contextLine }));
      }
      listItems.push(el("li", { className: frame.in_app === true ? "frame-item is-in-app" : "frame-item" }, itemChildren));
    }
    children.push(el("ol", { className: "frame-list" }, listItems));
    return el("section", { className: "panel", "aria-label": "Stack trace" }, children);
  }

  function renderBreadcrumbsPanel(crumbs, truncated) {
    var children = [
      el("div", { className: "panel-head" }, [
        el("h2", { text: "Breadcrumbs (" + crumbs.length + ")" }),
        truncated ? el("span", { className: "badge badge-warn", text: "truncated" }) : null
      ])
    ];
    if (crumbs.length === 0) {
      children.push(el("p", { className: "state-detail", text: "No breadcrumbs were recorded before this occurrence." }));
      return el("section", { className: "panel", "aria-label": "Breadcrumbs" }, children);
    }
    var items = [];
    for (var i = 0; i < crumbs.length; i += 1) {
      var crumb = ui.asObj(crumbs[i]);
      if (!crumb) {
        continue;
      }
      var metaRow = [];
      if (ui.asStr(crumb.category)) {
        metaRow.push(el("span", { className: "badge", text: crumb.category }));
      }
      if (ui.asStr(crumb.level)) {
        metaRow.push(el("span", { className: ui.severityBadgeClass(crumb.level), text: crumb.level }));
      }
      var extra = formatBreadcrumbData(crumb);
      var msg = ui.asStr(crumb.message) || extra || ui.asStr(crumb.type, "event");
      var bodyNodes = [el("div", { className: "crumb-meta" }, metaRow), el("div", { text: msg })];
      if (ui.asStr(crumb.message) && extra) {
        bodyNodes.push(el("div", { className: "frame-loc", text: extra }));
      }
      items.push(
        el("li", { className: "crumb-item" }, [
          el("span", { className: "crumb-time", text: ui.fmtTime(crumb.timestamp) }),
          el("div", { className: "crumb-body" }, bodyNodes)
        ])
      );
    }
    children.push(el("ol", { className: "crumb-list" }, items));
    return el("section", { className: "panel", "aria-label": "Breadcrumbs" }, children);
  }

  function renderContextPanel(data, tags, contextPairs) {
    var children = [];
    var cause = ui.asObj(data.cause);
    var fix = ui.asObj(data.fix);
    if (cause && ui.asStr(cause.summary)) {
      children.push(el("h2", { text: "Cause assessment" }));
      children.push(el("p", { className: "state-detail", text: cause.summary }));
    }
    if (fix && ui.asObj(fix.location)) {
      var loc = fix.location;
      var fixText = ui.asStr(loc.file) + (ui.asNum(loc.line) !== null ? ":" + loc.line : "") + (ui.asStr(loc.function) ? " (" + loc.function + ")" : "");
      if (fixText) {
        children.push(el("p", { className: "mono", text: "Suspect location: " + fixText }));
      }
    }
    if (contextPairs.length > 0) {
      children.push(el("h2", { text: "Runtime context" }));
      var ctxNodes = contextPairs.map(function (pair) {
        return el("div", { className: "kv-pair" }, [el("dt", { text: pair[0] }), el("dd", { text: pair[1] })]);
      });
      children.push(el("dl", { className: "kv-grid" }, ctxNodes));
    }
    children.push(el("h2", { text: "Tags (" + tags.length + ")" }));
    if (tags.length === 0) {
      children.push(el("p", { className: "state-detail", text: "No tags were attached to this occurrence." }));
    } else {
      var tagNodes = tags.map(function (pair) {
        return el("div", { className: "kv-pair" }, [el("dt", { text: pair[0] }), el("dd", { text: pair[1] })]);
      });
      children.push(el("dl", { className: "kv-grid" }, tagNodes));
    }
    return el("section", { className: "panel", "aria-label": "Tags and context" }, children);
  }

  ui.mountApp({
    appName: "logbrew-issue-detail",
    title: "Issue investigation",
    loadingHeading: "Loading issue details",
    loadingDetail: "Waiting for the issues_investigate result from LogBrew.",
    emptyHeading: "No issue data returned",
    emptyDetail: "This response did not include an issue payload.",
    emptyNext: "Call issues_list to pick an issue_id, then run issues_investigate.",
    describeInput: function (args) {
      var id = ui.asStr(args && args.issue_id);
      return id ? "Loading issue " + id + " from LogBrew." : "";
    },
    render: function (data, host) {
      var subject = ui.asObj(data.subject) || data;
      var title = ui.asStr(subject.title);
      var issueId = ui.asStr(subject.id || data.issue_id);
      if (!title && !issueId) {
        return false;
      }
      var projectId = ui.asStr(subject.project_id || data.project_id);
      var severity = ui.asStr(subject.severity || subject.level, "error");
      var lifecycle = ui.asObj(data.lifecycle);
      var status = ui.asStr(lifecycle && lifecycle.effective_status) || ui.asStr(subject.status, "unresolved");
      var impact = ui.asObj(data.impact);
      var occurrences = ui.asNum(impact && impact.occurrence_count);
      if (occurrences === null) {
        occurrences = ui.asNum(subject.occurrence_count !== undefined ? subject.occurrence_count : subject.count);
      }
      var firstSeen = ui.asStr((impact && impact.first_seen_at) || subject.first_seen_at);
      var lastSeen = ui.asStr((impact && impact.last_seen_at) || subject.last_seen_at);
      var affected = extractAffectedUsers(data);
      var frames = extractFrames(data);
      var exc = extractException(data, subject);
      var event = ui.asObj(data.event);
      var crumbs = event ? ui.asArr(event.breadcrumbs) : ui.asArr(data.breadcrumbs);
      var crumbsTruncated = Boolean(event && event.breadcrumbs_truncated);
      var tags = extractTags(data);
      var contextPairs = extractContextPairs(data);
      var deepLinkPath = projectId && issueId
        ? "/projects/" + ui.encodePart(projectId) + "/issues/" + ui.encodePart(issueId)
        : "/";

      var state = { tab: "stack", showLibrary: false };

      function draw() {
        ui.clear(host.root);
        var metaSummary = [];
        for (var i = 0; i < contextPairs.length && metaSummary.length < 3; i += 1) {
          if (contextPairs[i][0] === "Environment" || contextPairs[i][0] === "Release" || contextPairs[i][0] === "Service") {
            metaSummary.push(contextPairs[i][0] + ": " + contextPairs[i][1]);
          }
        }
        var header = el("header", { className: "topbar" }, [
          el("div", { className: "topbar-main" }, [
            el("div", { className: "brand-row" }, [
              el("span", { className: "brand-mark", "aria-hidden": "true" }),
              el("span", { className: "brand-name", text: "LogBrew" }),
              el("span", { className: ui.severityBadgeClass(severity), text: severity }),
              el("span", { className: ui.severityBadgeClass(status), text: status })
            ]),
            el("h1", { text: title || ("Issue " + issueId) }),
            metaSummary.length > 0 ? el("p", { className: "subtitle", text: metaSummary.join(" | ") }) : null
          ]),
          el("div", { className: "topbar-actions" }, [
            host.makeExternalLink("Open in LogBrew", deepLinkPath)
          ])
        ]);

        var metrics = el("section", { className: "metrics-strip", "aria-label": "Issue impact" }, [
          el("div", { className: "metric" }, [
            el("p", { className: "metric-label", text: "Occurrences" }),
            el("p", { className: "metric-value", text: ui.fmtNum(occurrences) })
          ]),
          el("div", { className: "metric" }, [
            el("p", { className: "metric-label", text: "Affected users" }),
            el("p", { className: "metric-value", text: affected.value }),
            affected.note ? el("p", { className: "metric-note", text: affected.note }) : null
          ]),
          el("div", { className: "metric" }, [
            el("p", { className: "metric-label", text: "First seen" }),
            el("p", { className: "metric-value", text: ui.fmtTime(firstSeen) })
          ]),
          el("div", { className: "metric" }, [
            el("p", { className: "metric-label", text: "Last seen" }),
            el("p", { className: "metric-value", text: ui.fmtTime(lastSeen) })
          ])
        ]);

        var tabs = [
          { id: "stack", label: "Stack trace (" + frames.length + ")" },
          { id: "breadcrumbs", label: "Breadcrumbs (" + crumbs.length + ")" },
          { id: "context", label: "Tags and context (" + tags.length + ")" }
        ];
        var tabButtons = tabs.map(function (t, idx) {
          var btn = el("button", {
            type: "button",
            role: "tab",
            className: "btn",
            "aria-selected": state.tab === t.id ? "true" : "false",
            onClick: function () {
              state.tab = t.id;
              draw();
            },
            text: t.label
          });
          btn.addEventListener("keydown", function (ev) {
            if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
              ev.preventDefault();
              var nextIdx = (idx + (ev.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length;
              state.tab = tabs[nextIdx].id;
              draw();
              var renderedTabs = host.root.querySelectorAll('[role="tab"]');
              if (renderedTabs[nextIdx]) {
                renderedTabs[nextIdx].focus();
              }
            }
          });
          return btn;
        });

        var activePanel = state.tab === "breadcrumbs"
          ? renderBreadcrumbsPanel(crumbs, crumbsTruncated)
          : state.tab === "context"
            ? renderContextPanel(data, tags, contextPairs)
            : renderStackPanel(frames, exc, state, draw);

        host.root.appendChild(
          el("div", { className: "app" }, [
            header,
            el("main", { className: "stack" }, [
              metrics,
              el("div", { className: "controls", role: "tablist", "aria-label": "Issue sections" }, tabButtons),
              activePanel
            ])
          ])
        );
        host.reportSize();
      }

      draw();
      return true;
    }
  });
})();
