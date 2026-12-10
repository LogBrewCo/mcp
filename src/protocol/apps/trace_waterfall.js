(function () {
  "use strict";

  var ui = window.LogBrewApp;
  var el = ui.el;

  function parseStartMs(iso) {
    var text = ui.asStr(iso);
    if (!text) {
      return null;
    }
    var ts = Date.parse(text);
    return isFinite(ts) ? ts : null;
  }

  function isErrorSpan(span) {
    var status = ui.asStr(span.status).toLowerCase();
    if (status === "error" || status === "failed" || status === "fatal") {
      return true;
    }
    var roles = ui.asArr(span.roles);
    for (var i = 0; i < roles.length; i += 1) {
      if (roles[i] === "first_error" || roles[i] === "error") {
        return true;
      }
    }
    return false;
  }

  function isBottleneckSpan(span, bottleneckId) {
    if (bottleneckId && ui.asStr(span.span_id) === bottleneckId) {
      return true;
    }
    var roles = ui.asArr(span.roles);
    for (var i = 0; i < roles.length; i += 1) {
      if (roles[i] === "bottleneck" || roles[i] === "slowest") {
        return true;
      }
    }
    return false;
  }

  function buildTree(rawSpans) {
    var byId = Object.create(null);
    var childrenMap = Object.create(null);
    var valid = [];
    for (var i = 0; i < rawSpans.length; i += 1) {
      var s = ui.asObj(rawSpans[i]);
      if (!s) {
        continue;
      }
      var sid = ui.asStr(s.span_id || s.id, "span-" + i);
      var entry = {
        span: s,
        id: sid,
        parentId: ui.asStr(s.parent_span_id),
        startMs: parseStartMs(s.started_at),
        durationMs: Math.max(0, ui.asNum(s.duration_ms) || 0)
      };
      valid.push(entry);
      byId[sid] = entry;
    }
    valid.sort(function (a, b) {
      if (a.startMs !== null && b.startMs !== null && a.startMs !== b.startMs) {
        return a.startMs - b.startMs;
      }
      return b.durationMs - a.durationMs;
    });
    var roots = [];
    for (var j = 0; j < valid.length; j += 1) {
      var item = valid[j];
      if (item.parentId && byId[item.parentId] && item.parentId !== item.id) {
        if (!childrenMap[item.parentId]) {
          childrenMap[item.parentId] = [];
        }
        childrenMap[item.parentId].push(item);
      } else {
        roots.push(item);
      }
    }
    var ordered = [];
    var visited = Object.create(null);
    function visit(node, depth) {
      if (visited[node.id]) {
        return;
      }
      visited[node.id] = true;
      ordered.push({
        span: node.span,
        id: node.id,
        parentId: node.parentId,
        startMs: node.startMs,
        durationMs: node.durationMs,
        depth: Math.min(depth, 8)
      });
      var kids = childrenMap[node.id] || [];
      for (var k = 0; k < kids.length; k += 1) {
        visit(kids[k], depth + 1);
      }
    }
    for (var r = 0; r < roots.length; r += 1) {
      visit(roots[r], 0);
    }
    for (var u = 0; u < valid.length; u += 1) {
      if (!visited[valid[u].id]) {
        visit(valid[u], 0);
      }
    }
    return ordered;
  }

  function renderSpanDetail(node, correlations) {
    if (!node) {
      return null;
    }
    var s = node.span;
    var pairs = [
      ["Span ID", node.id],
      ["Parent span", node.parentId || "Root span"],
      ["Service", ui.asStr(s.service_name, "Unknown")],
      ["Operation", ui.asStr(s.operation || s.name, "Unknown")],
      ["Duration", ui.fmtDuration(node.durationMs)],
      ["Status", ui.asStr(s.status, "ok")],
      ["Started", ui.fmtTime(s.started_at)]
    ];
    if (ui.asStr(s.environment)) {
      pairs.push(["Environment", s.environment]);
    }
    if (ui.asStr(s.release)) {
      pairs.push(["Release", s.release]);
    }
    var roles = ui.asArr(s.roles);
    if (roles.length > 0) {
      pairs.push(["Roles", roles.join(", ")]);
    }
    var detailNodes = [
      el("div", { className: "panel-head" }, [
        el("h2", { text: "Selected span: " + ui.asStr(s.name || s.operation, node.id) }),
        el("span", { className: ui.severityBadgeClass(ui.asStr(s.status, "ok")), text: ui.asStr(s.status, "ok") })
      ]),
      el("dl", { className: "kv-grid" }, pairs.map(function (pair) {
        return el("div", { className: "kv-pair" }, [el("dt", { text: pair[0] }), el("dd", { text: pair[1] })]);
      }))
    ];
    var corrIssues = correlations && ui.asObj(correlations.issues) ? ui.asArr(correlations.issues.items) : [];
    var matchingIssues = corrIssues.filter(function (it) {
      return it && ui.asStr(it.span_id) === node.id;
    });
    if (matchingIssues.length > 0) {
      detailNodes.push(el("h3", { text: "Correlated issues (" + matchingIssues.length + ")" }));
      detailNodes.push(el("ul", { className: "frame-list" }, matchingIssues.map(function (it) {
        return el("li", { className: "frame-item" }, [
          el("span", { className: "frame-fn", text: ui.asStr(it.title || it.message, "Issue") }),
          el("span", { className: "frame-loc", text: ui.asStr(it.severity, "error") + " | " + ui.fmtNum(it.occurrence_count) + " occurrences" })
        ]);
      })));
    }
    return el("section", { className: "panel", "aria-label": "Selected span details" }, detailNodes);
  }

  ui.mountApp({
    appName: "logbrew-trace-waterfall",
    title: "Trace waterfall",
    loadingHeading: "Loading trace timeline",
    loadingDetail: "Waiting for the traces_investigate result from LogBrew.",
    emptyHeading: "No spans returned for this trace",
    emptyDetail: "This response did not include any spans to plot.",
    emptyNext: "Call traces_list to pick a trace_id, then run traces_investigate.",
    describeInput: function (args) {
      var id = ui.asStr(args && args.trace_id);
      return id ? "Loading trace " + id + " from LogBrew." : "";
    },
    render: function (data, host) {
      var subject = ui.asObj(data.subject) || data;
      var spansObj = ui.asObj(data.spans);
      var rawSpans = spansObj ? ui.asArr(spansObj.items) : ui.asArr(data.spans);
      var traceId = ui.asStr(subject.trace_id || data.trace_id);
      if (rawSpans.length === 0 && !traceId) {
        return false;
      }
      var ordered = buildTree(rawSpans);
      if (ordered.length === 0) {
        return false;
      }

      var minStart = null;
      var maxEnd = null;
      for (var i = 0; i < ordered.length; i += 1) {
        var n = ordered[i];
        if (n.startMs !== null) {
          if (minStart === null || n.startMs < minStart) {
            minStart = n.startMs;
          }
          var endMs = n.startMs + n.durationMs;
          if (maxEnd === null || endMs > maxEnd) {
            maxEnd = endMs;
          }
        }
      }
      var subjectDur = ui.asNum(subject.duration_ms);
      var totalMs = subjectDur && subjectDur > 0 ? subjectDur : 0;
      if (minStart !== null && maxEnd !== null && maxEnd - minStart > totalMs) {
        totalMs = maxEnd - minStart;
      }
      if (totalMs <= 0) {
        for (var m = 0; m < ordered.length; m += 1) {
          if (ordered[m].durationMs > totalMs) {
            totalMs = ordered[m].durationMs;
          }
        }
      }
      if (totalMs <= 0) {
        totalMs = 1;
      }

      var analysis = ui.asObj(data.analysis);
      var bottleneckObj = analysis ? ui.asObj(analysis.bottleneck_span) : null;
      var bottleneckId = ui.asStr(bottleneckObj && bottleneckObj.span_id);
      var firstErrorObj = analysis ? ui.asObj(analysis.first_error_span) : null;
      var firstErrorId = ui.asStr(firstErrorObj && firstErrorObj.span_id);
      var rootSpanObj = analysis ? ui.asObj(analysis.root_span) : null;
      var rootTitle = ui.asStr(rootSpanObj && rootSpanObj.name) || ui.asStr(ordered[0].span.name) || ("Trace " + traceId);
      var errorCount = 0;
      var serviceSet = Object.create(null);
      for (var c = 0; c < ordered.length; c += 1) {
        if (isErrorSpan(ordered[c].span)) {
          errorCount += 1;
        }
        var svc = ui.asStr(ordered[c].span.service_name);
        if (svc) {
          serviceSet[svc] = true;
        }
      }
      var displayedErrors = ui.asNum(subject.error_span_count);
      if (displayedErrors === null) {
        displayedErrors = errorCount;
      }
      var displayedServices = ui.asNum(subject.service_count);
      if (displayedServices === null) {
        displayedServices = Object.keys(serviceSet).length;
      }
      var firstProjectId = ui.asStr(ordered[0].span.project_id);
      var deepLinkPath = firstProjectId && traceId
        ? "/projects/" + ui.encodePart(firstProjectId) + "/traces/" + ui.encodePart(traceId)
        : "/";

      var state = {
        filter: "all",
        selectedId: firstErrorId || bottleneckId || ordered[0].id
      };

      function draw() {
        ui.clear(host.root);
        var filtered = ordered.filter(function (node) {
          if (state.filter === "errors") {
            return isErrorSpan(node.span);
          }
          if (state.filter === "slow") {
            return node.durationMs >= totalMs * 0.1;
          }
          return true;
        });

        var selectedNode = null;
        for (var sIdx = 0; sIdx < ordered.length; sIdx += 1) {
          if (ordered[sIdx].id === state.selectedId) {
            selectedNode = ordered[sIdx];
            break;
          }
        }

        var headerBadges = [
          el("span", { className: "brand-mark", "aria-hidden": "true" }),
          el("span", { className: "brand-name", text: "LogBrew" })
        ];
        if (displayedErrors > 0) {
          headerBadges.push(el("span", { className: "badge badge-danger", text: displayedErrors + " error" + (displayedErrors === 1 ? "" : "s") }));
        } else {
          headerBadges.push(el("span", { className: "badge badge-ok", text: "ok" }));
        }
        if (spansObj && spansObj.truncated === true) {
          headerBadges.push(el("span", { className: "badge badge-warn", text: "truncated" }));
        }

        var header = el("header", { className: "topbar" }, [
          el("div", { className: "topbar-main" }, [
            el("div", { className: "brand-row" }, headerBadges),
            el("h1", { text: rootTitle }),
            traceId ? el("p", { className: "subtitle mono", text: "Trace " + traceId }) : null
          ]),
          el("div", { className: "topbar-actions" }, [
            host.makeExternalLink("Open in LogBrew", deepLinkPath)
          ])
        ]);

        var metrics = el("section", { className: "metrics-strip", "aria-label": "Trace summary" }, [
          el("div", { className: "metric" }, [
            el("p", { className: "metric-label", text: "Total duration" }),
            el("p", { className: "metric-value", text: ui.fmtDuration(totalMs) })
          ]),
          el("div", { className: "metric" }, [
            el("p", { className: "metric-label", text: "Spans" }),
            el("p", { className: "metric-value", text: ui.fmtNum(ui.asNum(subject.analyzed_span_count) || ordered.length) })
          ]),
          el("div", { className: "metric" }, [
            el("p", { className: "metric-label", text: "Services" }),
            el("p", { className: "metric-value", text: ui.fmtNum(displayedServices) })
          ]),
          el("div", { className: "metric" }, [
            el("p", { className: "metric-label", text: "Error spans" }),
            el("p", { className: "metric-value", text: ui.fmtNum(displayedErrors) })
          ])
        ]);

        var filterButtons = [
          el("button", {
            type: "button",
            className: "btn",
            "aria-pressed": state.filter === "all" ? "true" : "false",
            onClick: function () { state.filter = "all"; draw(); },
            text: "All spans (" + ordered.length + ")"
          })
        ];
        if (errorCount > 0) {
          filterButtons.push(
            el("button", {
              type: "button",
              className: "btn",
              "aria-pressed": state.filter === "errors" ? "true" : "false",
              onClick: function () { state.filter = "errors"; draw(); },
              text: "Errors (" + errorCount + ")"
            })
          );
        }
        filterButtons.push(
          el("button", {
            type: "button",
            className: "btn",
            "aria-pressed": state.filter === "slow" ? "true" : "false",
            onClick: function () { state.filter = "slow"; draw(); },
            text: "Slowest (>=10%)"
          })
        );

        var ruler = el("div", { className: "ruler", "aria-hidden": "true" }, [
          el("span", { className: "ruler-col", text: "Span" }),
          el("span", { className: "ruler-ticks" }, [
            el("span", { text: "0 ms" }),
            el("span", { text: ui.fmtDuration(totalMs * 0.5) }),
            el("span", { text: ui.fmtDuration(totalMs) })
          ]),
          el("span", { className: "ruler-col", text: "Duration" })
        ]);

        var rows = filtered.map(function (node) {
          var offsetMs = minStart !== null && node.startMs !== null ? Math.max(0, node.startMs - minStart) : 0;
          var leftPct = Math.min(98, (offsetMs / totalMs) * 100);
          var widthPct = Math.max(1.5, Math.min(100 - leftPct, (node.durationMs / totalMs) * 100));
          var err = isErrorSpan(node.span);
          var slow = isBottleneckSpan(node.span, bottleneckId);
          var titleParts = [
            el("span", { className: "span-name", text: ui.asStr(node.span.name || node.span.operation, node.id) })
          ];
          if (err) {
            titleParts.push(el("span", { className: "badge badge-danger", text: "error" }));
          }
          if (slow) {
            titleParts.push(el("span", { className: "badge badge-warn", text: "bottleneck" }));
          }
          var indentPx = node.depth * 12;
          return el("button", {
            type: "button",
            className: "span-row",
            "aria-pressed": state.selectedId === node.id ? "true" : "false",
            onClick: function () {
              state.selectedId = node.id;
              draw();
            }
          }, [
            el("span", { className: "span-label", style: { paddingLeft: indentPx + "px" } }, [
              el("span", { className: "span-title-row" }, titleParts),
              el("span", { className: "span-service", text: ui.asStr(node.span.service_name, "service") + (ui.asStr(node.span.operation) ? " | " + node.span.operation : "") })
            ]),
            el("span", { className: "bar-track", "aria-hidden": "true" }, [
              el("span", {
                className: err ? "bar-fill is-error" : "bar-fill",
                style: { left: leftPct.toFixed(2) + "%", width: widthPct.toFixed(2) + "%" }
              })
            ]),
            el("span", { className: "span-dur", text: ui.fmtDuration(node.durationMs) })
          ]);
        });

        var waterfallPanel = el("section", { className: "panel", "aria-label": "Span timeline" }, [
          el("div", { className: "panel-head" }, [
            el("h2", { text: "Span timeline" }),
            el("div", { className: "controls" }, filterButtons)
          ]),
          ruler,
          rows.length > 0
            ? el("div", { className: "span-list" }, rows)
            : el("p", { className: "state-detail", text: "No spans match the active filter." })
        ]);

        host.root.appendChild(
          el("div", { className: "app" }, [
            header,
            el("main", { className: "stack" }, [
              metrics,
              waterfallPanel,
              renderSpanDetail(selectedNode, ui.asObj(data.correlations))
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
