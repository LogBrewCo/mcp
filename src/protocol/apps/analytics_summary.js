(function () {
  "use strict";

  var ui = window.LogBrewApp;
  var el = ui.el;

  function formatDelta(group) {
    if (!group) {
      return "";
    }
    var rate = ui.asNum(group.change_rate);
    if (rate !== null) {
      var pct = Math.abs(rate) <= 2 ? rate * 100 : rate;
      return (pct >= 0 ? "+" : "") + pct.toFixed(1) + "%";
    }
    var chg = ui.asNum(group.change);
    if (chg !== null) {
      return (chg >= 0 ? "+" : "") + ui.fmtNum(chg);
    }
    return "";
  }

  function indexDetailGroups(detail) {
    var map = Object.create(null);
    var groups = detail ? ui.asArr(detail.groups) : [];
    for (var i = 0; i < groups.length; i += 1) {
      var g = ui.asObj(groups[i]);
      if (g) {
        var key = ui.asStr(g.key || g.label);
        if (key) {
          map[key] = g;
        }
      }
    }
    return map;
  }

  function renderLimitations(coverage) {
    var limits = coverage ? ui.asArr(coverage.limitations) : [];
    if (limits.length === 0) {
      return null;
    }
    var texts = [];
    for (var i = 0; i < limits.length; i += 1) {
      var item = limits[i];
      if (typeof item === "string" && item.length > 0) {
        texts.push(item);
      } else if (ui.asObj(item) && ui.asStr(item.message || item.code)) {
        texts.push(ui.asStr(item.message || item.code));
      }
    }
    if (texts.length === 0) {
      return null;
    }
    return el("p", { className: "footnote", text: "Coverage note: " + texts.join(" ") });
  }

  function renderFunnel(data, host) {
    var steps = ui.asArr(data.steps);
    if (steps.length === 0) {
      return false;
    }
    var summary = ui.asObj(data.summary) || {};
    var query = ui.asObj(data.query) || {};
    var detail = ui.asObj(data.detail);
    var projectId = ui.asStr(query.project_id);
    var unitLabel = ui.asStr(query.analysis_unit, "identified_user").replace(/_/g, " ");
    var windowText = ui.asStr(query.since) && ui.asStr(query.until)
      ? ui.fmtTime(query.since) + " to " + ui.fmtTime(query.until)
      : "";

    var header = el("header", { className: "topbar" }, [
      el("div", { className: "topbar-main" }, [
        el("div", { className: "brand-row" }, [
          el("span", { className: "brand-mark", "aria-hidden": "true" }),
          el("span", { className: "brand-name", text: "LogBrew" }),
          el("span", { className: "badge", text: unitLabel })
        ]),
        el("h1", { text: "Conversion funnel (" + steps.length + " steps)" }),
        windowText ? el("p", { className: "subtitle", text: windowText }) : null
      ]),
      el("div", { className: "topbar-actions" }, [
        host.makeExternalLink("Open in LogBrew", projectId ? "/projects/" + ui.encodePart(projectId) + "/analytics" : "/")
      ])
    ]);

    var metrics = el("section", { className: "metrics-strip", "aria-label": "Funnel summary" }, [
      el("div", { className: "metric" }, [
        el("p", { className: "metric-label", text: "Entered" }),
        el("p", { className: "metric-value", text: ui.fmtNum(summary.entered_units) })
      ]),
      el("div", { className: "metric" }, [
        el("p", { className: "metric-label", text: "Completed" }),
        el("p", { className: "metric-value", text: ui.fmtNum(summary.completed_units) })
      ]),
      el("div", { className: "metric" }, [
        el("p", { className: "metric-label", text: "Overall conversion" }),
        el("p", { className: "metric-value", text: ui.fmtPct(summary.overall_conversion_rate) })
      ]),
      el("div", { className: "metric" }, [
        el("p", { className: "metric-label", text: "Candidate units" }),
        el("p", { className: "metric-value", text: ui.fmtNum(summary.candidate_units) })
      ])
    ]);

    var maxUnits = 0;
    for (var i = 0; i < steps.length; i += 1) {
      var u = ui.asNum(steps[i] && steps[i].units) || 0;
      if (u > maxUnits) {
        maxUnits = u;
      }
    }
    if (maxUnits <= 0) {
      maxUnits = 1;
    }

    var barRows = steps.map(function (raw, idx) {
      var step = ui.asObj(raw) || {};
      var units = ui.asNum(step.units) || 0;
      var widthPct = Math.max(2, Math.min(100, (units / maxUnits) * 100));
      var pos = ui.asNum(step.position) !== null ? step.position : idx + 1;
      var stats = [ui.fmtNum(units) + " units", ui.fmtPct(step.conversion_from_first) + " of start"];
      if (idx > 0 && ui.asNum(step.conversion_from_previous) !== null) {
        stats.push(ui.fmtPct(step.conversion_from_previous) + " from previous");
      }
      var dropNote = ui.asNum(step.drop_off_to_next_units);
      return el("div", { className: "bar-row" }, [
        el("div", { className: "bar-row-head" }, [
          el("span", { className: "bar-row-name", text: pos + ". " + ui.asStr(step.event_name, "Step " + pos) }),
          el("span", { className: "bar-row-stats", text: stats.join(" | ") })
        ]),
        el("div", { className: "bar-track", role: "img", "aria-label": ui.asStr(step.event_name, "Step " + pos) + ": " + ui.fmtPct(step.conversion_from_first) }, [
          el("div", { className: "bar-fill", style: { left: "0%", width: widthPct.toFixed(1) + "%" } })
        ]),
        dropNote !== null && dropNote > 0
          ? el("p", { className: "footnote", text: "Drop-off to next step: " + ui.fmtNum(dropNote) + " (" + ui.fmtPct(step.drop_off_to_next_rate) + ")" })
          : null
      ]);
    });

    var tableRows = steps.map(function (raw, idx) {
      var step = ui.asObj(raw) || {};
      var pos = ui.asNum(step.position) !== null ? step.position : idx + 1;
      return el("tr", null, [
        el("td", { text: pos + ". " + ui.asStr(step.event_name, "Step " + pos) }),
        el("td", { text: ui.asStr(step.kind, "event") }),
        el("td", { className: "num", text: ui.fmtNum(step.units) }),
        el("td", { className: "num", text: ui.fmtPct(step.conversion_from_first) }),
        el("td", { className: "num", text: idx === 0 ? "100.0%" : ui.fmtPct(step.conversion_from_previous) })
      ]);
    });

    var panels = [
      el("section", { className: "panel", "aria-label": "Step conversion bars" }, [
        el("h2", { text: "Step-by-step conversion" }),
        el("div", null, barRows)
      ]),
      el("section", { className: "panel", "aria-label": "Funnel breakdown table" }, [
        el("h2", { text: "Step breakdown" }),
        el("div", { className: "table-wrap" }, [
          el("table", null, [
            el("thead", null, [
              el("tr", null, [
                el("th", { scope: "col", text: "Step" }),
                el("th", { scope: "col", text: "Kind" }),
                el("th", { scope: "col", className: "num", text: "Units" }),
                el("th", { scope: "col", className: "num", text: "From start" }),
                el("th", { scope: "col", className: "num", text: "From previous" })
              ])
            ]),
            el("tbody", null, tableRows)
          ])
        ])
      ])
    ];

    var detailGroups = detail ? ui.asArr(detail.groups) : [];
    if (detailGroups.length > 0) {
      var groupRows = detailGroups.map(function (raw) {
        var g = ui.asObj(raw) || {};
        return el("tr", null, [
          el("td", { text: ui.asStr(g.label || g.key, "Group") }),
          el("td", { className: "num", text: ui.fmtNum(g.units) }),
          el("td", { className: "num", text: ui.fmtPct(g.rate) }),
          el("td", { className: "num", text: ui.asNum(g.previous_rate) !== null ? ui.fmtPct(g.previous_rate) : "None" }),
          el("td", { className: "num", text: formatDelta(g) || "None" })
        ]);
      });
      panels.push(
        el("section", { className: "panel", "aria-label": "Period comparison" }, [
          el("h2", { text: "Breakdown and prior period" }),
          el("div", { className: "table-wrap" }, [
            el("table", null, [
              el("thead", null, [
                el("tr", null, [
                  el("th", { scope: "col", text: "Segment" }),
                  el("th", { scope: "col", className: "num", text: "Units" }),
                  el("th", { scope: "col", className: "num", text: "Rate" }),
                  el("th", { scope: "col", className: "num", text: "Prior rate" }),
                  el("th", { scope: "col", className: "num", text: "Change" })
                ])
              ]),
              el("tbody", null, groupRows)
            ])
          ])
        ])
      );
    }

    var lim = renderLimitations(ui.asObj(data.coverage));
    if (lim) {
      panels.push(lim);
    }

    host.root.appendChild(
      el("div", { className: "app" }, [
        header,
        el("main", { className: "stack" }, [metrics].concat(panels))
      ])
    );
    host.reportSize();
    return true;
  }

  function renderOverview(data, host) {
    var classified = ui.asObj(data.classified_activity);
    var summary = (classified && ui.asObj(classified.summary)) || ui.asObj(data.summary);
    if (!summary) {
      return false;
    }
    var query = ui.asObj(data.query) || {};
    var detailMap = indexDetailGroups(ui.asObj(data.detail));
    var topEvents = classified ? ui.asArr(classified.top_events) : [];
    var topSurfaces = classified ? ui.asArr(classified.top_surfaces) : [];
    var topActions = ui.asArr(data.top_actions);

    var views = [];
    if (topEvents.length > 0) {
      views.push({ id: "events", label: "Events (" + topEvents.length + ")", rows: topEvents });
    }
    if (topSurfaces.length > 0) {
      views.push({ id: "surfaces", label: "Surfaces (" + topSurfaces.length + ")", rows: topSurfaces });
    }
    if (topActions.length > 0) {
      views.push({ id: "actions", label: "Raw actions (" + topActions.length + ")", rows: topActions });
    }

    var state = { view: views.length > 0 ? views[0].id : "events" };
    var projectId = ui.asStr(query.project_id);
    var windowText = ui.asStr(query.since) && ui.asStr(query.until)
      ? ui.fmtTime(query.since) + " to " + ui.fmtTime(query.until)
      : "";

    function draw() {
      ui.clear(host.root);
      var metaTags = [
        el("span", { className: "brand-mark", "aria-hidden": "true" }),
        el("span", { className: "brand-name", text: "LogBrew" })
      ];
      if (ui.asStr(query.environment)) {
        metaTags.push(el("span", { className: "badge", text: query.environment }));
      }
      if (ui.asStr(query.release)) {
        metaTags.push(el("span", { className: "badge", text: query.release }));
      }

      var header = el("header", { className: "topbar" }, [
        el("div", { className: "topbar-main" }, [
          el("div", { className: "brand-row" }, metaTags),
          el("h1", { text: "Product analytics overview" }),
          windowText ? el("p", { className: "subtitle", text: windowText }) : null
        ]),
        el("div", { className: "topbar-actions" }, [
          host.makeExternalLink("Open in LogBrew", projectId ? "/projects/" + ui.encodePart(projectId) + "/analytics" : "/")
        ])
      ]);

      var totalCount = ui.asNum(summary.events) !== null ? summary.events : summary.actions;
      var metrics = el("section", { className: "metrics-strip", "aria-label": "Activity totals" }, [
        el("div", { className: "metric" }, [
          el("p", { className: "metric-label", text: ui.asNum(summary.events) !== null ? "Classified events" : "Actions" }),
          el("p", { className: "metric-value", text: ui.fmtNum(totalCount) })
        ]),
        el("div", { className: "metric" }, [
          el("p", { className: "metric-label", text: "Sessions" }),
          el("p", { className: "metric-value", text: ui.fmtNum(summary.sessions) })
        ]),
        el("div", { className: "metric" }, [
          el("p", { className: "metric-label", text: "Identified users" }),
          el("p", { className: "metric-value", text: ui.fmtNum(summary.active_identified_users) })
        ]),
        el("div", { className: "metric" }, [
          el("p", { className: "metric-label", text: "Anonymous subjects" }),
          el("p", { className: "metric-value", text: ui.fmtNum(summary.active_anonymous_subjects) })
        ])
      ]);

      var activeView = null;
      for (var i = 0; i < views.length; i += 1) {
        if (views[i].id === state.view) {
          activeView = views[i];
          break;
        }
      }

      var mainChildren = [metrics];
      if (views.length > 1) {
        mainChildren.push(
          el("div", { className: "controls", role: "tablist", "aria-label": "Analytics breakdowns" }, views.map(function (v, idx) {
            var btn = el("button", {
              type: "button",
              role: "tab",
              className: "btn",
              "aria-selected": state.view === v.id ? "true" : "false",
              onClick: function () { state.view = v.id; draw(); },
              text: v.label
            });
            btn.addEventListener("keydown", function (ev) {
              if (ev.key === "ArrowRight" || ev.key === "ArrowLeft") {
                ev.preventDefault();
                var nextIdx = (idx + (ev.key === "ArrowRight" ? 1 : views.length - 1)) % views.length;
                state.view = views[nextIdx].id;
                draw();
                var renderedTabs = host.root.querySelectorAll('[role="tab"]');
                if (renderedTabs[nextIdx]) {
                  renderedTabs[nextIdx].focus();
                }
              }
            });
            return btn;
          }))
        );
      }

      if (activeView && activeView.rows.length > 0) {
        var maxCount = 0;
        for (var r = 0; r < activeView.rows.length; r += 1) {
          var rowObj = ui.asObj(activeView.rows[r]) || {};
          var cnt = ui.asNum(rowObj.events) !== null ? rowObj.events : (ui.asNum(rowObj.actions) || 0);
          if (cnt > maxCount) {
            maxCount = cnt;
          }
        }
        if (maxCount <= 0) {
          maxCount = 1;
        }

        var barItems = [];
        var tableRows = [];
        for (var k = 0; k < activeView.rows.length; k += 1) {
          var item = ui.asObj(activeView.rows[k]) || {};
          var name = ui.asStr(item.event_name || item.surface || item.name, "Unnamed");
          var count = ui.asNum(item.events) !== null ? item.events : (ui.asNum(item.actions) || 0);
          var share = ui.asNum(item.share_of_classified_events) !== null
            ? item.share_of_classified_events
            : item.share_of_actions;
          var pctWidth = Math.max(2, Math.min(100, (count / maxCount) * 100));
          var delta = formatDelta(detailMap[name]);
          barItems.push(
            el("div", { className: "bar-row" }, [
              el("div", { className: "bar-row-head" }, [
                el("span", { className: "bar-row-name", text: name }),
                el("span", { className: "bar-row-stats", text: ui.fmtNum(count) + " | " + ui.fmtPct(share) + (delta ? " | " + delta : "") })
              ]),
              el("div", { className: "bar-track", role: "img", "aria-label": name + ": " + ui.fmtNum(count) + " (" + ui.fmtPct(share) + ")" }, [
                el("div", { className: "bar-fill", style: { left: "0%", width: pctWidth.toFixed(1) + "%" } })
              ])
            ])
          );
          tableRows.push(
            el("tr", null, [
              el("td", { text: name }),
              el("td", { text: ui.asStr(item.kind, "action") }),
              el("td", { className: "num", text: ui.fmtNum(count) }),
              el("td", { className: "num", text: ui.fmtNum(item.sessions) }),
              el("td", { className: "num", text: ui.fmtNum(item.active_identified_users) }),
              el("td", { className: "num", text: delta || "None" })
            ])
          );
        }

        mainChildren.push(
          el("section", { className: "panel", "aria-label": "Top activity comparison" }, [
            el("h2", { text: "Share of activity" }),
            el("div", null, barItems)
          ]),
          el("section", { className: "panel", "aria-label": "Activity table" }, [
            el("h2", { text: "Detailed breakdown" }),
            el("div", { className: "table-wrap" }, [
              el("table", null, [
                el("thead", null, [
                  el("tr", null, [
                    el("th", { scope: "col", text: "Name" }),
                    el("th", { scope: "col", text: "Kind" }),
                    el("th", { scope: "col", className: "num", text: "Count" }),
                    el("th", { scope: "col", className: "num", text: "Sessions" }),
                    el("th", { scope: "col", className: "num", text: "Users" }),
                    el("th", { scope: "col", className: "num", text: "Change" })
                  ])
                ]),
                el("tbody", null, tableRows)
              ])
            ])
          ])
        );
      } else {
        mainChildren.push(
          el("section", { className: "state-box" }, [
            el("h2", { text: "No classified events in this window" }),
            el("p", { className: "state-detail", text: "Widen the date range or send tracked page views and actions to this project." })
          ])
        );
      }

      var lim = renderLimitations((classified && ui.asObj(classified.coverage)) || ui.asObj(data.coverage));
      if (lim) {
        mainChildren.push(lim);
      }
      mainChildren.push(
        el("p", { className: "footnote", text: "Identified users and anonymous subjects are counted separately and are never summed." })
      );

      host.root.appendChild(
        el("div", { className: "app" }, [
          header,
          el("main", { className: "stack" }, mainChildren)
        ])
      );
      host.reportSize();
    }

    draw();
    return true;
  }

  ui.mountApp({
    appName: "logbrew-analytics-summary",
    title: "Product analytics",
    loadingHeading: "Loading product analytics",
    loadingDetail: "Waiting for the analytics_overview or analytics_funnel result from LogBrew.",
    emptyHeading: "No analytics data returned",
    emptyDetail: "This response did not contain overview or funnel metrics.",
    emptyNext: "Call analytics_overview or analytics_funnel with a project_id and date window.",
    describeInput: function (args) {
      var pid = ui.asStr(args && args.project_id);
      return pid ? "Loading analytics for project " + pid + "." : "";
    },
    render: function (data, host) {
      if (Array.isArray(data.steps)) {
        return renderFunnel(data, host);
      }
      return renderOverview(data, host);
    }
  });
})();
