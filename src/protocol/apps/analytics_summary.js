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

  function table(labels, rows) {
    rows.forEach(function (row) {
      Array.from(row.cells).forEach(function (cell, index) {
        cell.prepend(el("span", { className: "cell-label", "aria-hidden": "true", text: labels[index] }));
      });
    });
    return el("table", null, [
      el("thead", null, [
        el("tr", null, labels.map(function (label, index) {
          return el("th", { scope: "col", className: rows[0].cells[index].className, text: label });
        }))
      ]),
      el("tbody", null, rows)
    ]);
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

    var header = host.header("Conversion funnel", [
      el("span", { className: "badge", text: unitLabel })
    ], windowText, projectId ? "/projects/" + ui.encodePart(projectId) + "/analytics" : "/");

    var metrics = ui.metrics("Funnel summary", [
      ["Entered", ui.fmtNum(summary.entered_units)],
      ["Completed", ui.fmtNum(summary.completed_units)],
      ["Overall conversion", ui.fmtPct(summary.overall_conversion_rate)],
      ["Candidate units", ui.fmtNum(summary.candidate_units)]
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
      var widthPct = Math.min(100, (units / maxUnits) * 100);
      var pos = ui.asNum(step.position) !== null ? step.position : idx + 1;
      var stats = [ui.fmtPct(step.conversion_from_first) + " of start"];
      if (idx > 0 && ui.asNum(step.conversion_from_previous) !== null) {
        stats.push(ui.fmtPct(step.conversion_from_previous) + " from previous");
      }
      var dropNote = ui.asNum(step.drop_off_to_next_units);
      return el("div", { className: "bar-row" }, [
        el("div", { className: "bar-row-head" }, [
          el("span", { className: "bar-row-name", text: pos + ". " + ui.asStr(step.event_name, "Step " + pos) }),
          el("span", { className: "bar-row-stats", text: ui.fmtNum(units) })
        ]),
        el("div", { className: "bar-track", role: "img", "aria-label": ui.asStr(step.event_name, "Step " + pos) + ": " + ui.fmtPct(step.conversion_from_first) }, [
          el("div", { className: "bar-fill", style: { left: "0%", width: widthPct.toFixed(1) + "%" } })
        ]),
        el("p", { className: "footnote", text: stats.join(" / ") }),
        dropNote !== null && dropNote > 0
          ? el("p", { className: "footnote", text: ui.fmtNum(dropNote) + " left before the next step (" + ui.fmtPct(step.drop_off_to_next_rate) + ")" })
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
        table(["Step", "Kind", "Units", "From start", "From previous"], tableRows)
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
          table(["Segment", "Units", "Rate", "Prior rate", "Change"], groupRows)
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
      views.push({ id: "events", label: "Events", rows: topEvents });
    }
    if (topSurfaces.length > 0) {
      views.push({ id: "surfaces", label: "Surfaces", rows: topSurfaces });
    }
    if (topActions.length > 0) {
      views.push({ id: "actions", label: "Raw actions", rows: topActions });
    }

    var state = { view: views.length > 0 ? views[0].id : "events" };
    var projectId = ui.asStr(query.project_id);
    var windowText = ui.asStr(query.since) && ui.asStr(query.until)
      ? ui.fmtTime(query.since) + " to " + ui.fmtTime(query.until)
      : "";

    function draw() {
      ui.clear(host.root);
      var metaTags = [];
      if (ui.asStr(query.environment)) {
        metaTags.push(el("span", { className: "badge", text: query.environment }));
      }
      if (ui.asStr(query.release)) {
        metaTags.push(el("span", { className: "badge", text: query.release }));
      }

      var header = host.header("Product analytics", metaTags, windowText,
        projectId ? "/projects/" + ui.encodePart(projectId) + "/analytics" : "/");

      var totalCount = ui.asNum(summary.events) !== null ? summary.events : summary.actions;
      var metrics = ui.metrics("Activity totals", [
        [ui.asNum(summary.events) !== null ? "Classified events" : "Actions", ui.fmtNum(totalCount)],
        ["Sessions", ui.fmtNum(summary.sessions)],
        ["Identified users", ui.fmtNum(summary.active_identified_users)],
        ["Anonymous IDs", ui.fmtNum(summary.active_anonymous_subjects)]
      ]);

      var activeView = null;
      for (var i = 0; i < views.length; i += 1) {
        if (views[i].id === state.view) {
          activeView = views[i];
          break;
        }
      }

      var mainChildren = [metrics];
      var breakdown = el("div", { className: "stack", id: "activity-panel" });
      if (views.length > 1) {
        mainChildren.push(ui.choices("Analytics breakdowns", views, state.view, function (id) {
          state.view = id;
          draw();
        }, breakdown));
      }
      mainChildren.push(breakdown);

      if (activeView && activeView.rows.length > 0) {
        var barItems = [];
        var tableRows = [];
        for (var k = 0; k < activeView.rows.length; k += 1) {
          var item = ui.asObj(activeView.rows[k]) || {};
          var name = ui.asStr(item.event_name || item.surface || item.name, "Unnamed");
          var count = ui.asNum(item.events) !== null ? item.events : (ui.asNum(item.actions) || 0);
          var share = ui.asNum(item.share_of_classified_events) !== null
            ? item.share_of_classified_events
            : item.share_of_actions;
          var pctWidth = ui.asNum(share) === null ? 0 : Math.min(100, share <= 1 ? share * 100 : share);
          var delta = formatDelta(detailMap[name]);
          barItems.push(
            el("div", { className: "bar-row" }, [
              el("div", { className: "bar-row-head" }, [
                el("span", { className: "bar-row-name", text: name }),
                el("span", { className: "bar-row-stats", text: ui.fmtNum(count) + " / " + ui.fmtPct(share) })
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

        breakdown.append(
          el("section", { className: "panel", "aria-label": "Top activity comparison" }, [
            el("h2", { text: "Share of activity" }),
            el("div", null, barItems)
          ]),
          el("section", { className: "panel", "aria-label": "Activity table" }, [
            el("h2", { text: "Detailed breakdown" }),
            table(["Name", "Kind", "Count", "Sessions", "Users", "Change"], tableRows)
          ])
        );
      } else {
        breakdown.append(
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
        el("p", { className: "footnote", text: "LogBrew counts users and anonymous IDs separately." })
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
    loadingDetail: "Waiting for activity in this time range.",
    emptyHeading: "No analytics data returned",
    emptyDetail: "This response did not contain overview or funnel metrics.",
    emptyNext: "Run analytics_overview or analytics_funnel with a project and date range.",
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
