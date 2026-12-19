(function () {
  "use strict";

  var ui = window.LogBrewApp;
  var el = ui.el;

  var STEPS = [
    "Created",
    "Setup started",
    "SDK detected",
    "First event"
  ];

  function statusRank(status) {
    if (status === "active" || status === "first_telemetry_seen") {
      return 4;
    }
    if (status === "sdk_seen") {
      return 3;
    }
    if (status === "setup_started") {
      return 2;
    }
    return 1;
  }

  function isVerified(project) {
    var status = ui.asStr(project.setup_status);
    return status === "active" || status === "first_telemetry_seen" || Boolean(ui.asStr(project.first_telemetry_seen_at));
  }

  function renderMilestones(status) {
    var rank = statusRank(status);
    return el("ol", { className: "milestones", "aria-label": "Setup progress" }, STEPS.map(function (step, idx) {
      var stepNum = idx + 1;
      var done = stepNum <= rank;
      var current = !done && stepNum === rank + 1;
      var cls = done ? "milestone is-done" : current ? "milestone is-current" : "milestone";
      var stateText = done ? "Done" : current ? "Next" : "Pending";
      return el("li", { className: cls }, [
        el("span", { className: "milestone-state", text: stateText }),
        el("span", { className: "milestone-label", text: step })
      ]);
    }));
  }

  function nextCheckSteps(project) {
    var status = ui.asStr(project.setup_status, "created");
    if (isVerified(project)) {
      return [
        "Check incoming events with issues_list or logs_list.",
        "Run traces_list to check linked requests."
      ];
    }
    if (status === "sdk_seen") {
      return [
        "Send a log or a handled error from your app.",
        "Run projects_list again to check for the first event."
      ];
    }
    return [
      "Check that your app uses this project's ingest key.",
      "Send a log, then check logs_list for the event."
    ];
  }

  function renderSampleData(data, host) {
    var projectId = ui.asStr(data.project_id);
    var loaded = data.loaded === true;
    var header = host.header("Sample data", [
      el("span", { className: loaded ? "badge badge-ok" : "badge", text: loaded ? "Loaded" : "Not loaded" })
    ], projectId ? "Project " + projectId : "", projectId ? "/projects/" + ui.encodePart(projectId) : "/");

    var metrics = ui.metrics("Sample signal counts", [
      ["Issue events", ui.fmtNum(data.issue_events)],
      ["Logs", ui.fmtNum(data.logs)],
      ["Trace spans", ui.fmtNum(data.trace_spans)],
      ["Actions", ui.fmtNum(data.actions)]
    ]);

    var checkList = loaded
      ? [
          "Inspect sample errors with issues_list and issues_investigate.",
          "Inspect sample requests with traces_list and traces_investigate."
        ]
      : [
          "Call projects_list to check whether live telemetry has already arrived.",
          "Call logs_list to verify recent production or staging events."
        ];

    host.root.appendChild(
      el("div", { className: "app" }, [
        header,
        el("main", { className: "stack" }, [
          metrics,
          el("section", { className: "panel", "aria-label": "Next checks" }, [
            el("h2", { text: "Next checks" }),
            el("ol", { className: "check-steps" }, checkList.map(function (step) {
              return el("li", { text: step });
            }))
          ])
        ])
      ])
    );
    host.reportSize();
    return true;
  }

  function renderTestEvent(data, host) {
    var passed = ui.asStr(data.result) === "passed";
    var projectId = ui.asStr(data.project_id);
    var header = host.header(passed ? "First event verified" : "Test event timed out", [
      el("span", { className: passed ? "badge badge-ok" : "badge badge-danger", text: ui.asStr(data.result, "unknown") })
    ], projectId ? "Project " + projectId : "", projectId ? "/projects/" + ui.encodePart(projectId) : "/");

    var pairs = [
      ["Result", ui.asStr(data.result, "unknown")],
      ["Round-trip time", ui.fmtDuration(data.elapsed_ms)],
      ["Event ID", ui.asStr(data.event_id, "Not returned")],
      ["Trace ID", ui.asStr(data.trace_id, "Not returned")],
      ["Credential", ui.asStr(data.credential, "Unknown")]
    ];

    host.root.appendChild(
      el("div", { className: "app" }, [
        header,
        el("main", { className: "stack" }, [
          el("section", { className: "panel", "aria-label": "Event verification receipt" }, [
            el("h2", { text: "Verification details" }),
            el("dl", { className: "kv-grid" }, pairs.map(function (pair) {
              return el("div", { className: "kv-pair" }, [el("dt", { text: pair[0] }), el("dd", null, pair[1])]);
            })),
            ui.asStr(data.next) ? el("p", { className: "state-detail", text: "Next check: " + data.next }) : null
          ])
        ])
      ])
    );
    host.reportSize();
    return true;
  }

  function renderProjects(projects, host) {
    if (projects.length === 0) {
      return false;
    }
    var verifiedCount = 0;
    for (var i = 0; i < projects.length; i += 1) {
      if (projects[i] && isVerified(projects[i])) {
        verifiedCount += 1;
      }
    }
    var pendingCount = projects.length - verifiedCount;
    var state = { filter: "all" };

    function draw() {
      ui.clear(host.root);
      var visible = projects.filter(function (p) {
        if (!ui.asObj(p)) {
          return false;
        }
        if (state.filter === "verified") {
          return isVerified(p);
        }
        if (state.filter === "pending") {
          return !isVerified(p);
        }
        return true;
      });

      var allReady = pendingCount === 0;
      var header = host.header("Setup verification", [
        el("span", { className: allReady ? "badge badge-ok" : "badge badge-warn", text: verifiedCount + " of " + projects.length + " verified" })
      ], "Check which projects have sent their first event.", "/");

      var filterRow = null;
      if (verifiedCount > 0 && pendingCount > 0) {
        filterRow = ui.choices("Filter projects by setup status", [
          { id: "all", label: "All (" + projects.length + ")" },
          { id: "verified", label: "Verified (" + verifiedCount + ")" },
          { id: "pending", label: "Waiting (" + pendingCount + ")" }
        ], state.filter, function (id) {
          state.filter = id;
          draw();
        });
      }

      var cards = visible.map(function (project) {
        var pid = ui.asStr(project.id);
        var status = ui.asStr(project.setup_status, "created");
        var verified = isVerified(project);
        var pairs = [
          ["Project ID", pid || "Unknown"],
          ["First event", ui.fmtTime(project.first_telemetry_seen_at, true)],
          ["Last seen", ui.fmtTime(project.last_seen_at, true)]
        ];
        if (ui.asStr(project.language)) {
          pairs.push(["Runtime", project.language]);
        }
        if (ui.asStr(project.last_environment)) {
          pairs.push(["Environment", project.last_environment]);
        }
        if (ui.asStr(project.last_release)) {
          pairs.push(["Release", project.last_release]);
        }
        var checks = nextCheckSteps(project);
        return el("li", { className: "project-card" }, [
          el("div", { className: "panel-head" }, [
            el("div", { className: "brand-row" }, [
              el("h2", { text: ui.asStr(project.name, pid || "Project") }),
              el("span", { className: verified ? "badge badge-ok" : "badge badge-warn", text: verified ? "Verified" : "Waiting" })
            ]),
            pid ? host.makeExternalLink("Open project", "/projects/" + ui.encodePart(pid)) : null
          ]),
          renderMilestones(verified ? "first_telemetry_seen" : status),
          el("dl", { className: "kv-grid" }, pairs.map(function (pair) {
            return el("div", { className: "kv-pair" }, [el("dt", { text: pair[0] }), el("dd", null, pair[1])]);
          })),
          el("div", null, [
            el("h3", { text: "Next checks" }),
            el("ol", { className: "check-steps" }, checks.map(function (step) {
              return el("li", { text: step });
            }))
          ])
        ]);
      });

      host.root.appendChild(
        el("div", { className: "app" }, [
          header,
          el("main", { className: "stack" }, [
            filterRow,
            el("ul", { className: "project-list" }, cards)
          ])
        ])
      );
      host.reportSize();
    }

    draw();
    return true;
  }

  ui.mountApp({
    appName: "logbrew-setup-verify",
    title: "Setup verification",
    loadingHeading: "Checking project setup status",
    loadingDetail: "Waiting for project activity.",
    emptyHeading: "No projects found for this connection",
    emptyDetail: "This connection has no approved projects yet.",
    emptyNext: "Reconnect LogBrew and select at least one project during authorization.",
    describeInput: function (args) {
      var pid = ui.asStr(args && args.project_id);
      return pid ? "Checking setup status for project " + pid + "." : "";
    },
    render: function (data, host) {
      if (Array.isArray(data.projects)) {
        return renderProjects(data.projects, host);
      }
      if (typeof data.loaded === "boolean") {
        return renderSampleData(data, host);
      }
      if (typeof data.result === "string") {
        return renderTestEvent(data, host);
      }
      return false;
    }
  });
})();
