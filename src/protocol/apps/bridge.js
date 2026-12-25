(function () {
  "use strict";

  var PROTOCOL_VERSION = "2026-01-26";
  var ALLOWED_ORIGIN = "https://logbrew.co";

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i += 1) {
        var key = keys[i];
        var value = attrs[key];
        if (value === undefined || value === null || value === false) {
          continue;
        }
        if (key === "className") {
          node.className = String(value);
        } else if (key === "text") {
          node.textContent = String(value);
        } else if (key === "onClick" && typeof value === "function") {
          node.addEventListener("click", value);
        } else if (key === "style" && typeof value === "object") {
          var sKeys = Object.keys(value);
          for (var j = 0; j < sKeys.length; j += 1) {
            node.style[sKeys[j]] = String(value[sKeys[j]]);
          }
        } else {
          node.setAttribute(key, value === true ? "" : String(value));
        }
      }
    }
    if (children !== undefined && children !== null) {
      appendChildren(node, children);
    }
    return node;
  }

  function appendChildren(parent, children) {
    if (Array.isArray(children)) {
      for (var i = 0; i < children.length; i += 1) {
        appendChildren(parent, children[i]);
      }
      return;
    }
    if (children === undefined || children === null || children === false) {
      return;
    }
    if (typeof children === "string" || typeof children === "number") {
      parent.appendChild(document.createTextNode(String(children)));
      return;
    }
    if (children instanceof Node) {
      parent.appendChild(children);
    }
  }

  function clear(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function asObj(value) {
    return value && typeof value === "object" && !Array.isArray(value) ? value : null;
  }

  function asArr(value) {
    return Array.isArray(value) ? value : [];
  }

  function asStr(value, fallback) {
    if (typeof value === "string" && value.length > 0) {
      return value;
    }
    return fallback === undefined ? "" : fallback;
  }

  function asNum(value) {
    return typeof value === "number" && isFinite(value) ? value : null;
  }

  function fmtNum(value) {
    var n = asNum(value);
    if (n === null) {
      return "Unknown";
    }
    return n.toLocaleString("en-US");
  }

  function fmtPct(value) {
    var n = asNum(value);
    if (n === null) {
      return "Unknown";
    }
    var pct = n <= 1 && n >= -1 ? n * 100 : n;
    return pct.toFixed(1) + "%";
  }

  function fmtDuration(ms) {
    var n = asNum(ms);
    if (n === null) {
      return "Unknown";
    }
    if (n < 1) {
      return n.toFixed(2) + " ms";
    }
    if (n < 1000) {
      return Math.round(n) + " ms";
    }
    return (n / 1000).toFixed(2) + " s";
  }

  function fmtTime(iso, split) {
    var text = asStr(iso);
    if (!text) {
      return "Not recorded";
    }
    var d = new Date(text);
    if (isNaN(d.getTime())) {
      return text;
    }
    var utc = d.toISOString();
    var date = utc.slice(0, 10);
    var time = utc.slice(11, 19) + " UTC";
    if (!split) {
      return date + " " + time;
    }
    return el("time", { datetime: utc }, [
      el("span", { text: date }), " ", el("span", { text: time })
    ]);
  }

  function safeLogBrewUrl(path) {
    var clean = asStr(path, "/");
    if (clean.indexOf("/") !== 0 || clean.indexOf("//") === 0) {
      return ALLOWED_ORIGIN;
    }
    return ALLOWED_ORIGIN + clean;
  }

  function encodePart(value) {
    return encodeURIComponent(asStr(value));
  }

  function severityBadgeClass(level) {
    var low = asStr(level).toLowerCase();
    if (low === "fatal" || low === "critical") {
      return "badge badge-critical";
    }
    if (low === "error" || low === "failed") {
      return "badge badge-danger";
    }
    if (low === "warn" || low === "warning" || low === "degraded") {
      return "badge badge-warn";
    }
    if (low === "ok" || low === "passed" || low === "active" || low === "resolved" || low === "first_telemetry_seen") {
      return "badge badge-ok";
    }
    return "badge";
  }

  function metrics(label, values) {
    return el("section", { className: "metrics-strip", "aria-label": label }, values.map(function (item) {
      return el("div", { className: "metric" }, [
        el("p", { className: "metric-label", text: item[0] }),
        el("p", { className: "metric-value" }, item[1]),
        item[2] ? el("p", { className: "metric-note", text: item[2] }) : null
      ]);
    }));
  }

  function choices(label, items, selected, select, panel) {
    var buttons = items.map(function (item, index) {
      var active = item.id === selected;
      function activate(next) {
        select(items[next].id);
        document.getElementById("choice-" + items[next].id).focus();
      }
      var button = el("button", {
        type: "button",
        id: "choice-" + item.id,
        className: "btn",
        onClick: function () { activate(index); },
        text: item.label
      });
      if (panel) {
        button.setAttribute("role", "tab");
        button.setAttribute("aria-selected", String(active));
        button.setAttribute("aria-controls", panel.id);
        button.tabIndex = active ? 0 : -1;
        button.addEventListener("keydown", function (event) {
          var next;
          switch (event.key) {
            case "ArrowLeft": next = (index + items.length - 1) % items.length; break;
            case "ArrowRight": next = (index + 1) % items.length; break;
            case "Home": next = 0; break;
            case "End": next = items.length - 1; break;
            default: return;
          }
          event.preventDefault();
          activate(next);
        });
      } else {
        button.setAttribute("aria-pressed", String(active));
      }
      return button;
    });
    if (panel) {
      panel.setAttribute("role", "tabpanel");
      panel.setAttribute("aria-labelledby", "choice-" + selected);
      panel.tabIndex = 0;
    }
    return el("div", { className: "controls", role: panel ? "tablist" : "group", "aria-label": label }, buttons);
  }

  function applyHostContext(ctx) {
    var context = asObj(ctx);
    if (!context) {
      return;
    }
    var theme = asStr(context.theme).toLowerCase();
    if (theme === "light" || theme === "dark") {
      document.documentElement.setAttribute("data-theme", theme);
    }
    var styles = asObj(context.styles);
    var vars = styles ? asObj(styles.variables) : null;
    if (vars) {
      var fontSans = asStr(vars["--font-sans"]);
      var fontMono = asStr(vars["--font-mono"]);
      if (fontSans && fontSans.length < 200 && fontSans.indexOf(";") === -1 && fontSans.indexOf("url(") === -1) {
        document.documentElement.style.setProperty("--host-font-sans", fontSans);
      }
      if (fontMono && fontMono.length < 200 && fontMono.indexOf(";") === -1 && fontMono.indexOf("url(") === -1) {
        document.documentElement.style.setProperty("--host-font-mono", fontMono);
      }
    }
    var insets = asObj(context.safeAreaInsets);
    if (insets) {
      var top = asNum(insets.top);
      var right = asNum(insets.right);
      var bottom = asNum(insets.bottom);
      var left = asNum(insets.left);
      if (top !== null && top >= 0 && top <= 120) {
        document.body.style.paddingTop = Math.max(12, top) + "px";
      }
      if (right !== null && right >= 0 && right <= 120) {
        document.body.style.paddingRight = Math.max(12, right) + "px";
      }
      if (bottom !== null && bottom >= 0 && bottom <= 120) {
        document.body.style.paddingBottom = Math.max(12, bottom) + "px";
      }
      if (left !== null && left >= 0 && left <= 120) {
        document.body.style.paddingLeft = Math.max(12, left) + "px";
      }
    }
  }

  function parseJsonSafe(text) {
    if (typeof text !== "string") {
      return null;
    }
    try {
      return JSON.parse(text);
    } catch (_err) {
      return null;
    }
  }

  function unwrapEnvelope(payload) {
    var obj = asObj(payload);
    if (!obj) {
      return { data: null, error: null };
    }
    var candidate = obj;
    if (asObj(obj.structuredContent)) {
      candidate = obj.structuredContent;
    } else if (Array.isArray(obj.content)) {
      for (var i = 0; i < obj.content.length; i += 1) {
        var block = asObj(obj.content[i]);
        if (block && block.type === "text" && typeof block.text === "string") {
          var parsed = parseJsonSafe(block.text);
          if (asObj(parsed)) {
            candidate = parsed;
            break;
          }
        }
      }
    }
    if (Object.prototype.hasOwnProperty.call(candidate, "error") && asObj(candidate.error)) {
      return { data: null, error: candidate.error };
    }
    if (obj.isError === true) {
      var fallbackMessage = "The tool call returned an error.";
      if (Array.isArray(obj.content) && obj.content[0] && typeof obj.content[0].text === "string") {
        fallbackMessage = obj.content[0].text;
      }
      return {
        data: null,
        error: {
          code: "tool_error",
          message: fallbackMessage,
          next_action: "review_tool_output"
        }
      };
    }
    if (Object.prototype.hasOwnProperty.call(candidate, "data")) {
      return { data: candidate.data, error: null };
    }
    return { data: candidate, error: null };
  }

  function mountApp(config) {
    var root = document.getElementById("root");
    var nextId = 1;
    var hostOpenLinks = false;
    var initialized = false;
    var hostOrigin = null;

    function post(message) {
      if (window.parent && window.parent !== window) {
        window.parent.postMessage(message, hostOrigin && hostOrigin !== "null" ? hostOrigin : "*");
      }
    }

    function reportSize() {
      var height = Math.ceil(document.documentElement.scrollHeight);
      var width = Math.ceil(document.documentElement.scrollWidth);
      if (height > 0) {
        post({
          jsonrpc: "2.0",
          method: "ui/notifications/size-changed",
          params: { width: width, height: height }
        });
      }
    }

    function openExternal(url) {
      if (typeof url !== "string" || (url !== ALLOWED_ORIGIN && url.indexOf(ALLOWED_ORIGIN + "/") !== 0)) {
        return;
      }
      if (hostOpenLinks && window.parent && window.parent !== window) {
        nextId += 1;
        post({
          jsonrpc: "2.0",
          id: nextId,
          method: "ui/open-link",
          params: { url: url }
        });
      }
    }

    function makeExternalLink(label, path) {
      var href = safeLogBrewUrl(path);
      return el("a", {
        className: "btn btn-link",
        href: href,
        target: "_blank",
        rel: "noopener noreferrer",
        onClick: function (event) {
          if (hostOpenLinks && window.parent && window.parent !== window) {
            event.preventDefault();
            openExternal(href);
          }
        },
        text: label
      });
    }

    function header(title, labels, subtitle, path) {
      return el("header", { className: "topbar" }, [
        el("div", { className: "panel-head" }, [
          labels && labels.length ? el("div", { className: "brand-row" }, labels) : null,
          path ? makeExternalLink("Open in LogBrew", path) : el("span", { className: "brand-name", text: "LogBrew" })
        ]),
        el("h1", { text: title }),
        subtitle ? el("p", { className: "subtitle", text: subtitle }) : null
      ]);
    }

    function renderLoading(detail) {
      clear(root);
      root.appendChild(
        el("div", { className: "app" }, [
          header(config.title),
          el("main", null, [
            el("section", { className: "state-box", role: "status", "aria-live": "polite" }, [
              el("h2", { text: config.loadingHeading }),
              el("p", { className: "state-detail", text: detail || config.loadingDetail })
            ])
          ])
        ])
      );
      reportSize();
    }

    function renderEmpty(heading, detail, nextStep) {
      clear(root);
      var children = [
        el("h2", { text: heading || config.emptyHeading }),
        el("p", { className: "state-detail", text: detail || config.emptyDetail })
      ];
      if (nextStep) {
        children.push(el("p", { className: "state-detail", text: nextStep }));
      }
      root.appendChild(
        el("div", { className: "app" }, [
          header(config.title, null, null, "/"),
          el("main", null, [
            el("section", { className: "state-box" }, children)
          ])
        ])
      );
      reportSize();
    }

    function renderError(err) {
      clear(root);
      var code = asStr(err.code, "error");
      var message = asStr(err.message, "LogBrew could not load this view.");
      var nextAction = asStr(err.next_action);
      var retryMs = asNum(err.retry_after_ms);
      var detailParts = [];
      if (nextAction) {
        detailParts.push("Next step: " + nextAction.replace(/_/g, " ") + ".");
      }
      if (retryMs !== null) {
        detailParts.push("Retry after " + fmtDuration(retryMs) + ".");
      }
      var boxChildren = [
        el("div", { className: "brand-row" }, [
          el("span", { className: "badge badge-danger", text: code }),
          el("h2", { text: "Unable to load telemetry" })
        ]),
        el("p", { className: "state-detail", text: message })
      ];
      if (detailParts.length > 0) {
        boxChildren.push(el("p", { className: "state-detail", text: detailParts.join(" ") }));
      }
      root.appendChild(
        el("div", { className: "app" }, [
          header(config.title),
          el("main", null, [
            el("section", { className: "state-box state-error", role: "alert" }, boxChildren)
          ])
        ])
      );
      reportSize();
    }

    function handlePayload(payload) {
      var parsed = unwrapEnvelope(payload);
      if (parsed.error) {
        renderError(parsed.error);
        return;
      }
      if (!parsed.data || (typeof parsed.data === "object" && Object.keys(parsed.data).length === 0)) {
        renderEmpty(config.emptyHeading, config.emptyDetail, config.emptyNext);
        return;
      }
      clear(root);
      var rendered = config.render(parsed.data, {
        root: root,
        header: header,
        makeExternalLink: makeExternalLink,
        renderEmpty: renderEmpty,
        reportSize: reportSize
      });
      if (rendered === false) {
        renderEmpty(config.emptyHeading, config.emptyDetail, config.emptyNext);
      } else {
        reportSize();
      }
    }

    window.addEventListener("message", function (event) {
      if (event.source !== window.parent || (hostOrigin !== null && event.origin !== hostOrigin)) {
        return;
      }
      var msg = asObj(event.data);
      if (!msg || msg.jsonrpc !== "2.0") {
        return;
      }
      if (msg.id === 1 && !initialized && Object.prototype.hasOwnProperty.call(msg, "result")) {
        initialized = true;
        hostOrigin = event.origin;
        var res = asObj(msg.result);
        if (res) {
          var caps = asObj(res.hostCapabilities);
          hostOpenLinks = Boolean(caps && caps.openLinks);
          applyHostContext(res.hostContext);
        }
        post({ jsonrpc: "2.0", method: "ui/notifications/initialized", params: {} });
        reportSize();
        return;
      }
      if (msg.method === "ui/notifications/host-context-changed") {
        applyHostContext(msg.params);
        reportSize();
        return;
      }
      if (msg.method === "ui/notifications/tool-input" || msg.method === "ui/notifications/tool-input-partial") {
        var params = asObj(msg.params);
        var args = params ? asObj(params.arguments) : null;
        var summary = config.describeInput ? config.describeInput(args) : "";
        renderLoading(summary || config.loadingDetail);
        return;
      }
      if (msg.method === "ui/notifications/tool-result") {
        handlePayload(msg.params);
        return;
      }
      if (msg.method === "ui/notifications/tool-cancelled") {
        var cancelParams = asObj(msg.params);
        renderError({
          code: "cancelled",
          message: asStr(cancelParams && cancelParams.reason, "Tool execution stopped before a result arrived."),
          next_action: "rerun_tool"
        });
        return;
      }
      if (msg.method === "ui/resource-teardown" && msg.id !== undefined) {
        post({ jsonrpc: "2.0", id: msg.id, result: {} });
      }
    });

    if (typeof ResizeObserver === "function") {
      var observer = new ResizeObserver(function () {
        reportSize();
      });
      observer.observe(document.documentElement);
    }

    renderLoading(config.loadingDetail);

    post({
      jsonrpc: "2.0",
      id: 1,
      method: "ui/initialize",
      params: {
        appInfo: { name: config.appName, version: "0.6.2" },
        appCapabilities: { availableDisplayModes: ["inline", "fullscreen"] },
        protocolVersion: PROTOCOL_VERSION
      }
    });

    function applyGlobals(globals) {
      if (globals && globals.theme) {
        applyHostContext({ theme: globals.theme });
      }
      if (globals && globals.toolOutput) {
        handlePayload(globals.toolOutput);
      }
    }

    applyGlobals(window.openai);
    window.addEventListener("openai:set_globals", function (event) {
      var detail = asObj(event.detail);
      applyGlobals(detail && asObj(detail.globals));
    });
  }

  window.LogBrewApp = {
    el: el,
    clear: clear,
    asObj: asObj,
    asArr: asArr,
    asStr: asStr,
    asNum: asNum,
    fmtNum: fmtNum,
    fmtPct: fmtPct,
    fmtDuration: fmtDuration,
    fmtTime: fmtTime,
    encodePart: encodePart,
    severityBadgeClass: severityBadgeClass,
    metrics: metrics,
    choices: choices,
    mountApp: mountApp
  };
})();
