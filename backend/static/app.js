// Dashboard behaviour. No inline scripts (CSP: script-src 'self').
(function () {
  "use strict";

  // Confirmation for destructive actions: <form data-confirm="...">
  document.addEventListener("submit", function (e) {
    var msg = e.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  // Copy buttons: <button data-copy="#elementId">
  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-copy]");
    if (!btn) return;
    var el = document.querySelector(btn.getAttribute("data-copy"));
    if (!el) return;
    navigator.clipboard.writeText(el.textContent.trim()).then(function () {
      var old = btn.textContent;
      btn.textContent = "Tersalin";
      setTimeout(function () { btn.textContent = old; }, 1500);
    });
  });

  // Mobile menu
  var toggle = document.querySelector(".menu-toggle");
  if (toggle) toggle.addEventListener("click", function () {
    document.querySelector(".side").classList.toggle("open");
  });

  // Live stats refresh on the dashboard: elements with data-stat="key"
  var statEls = document.querySelectorAll("[data-stat]");
  if (statEls.length) {
    setInterval(function () {
      fetch("/api/v1/stats", { credentials: "same-origin", headers: { "Accept": "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (s) {
          if (!s) return;
          statEls.forEach(function (el) {
            var k = el.getAttribute("data-stat");
            if (k in s) el.textContent = s[k];
          });
          var ts = document.getElementById("stats-updated");
          if (ts) ts.textContent = new Date().toLocaleTimeString();
        })
        .catch(function () { /* offline: keep last values */ });
    }, 30000);
  }

  // Render UTC timestamps in the viewer's local time: <time datetime="...">
  document.querySelectorAll("time[datetime]").forEach(function (t) {
    var d = new Date(t.getAttribute("datetime"));
    if (!isNaN(d)) { t.title = t.getAttribute("datetime"); t.textContent = d.toLocaleString(); }
  });
})();
