(function () {
  document.addEventListener("submit", function (e) {
    var form = e.target;
    var msg = form.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) { e.preventDefault(); return; }
    var busy = form.getAttribute("data-busy");
    if (busy) {
      var btn = form.querySelector("button[type=submit]");
      if (btn) { btn.disabled = true; btn.textContent = busy; }
    }
  });

  var root = document.getElementById("inbox");
  if (!root) return;
  var seenTotal = root.getAttribute("data-total");
  var wasSyncing = root.getAttribute("data-syncing") === "1";

  setInterval(function () {
    fetch("/gmail/status", { headers: { Accept: "application/json" } })
      .then(function (r) { return r.json(); })
      .then(function (s) {
        if (s.syncing !== wasSyncing) { window.location.reload(); return; }
        if (s.syncing) {
          var t = document.getElementById("syncing-text");
          if (t) t.textContent = "Syncing... " + s.done + " of " + (s.todo || "?") + " emails checked";
        } else if (String(s.total) !== seenTotal) {
          window.location.reload();
        }
      })
      .catch(function () {});
  }, 2500);
})();
