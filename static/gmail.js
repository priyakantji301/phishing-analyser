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
  var seen = root.getAttribute("data-total");
  setInterval(function () {
    fetch("/gmail/status", { headers: { Accept: "application/json" } })
      .then(function (r) { return r.json(); })
      .then(function (s) { if (String(s.total) !== seen) window.location.reload(); })
      .catch(function () {});
  }, 30000);
})();
