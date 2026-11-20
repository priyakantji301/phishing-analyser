(function () {
  var MAX = 5 * 1024 * 1024;

  var form = document.getElementById("upload-form");
  if (form) {
    var input = document.getElementById("file");
    var drop = document.getElementById("drop");
    var title = document.getElementById("drop-title");
    var sub = document.getElementById("drop-sub");
    var msg = document.getElementById("form-msg");
    var submit = document.getElementById("submit");

    function show(file) {
      msg.textContent = "";
      if (!file) {
        title.textContent = "Drop an .eml file here";
        sub.textContent = "or click to choose one. Up to 5 MB.";
        return;
      }
      title.textContent = file.name;
      sub.textContent = Math.max(1, Math.round(file.size / 1024)) + " KB. Click to choose a different file.";
    }

    function problem(text) {
      input.value = "";
      show(null);
      msg.textContent = text;
    }

    function check(file) {
      if (!/\.eml$/i.test(file.name)) {
        problem("Choose an .eml file. Export the email from your mail app first.");
        return false;
      }
      if (file.size > MAX) {
        problem("That file is over 5 MB. Choose a smaller email.");
        return false;
      }
      return true;
    }

    input.addEventListener("change", function () {
      var f = input.files[0];
      if (f && check(f)) show(f);
    });

    ["dragenter", "dragover"].forEach(function (evt) {
      drop.addEventListener(evt, function (e) {
        e.preventDefault();
        drop.classList.add("dragging");
      });
    });
    ["dragleave", "drop"].forEach(function (evt) {
      drop.addEventListener(evt, function () {
        drop.classList.remove("dragging");
      });
    });
    drop.addEventListener("drop", function (e) {
      e.preventDefault();
      var f = e.dataTransfer.files[0];
      if (f && check(f)) {
        var dt = new DataTransfer();
        dt.items.add(f);
        input.files = dt.files;
        show(f);
      }
    });

    form.addEventListener("submit", function (e) {
      if (!input.files.length) {
        e.preventDefault();
        msg.textContent = "Choose an .eml file to analyse.";
        return;
      }
      submit.disabled = true;
      submit.textContent = "Analysing...";
    });

    window.addEventListener("pageshow", function () {
      submit.disabled = false;
      submit.textContent = "Analyse email";
    });
  }

  var printBtn = document.getElementById("print");
  if (printBtn) printBtn.addEventListener("click", function () { window.print(); });

  window.addEventListener("beforeprint", function () {
    document.querySelectorAll("details").forEach(function (d) { d.open = true; });
  });
})();
