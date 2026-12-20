// All behaviour lives here because the Content-Security-Policy forbids inline scripts.
(function () {
  // Confirmation prompts
  document.addEventListener("submit", function (e) {
    var msg = e.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) { e.preventDefault(); }
  });

  // Show / hide password
  document.querySelectorAll(".pw-toggle").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = btn.parentElement.querySelector("input");
      input.type = input.type === "password" ? "text" : "password";
    });
  });

  // Drag & drop upload zone
  document.querySelectorAll("[data-dropzone]").forEach(function (zone) {
    var input = zone.querySelector("input[type=file]");
    var label = zone.querySelector("[data-dz-name]");
    function show() {
      if (input.files && input.files.length) {
        var f = input.files[0];
        label.textContent = f.name + " (" + (f.size / 1024).toFixed(1) + " KB)";
      }
    }
    input.addEventListener("change", show);
    ["dragenter", "dragover"].forEach(function (ev) {
      zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.add("drag"); });
    });
    ["dragleave", "drop"].forEach(function (ev) {
      zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.remove("drag"); });
    });
    zone.addEventListener("drop", function (e) {
      if (e.dataTransfer && e.dataTransfer.files.length) {
        input.files = e.dataTransfer.files;
        show();
      }
    });
  });

  // Live table search
  document.querySelectorAll("[data-filter-input]").forEach(function (box) {
    box.addEventListener("input", function () {
      var q = box.value.toLowerCase();
      document.querySelectorAll(box.getAttribute("data-filter-input") + " tbody tr").forEach(function (tr) {
        tr.style.display = tr.textContent.toLowerCase().indexOf(q) === -1 ? "none" : "";
      });
    });
  });

  // Activity filter chips
  document.querySelectorAll(".chip[data-filter]").forEach(function (chip) {
    chip.addEventListener("click", function () {
      document.querySelectorAll(".chip").forEach(function (c) { c.classList.remove("active"); });
      chip.classList.add("active");
      var want = chip.getAttribute("data-filter");
      document.querySelectorAll("#logTable tbody tr[data-cat]").forEach(function (tr) {
        tr.style.display = (want === "all" || tr.getAttribute("data-cat") === want) ? "" : "none";
      });
    });
  });
})();
