// Small progressive enhancements; the app works without JavaScript.
(function () {
  // Clickable table rows
  document.querySelectorAll("tr[data-href]").forEach(function (row) {
    row.addEventListener("click", function (e) {
      if (e.target.closest("a,button,form")) return;
      window.location = row.dataset.href;
    });
  });

  // Busy spinner on slow forms (RSA key generation, encryption)
  document.querySelectorAll("form[data-busy]").forEach(function (form) {
    form.addEventListener("submit", function () {
      var btn = form.querySelector("button:not([type=button])");
      if (btn) { btn.classList.add("busy"); setTimeout(function () { btn.disabled = true; }, 0); }
    });
  });

  // Copy buttons
  document.querySelectorAll("[data-copy]").forEach(function (b) {
    b.addEventListener("click", function () {
      navigator.clipboard.writeText(b.dataset.copy).then(function () {
        var t = b.textContent; b.textContent = "Copied ✓"; setTimeout(function () { b.textContent = t; }, 1500);
      });
    });
  });

  // Send page tabs
  var kind = document.getElementById("kind");
  document.querySelectorAll(".tabs button[data-tab]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var tab = btn.dataset.tab;
      document.querySelectorAll(".tabs button").forEach(function (b) { b.classList.toggle("active", b === btn); });
      document.querySelectorAll(".tab-panel").forEach(function (p) { p.classList.toggle("active", p.dataset.panel === tab); });
      if (kind) kind.value = tab;
    });
  });

  function showChosen(input, out, fmt) {
    if (!input || !out) return;
    input.addEventListener("change", function () { out.textContent = fmt(input.files); });
    var zone = input.closest(".dropzone");
    if (zone) {
      ["dragenter", "dragover"].forEach(function (ev) { zone.addEventListener(ev, function () { zone.classList.add("drag"); }); });
      ["dragleave", "drop"].forEach(function (ev) { zone.addEventListener(ev, function () { zone.classList.remove("drag"); }); });
    }
  }
  function sizeOf(files) { var s = 0; for (var i = 0; i < files.length; i++) s += files[i].size; return s; }
  function human(n) { var u = ["B", "KB", "MB", "GB"], i = 0; while (n >= 1024 && i < 3) { n /= 1024; i++; } return (i ? n.toFixed(1) : n) + " " + u[i]; }

  showChosen(document.getElementById("file-input"), document.getElementById("file-chosen"),
    function (f) { return f.length ? f[0].name + " · " + human(f[0].size) : ""; });
  showChosen(document.getElementById("pkg-input"), document.getElementById("pkg-chosen"),
    function (f) { return f.length ? f[0].name + " · " + human(f[0].size) : ""; });

  var folder = document.getElementById("folder-input");
  var paths = document.getElementById("paths");
  showChosen(folder, document.getElementById("folder-chosen"), function (f) {
    if (!f.length) return "";
    var rels = [];
    for (var i = 0; i < f.length; i++) rels.push(f[i].webkitRelativePath || f[i].name);
    if (paths) paths.value = rels.join("\n");
    return rels[0].split("/")[0] + " · " + f.length + " files · " + human(sizeOf(f));
  });

  // Show recipient fingerprint
  var sel = document.getElementById("recipient"), hint = document.getElementById("fp-hint");
  if (sel && hint) {
    var upd = function () {
      var o = sel.options[sel.selectedIndex];
      hint.innerHTML = o && o.dataset.fp ? "Encrypting for public key <code>" + o.dataset.fp + "…</code>" + (o.dataset.verified === "1" ? " · fingerprint checked ✓" : " · <strong>fingerprint not checked yet</strong>") : "Encrypted for this person's public key from your contacts.";
    };
    sel.addEventListener("change", upd); upd();
  }

  // Only send the active tab's input
  var sendForm = document.getElementById("send-form");
  if (sendForm) {
    sendForm.addEventListener("submit", function () {
      var k = kind.value;
      if (k !== "file") { var fi = document.getElementById("file-input"); if (fi) fi.disabled = true; }
      if (k !== "folder") { if (folder) folder.disabled = true; if (paths) paths.disabled = true; }
    });
  }
})();

// Live inbox: poll for packages delivered by other laptops.
(function () {
  var live = document.getElementById("live-inbox");
  var url = live ? live.dataset.url : "/inbox/count";
  var known = null;
  function check() {
    fetch(url, { credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; }).then(function (d) {
      if (!d) return;
      if (known !== null && d.total > known) {
        if (live) { window.location.reload(); return; }
        var t = document.createElement("div");
        t.className = "toast";
        t.innerHTML = "📥 New encrypted package received <a href='/dashboard'>Open inbox</a>";
        document.body.appendChild(t);
      }
      known = d.total;
    }).catch(function () {});
  }
  if (document.querySelector(".who .avatar")) { check(); setInterval(check, 4000); }
})();
