(() => {
  const el = document.getElementById("page-data");
  const data = el ? JSON.parse(el.textContent || "{}") : {};
  const alertBox = document.getElementById("alert");
  const showError = (msg) => { if (!alertBox) return; alertBox.textContent = msg; alertBox.hidden = false; };
  const post = async (path, body) => {
    const res = await fetch(path, { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const json = await res.json().catch(() => ({}));
    return { res, json };
  };

  const google = document.getElementById("google");
  if (google) google.addEventListener("click", async () => {
    google.disabled = true;
    try {
      const { res, json } = await post("/api/auth/sign-in/social", { provider: "google", callbackURL: data.callbackURL, errorCallbackURL: data.errorCallbackURL, disableRedirect: true });
      if (res.ok && json.url) { location.href = json.url; return; }
      showError(json.message || "Couldn't start Google sign-in.");
    } catch { showError("Network error. Try again."); }
    google.disabled = false;
  });

  const form = document.getElementById("email-form");
  const sent = document.getElementById("sent");
  if (form) form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const input = form.querySelector("input[name=email]");
    const button = form.querySelector("button[type=submit]");
    const email = (input.value || "").trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) { showError("Enter a valid email address."); input.focus(); return; }
    button.disabled = true;
    try {
      const { res, json } = await post("/api/auth/sign-in/magic-link", { email, callbackURL: data.callbackURL, errorCallbackURL: data.errorCallbackURL });
      if (res.ok) { if (alertBox) alertBox.hidden = true; form.hidden = true; sent.hidden = false; }
      else showError(json.message || "Couldn't send the email. Try again.");
    } catch { showError("Network error. Try again."); }
    button.disabled = false;
  });
  const again = document.getElementById("again");
  if (again) again.addEventListener("click", () => { sent.hidden = true; form.hidden = false; });

  // Account page: add / remove a Google login. A 403 reauth_required means the session is older
  // than the step-up window: show the one-line confirm instead of an error.
  const reauth = document.getElementById("reauth");
  const add = document.getElementById("add-google");
  const needReauth = (res, json) => {
    if (res.status === 403 && json.code === "reauth_required" && reauth) { if (alertBox) alertBox.hidden = true; reauth.hidden = false; if (add) add.hidden = true; return true; }
    return false;
  };
  if (add) add.addEventListener("click", async () => {
    add.disabled = true;
    try {
      const { res, json } = await post("/api/auth/link-social", { provider: "google", callbackURL: "/?linked=1", errorCallbackURL: "/", disableRedirect: true });
      if (res.ok && json.url) { location.href = json.url; return; }
      if (!needReauth(res, json)) showError("Couldn't start linking. Try again.");
    } catch { showError("Network error. Try again."); }
    add.disabled = false;
  });
  document.querySelectorAll("[data-remove]").forEach((btn) => btn.addEventListener("click", async () => {
    const email = btn.getAttribute("data-remove");
    if (!confirm("Remove " + email + "? It will no longer be able to sign in.")) return;
    btn.disabled = true;
    try {
      const { res, json } = await post("/api/auth/unlink-account", { providerId: "google", email });
      if (res.ok) { location.href = "/"; return; }
      if (!needReauth(res, json)) showError("Couldn't remove that login. Try again.");
    } catch { showError("Network error. Try again."); }
    btn.disabled = false;
  }));

  const signOut = document.getElementById("sign-out");
  if (signOut) signOut.addEventListener("click", async () => {
    signOut.disabled = true;
    await post("/api/auth/sign-out", {}).catch(() => {});
    location.href = "/";
  });
})();
