const $ = (id) => document.getElementById(id);

async function api(method, path, body) {
  const response = await fetch(path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body && JSON.stringify(body),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

async function attempt(action) {
  $("message").textContent = "";
  try {
    await action();
  } catch (error) {
    $("message").textContent = error.message;
  }
}

function button(label, onClick) {
  const element = document.createElement("button");
  element.type = "button";
  element.className = "secondary";
  element.textContent = label;
  element.addEventListener("click", () => attempt(onClick));
  return element;
}

function itemRow(item) {
  const row = document.createElement("li");
  const title = document.createElement("input");
  title.value = item.title;
  title.maxLength = 200;
  title.setAttribute("aria-label", "Item title");
  row.append(
    title,
    button("Save", async () => {
      await api("PATCH", `/api/items/${item.id}`, { title: title.value });
      await showItems();
    }),
    button("Delete", async () => {
      await api("DELETE", `/api/items/${item.id}`);
      await showItems();
    }),
  );
  return row;
}

async function showItems() {
  const { items } = await api("GET", "/api/items");
  $("items").replaceChildren(...items.map(itemRow));
  $("no-items").hidden = items.length > 0;
}

async function showUser(user) {
  $("signed-in").hidden = !user;
  $("signed-out").hidden = Boolean(user);
  if (!user) return;
  $("email").textContent = user.email;
  await showItems();
}

async function showStatus() {
  const [health, config] = await Promise.all([api("GET", "/api/health"), api("GET", "/api/config")]);
  const facts = {
    Backend: health.ok ? "Running" : "Down",
    Database: health.mode,
    Stripe: config.stripe_enabled ? "On" : "Off",
    Email: config.email_enabled ? "On" : "Off",
  };
  $("status").replaceChildren(...Object.entries(facts).flatMap(([name, value]) => {
    const term = document.createElement("dt");
    const detail = document.createElement("dd");
    term.textContent = name;
    detail.textContent = value;
    return [term, detail];
  }));
  $("app-name").textContent = document.title = config.app_name;
  $("google").hidden = !config.google_oauth;
}

$("auth-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const action = event.submitter?.value ?? "login";
  attempt(async () => {
    const result = await api("POST", `/api/auth/${action}`, Object.fromEntries(new FormData(form)));
    if (result.confirmation_required) {
      $("message").textContent = "Check your email to confirm your account.";
      return;
    }
    form.reset();
    await showUser(result.user);
  });
});

$("item-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  attempt(async () => {
    await api("POST", "/api/items", Object.fromEntries(new FormData(form)));
    form.reset();
    await showItems();
  });
});

$("logout").addEventListener("click", () => attempt(async () => {
  await api("POST", "/api/auth/logout");
  await showUser(null);
}));

attempt(async () => {
  await showStatus();
  await showUser((await api("GET", "/api/me")).user);
  if (new URLSearchParams(location.search).get("auth") === "failed") {
    throw new Error("Sign-in failed. Request a new link and open it in this browser.");
  }
});
