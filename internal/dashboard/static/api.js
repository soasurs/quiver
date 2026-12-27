const TOKEN_KEY = "quiver_api_token";

export class AuthRequiredError extends Error {
  constructor(message = "Authentication required") {
    super(message);
    this.name = "AuthRequiredError";
  }
}

export function getToken() {
  try {
    return window.sessionStorage.getItem(TOKEN_KEY) || "";
  } catch {
    return "";
  }
}

export function setToken(token) {
  try {
    if (token) {
      window.sessionStorage.setItem(TOKEN_KEY, token.trim());
    } else {
      window.sessionStorage.removeItem(TOKEN_KEY);
    }
  } catch {
    // Ignore storage errors (private browsing restrictions).
  }
}

export function clearToken() {
  setToken("");
}

async function request(path, options = {}) {
  const headers = new Headers(options.headers || {});
  const token = getToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (options.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, {
    ...options,
    headers,
    cache: "no-store",
  });
  if (resp.status === 401) {
    throw new AuthRequiredError();
  }
  const text = await resp.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!resp.ok) {
    throw new Error((data && data.error) || `HTTP ${resp.status}`);
  }
  return data;
}

export function getTopology() {
  return request("/api/topology");
}

export function getEvents() {
  return request("/api/events");
}

export function getHistory(windowSec = 1800, pair = "") {
  const qs = new URLSearchParams({ window: String(windowSec) });
  if (pair) {
    qs.set("pair", pair);
  }
  return request(`/api/history?${qs.toString()}`);
}

export function postDrain(nodeID, drain, reason = "") {
  return request(`/api/nodes/${encodeURIComponent(nodeID)}/drain`, {
    method: "POST",
    body: JSON.stringify({ drain: Boolean(drain), reason }),
  });
}
