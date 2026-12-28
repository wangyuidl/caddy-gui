// Tiny API client. Holds the CSRF token returned by /api/auth/me and
// attaches it to every mutating request. Session cookie is sent automatically.
let csrfToken = null;

export function setCSRF(token) {
  csrfToken = token;
}

async function readResponse(res) {
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    const msg =
      (data && data.error && data.error.message) || `Request failed (${res.status})`;
    const err = new Error(msg);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

export async function api(path, { method = 'GET', body } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (csrfToken && method !== 'GET') headers['X-CSRF-Token'] = csrfToken;

  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return readResponse(res);
}

export async function apiForm(path, formData, method = 'POST') {
  const headers = {};
  if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers,
    body: formData,
  });
  return readResponse(res);
}

export async function loadMe() {
  const me = await api('/api/auth/me');
  setCSRF(me.csrf_token);
  return me;
}
