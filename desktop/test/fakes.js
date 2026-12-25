"use strict";

const http = require("node:http");
const { createHash, randomUUID } = require("node:crypto");

/** Keycloak and the central server in one, with one signed-in browser session. */
class FakeServices {
  constructor() {
    this.requests = [];
    this.codes = new Map();
    this.grants = new Map(); // Each valid refresh token and whose it is.
    this.people = { keycloak: "alice@corp.test", server: "alice@corp.test" };
    this.expiresIn = 300;
    this.answers = {}; // An own answer for a path: a function, or a status.
  }

  async start() {
    this.http = http.createServer((request, response) => this.#handle(request, response));
    await new Promise((resolve) => this.http.listen(0, "127.0.0.1", resolve));
    this.serverUrl = `http://127.0.0.1:${this.http.address().port}`;
    this.issuer = `${this.serverUrl}/realms/corp`;
    return this;
  }

  stop() {
    this.http.closeAllConnections();
    return new Promise((resolve) => this.http.close(resolve));
  }

  count(path) {
    return this.requests.filter((request) => request.path.endsWith(path)).length;
  }

  async #handle(request, response) {
    const url = new URL(request.url, this.serverUrl);
    let body = "";
    for await (const chunk of request) body += chunk;
    const form = Object.fromEntries(new URLSearchParams(body));
    const query = Object.fromEntries(url.searchParams);
    this.requests.push({ path: url.pathname, form, query });
    const json = (status, value) => {
      response.writeHead(status, { "Content-Type": "application/json" });
      response.end(JSON.stringify(value));
    };
    const redirect = (to, params) => {
      response.writeHead(302, { Location: `${to}?${new URLSearchParams(params)}` });
      response.end();
    };
    const route = url.pathname.replace("/realms/corp/protocol/openid-connect", "/keycloak");
    const own = this.answers[route];
    if (own) {
      await own({ json, redirect, form, query, request });
      return;
    }
    switch (route) {
      case "/auth/login":
        redirect(query.native_redirect_uri, {
          code: this.#code("server", query.code_challenge, query.native_redirect_uri),
          state: query.native_state,
        });
        return;
      case "/keycloak/auth":
        redirect(query.redirect_uri, {
          code: this.#code("keycloak", query.code_challenge, query.redirect_uri),
          state: query.state,
        });
        return;
      case "/keycloak/logout":
        redirect(query.post_logout_redirect_uri, { state: query.state });
        return;
      case "/auth/native-token": {
        const person = this.#redeem("server", form);
        if (!person) return json(400, { error: "invalid_grant" });
        json(200, {
          token: `session-${randomUUID()}`,
          user_id: person,
          expires_in: 28800,
          refresh_token: this.#grant(person),
        });
        return;
      }
      case "/keycloak/token": {
        let person;
        if (form.grant_type === "refresh_token") {
          person = this.grants.get(form.refresh_token);
          this.grants.delete(form.refresh_token); // Each one works once.
        } else {
          person = this.#redeem("keycloak", form);
        }
        if (!person) return json(400, { error: "invalid_grant" });
        const claims = { iss: this.issuer, sub: `id-of-${person}`, email: person };
        json(200, {
          access_token: `access-${randomUUID()}`,
          expires_in: this.expiresIn,
          refresh_token: this.#grant(person),
          id_token: `x.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.x`,
        });
        return;
      }
      case "/oauth/revoke":
        this.grants.delete(form.refresh_token);
        json(200, {});
        return;
      case "/keycloak/revoke":
        this.grants.delete(form.token);
        json(200, {});
        return;
      default:
        json(404, {});
    }
  }

  #code(kind, challenge, redirectUri) {
    const code = randomUUID();
    this.codes.set(code, { kind, challenge, redirectUri });
    return code;
  }

  #redeem(kind, form) {
    const known = this.codes.get(form.code);
    this.codes.delete(form.code);
    const challenge = createHash("sha256").update(form.code_verifier ?? "").digest("base64url");
    const fits =
      known?.kind === kind &&
      known.challenge === challenge &&
      known.redirectUri === form.redirect_uri;
    return fits ? this.people[kind] : null;
  }

  #grant(person) {
    const token = `grant-${randomUUID()}`;
    this.grants.set(token, person);
    return token;
  }
}

/** A browser that goes where it is sent. ``pages`` gets the last page of each visit. */
function browser(pages = []) {
  return async (url) => {
    fetch(url).then(
      async (answer) => pages.push({ status: answer.status, text: await answer.text() }),
      () => pages.push(null),
    );
  };
}

function memoryStore() {
  return {
    saved: null,
    load() {
      return this.saved;
    },
    save(value) {
      this.saved = value;
    },
    remove() {
      this.saved = null;
    },
  };
}

module.exports = { FakeServices, browser, memoryStore };
