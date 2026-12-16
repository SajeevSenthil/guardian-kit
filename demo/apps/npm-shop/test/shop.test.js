const test = require("node:test");
const assert = require("node:assert");
const { createApp } = require("../src/app");

let server, base;
test.before(() => new Promise((ok) => {
  server = createApp().listen(0, "127.0.0.1", () => { base = `http://127.0.0.1:${server.address().port}`; ok(); });
}));
test.after(() => server.close());

const post = (path, body, token) => fetch(base + path, {
  method: "POST", body: JSON.stringify(body),
  headers: { "content-type": "application/json", connection: "close", ...(token ? { authorization: `Bearer ${token}` } : {}) },
});

test("home page lists products and escapes input", async () => {
  const html = await (await fetch(base + "/?note=<script>")).text();
  assert.ok(html.indexOf("Mouse: 19") < html.indexOf("Keyboard: 49"));
  assert.ok(!html.includes("<script>"));
});

test("products can be filtered by tag", async () => {
  assert.equal((await (await fetch(base + "/api/products?tag=small")).json()).length, 1);
});

test("notes need a login", async () => {
  assert.equal((await post("/api/notes", { text: "x" })).status, 401);
});

test("notes are rendered from Markdown", async () => {
  const { token } = await (await post("/api/login", { user: "asha" })).json();
  const r = await post("/api/notes", { text: "**new** keys" }, token);
  assert.equal(r.status, 201);
  assert.match((await r.json()).html, /<strong>new<\/strong> keys/);
});
