const express = require("express");
const ejs = require("ejs");
const jwt = require("jsonwebtoken");
const _ = require("lodash");
const { toHtml } = require("./notes");

const SECRET = "only-for-tests-0123456789-0123456789";
const products = [
  { id: 1, name: "Keyboard", price: 49, tags: ["desk"] },
  { id: 2, name: "Mouse", price: 19, tags: ["desk", "small"] },
];
const page = "<h1>Shop</h1><ul><% products.forEach(p => { %><li><%= p.name %>: <%= p.price %></li><% }) %></ul><p><%= note %></p>";

function createApp() {
  const app = express();
  app.use(express.json());
  app.get("/", (req, res) => res.send(ejs.render(page, { products: _.sortBy(products, "price"), note: String(req.query.note || "") })));
  app.get("/api/products", (req, res) => res.json(_.filter(products, (p) => !req.query.tag || p.tags.includes(req.query.tag))));
  app.post("/api/login", (req, res) => res.json({ token: jwt.sign({ user: req.body.user }, SECRET) }));
  app.post("/api/notes", (req, res) => {
    try {
      jwt.verify(String(req.headers.authorization || "").replace("Bearer ", ""), SECRET);
    } catch (e) {
      return res.status(401).json({ error: "login first" });
    }
    res.status(201).json({ html: toHtml(String(req.body.text)) });
  });
  return app;
}

module.exports = { createApp };
