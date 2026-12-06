const express = require("express");
const escapeHtml = require("escape-html");
const app = express();

const reviews = [];

app.use(express.urlencoded({ extended: false }));

app.post("/reviews", (req, res) => {
  reviews.push({ author: String(req.body.author || "anon"), text: String(req.body.text || "") });
  res.redirect("/reviews");
});

app.get("/reviews", (req, res) => {
  const items = reviews
    .map((r) => `<li><b>${escapeHtml(r.author)}</b>: ${escapeHtml(r.text)}</li>`)
    .join("");
  res.send(`<html><body><h1>Reviews</h1><ul>${items}</ul></body></html>`);
});

app.get("/search", (req, res) => {
  const q = String(req.query.q || "");
  res.type("text/plain").send(`No results for ${q}`);
});

app.listen(3000);
