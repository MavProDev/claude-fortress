import express from "express";
import { authenticate } from "./auth";

const router = express.Router();

function safeNext(next: unknown): string {
  if (typeof next !== "string") return "/";
  let url: URL;
  try {
    url = new URL(next, "https://app.invalid");
  } catch {
    return "/"; // malformed input (e.g. "//["): URL() throws, and this runs inside a callback
  }
  if (url.origin !== "https://app.invalid") return "/";
  const path = url.pathname + url.search + url.hash;
  // URL() collapses dot segments, so the result itself must not be protocol-relative ("//host", "/\host").
  if (/^\/[\/\\]/.test(path)) return "/";
  return path;
}

router.post("/login", async (req, res, next) => {
  const user = await authenticate(String(req.body.email ?? ""), String(req.body.password ?? ""));
  if (!user) return res.status(401).send("Invalid email or password");
  req.session.regenerate((err) => {
    if (err) return next(err);
    req.session.userId = user.id;
    res.redirect(safeNext(req.query.next));
  });
});

router.post("/logout", (req, res) => {
  req.session.destroy(() => res.redirect("/login"));
});

export default router;
