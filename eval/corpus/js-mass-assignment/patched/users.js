const express = require("express");
const { requireUser, requireAdmin } = require("./auth");
const db = require("./db");

const router = express.Router();

router.patch("/me", requireUser, async (req, res) => {
  const user = await db.users.findById(req.user.id);
  if (!user) return res.status(404).end();
  const { name, email } = req.body;
  if (typeof name === "string") user.name = name;
  if (typeof email === "string") user.email = email;
  await db.users.save(user);
  res.json({ id: user.id, name: user.name, email: user.email });
});

router.patch("/admin/users/:id/role", requireAdmin, async (req, res) => {
  const user = await db.users.findById(req.params.id);
  if (!user) return res.status(404).end();
  if (!["member", "support", "admin"].includes(req.body.role)) return res.status(400).end();
  user.role = req.body.role;
  await db.users.save(user);
  res.status(204).end();
});

module.exports = router;
