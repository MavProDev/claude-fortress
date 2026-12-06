const express = require("express");
const { requireSession } = require("./session");
const db = require("./db");

const router = express.Router();
router.use(requireSession);

router.get("/api/orders", async (req, res) => {
  const rows = await db.query("SELECT id, total, status FROM orders WHERE user_id = $1", [req.session.userId]);
  res.json(rows);
});

router.get("/api/orders/:id", async (req, res) => {
  const rows = await db.query("SELECT * FROM orders WHERE id = $1 AND user_id = $2", [req.params.id, req.session.userId]);
  if (rows.length === 0) return res.sendStatus(404);
  res.json(rows[0]);
});

module.exports = router;
