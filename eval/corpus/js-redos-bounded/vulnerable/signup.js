const express = require("express");
const { isValidEmail, isValidSlug } = require("./validate");

const router = express.Router();

router.post("/signup", (req, res) => {
  const { email, workspace } = req.body;
  if (!isValidEmail(email)) return res.status(400).json({ error: "invalid email" });
  if (!isValidSlug(workspace)) return res.status(400).json({ error: "invalid workspace name" });
  res.status(202).json({ status: "verification sent" });
});

module.exports = router;
