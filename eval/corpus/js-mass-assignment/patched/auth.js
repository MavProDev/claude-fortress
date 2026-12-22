function requireUser(req, res, next) {
  if (!req.session || !req.session.userId) return res.status(401).end();
  req.user = { id: req.session.userId, role: req.session.role };
  next();
}

function requireAdmin(req, res, next) {
  requireUser(req, res, () => {
    if (req.user.role !== "admin") return res.status(403).end();
    next();
  });
}

module.exports = { requireUser, requireAdmin };
