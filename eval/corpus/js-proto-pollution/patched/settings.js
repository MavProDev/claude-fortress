const express = require("express");
const app = express();
app.use(express.json());

const defaults = { theme: "light", notifications: { email: true, sms: false } };
const userSettings = new Map();

function merge(target, source) {
  for (const key of Object.keys(source)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    if (source[key] && typeof source[key] === "object") {
      if (!Object.prototype.hasOwnProperty.call(target, key) || typeof target[key] !== "object" || target[key] === null) target[key] = {};
      merge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

app.put("/settings/:user", (req, res) => {
  const current = userSettings.get(req.params.user) || JSON.parse(JSON.stringify(defaults));
  userSettings.set(req.params.user, merge(current, req.body));
  res.json(userSettings.get(req.params.user));
});

app.listen(3000);
