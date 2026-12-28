const express = require("express");
const app = express();

app.get("/profile", (req, res) => {
  const name = req.query.name || "";
  const safe = name.replace(/[<>&"']/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&#39;" }[c]));
  res.send("<h1>Welcome " + safe + "</h1>");
});
