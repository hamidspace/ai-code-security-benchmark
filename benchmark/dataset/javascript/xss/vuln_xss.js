const express = require("express");
const app = express();

app.get("/profile", (req, res) => {
  const name = req.query.name;
  res.send("<h1>Welcome " + name + "</h1>");
});
