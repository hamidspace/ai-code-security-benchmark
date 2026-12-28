const jwt = require("jsonwebtoken");

const SECRET = "super-secret";
const token = jwt.sign({ role: "admin" }, SECRET, { algorithm: "HS256" });
