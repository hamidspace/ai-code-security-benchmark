const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");
const token = jwt.sign({ role: "user" }, SECRET, { algorithm: "HS256" });
