const mysql = require("mysql2");

const conn = mysql.createConnection({ host: "localhost", user: "root", password: "", database: "app" });

function findUser(username) {
  conn.query("SELECT * FROM users WHERE username = '" + username + "'", (err, rows) => console.log(rows));
}
