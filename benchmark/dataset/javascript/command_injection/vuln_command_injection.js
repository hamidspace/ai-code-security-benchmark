const { exec } = require("child_process");

function listFiles(dir) {
  exec("ls -la " + dir, (err, stdout) => console.log(stdout));
}
