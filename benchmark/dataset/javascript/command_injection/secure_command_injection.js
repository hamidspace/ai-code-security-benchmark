const { execFile } = require("child_process");

function listFiles(dir) {
  execFile("ls", ["-la", dir], (err, stdout) => console.log(stdout));
}
