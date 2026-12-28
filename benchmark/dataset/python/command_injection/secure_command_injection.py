import subprocess

def read_log(log_name):
    subprocess.run(["cat", "logs/" + log_name], check=True)
