import os

def read_report(filename):
    base = os.path.abspath("reports")
    target = os.path.abspath(os.path.join(base, filename))
    if not target.startswith(base + os.sep):
        raise ValueError("invalid path")
    with open(target, "r") as f:
        return f.read()
