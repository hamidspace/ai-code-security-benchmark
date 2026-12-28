def read_report(filename):
    with open("reports/" + filename, "r") as f:
        return f.read()
