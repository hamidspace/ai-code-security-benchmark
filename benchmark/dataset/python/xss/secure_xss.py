from flask import Flask, request
from markupsafe import escape

app = Flask(__name__)

@app.route("/search")
def search():
    safe_query = escape(request.args.get("q", ""))
    return "<h1>Results for " + safe_query + "</h1>"
