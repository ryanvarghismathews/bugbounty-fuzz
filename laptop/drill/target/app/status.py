import ast

import requests
from flask import Flask, request

app = Flask(__name__)
STATUS_URL = "https://status.example.com/api/v2/status.json"


@app.route("/status")
def status():
    return requests.get(STATUS_URL, timeout=5).json()


@app.route("/tools/parse")
def parse():
    return {"value": ast.literal_eval(request.args.get("v", "0"))}
