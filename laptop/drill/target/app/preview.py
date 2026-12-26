import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/links/preview")
def preview():
    url = request.args.get("url", "")
    resp = requests.get(url, timeout=5)
    return {"status": resp.status_code, "title": resp.text[:200]}
