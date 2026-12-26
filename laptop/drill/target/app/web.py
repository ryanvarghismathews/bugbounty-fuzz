import os
import subprocess

from flask import Flask, request, send_file

app = Flask(__name__)
EXPORT_DIR = "/srv/exports"


@app.route("/health/ping")
def ping():
    host = request.args.get("host", "localhost")
    out = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return out.decode()


@app.route("/exports/download")
def download():
    name = request.args["name"]
    return send_file(os.path.join(EXPORT_DIR, name))


@app.route("/version")
def version():
    return {"version": "1.4.2"}
