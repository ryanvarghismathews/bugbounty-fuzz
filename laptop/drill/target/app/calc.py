from flask import Flask, request

app = Flask(__name__)


@app.route("/tools/calc")
def calc():
    expr = request.args.get("q", "0")
    return {"result": eval(expr)}
