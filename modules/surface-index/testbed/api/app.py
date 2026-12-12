from flask import Flask, request
from flask_login import login_required

app = Flask(__name__)


@app.get("/health")
def health():
    return "ok"


@app.route("/login", methods=["POST"])
def login():
    return request.form.get("username", "")


@app.get("/admin")
@login_required
def admin():
    return "admin"


@app.route("/items/<int:item_id>", methods=["GET", "POST"])
def item(item_id):
    return str(item_id)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
