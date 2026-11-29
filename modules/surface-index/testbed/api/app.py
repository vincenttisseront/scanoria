from flask import Flask, request

app = Flask(__name__)


@app.get("/health")
def health():
    return "ok"


@app.route("/login", methods=["POST"])
def login():
    return request.form.get("username", "")


@app.route("/items/<int:item_id>", methods=["GET", "POST"])
def item(item_id):
    return str(item_id)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
