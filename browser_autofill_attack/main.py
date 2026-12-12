import os
from flask import Flask, session, request, redirect, url_for, render_template

app = Flask(__name__)
app.secret_key = os.urandom(24)


@app.after_request
def set_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.route("/")
def index():
    if "submission" in session:
        return redirect(url_for("result"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        session["submission"] = {
            "username": request.form.get("username", "").strip(),
            "email": request.form.get("email", "").strip(),
            "street-address": request.form.get("street-address", "").strip(),
            "tel": request.form.get("tel", "").strip(),
            "postal-code": request.form.get("postal-code", "").strip(),
            "organization": request.form.get("organization", "").strip(),
        }
        return redirect(url_for("result"))
    return render_template("login.html")


@app.route("/result")
def result():
    submission = session.get("submission")
    if not submission:
        return redirect(url_for("login"))

    visible_fields = [
        ("Full Name", submission.get("username", "")),
        ("E-mail", submission.get("email", "")),
    ]
    hidden_fields = [
        ("Street Address", submission.get("street-address", "")),
        ("Telephone", submission.get("tel", "")),
        ("Postal Code", submission.get("postal-code", "")),
        ("Organization", submission.get("organization", "")),
    ]
    exposed_count = sum(1 for _, value in hidden_fields if value)

    return render_template(
        "result.html",
        visible_fields=visible_fields,
        hidden_fields=hidden_fields,
        exposed_count=exposed_count,
    )


@app.route("/logout")
def logout():
    session.pop("submission", None)
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
