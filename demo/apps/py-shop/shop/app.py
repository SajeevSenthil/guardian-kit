"""A very small shop: list products, log in, pay."""

import jwt
from flask import Flask, abort, jsonify, render_template_string, request

from .payment import charge

SECRET = "only-for-tests-0123456789-0123456789"
PRODUCTS = {1: {"name": "Keyboard", "price": 49}, 2: {"name": "Mouse", "price": 19}}
PAGE = "<h1>Shop</h1><ul>{% for p in products %}<li>{{ p.name }}: {{ p.price }}</li>{% endfor %}</ul><p>{{ note }}</p>"


def create_app(pay=charge):
    app = Flask(__name__)

    @app.get("/")
    def home():
        return render_template_string(PAGE, products=PRODUCTS.values(), note=request.args.get("note", ""))

    @app.get("/api/products/<int:pid>")
    def product(pid):
        if pid not in PRODUCTS:
            abort(404)
        return jsonify(PRODUCTS[pid])

    @app.post("/api/login")
    def login():
        user = (request.get_json() or {}).get("user")
        if not user:
            abort(400)
        return jsonify(token=jwt.encode({"user": user}, SECRET, algorithm="HS256"))

    @app.post("/api/orders")
    def order():
        try:
            who = jwt.decode(request.headers.get("Authorization", "").replace("Bearer ", ""), SECRET, algorithms=["HS256"])
        except jwt.InvalidTokenError:
            abort(401)
        item = PRODUCTS.get((request.get_json() or {}).get("product"))
        if not item:
            abort(404)
        return jsonify(user=who["user"], paid=pay(item["price"])), 201

    return app
