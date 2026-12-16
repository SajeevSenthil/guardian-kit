import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from shop.app import create_app
from shop.payment import charge


@pytest.fixture()
def client():
    return create_app(pay=lambda amount: True).test_client()


def test_home_lists_products_and_escapes_input(client):
    page = client.get("/?note=<script>x</script>").get_data(as_text=True)
    assert "Keyboard: 49" in page and "<script>" not in page


def test_product_and_missing_product(client):
    assert client.get("/api/products/1").get_json()["name"] == "Keyboard"
    assert client.get("/api/products/9").status_code == 404


def test_order_needs_a_valid_token(client):
    assert client.post("/api/orders", json={"product": 1}).status_code == 401
    token = client.post("/api/login", json={"user": "asha"}).get_json()["token"]
    r = client.post("/api/orders", json={"product": 1}, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 201 and r.get_json() == {"user": "asha", "paid": True}


def test_charge_posts_json_to_the_payment_service():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Length", "12")
            self.end_headers()
            self.wfile.write(b'{"ok": true}')

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    assert charge(5, f"http://127.0.0.1:{srv.server_port}/charge") is True
