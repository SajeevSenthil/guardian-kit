"""Client of the payment service."""

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


def session():
    s = requests.Session()
    s.mount("https://", HTTPAdapter(max_retries=Retry(total=2, backoff_factor=0.1)))
    return s


def charge(amount, url="https://payments.example.invalid/charge"):
    r = session().post(url, json={"amount": amount}, timeout=5)
    r.raise_for_status()
    return r.json()["ok"]
