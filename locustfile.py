"""Throughput load: tokenize only. SCHEME selects the scheme."""
import os
import random

from locust import HttpUser, constant, task

import cardgen
from merchant_client import Merchant

SCHEME = os.environ["SCHEME"]
CARDS = list(cardgen.generate(5, 200, 42))


class MerchantUser(HttpUser):
    wait_time = constant(0)

    def on_start(self):
        self.merchant = Merchant("M1", self.host)
        self.client.headers["x-merchant-key"] = os.environ["M1_KEY"]

    @task
    def tokenize(self):
        pan, expiry = random.choice(CARDS)
        body = self.merchant.build_request(SCHEME, pan, expiry)
        self.client.post("/tokenize", json=body)
