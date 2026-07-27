"""Short-lived target used by the manual Rust/Python smoke test."""

import time

from flence_agent import install

target_value = 41
agent = install()
time.sleep(30)
