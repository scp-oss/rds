"""RDS-панель: мелкие общие помощники: время, разбор JSON запроса, обрезка строк."""
import base64
import json
import os
import re
import time


def now(): return int(time.time())

async def body_json(req):
    try: return json.loads((await req.body())[:65536] or b"{}")
    except ValueError: return {}

ID_RX = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
def clip(v, n=200): return str(v or "")[:n]

def _jl(v):
    try: x = json.loads(v or "[]"); return x if isinstance(x, list) else []
    except ValueError: return []

def _b64(v): return base64.b64encode(str(v or "").encode("utf-8")).decode()

def secrets_token(n): return base64.urlsafe_b64encode(os.urandom(n)).decode().rstrip("=")

