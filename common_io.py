"""Helper code for the three components (files, result file, log).
Provided with the project; you may change it.

Section numbers in these files refer to the project document. A.2, A.8 and
so on are the sections of its technical appendix.

Nothing here is a security mechanism. It reads and writes files, builds the
result file and the log line, and defines the two exceptions the components use.
"""
import base64
import binascii
import datetime
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding



BASE = os.path.dirname(os.path.abspath(__file__))
KEYS_DIR = os.path.join(BASE, "keys")
ACCESS_CONTROL_FILE = os.path.join(BASE, "access_control.json")
ACCEPTED_ORDERS_FILE = os.path.join(BASE, "data", "accepted_orders.json")
LOGS_DIR = os.path.join(BASE, "logs")

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


class Reject(Exception):
    """A rejection. reason is one of the codes of section A.8, for example
    raise Reject("ACCESS_DENIED")."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


class UsageError(Exception):
    """Wrong use of the command: a missing file or a bad parameter. Exit code 2."""



def employee_exits(id):

    folder = KEYS_DIR

    for filename in os.listdir(folder):
        if id in filename:
            return True
    return False


def now_utc():
    """Current time in the format of the examples, for instance 2027-01-15T11:00:00Z."""
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def b64encode(data):
    """bytes -> standard Base64 text."""
    return base64.b64encode(data).decode("ascii")


def b64decode(text):
    """Standard Base64 text -> bytes. Raises ValueError if text is not valid Base64."""
    if not isinstance(text, str):
        raise ValueError("not a string")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError(str(exc)) from exc

def dumps(date):
    return json.dumps(date, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def read_json(path):
    """Reads a JSON file. Raises OSError if it cannot be read, ValueError if it is not JSON."""
    with open(path, "rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


def write_json(path, obj):
    """Writes obj as a JSON file, creating the folder if needed."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(obj, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def write_result(path, status, order_id, reason):
    """The result file of section A.8."""
    write_json(path, {"status": status, "order_id": order_id, "reason": reason})


def write_log(component, action, order_id, status, reason=""):
    """Appends one line to logs/<component>.jsonl, in the format of section A.10."""
    os.makedirs(LOGS_DIR, exist_ok=True)
    line = {
        "timestamp": now_utc(),
        "component": component,
        "order_id": order_id,
        "action": action,
        "status": status,
        "reason": reason,
    }
    with open(os.path.join(LOGS_DIR, component.lower() + ".jsonl"), "a", encoding="utf-8") as handle:
        handle.write(json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n")

