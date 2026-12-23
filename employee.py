import argparse
import os
import sys
import json

import common_io as io
from common_io import OAEP, PSS


from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def main(argv=None):

    parser = argparse.ArgumentParser(prog="employee.py")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("input_file_path")
    create.add_argument("output_file_path")
    create.add_argument("--to", default="S01")
    args = parser.parse_args(argv)


    try:
        with open(args.input_file_path, "r", encoding="utf-8") as input_file:
            order = json.load(input_file)
    except FileNotFoundError:
        print("Error: Input file not exist", file=sys.stderr)
        exit(2)

    employee_id  = order.get("employee_id")

    private_kay_path = os.path.join("keys", f"employee_{employee_id}_private.pem")
    public_Key_path = os.path.join("keys", f"supervisor_{args.to}_public.pem")

    logs_path = os.path.join("logs", "employee.json")

    try:
        with open (private_kay_path, 'rb') as f:
            private_kay = serialization.load_pem_private_key(f.read(), password=None)
    except FileNotFoundError:
        print("Employee id not exist", file=sys.stderr)
        exit(2)

    try:
        with open (public_Key_path, 'rb') as f:
            public_kay_su = serialization.load_pem_public_key(f.read())
    except FileNotFoundError:
        print("Supervisor id not exist", file=sys.stderr)
        exit(2)


    signature = io.b64encode(private_kay.sign(io.dumps(order), PSS, hashes.SHA256()))

    signature_order = io.dumps({"order": order, "employee_signature": signature})


    aes_key = os.urandom(32)
    nonce = os.urandom(12)
    aesgcm = AESGCM(aes_key)

    aes_order = aesgcm.encrypt(nonce, signature_order, None)

    send_order = {"version": 1,
                  "encrypted_key": io.b64encode(public_kay_su.encrypt(aes_key, OAEP)),
                  "nonce": io.b64encode(nonce),
                  "ciphertext": io.b64encode(aes_order)}

    try:
        with open(args.output_file_path, "w", encoding="utf-8") as output_file:
            json.dump(send_order, output_file, ensure_ascii=False)
    except FileExistsError as e:
        print(e)
        exit(2)


    try:
        io.write_log("Employee", "create", order.get("order_id"), "ACCEPTED")
    except Exception as e:
        print(e)
        exit(2)


if __name__ == "__main__":
    main()








