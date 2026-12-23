import argparse
import json
import os
import sys

import common_io as io
from common_io import OAEP, PSS

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def main(argv=None):

    parser = argparse.ArgumentParser(prog="supervisor.py")
    commands = parser.add_subparsers(dest="command", required=True)
    approve = commands.add_parser("approve")
    approve.add_argument("input_file_path")
    approve.add_argument("output_file_path")
    approve.add_argument("result_file_path")
    approve.add_argument("--id", required=True)
    reject = commands.add_parser("reject")
    reject.add_argument("input_file_path")
    reject.add_argument("result_file_path")
    reject.add_argument("--id", required=True)
    args = parser.parse_args(argv)

    private_kay_path = os.path.join("keys", f"supervisor_{args.id}_private.pem")

    print(io.employee_exits(args.id))

    try:
        with open(args.input_file_path, 'r', encoding='utf-8') as input_file:
            received = json.load(input_file)
    except FileNotFoundError:
        exit(2)

    try:
        with open (private_kay_path, 'rb') as f:
            private_kay = serialization.load_pem_private_key(f.read(), password=None)
    except FileNotFoundError:
        print("Supervisor id not exist", file=sys.stderr)
        exit(2)


    try:

        try:
            encrypted_key = private_kay.decrypt(io.b64decode(received.get("encrypted_key")), OAEP)
        except ValueError:
            print("DECRYPTION_FAILED")
            exit(1)

        aesgcm = AESGCM(encrypted_key)

        try:
            signature_order = json.loads(aesgcm.decrypt(io.b64decode(received.get("nonce")),
                                                        io.b64decode(received.get("ciphertext")),
                                                        None))
        except ValueError:
            print("DECRYPTION_FAILED")
            exit(1)


        order = signature_order.get("order")

        employee_id = order.get("employee_id")

        public_Key_path = os.path.join("keys", f"employee_{employee_id}_public.pem")

    except AttributeError:
        print("INVALID_FORMAT")
        exit(1)

    try:
        with open (public_Key_path, 'rb') as f:
            public_kay_su = serialization.load_pem_public_key(f.read())
    except FileNotFoundError:
        print("UNKNOWN_EMPLOYEE")
        exit(2)


    try:
        public_kay_su.verify(io.b64decode(signature_order.get("employee_signature")),
                            io.dumps(order),
                            PSS, hashes.SHA256())
    except InvalidSignature:
        print("INVALID_EMPLOYEE_SIGNATURE")
        exit(1)








    print('#')




if __name__ == '__main__':
    main()


