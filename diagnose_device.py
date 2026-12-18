"""Read-only device diagnostic using the same protocol dispatch as the app."""
import argparse
import getpass
import json
import sys

from app.services.zk_service import test_connection


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("ip")
    p.add_argument("port", type=int, nargs="?", default=4370)
    p.add_argument("timeout", type=int, nargs="?", default=10)
    p.add_argument("--protocol", choices=("auto", "legacy", "encrypted"), default="auto")
    p.add_argument("--transport", choices=("auto", "tcp", "udp"), default="auto")
    p.add_argument("--serial", default="")
    args = p.parse_args()
    key = getpass.getpass("Configured communication key: ")
    result = test_connection(args.ip, args.port, args.timeout, communication_key=key,
                             protocol=args.protocol, terminal_sn=args.serial, transport=args.transport)
    print(json.dumps(result, indent=2))
    return 0 if result["success"] else 1


if __name__ == "__main__":
    sys.exit(main())
