from __future__ import annotations

import argparse
import json
import logging
import sys

from .alerts import Alerter
from .config import Config
from .detector import Detector
from .firewall import Firewall
from .monitor import Monitor
from .parser import parse_line
from .reputation import Reputation
from .store import Store


def components(path: str):
    config = Config.load(path)
    store = Store(config.database_path)
    reputation = Reputation(
        store, config.whitelist, config.blacklist, config.protected_ips
    )
    firewall = Firewall(config.firewall_backend, config.firewall_enabled)
    detector = Detector(config, store, reputation)
    return config, store, firewall, detector


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ssh-bfd")
    parser.add_argument("-c", "--config", default="/etc/ssh-bfd/config.ini")
    parser.add_argument("-v", "--verbose", action="store_true")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run", help="continuously monitor configured logs")
    commands.add_parser("scan", help="scan available new log lines once")
    parse = commands.add_parser("parse", help="parse a log line")
    parse.add_argument("line")
    unblock = commands.add_parser("unblock", help="manually unblock an IP")
    unblock.add_argument("ip")
    blocks = commands.add_parser("list-blocks", help="show active blocks")
    reputation = commands.add_parser("reputation", help="manage reputation entries")
    reputation.add_argument("action", choices=["add", "remove", "list"])
    reputation.add_argument("network", nargs="?")
    reputation.add_argument("--kind", choices=["whitelist", "blacklist", "protected"])
    reputation.add_argument("--note", default="")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    if args.command == "parse":
        event = parse_line(args.line)
        print(json.dumps(event.__dict__, default=str) if event else "null")
        return 0 if event else 1
    try:
        config, store, firewall, detector = components(args.config)
        monitor = Monitor(config, store, detector, firewall, Alerter(config))
        if args.command == "run":
            monitor.run()
        elif args.command == "scan":
            print(f"processed {monitor.scan_once()} authentication events")
        elif args.command == "unblock":
            print(firewall.unblock(args.ip))
            store.remove_block(args.ip)
            store.record_action(args.ip, "manual_unblock", "CLI request")
        elif args.command == "list-blocks":
            print(json.dumps(store.list_blocks(), indent=2))
        elif args.command == "reputation":
            if args.action == "list":
                print(json.dumps(store.reputation(), indent=2))
            elif args.action == "remove":
                if not args.network:
                    raise ValueError("network is required")
                store.delete_reputation(args.network)
            else:
                if not args.network or not args.kind:
                    raise ValueError("network and --kind are required")
                store.set_reputation(args.network, args.kind, args.note)
        return 0
    except (OSError, ValueError) as exc:
        logging.error("%s", exc)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
