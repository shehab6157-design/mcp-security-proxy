"""Run the door on its own: python -m door --config <path>

proxy/server.py normally opens the door itself, in its own process, which is
what makes killing the guard close the only way out. This entry point exists
for the tests that have to kill the door while Chrome keeps running, and for
looking at the door by hand.

Nothing is written to stdout here either. The browser's address goes to the
file named by --address-file, so a test can read it without parsing a stream.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

import yaml

from door.door import door_for

log = logging.getLogger("mcp_security_proxy.door")


async def run(config: dict, address_file: Path | None) -> None:
    async with door_for(config) as door:
        if door is None:
            raise SystemExit("this config has no door: true")
        if door.error:
            raise SystemExit(f"the door could not start: {door.error}")
        if address_file is not None:
            address_file.write_text(door.cdp_address, encoding="utf-8")
        log.info("the door is open, waiting. Stop it with ctrl-c.")
        while door.error is None:
            await asyncio.sleep(0.2)
        raise SystemExit(f"the door broke: {door.error}")


def main() -> None:
    parser = argparse.ArgumentParser(description="The door in front of the agent's browser.")
    parser.add_argument("--config", required=True)
    parser.add_argument("--address-file", default=None)
    arguments = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s door %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    config = yaml.safe_load(Path(arguments.config).read_text(encoding="utf-8")) or {}
    address_file = Path(arguments.address_file) if arguments.address_file else None
    try:
        asyncio.run(run(config, address_file))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
