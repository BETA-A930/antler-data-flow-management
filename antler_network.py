from __future__ import annotations

import json
import shlex
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class FlowRule:
    name: str
    protocol: str
    source: str
    destination: str
    port: int | None = None
    action: str = "allow"


class FlowPolicy:
    def __init__(self) -> None:
        self.rules: dict[str, FlowRule] = {}

    def add(self, rule: FlowRule) -> None:
        if rule.action not in {"allow", "deny"}:
            raise ValueError("action must be allow or deny")
        self.rules[rule.name] = rule

    def remove(self, name: str) -> bool:
        return self.rules.pop(name, None) is not None

    def list_rules(self) -> list[FlowRule]:
        return sorted(self.rules.values(), key=lambda rule: rule.name)

    def save(self, path: str | Path) -> None:
        data = [asdict(rule) for rule in self.list_rules()]
        Path(path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    def load(self, path: str | Path) -> None:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.rules.clear()
        for item in data:
            self.add(FlowRule(**item))


class AntlerNetworkShell:
    def __init__(self) -> None:
        self.policy = FlowPolicy()

    def execute(self, line: str) -> str:
        try:
            args = shlex.split(line.strip())
        except ValueError as error:
            return f"antler: {error}"

        if not args:
            return ""
        if args[0] == "help":
            return (
                "flow list | flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny] | "
                "flow remove NAME | policy save PATH | policy load PATH"
            )
        if args[:2] == ["flow", "list"]:
            if not self.policy.rules:
                return "No flow rules configured."
            lines = ["NAME\tPROTOCOL\tSOURCE\tDESTINATION\tPORT\tACTION"]
            lines.extend(
                f"{r.name}\t{r.protocol}\t{r.source}\t{r.destination}\t"
                f"{r.port if r.port is not None else '*'}\t{r.action}"
                for r in self.policy.list_rules()
            )
            return "\n".join(lines)
        if args[:2] == ["flow", "remove"] and len(args) == 3:
            return "Removed." if self.policy.remove(args[2]) else "Flow rule not found."
        if args[:2] == ["flow", "add"]:
            if len(args) not in {7, 8}:
                return "Usage: flow add NAME PROTOCOL SOURCE DESTINATION [PORT] [allow|deny]"
            try:
                port = int(args[6]) if len(args) >= 7 else None
            except ValueError:
                port = None
            action = args[7] if len(args) == 8 else "allow"
            try:
                self.policy.add(FlowRule(args[2], args[3].lower(), args[4], args[5], port, action.lower()))
            except ValueError as error:
                return f"antler: {error}"
            return f"Added flow rule '{args[2]}'."
        if args[:2] == ["policy", "save"] and len(args) == 3:
            self.policy.save(args[2])
            return f"Policy saved to {args[2]}"
        if args[:2] == ["policy", "load"] and len(args) == 3:
            try:
                self.policy.load(args[2])
            except (OSError, json.JSONDecodeError, TypeError, ValueError) as error:
                return f"antler: {error}"
            return f"Policy loaded from {args[2]}"
        return f"antler: unknown command: {' '.join(args)}"


def main() -> int:
    shell = AntlerNetworkShell()
    print("Antler network data-flow manager — type 'help' for commands")
    while True:
        try:
            output = shell.execute(input("antler flow> "))
            if output:
                print(output)
        except EOFError:
            return 0
        except KeyboardInterrupt:
            print()


if __name__ == "__main__":
    raise SystemExit(main())
