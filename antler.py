from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Iterable

try:
    import readline
except ImportError:
    readline = None


class Antler:
    def __init__(self) -> None:
        self.aliases: dict[str, str] = {
            "ll": "ls -la",
            "cls": "clear",
        }
        self.history_file = Path.home() / ".antler_history"
        self.running = True

        if readline:
            readline.set_completer_delims(" \t\n")
            readline.set_completer(self.complete)
            readline.parse_and_bind(
                "tab: complete" if sys.platform != "win32" else "bind ^I rl_complete"
            )
            try:
                readline.read_history_file(self.history_file)
            except (FileNotFoundError, OSError):
                pass

    def complete(self, text: str, state: int) -> str | None:
        line = readline.get_line_buffer().lstrip() if readline else ""
        options: list[str] = []

        if " " not in line:
            options.extend(name for name in self.builtins if name.startswith(text))
            options.extend(name for name in self.aliases if name.startswith(text))
            for directory in os.environ.get("PATH", "").split(os.pathsep):
                if directory:
                    try:
                        options.extend(
                            name for name in os.listdir(directory)
                            if name.startswith(text)
                        )
                    except OSError:
                        pass
        else:
            prefix = Path(text).expanduser()
            directory = prefix.parent if str(prefix.parent) not in ("", ".") else Path(".")
            pattern = prefix.name
            try:
                options = [str(directory / name) for name in os.listdir(directory)
                           if name.startswith(pattern)]
            except OSError:
                options = []

        options = sorted(set(options))
        return options[state] if state < len(options) else None

    @property
    def builtins(self) -> set[str]:
        return {"alias", "cd", "clear", "echo", "env", "exit", "help", "pwd", "unalias"}

    def save_history(self) -> None:
        if readline:
            try:
                readline.set_history_length(1000)
                readline.write_history_file(self.history_file)
            except OSError:
                pass

    def expand_alias(self, line: str) -> str:
        parts = line.strip().split(maxsplit=1)
        if not parts:
            return line
        name = parts[0]
        if name in self.aliases:
            replacement = self.aliases[name]
            remainder = f" {parts[1]}" if len(parts) > 1 else ""
            return replacement + remainder
        return line

    def run_builtin(self, args: list[str]) -> bool:
        command = args[0].lower()
        if command not in self.builtins:
            return False

        if command == "exit":
            self.running = False
        elif command == "help":
            print("Antler shell commands:")
            print("  alias [name=value]  show or create an alias")
            print("  unalias NAME        remove an alias")
            print("  cd [directory]      change directory")
            print("  pwd                 print working directory")
            print("  clear               clear the terminal")
            print("  echo [text]         print text")
            print("  env                 print environment variables")
            print("  exit                leave Antler")
            print("Other commands are passed to the operating system.")
        elif command == "pwd":
            print(os.getcwd())
        elif command == "cd":
            destination = os.path.expandvars(os.path.expanduser(args[1] if len(args) > 1 else "~"))
            try:
                os.chdir(destination)
            except OSError as error:
                print(f"antler: cd: {error}", file=sys.stderr)
        elif command == "clear":
            os.system("cls" if os.name == "nt" else "clear")
        elif command == "echo":
            print(" ".join(args[1:]))
        elif command == "env":
            for key, value in sorted(os.environ.items()):
                print(f"{key}={value}")
        elif command == "alias":
            if len(args) == 1:
                for name, value in sorted(self.aliases.items()):
                    print(f"{name}={value}")
            else:
                for specification in args[1:]:
                    if "=" not in specification:
                        print(f"{specification}={self.aliases.get(specification, '')}")
                    else:
                        name, value = specification.split("=", 1)
                        self.aliases[name] = value
        elif command == "unalias":
            for name in args[1:]:
                self.aliases.pop(name, None)
        return True

    def execute(self, line: str) -> None:
        line = line.strip()
        if not line:
            return
        if readline:
            readline.add_history(line)

        line = self.expand_alias(line)

        # Support simple pipelines and output redirection. Quoted pipe characters
        # and redirection characters are preserved by shlex for this basic shell.
        pipeline = [part.strip() for part in line.split("|")]
        previous = None

        try:
            for index, segment in enumerate(pipeline):
                args = shlex.split(segment, posix=(os.name != "nt"))
                if not args:
                    continue

                output_file = None
                redirection = next((i for i, arg in enumerate(args) if arg == "">"), None)
                if redirection is not None:
                    if redirection + 1 >= len(args):
                        print("antler: missing redirection target", file=sys.stderr)
                        return
                    output_file = open(args[redirection + 1], "w", encoding="utf-8")
                    args = args[:redirection]

                if not args:
                    if output_file:
                        output_file.close()
                    continue

                if self.run_builtin(args):
                    continue

                executable = shutil.which(args[0])
                if not executable:
                    print(f"antler: command not found: {args[0]}", file=sys.stderr)
                    continue

                kwargs: dict[str, object] = {}
                if previous is not None:
                    kwargs["stdin"] = previous
                if index < len(pipeline) - 1:
                    kwargs["stdout"] = subprocess.PIPE
                elif output_file:
                    kwargs["stdout"] = output_file

                completed = subprocess.run([executable, *args[1:]], **kwargs)
                previous = completed.stdout if index < len(pipeline) - 1 else None

                if output_file:
                    output_file.close()
        except (OSError, ValueError) as error:
            print(f"antler: {error}", file=sys.stderr)

    def repl(self) -> int:
        print("Antler shell — type 'help' for commands")
        while self.running:
            try:
                prompt = f"antler [{os.path.basename(os.getcwd())}]> "
                line = input(prompt)
                self.execute(line)
            except (EOFError, KeyboardInterrupt):
                print()
                break
        self.save_history()
        return 0


def main() -> int:
    return Antler().repl()


if __name__ == "__main__":
    raise SystemExit(main())
