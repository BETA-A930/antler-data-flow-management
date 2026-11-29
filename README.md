# Antler

**Antler** is a cross-platform Python command-line shell focused on clear and scriptable data-flow management.

## Features

- Cross-platform built-in commands
- External executable support
- Command history and tab completion
- Aliases
- Simple pipelines using `|`
- Output redirection using `>`
- No third-party dependencies

## Run

```bash
python3 antler.py
```

Or:

```bash
python3 cli.py
```

## Built-ins

| Command | Description |
|---|---|
| `help` | Show available commands |
| `pwd` | Print the current directory |
| `cd [directory]` | Change directory |
| `clear` | Clear the terminal |
| `echo [text]` | Print text |
| `env` | Print environment variables |
| `alias [name=value]` | Show or set aliases |
| `unalias name` | Remove an alias |
| `exit` | Exit Antler |

## Examples

```text
antler [repo]> pwd
antler [repo]> alias hi=echo hello
antler [repo]> hi there
antler [repo]> ls | find .py > python_files.txt
```

## Test

```bash
python3 -m unittest discover -s tests
```
