"""Each Python file reads a MEZMO_* setting from the environment only inside its resolve_env.

A setting read in two places can take two precedences: one place may let the environment win and
another a settings file. With one reader per file, its precedence is written once. This lint walks
every shipped Python file and fails on a keyed read of the environment, os.environ or a mapping
named environ, outside a function named resolve_env, whose key is a MEZMO_* name or is not a
constant at all: a key held in a variable may name a MEZMO_* setting.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path
from typing import Dict, List, Optional

REPO = Path(__file__).resolve().parents[1]
SKIPPED_PARTS = {".git", ".venv", "node_modules", "__pycache__", "tests", "examples"}
READER = "resolve_env"
ENV_NAMES = {"environ"}
KEYED = {"get", "pop", "setdefault"}
# signup.py's own inputs, which nothing else sets, so they have no precedence to keep; it pops the password
# from the environment at once, which no resolver should do for the rest.
OWN_INPUTS = {"MEZMO_SIGNUP_PASSWORD", "MEZMO_SIGNUP_CODE_CMD"}


def shipped() -> List[Path]:
    return sorted(
        path for path in REPO.rglob("*.py")
        if not SKIPPED_PARTS & set(path.relative_to(REPO).parts) and not path.name.startswith("test_")
    )


def constants(tree: ast.Module) -> Dict[str, object]:
    """The module's top-level NAME = "text" and NAME = ("text", ...) assignments."""
    found: Dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                found[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                continue
    return found


def is_env(node: ast.AST) -> bool:
    """os.environ, or a mapping passed in under the name environ."""
    if isinstance(node, ast.Attribute) and node.attr == "environ":
        return isinstance(node.value, ast.Name) and node.value.id == "os"
    return isinstance(node, ast.Name) and node.id in ENV_NAMES


def key_of(node: ast.Call) -> Optional[ast.AST]:
    """The key node of a keyed environment read, or None when the call is no such read."""
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr in KEYED and is_env(func.value):
        return node.args[0] if node.args else None
    if isinstance(func, ast.Attribute) and func.attr == "getenv" and isinstance(func.value, ast.Name) \
            and func.value.id == "os":
        return node.args[0] if node.args else None
    return None


def allowed(key: ast.AST, names: Dict[str, object]) -> bool:
    """Whether the key is a constant that names no MEZMO_* setting."""
    if isinstance(key, ast.Constant):
        value: object = key.value
    elif isinstance(key, ast.Name) and key.id in names:
        value = names[key.id]
    else:
        return False
    return isinstance(value, str) and (not value.startswith("MEZMO_") or value in OWN_INPUTS)


def violations(source: str, where: str) -> List[str]:
    tree = ast.parse(source)
    names = constants(tree)
    found: List[str] = []

    def visit(node: ast.AST, inside: bool) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inside = inside or node.name == READER
        key: Optional[ast.AST] = None
        if isinstance(node, ast.Call):
            key = key_of(node)
        elif isinstance(node, ast.Subscript) and is_env(node.value) and isinstance(node.ctx, ast.Load):
            key = node.slice.value if isinstance(node.slice, ast.Index) else node.slice  # type: ignore[attr-defined]
        elif isinstance(node, ast.Compare) and any(is_env(item) for item in node.comparators) \
                and any(isinstance(op, (ast.In, ast.NotIn)) for op in node.ops):
            key = node.left
        if key is not None and not inside and not allowed(key, names):
            found.append(f"{where}:{node.lineno}: {ast.unparse(node)[:80]}" if hasattr(ast, "unparse")
                         else f"{where}:{node.lineno}")
        for child in ast.iter_child_nodes(node):
            visit(child, inside)

    visit(tree, False)
    return found


class EnvReadTests(unittest.TestCase):
    def test_mezmo_settings_are_read_only_in_resolve_env(self) -> None:
        found = [line for path in shipped()
                 for line in violations(path.read_text(encoding="utf-8"), str(path.relative_to(REPO)))]
        self.assertEqual(found, [], "read each MEZMO_* setting through the file's resolve_env")

    def test_the_lint_catches_each_read_shape(self) -> None:
        source = (
            'import os\nKEY = "MEZMO_GOVERNANCE_TOKEN"\nHOME = "HOME"\n'
            'def a(environ, name):\n'
            '    os.environ.get("MEZMO_GOVERNANCE_URL")\n'
            '    os.environ["MEZMO_LEDGER_URL"]\n'
            '    os.getenv(KEY)\n'
            '    environ.get(name)\n'
            '    "MEZMO_X" in environ\n'
            '    os.environ.pop(KEY, None)\n'
            '    os.environ.get(HOME)\n'
            '    environ.get("CODEX_HOME")\n'
            '    dict(os.environ)\n'
            'def resolve_env(environ, name):\n'
            '    return environ.get(name) or os.environ.get("MEZMO_GOVERNANCE_URL")\n'
        )
        self.assertEqual([line.split(":")[1] for line in violations(source, "x")], ["5", "6", "7", "8", "9", "10"])


if __name__ == "__main__":
    unittest.main()
