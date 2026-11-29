"""Extract Flask config key/values from Python source (pure AST, never imports the app)."""
from __future__ import annotations

import ast


def extract_config(source: str) -> dict:
    """Collect UPPERCASE module/class assignments (the Flask config convention)."""
    tree = ast.parse(source)
    config: dict = {}

    def take(name: str, value_node) -> None:
        if not name.isupper():
            return
        try:
            config[name] = ast.literal_eval(value_node)
        except Exception:
            pass  # non-literal (env lookup, computed) — skip rather than guess

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    take(target.id, node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                take(node.target.id, node.value)
    return config
