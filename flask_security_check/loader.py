"""Extract Flask config key/values from Python source (pure AST, never imports the app)."""

from __future__ import annotations

import ast
import operator

_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}


class _Unresolved:
    """A key that is assigned but cannot be evaluated statically
    (``os.environ[...]``, ``timedelta(days=7)``, ...).

    Recorded rather than dropped so checks do not report the setting as absent.
    """

    def __repr__(self) -> str:
        return "UNRESOLVED"


UNRESOLVED = _Unresolved()


def _fold(node: ast.AST):
    """Best-effort constant value: literals, plus arithmetic on numbers."""
    try:
        return ast.literal_eval(node)
    except Exception:
        pass
    if isinstance(node, ast.BinOp) and type(node.op) in _BINOPS:
        left, right = _fold(node.left), _fold(node.right)
        if left is UNRESOLVED or right is UNRESOLVED:
            return UNRESOLVED
        if not isinstance(left, (int, float)) or not isinstance(right, (int, float)):
            return UNRESOLVED
        try:
            return _BINOPS[type(node.op)](left, right)
        except Exception:
            return UNRESOLVED
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        value = _fold(node.operand)
        return -value if isinstance(value, (int, float)) else UNRESOLVED
    return UNRESOLVED


class _ConfigCollector(ast.NodeVisitor):
    """Collect module/class assignments without reading function locals."""

    def __init__(self) -> None:
        self.config: dict = {}

    def take(self, name: str, value_node) -> None:
        if name.isupper():
            self.config[name] = _fold(value_node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.take(target.id, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if isinstance(node.target, ast.Name) and node.value is not None:
            self.take(node.target.id, node.value)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        return

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        return

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return


def extract_config(source: str) -> dict:
    """Collect UPPERCASE module/class assignments (the Flask config convention)."""
    collector = _ConfigCollector()
    collector.visit(ast.parse(source))
    return collector.config
