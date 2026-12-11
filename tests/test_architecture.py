"""Enforce the dependency rule of the clean architecture: inner layers never import outer ones."""

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1] / "src" / "kltip"

# Internal modules each module may import. Anything not listed is a violation.
ALLOWED: dict[str, set[str]] = {
    "_version": set(),
    "errors": set(),
    "ports": {"errors"},
    "redaction": set(),
    "observability": {"redaction"},
    "reports": {"errors"},
    "sarif": {"_version", "redaction"},
    "config": {"errors", "observability", "redaction"},
    "services": {"errors", "ports", "redaction"},
    "logging_setup": {"_version", "errors", "observability", "redaction"},
    "transport": {"_version", "config", "errors", "observability", "ports", "redaction"},
    "client": {"config", "errors", "observability", "ports", "services", "transport"},
    "bulk": {"errors", "observability", "ports", "redaction", "services"},
}
# Third-party packages and the only modules allowed to use them.
THIRD_PARTY: dict[str, set[str]] = {
    "httpx": {"transport", "client"},
    "certifi": {"transport"},
    "toon_format": {"cli"},
}


def _module_name(path: Path) -> str:
    relative = path.relative_to(PACKAGE).with_suffix("")
    parts = relative.parts[:-1] if relative.name == "__init__" else relative.parts
    return ".".join(parts) or "__init__"


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module)
    return names


MODULES = {_module_name(path): path for path in sorted(PACKAGE.rglob("*.py"))}


def _layer(module: str) -> str:
    return module.split(".", 1)[0]


@pytest.mark.parametrize("module", sorted(ALLOWED))
def test_inner_modules_only_import_allowed_layers(module: str) -> None:
    internal = {
        name.removeprefix("kltip.").split(".", 1)[0]
        for name in _imports(MODULES[module])
        if name == "kltip" or name.startswith("kltip.")
    }
    assert "kltip" not in internal, f"{module} imports the package facade"
    assert internal <= ALLOWED[module], f"{module} imports {sorted(internal - ALLOWED[module])}"


@pytest.mark.parametrize("module", sorted(MODULES))
def test_third_party_packages_stay_in_their_adapters(module: str) -> None:
    roots = {name.split(".", 1)[0] for name in _imports(MODULES[module])}
    for package, owners in THIRD_PARTY.items():
        if package in roots:
            assert _layer(module) in owners, f"{module} must not import {package}"


def test_every_module_has_a_declared_layer() -> None:
    undeclared = {
        module
        for module in MODULES
        if _layer(module) not in ALLOWED and _layer(module) not in {"cli", "__init__"}
    }
    assert not undeclared, f"declare the allowed imports of {sorted(undeclared)}"


COMMAND_IMPORTS = {
    "cli.arguments",
    "cli.errors",
    "redaction",
    "cli.output",
    "bulk",
    "client",
    "observability",
    "reports",
    "sarif",
    "services",
}


@pytest.mark.parametrize("module", sorted(m for m in MODULES if m.startswith("cli.commands.")))
def test_cli_commands_only_use_the_public_library(module: str) -> None:
    internal = {
        name.removeprefix("kltip.")
        for name in _imports(MODULES[module])
        if name.startswith("kltip.")
    }
    assert internal <= COMMAND_IMPORTS, f"{module} imports {sorted(internal - COMMAND_IMPORTS)}"


def test_library_never_imports_the_cli() -> None:
    offenders = [
        module
        for module in MODULES
        if _layer(module) != "cli"
        and module != "__init__"
        and any(
            name == "kltip.cli" or name.startswith("kltip.cli.")
            for name in _imports(MODULES[module])
        )
    ]
    assert not offenders, f"{offenders} import the CLI"


@pytest.mark.parametrize("module", sorted(m for m in MODULES if _layer(m) == "cli"))
def test_cli_never_reaches_past_the_client(module: str) -> None:
    forbidden = {"kltip.transport", "kltip.ports"} & _imports(MODULES[module])
    assert not forbidden, f"{module} imports {sorted(forbidden)}"


@pytest.mark.parametrize("module", sorted(m for m in MODULES if m.startswith("cli.commands.")))
def test_cli_commands_build_no_urls(module: str) -> None:
    literals = [
        node.value
        for node in ast.walk(ast.parse(MODULES[module].read_text(encoding="utf-8")))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    urls = [text for text in literals if text.startswith(("/", "http://", "https://"))]
    assert not urls, f"{module} builds URLs: {urls}"
