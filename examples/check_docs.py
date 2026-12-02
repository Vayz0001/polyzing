"""Compare the reference tables with the active Config sections and API router."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def rust(path):
    return re.sub(r"(?m)^\s*//[^\n]*", "", read(path)).split("#[cfg(test)]", 1)[0]


def variables():
    config = Path("crates/polyzing-app/src/config")
    sections = re.findall(r"section\(\s*(\w+)::BUILT", rust(config / "mod.rs"))
    result = set()
    for section in ("core", *sections):
        source = rust(config / f"{section}.rs")
        if section != "core":
            built = re.search(r"\bconst BUILT: bool = (true|false);", source)
            if not built:
                raise ValueError(f"cannot read BUILT flag for {section}")
            if built[1] == "false":
                continue
        result.update(re.findall(r'"(POLYZING_[A-Z0-9_]+)"', source))
    return result


def endpoints():
    web = Path("crates/polyzing-web/src")
    table = rust(web / "router.rs")
    for module in re.findall(r"\.merge\(\s*crate::((?:api::\w+)|ops)::routes\(", table):
        source = rust(web / (module.replace("::", "/") + ".rs"))
        routes = source.split("pub fn routes", 1)[1].split("\n}", 1)[0]
        for route in re.split(r"\.route\s*\(", routes)[1:]:
            path, handlers = re.fullmatch(r'\s*"([^"]+)",\s*(.+)', route.strip(), re.S).groups()
            methods = re.findall(r"(?:^|\.)\s*(get|post|put|patch|delete|head|options|trace)\s*\(\s*(\w+)", handlers)
            if not methods:
                raise ValueError(f"cannot read methods for {path}")
            for method, handler in methods:
                if handler != "not_implemented":
                    yield f"{method.upper()} {path.replace('{*', '{')}"


def rows(name, pattern):
    path = ROOT / "docs" / name
    return re.findall(pattern, path.read_text(encoding="utf-8"), re.M) if path.exists() else []


def compare(label, actual, documented):
    missing, stale = actual - documented, documented - actual
    if missing or stale:
        print(f"{label}: missing={sorted(missing)}, stale={sorted(stale)}")
        return False
    print(f"{len(actual)} documented {label} match")
    return True


if __name__ == "__main__":
    env = set(rows("configuration.md", r"^\| `(POLYZING_\w+)` \|"))
    api = {f"{method} {path}" for path, methods in rows(
        "connector-api.md", r"^\| `(/[^`]+)` \| ([A-Z, ]+) \|"
    ) for method in methods.split(", ")}
    env_ok = compare("environment variables", variables(), env)
    api_ok = compare("API endpoints", set(endpoints()), api)
    raise SystemExit(not (env_ok and api_ok))
