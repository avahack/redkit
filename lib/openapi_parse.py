#!/usr/bin/env python3
"""Parse OpenAPI/Swagger JSON specs into METHOD<TAB>PATH<TAB>SECURED<TAB>params."""

import json
import sys

METHODS = ("get", "post", "put", "delete", "patch", "head", "options")


def main(argv):
    if len(argv) != 1:
        print("usage: openapi_parse.py <spec.json>", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8", errors="replace") as fh:
            spec = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"spec parse error: {exc}", file=sys.stderr)
        return 1
    if not isinstance(spec, dict):
        return 1

    global_secured = bool(spec.get("security"))
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return 0

    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        shared = [
            p.get("name")
            for p in (item.get("parameters") or [])
            if isinstance(p, dict) and p.get("name")
        ]
        for method, op in item.items():
            if method.lower() not in METHODS or not isinstance(op, dict):
                continue
            secured = bool(op.get("security")) if "security" in op else global_secured
            params = list(shared)
            for p in op.get("parameters") or []:
                if isinstance(p, dict) and p.get("name"):
                    params.append(p["name"])
            full = path if path.startswith("/") else "/" + path
            uniq = ",".join(dict.fromkeys(params))
            print(f"{method.upper()}\t{full}\t{1 if secured else 0}\t{uniq}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
