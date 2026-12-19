#!/usr/bin/env python3
"""Zero-dependency stdlib AST code graph builder & query CLI (graphify-compatible JSON).

Builds graphify-out/graph.json and graphify-out/GRAPH_REPORT.md with exact line ranges
and EXTRACTED call/import edges so files can be queried by symbol instead of whole-file reads.
"""
import argparse
import ast
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "graphify-out"
SKIP = {".git", "__pycache__", ".venv", "venv", "repos", "graphify-out"}


def _should_skip(path: Path) -> bool:
    return any(p in SKIP for p in path.relative_to(ROOT).parts)


def build_graph() -> dict:
    nodes = []
    edges = []
    fn_index = {}

    py_files = sorted(p for p in ROOT.rglob("*.py") if p.is_file() and not _should_skip(p))
    for path in py_files:
        rel = str(path.relative_to(ROOT)).replace("\\", "/")
        mod_id = f"mod:{rel}"
        try:
            src = path.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(src)
        except (OSError, SyntaxError):
            continue

        line_count = len(src.splitlines())
        nodes.append({
            "id": mod_id,
            "label": rel,
            "kind": "module",
            "file_type": "code",
            "source_file": rel,
            "start_line": 1,
            "end_line": line_count,
        })

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                sym_id = f"{rel}::{node.name}"
                kind = "class" if isinstance(node, ast.ClassDef) else "function"
                item = {
                    "id": sym_id,
                    "label": node.name,
                    "kind": kind,
                    "file_type": "code",
                    "source_file": rel,
                    "start_line": node.lineno,
                    "end_line": getattr(node, "end_lineno", node.lineno),
                }
                nodes.append(item)
                fn_index.setdefault(node.name, []).append(sym_id)
                edges.append({
                    "source": mod_id,
                    "target": sym_id,
                    "relation": "defines",
                    "confidence": "EXTRACTED",
                    "confidence_score": 1.0,
                })
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name) and t.id.isupper():
                        cid = f"{rel}::{t.id}"
                        nodes.append({
                            "id": cid,
                            "label": t.id,
                            "kind": "constant",
                            "file_type": "code",
                            "source_file": rel,
                            "start_line": node.lineno,
                            "end_line": getattr(node, "end_lineno", node.lineno),
                        })
                        edges.append({
                            "source": mod_id,
                            "target": cid,
                            "relation": "defines",
                            "confidence": "EXTRACTED",
                            "confidence_score": 1.0,
                        })

    # Second pass: resolve EXTRACTED call & import edges
    for path in py_files:
        rel = str(path.relative_to(ROOT)).replace("\\", "/")
        mod_id = f"mod:{rel}"
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, SyntaxError):
            continue
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [a.name for a in node.names]
                mod_target = getattr(node, "module", "") or (names[0] if names else "")
                edges.append({
                    "source": mod_id,
                    "target": f"import:{mod_target}",
                    "relation": "imports",
                    "confidence": "EXTRACTED",
                    "confidence_score": 1.0,
                })
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                caller_id = f"{rel}::{node.name}"
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        callee = None
                        if isinstance(sub.func, ast.Name):
                            callee = sub.func.id
                        elif isinstance(sub.func, ast.Attribute):
                            callee = sub.func.attr
                        if callee and callee in fn_index:
                            for target_id in fn_index[callee]:
                                edges.append({
                                    "source": caller_id,
                                    "target": target_id,
                                    "relation": "calls",
                                    "confidence": "EXTRACTED",
                                    "confidence_score": 1.0,
                                })

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    graph = {"nodes": nodes, "edges": edges}
    (OUT_DIR / "graph.json").write_text(json.dumps(graph, indent=2), encoding="utf-8")

    # Plain-language audit report
    deg = {}
    for e in edges:
        deg[e["source"]] = deg.get(e["source"], 0) + 1
        deg[e["target"]] = deg.get(e["target"], 0) + 1
    top_hubs = sorted(deg.items(), key=lambda kv: -kv[1])[:10]
    report_lines = [
        "# SkillGuard AST Code Graph Report",
        "",
        f"- **Nodes:** {len(nodes)} (`EXTRACTED` via Python `ast`)",
        f"- **Edges:** {len(edges)} (`defines`, `calls`, `imports`)",
        "",
        "## God Nodes (Highest Connectivity)",
        *[f"- `{nid}` ({cnt} edges)" for nid, cnt in top_hubs],
    ]
    (OUT_DIR / "GRAPH_REPORT.md").write_text("\n".join(report_lines) + "\n", encoding="utf-8")
    return graph


def query_graph(term: str) -> list:
    gpath = OUT_DIR / "graph.json"
    g = json.loads(gpath.read_text(encoding="utf-8")) if gpath.exists() else build_graph()
    q = term.lower()
    matches = [n for n in g["nodes"] if q in n["label"].lower() or q in n["id"].lower()]
    return matches


def main():
    parser = argparse.ArgumentParser(description="Build or query SkillGuard AST code graph.")
    parser.add_argument("action", choices=["build", "query"], nargs="?", default="build")
    parser.add_argument("term", nargs="?", default="")
    args = parser.parse_args()

    if args.action == "build":
        g = build_graph()
        print(f"Built graphify-out/graph.json: {len(g['nodes'])} nodes, {len(g['edges'])} edges")
    else:
        for m in query_graph(args.term):
            print(f"{m['source_file']}:L{m['start_line']}-{m['end_line']}  [{m['kind']}] {m['label']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
