"""Index real ONNX protobuf models and extract embedded TensorProto payloads."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


CHUNK_SIZE = 1024 * 1024


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def encode_value(value: Any, field: Any) -> Any:
    if field.type == field.TYPE_ENUM:
        descriptor = field.enum_type.values_by_number.get(int(value))
        return {"number": int(value), "name": descriptor.name if descriptor else None}
    if isinstance(value, bytes):
        return {"bytes_hex": value.hex()}
    return value


def inspect_model(path: Path, source: Path, stage: Path, onnx: Any) -> dict[str, Any]:
    source_hash_before = sha256_file(path)
    model = onnx.load_model(path, load_external_data=False)
    payloads: list[dict[str, Any]] = []
    output_base = Path(path.relative_to(source).as_posix() + ".index")
    payload_dir = stage / output_base / "tensor-payloads"

    def encode_message(message: Any, location: str) -> dict[str, Any]:
        if message.DESCRIPTOR.full_name == "onnx.TensorProto":
            nonlocal payload_dir
            tensor_no = len(payloads)
            payload_ref = None
            if message.raw_data:
                raw = bytes(message.raw_data)
                digest = hashlib.sha256(raw).hexdigest()
                payload_dir.mkdir(parents=True, exist_ok=True)
                filename = f"tensor-{tensor_no:06d}-{digest[:12]}.bin"
                output = payload_dir / filename
                output.write_bytes(raw)
                payload_ref = {
                    "relative_output": (output_base / "tensor-payloads" / filename).as_posix(),
                    "size_bytes": len(raw),
                    "sha256": digest,
                    "storage": "TensorProto.raw_data exact bytes",
                }
            elif message.data_location == onnx.TensorProto.EXTERNAL or message.external_data:
                payload_ref = {
                    "storage": "external_data_unresolved",
                    "external_data": [{"key": entry.key, "value": entry.value}
                                       for entry in message.external_data],
                }
            record = {
                "tensor_index": tensor_no,
                "protobuf_path": location,
                "name": message.name,
                "data_type": int(message.data_type),
                "dimensions": list(message.dims),
                "payload": payload_ref,
            }
            payloads.append(record)

        result: dict[str, Any] = {}
        for field, value in message.ListFields():
            if field.name == "raw_data" and message.DESCRIPTOR.full_name == "onnx.TensorProto":
                continue
            if field.is_repeated:
                if field.message_type:
                    result[field.name] = [encode_message(item, f"{location}.{field.name}[{i}]")
                                          for i, item in enumerate(value)]
                else:
                    result[field.name] = [encode_value(item, field) for item in value]
            elif field.message_type:
                result[field.name] = encode_message(value, f"{location}.{field.name}")
            else:
                result[field.name] = encode_value(value, field)
        return result

    tree = encode_message(model, "ModelProto")
    graph = model.graph
    operator_counts: dict[str, int] = {}
    for node in graph.node:
        key = f"{node.domain}::{node.op_type}" if node.domain else node.op_type
        operator_counts[key] = operator_counts.get(key, 0) + 1
    source_hash_after = sha256_file(path)
    if source_hash_before != source_hash_after:
        raise ValueError(f"source changed while parsing: {path}")

    report = {
        "source_relative_path": path.relative_to(source).as_posix(),
        "source_size_bytes": path.stat().st_size,
        "source_sha256": source_hash_before,
        "onnx_ir_version": model.ir_version,
        "producer_name": model.producer_name,
        "producer_version": model.producer_version,
        "domain": model.domain,
        "model_version": model.model_version,
        "graph_name": graph.name,
        "graph_nodes": len(graph.node),
        "graph_inputs": len(graph.input),
        "graph_outputs": len(graph.output),
        "graph_value_info": len(graph.value_info),
        "graph_initializers": len(graph.initializer),
        "graph_sparse_initializers": len(graph.sparse_initializer),
        "training_graphs": len(model.training_info),
        "local_functions": len(model.functions),
        "opset_imports": [{"domain": item.domain, "version": item.version} for item in model.opset_import],
        "operator_counts": dict(sorted(operator_counts.items())),
        "tensor_proto_count": len(payloads),
        "embedded_tensor_payload_count": sum(item.get("payload", {}).get("storage") == "TensorProto.raw_data exact bytes" for item in payloads),
        "external_tensor_payload_count": sum(item.get("payload", {}).get("storage") == "external_data_unresolved" for item in payloads),
        "protobuf_model_tree": tree,
        "tensor_payloads": payloads,
    }
    index_path = stage / output_base / "model-index.json"
    index_path.parent.mkdir(parents=True, exist_ok=True)
    index_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def extract(source: Path, unpacked: Path, destination: Path, manifest_path: Path) -> dict[str, Any]:
    try:
        import onnx
    except ImportError as error:
        raise RuntimeError("ONNX extraction requires the Python 'onnx' package") from error
    source = source.resolve(strict=True)
    unpacked = unpacked.resolve(strict=True)
    destination = destination.resolve(strict=False)
    manifest_path = manifest_path.resolve(strict=False)
    if not source.is_dir() or not unpacked.is_dir():
        raise ValueError("--source and --unpacked must be existing directories")
    if source == unpacked or within(source, unpacked) or within(unpacked, source):
        raise ValueError("--source and --unpacked must be disjoint directory trees")
    if not within(destination, unpacked) or destination == unpacked or destination.exists():
        raise ValueError("--destination must be a new directory under --unpacked")
    if not destination.parent.is_dir():
        raise ValueError("--destination parent must already exist under --unpacked")
    if within(manifest_path, source) or within(manifest_path, unpacked) or manifest_path.exists():
        raise ValueError("--manifest must be a new path outside both source and unpacked trees")
    models = sorted((path for path in source.rglob("*.onnx") if path.is_file() and not path.is_symlink()),
                    key=lambda path: path.relative_to(source).as_posix().casefold())
    if not models:
        raise ValueError("no regular .onnx models found under --source")

    stage = Path(tempfile.mkdtemp(prefix=f".{destination.name}.pending-", dir=destination.parent))
    try:
        model_reports = [inspect_model(path, source, stage, onnx) for path in models]
        output_files = []
        for path in sorted((item for item in stage.rglob("*") if item.is_file()),
                           key=lambda item: item.relative_to(stage).as_posix().casefold()):
            output_files.append({"relative_path": path.relative_to(stage).as_posix(),
                                 "size_bytes": path.stat().st_size, "sha256": sha256_file(path)})
        destination.parent.mkdir(parents=True, exist_ok=True)
        stage.rename(destination)
        manifest = {
            "schema": "desktop-app-toolkit.onnx-structural-extraction.v1",
            "generated_utc": datetime.now(timezone.utc).isoformat(),
            "onnx_library_version": onnx.__version__,
            "source_root": str(source),
            "unpacked_root": str(unpacked),
            "destination": str(destination),
            "models_scanned": len(models),
            "output_files": len(output_files),
            "output_bytes": sum(item["size_bytes"] for item in output_files),
            "tensor_proto_count": sum(item["tensor_proto_count"] for item in model_reports),
            "embedded_tensor_payload_count": sum(item["embedded_tensor_payload_count"] for item in model_reports),
            "external_tensor_payload_count": sum(item["external_tensor_payload_count"] for item in model_reports),
            "models": model_reports,
            "outputs": output_files,
            "scope_note": "ONNX protobuf fields are indexed recursively and embedded TensorProto.raw_data is extracted byte-for-byte. External tensor data is only referenced, not followed. This does not execute the graph, prove undocumented runtime semantics, translate the model into Rust, or establish application behavior parity.",
        }
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        with manifest_path.open("xb") as stream:
            stream.write((json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        return manifest
    except Exception:
        if stage.exists() and within(stage.resolve(), destination.parent.resolve()):
            shutil.rmtree(stage)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path, help="Real application installation/source tree")
    parser.add_argument("--unpacked", required=True, type=Path, help="Existing derived output tree")
    parser.add_argument("--destination", required=True, type=Path, help="New index/payload directory under --unpacked")
    parser.add_argument("--manifest", required=True, type=Path, help="New manifest path outside both trees")
    parser.add_argument("--coverage", type=Path,
                        help="extraction-route-coverage-v1 inventory (required with --run-manifest)")
    parser.add_argument("--run-manifest", type=Path,
                        help="Optional toolkit-extraction-run-v1 provenance manifest")
    args = parser.parse_args()
    try:
        result = extract(args.source, args.unpacked, args.destination, args.manifest)
        if args.run_manifest:
            source_root = args.source.resolve(strict=True)
            unpacked_root = args.unpacked.resolve(strict=True)
            if args.coverage is None or not source_root.is_dir():
                parser.error("--run-manifest requires --coverage and source directory")
            coverage = json.loads(args.coverage.resolve(strict=True).read_text(encoding="utf-8"))
            if coverage.get("schema") != "extraction-route-coverage-v1":
                parser.error("--coverage must use extraction-route-coverage-v1")
            if Path(coverage["source_root"]).resolve(strict=True) != source_root:
                parser.error("--source must match coverage report source_root")
            route_id = "onnx-model-protobuf-extractor"
            inventory = {str(row["relative_path"]).casefold(): row
                         for row in coverage.get("files", [])
                         if route_id in row.get("available_routes", [])}
            if not inventory:
                parser.error("coverage contains no ONNX model candidates")
            run_path = args.run_manifest.resolve(strict=False)
            destination = args.destination.resolve(strict=True)
            detailed_path = args.manifest.resolve(strict=True)
            if (run_path.exists() or run_path.is_relative_to(source_root)
                    or run_path.is_relative_to(unpacked_root)
                    or run_path == detailed_path):
                parser.error("--run-manifest must be new and outside source/unpacked trees")
            records = []
            for model in result["models"]:
                relative = str(model["source_relative_path"])
                row = inventory.get(relative.casefold())
                if row is None:
                    raise ValueError(f"parsed model is not a route candidate: {relative}")
                if (model["source_size_bytes"] != row["size_bytes"]
                        or model["source_sha256"].casefold() != str(row["source_sha256"]).casefold()):
                    raise ValueError(f"source differs from coverage inventory: {relative}")
                prefix = relative + ".index/"
                outputs = [{"path": item["relative_path"], "size_bytes": item["size_bytes"],
                            "sha256": item["sha256"]}
                           for item in result["outputs"] if item["relative_path"].startswith(prefix)]
                if not outputs:
                    raise ValueError(f"model has no indexed output files: {relative}")
                records.append({"source_relative_path": relative,
                                "source_size_bytes": model["source_size_bytes"],
                                "source_sha256": model["source_sha256"], "status": "complete",
                                "scope": "Recursively indexes ONNX protobuf structure and extracts embedded raw tensor bytes; does not execute the graph or implement model/runtime semantics.",
                                "outputs": outputs})
            if {x["source_relative_path"].casefold() for x in records} != set(inventory):
                raise ValueError("parsed model paths differ from coverage route candidates")
            completed = datetime.now(timezone.utc)
            tool_path = Path(__file__).resolve(strict=True)
            route = {"schema": "toolkit-extraction-run-v1",
                     "run_id": "onnx-model-extract-" + completed.strftime("%Y%m%dT%H%M%S%fZ"),
                     "route_id": route_id, "source_root": str(source_root),
                     "output_root": str(destination),
                     "tools": [{"path": str(tool_path), "sha256": sha256_file(tool_path)}],
                     "supporting_root": str(detailed_path.parent),
                     "supporting_files": [{"path": detailed_path.name,
                                           "size_bytes": detailed_path.stat().st_size,
                                           "sha256": sha256_file(detailed_path)}],
                     "records": records, "completed_utc": completed.isoformat()}
            run_path.parent.mkdir(parents=True, exist_ok=True)
            with run_path.open("xb") as stream:
                stream.write((json.dumps(route, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            if json.loads(run_path.read_text(encoding="utf-8")) != route:
                raise ValueError("route-run manifest readback mismatch")
    except (OSError, ValueError, RuntimeError) as error:
        parser.error(str(error))
    print(json.dumps({key: result[key] for key in ("onnx_library_version", "models_scanned", "output_files",
                                                    "output_bytes", "tensor_proto_count",
                                                    "embedded_tensor_payload_count", "external_tensor_payload_count")},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
