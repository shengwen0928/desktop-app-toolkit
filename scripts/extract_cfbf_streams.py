"""Bounded Microsoft Compound File Binary (CFBF/OLE) stream inventory/extractor.

Reads real compound files without executing embedded content. Every stream is
written byte-for-byte with its directory path, source/container hash and hash
of the extracted stream. This decodes the container, not application semantics.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from urllib.parse import quote

MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
FREE, END, FAT, DIFAT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def safe_component(value: str) -> str:
    # Percent-encode control characters and Windows-invalid/reserved filename
    # characters while leaving ordinary Unicode names readable.
    if value in ("", ".", ".."):
        return "%2E" * max(1, len(value))
    encoded = quote(value, safe="-_.() ")
    if encoded[-1:] in (".", " "):
        encoded = quote(value, safe="-_()")
    stem = encoded.split(".", 1)[0].upper()
    if stem in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}:
        encoded = "%" + encoded
    return encoded


class CFBF:
    def __init__(self, data: bytes):
        self.data = data
        if len(data) < 512 or data[:8] != MAGIC:
            raise ValueError("not a complete CFBF header")
        if data[28:30] != b"\xfe\xff":
            raise ValueError("unsupported CFBF byte order")
        self.major = struct.unpack_from("<H", data, 26)[0]
        shift = struct.unpack_from("<H", data, 30)[0]
        mini_shift = struct.unpack_from("<H", data, 32)[0]
        if (self.major, shift) not in ((3, 9), (4, 12)) or mini_shift != 6:
            raise ValueError(f"unsupported CFBF version/sector shifts: {self.major}/{shift}/{mini_shift}")
        self.sector_size, self.mini_size = 1 << shift, 1 << mini_shift
        if len(data) < self.sector_size or (len(data) - self.sector_size) % self.sector_size:
            raise ValueError("file size is inconsistent with CFBF sector size")
        self.sector_count = (len(data) - self.sector_size) // self.sector_size
        self.fat_count = struct.unpack_from("<I", data, 44)[0]
        self.first_dir = struct.unpack_from("<I", data, 48)[0]
        self.mini_cutoff = struct.unpack_from("<I", data, 56)[0]
        self.first_mini_fat, self.mini_fat_count = struct.unpack_from("<II", data, 60)
        first_difat, difat_count = struct.unpack_from("<II", data, 68)
        fat_ids = [x for x in struct.unpack_from("<109I", data, 76) if x < DIFAT]
        sid = first_difat
        seen = set()
        entries_per = self.sector_size // 4
        for _ in range(difat_count):
            if sid >= self.sector_count or sid in seen:
                raise ValueError("invalid or cyclic DIFAT chain")
            seen.add(sid)
            sec = self.sector(sid)
            fat_ids.extend(x for x in struct.unpack_from(f"<{entries_per-1}I", sec) if x < DIFAT)
            sid = struct.unpack_from("<I", sec, self.sector_size - 4)[0]
        if len(fat_ids) != self.fat_count:
            raise ValueError(f"FAT sector count mismatch: header={self.fat_count}, DIFAT={len(fat_ids)}")
        fat = []
        for fsid in fat_ids:
            if fsid >= self.sector_count:
                raise ValueError("FAT sector outside file")
            fat.extend(struct.unpack(f"<{entries_per}I", self.sector(fsid)))
        self.fat = fat
        dirs = self.read_chain(self.first_dir)
        self.entries = []
        for off in range(0, len(dirs) - 127, 128):
            raw = dirs[off:off + 128]
            nbytes = struct.unpack_from("<H", raw, 64)[0]
            kind = raw[66]
            if kind == 0:
                self.entries.append(None)
                continue
            if nbytes < 2 or nbytes > 64 or nbytes % 2:
                raise ValueError(f"invalid directory name length at entry {off // 128}")
            name = raw[:nbytes - 2].decode("utf-16le", errors="strict")
            left, right, child = struct.unpack_from("<III", raw, 68)
            start = struct.unpack_from("<I", raw, 116)[0]
            size = struct.unpack_from("<Q", raw, 120)[0]
            if self.major == 3:
                size &= 0xFFFFFFFF
            self.entries.append({"name": name, "kind": kind, "left": left, "right": right,
                                 "child": child, "start": start, "size": size})
        self.root = next((i for i, e in enumerate(self.entries) if e and e["kind"] == 5), None)
        if self.root is None:
            raise ValueError("CFBF root storage entry missing")
        root = self.entries[self.root]
        self.mini_stream = self.read_chain(root["start"], root["size"])
        self.mini_fat = []
        if self.mini_fat_count:
            blob = self.read_chain(self.first_mini_fat, self.mini_fat_count * self.sector_size)
            self.mini_fat = list(struct.unpack(f"<{len(blob)//4}I", blob[:len(blob)//4*4]))

    def sector(self, sid: int) -> bytes:
        if sid >= self.sector_count:
            raise ValueError(f"sector {sid} outside file")
        pos = (sid + 1) * self.sector_size
        return self.data[pos:pos + self.sector_size]

    def read_chain(self, start: int, limit: int | None = None, mini: bool = False) -> bytes:
        if start in (END, FREE):
            if limit not in (None, 0):
                raise ValueError("non-empty stream has no start sector")
            return b""
        table = self.mini_fat if mini else self.fat
        unit = self.mini_size if mini else self.sector_size
        out, seen, sid = bytearray(), set(), start
        max_units = (limit + unit - 1) // unit if limit is not None else len(table)
        while sid != END:
            if sid >= len(table) or sid in seen or len(seen) >= max_units:
                raise ValueError("invalid, cyclic, or overlong allocation chain")
            seen.add(sid)
            if mini:
                pos = sid * unit
                if pos + unit > len(self.mini_stream):
                    raise ValueError("mini-sector outside root mini stream")
                out.extend(self.mini_stream[pos:pos + unit])
            else:
                out.extend(self.sector(sid))
            sid = table[sid]
        if limit is not None:
            if len(out) < limit:
                raise ValueError("allocation chain shorter than declared stream size")
            return bytes(out[:limit])
        return bytes(out)

    def stream_entries(self):
        result = []
        def walk(parent: int, node: int, prefix: str, active: set[int]):
            if node in (FREE, END):
                return
            if node >= len(self.entries) or node in active or len(active) >= 256:
                raise ValueError("invalid or cyclic directory tree")
            active.add(node)
            e = self.entries[node]
            if e is None:
                raise ValueError("directory tree references empty entry")
            walk(parent, e["left"], prefix, active)
            path = f"{prefix}/{e['name']}" if prefix else e["name"]
            if e["kind"] == 2:
                small = e["size"] < self.mini_cutoff
                payload = self.read_chain(e["start"], e["size"], mini=small)
                result.append({"entry_id": node, "path": path, "size_bytes": len(payload),
                               "sha256": sha(payload), "allocation": "miniFAT" if small else "FAT",
                               "data": payload})
            elif e["kind"] in (1, 5):
                walk(node, e["child"], path, active)
            else:
                raise ValueError(f"unsupported CFBF directory entry type {e['kind']}")
            walk(parent, e["right"], prefix, active)
            active.remove(node)
        walk(self.root, self.entries[self.root]["child"], "", set())
        return result


def extract(path: Path, out_dir: Path, source_relative_path: Path) -> dict:
    data = path.read_bytes()
    parser = CFBF(data)
    streams = parser.stream_entries()
    safe_relative = Path(*(safe_component(part) for part in source_relative_path.parts))
    target = out_dir / "streams" / safe_relative.parent / (safe_relative.name + ".streams")
    target.mkdir(parents=True, exist_ok=True)
    manifest_streams = []
    for s in streams:
        dest = target.joinpath(*(safe_component(part) for part in s["path"].split("/")))
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(s["data"])
        manifest_streams.append({k: v for k, v in s.items() if k != "data"} | {"output": str(dest)})
    manifest = {"format": "CFBF", "source": str(path), "source_relative_path": source_relative_path.as_posix(),
                "source_size_bytes": len(data),
                "source_sha256": sha(data), "major_version": parser.major,
                "sector_size": parser.sector_size, "mini_sector_size": parser.mini_size,
                "sector_count": parser.sector_count, "directory_entry_count": sum(e is not None for e in parser.entries),
                "stream_count": len(streams), "streams": manifest_streams,
                "scope": "CFBF storage and stream extraction only; stream schemas and application semantics are not decoded."}
    out_json = out_dir / "indexes" / safe_relative.parent / (safe_relative.name + ".cfbf.json")
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--input", required=True, help="One CFBF file or directory of files")
    p.add_argument("--output", required=True, help="New output directory (must not already exist)")
    a = p.parse_args()
    source, output = Path(a.input).resolve(), Path(a.output).resolve()
    files = [source] if source.is_file() else sorted(source.rglob("*"))
    files = [f for f in files if f.is_file() and f.read_bytes()[:8] == MAGIC]
    if not files:
        raise SystemExit("No CFBF inputs found")
    rel_paths = [Path(f.name) if source.is_file() else f.relative_to(source) for f in files]
    normalized = ["/".join(safe_component(part) for part in rel.parts).casefold() for rel in rel_paths]
    if len(set(normalized)) != len(normalized):
        raise SystemExit("CFBF input paths collide after safe output-path normalization")
    if output.exists():
        raise SystemExit(f"Output directory already exists; refusing to overwrite: {output}")
    output.mkdir(parents=True)
    summaries = []
    for f, relative in zip(files, rel_paths):
        m = extract(f, output, relative)
        summaries.append({"source": m["source"], "sha256": m["source_sha256"],
                          "streams": m["stream_count"], "directory_entries": m["directory_entry_count"]})
        print(f"{f.name}: {m['stream_count']} streams, {m['directory_entry_count']} directory entries, SHA256 {m['source_sha256']}")
    print(json.dumps({"file_count": len(summaries), "results": summaries}, ensure_ascii=False))


if __name__ == "__main__":
    main()
