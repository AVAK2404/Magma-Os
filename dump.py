#!/usr/bin/env python3
"""Dump source, docs, tests, and metadata from a Rust repo without bloat."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
from pathlib import Path

EXCLUDE_DIRS = {
    ".git",
    "target",
    "graphify-out",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".idea",
    ".vscode",
    "dist",
    "build",
}

EXCLUDE_FILES = {
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "project_dump.txt",
}

BINARY_EXTS = {
    ".bin", ".img", ".iso", ".qcow2", ".vmdk",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".pdf", ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".zst",
    ".so", ".a", ".o", ".rlib", ".rmeta", ".d", ".exe", ".dll", ".dylib", ".wasm",
    ".pyc", ".pyo", ".sqlite", ".db", ".mp3", ".mp4", ".wav", ".ogg",
}

MAX_HASH_BYTES = 16 * 1024 * 1024  # 16 MiB cap for hashing binary files


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str], cwd: Path, timeout: int = 180) -> str:
    try:
        res = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        out = (res.stdout or "") + (res.stderr or "")
        return f"$ {' '.join(cmd)} (exit {res.returncode})\n{out.rstrip()}\n"
    except FileNotFoundError:
        return f"$ {' '.join(cmd)}\n[command not found]\n"
    except subprocess.TimeoutExpired:
        return f"$ {' '.join(cmd)}\n[timed out after {timeout}s]\n"


def is_under_only(rel_posix: str, prefixes: list[str]) -> bool:
    if not prefixes:
        return True
    return any(rel_posix == p or rel_posix.startswith(p + "/") for p in prefixes)


def is_binary_sample(path: Path) -> bool:
    with path.open("rb") as f:
        return b"\x00" in f.read(8192)


def write_outputs(out_path: Path, header: str, file_blocks: list[tuple[str, str]], split_kb: int) -> list[Path]:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    max_bytes = split_kb * 1024 if split_kb > 0 else 0
    written: list[Path] = []

    if max_bytes == 0:
        content = header + "".join(block for _, block in file_blocks)
        out_path.write_text(content, encoding="utf-8", newline="\n")
        return [out_path]

    parts: list[str] = []
    current = header
    for _, block in file_blocks:
        if current and len(current.encode("utf-8")) + len(block.encode("utf-8")) > max_bytes:
            parts.append(current)
            current = block
        else:
            current += block
    if current:
        parts.append(current)

    for idx, part in enumerate(parts, start=1):
        p = out_path.with_name(f"{out_path.stem}_part{idx:02d}{out_path.suffix}")
        p.write_text(part, encoding="utf-8", newline="\n")
        written.append(p)
    return written


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a clean, untruncated codebase dump.")
    parser.add_argument("--root", default=".", help="Repo root directory (default: .)")
    parser.add_argument("--out", default="repo_dump.txt", help="Output file path (default: repo_dump.txt)")
    parser.add_argument("--max-file-kb", type=int, default=250, help="Skip single text files larger than N KB (default: 250)")
    parser.add_argument("--split-kb", type=int, default=0, help="Split output into ~N KB chunks on file boundaries (0 = single file)")
    parser.add_argument("--only", default="", help="Comma-separated path prefixes to include, e.g. crates/mgfs-core,docs,scripts")
    parser.add_argument("--with-tests", action="store_true", help="Also run cargo check/test, sha256sum -c, and verify_mgfs_fixtures.py")
    args = parser.parse_args()

    root = Path(args.root).resolve()
    out_path = Path(args.out).resolve()
    script_path = Path(__file__).resolve()
    max_file_bytes = args.max_file_kb * 1024
    prefixes = [p.strip().strip("/") for p in args.only.split(",") if p.strip()]
    part_pattern = re.compile(rf"^{re.escape(out_path.stem)}_part\d+{re.escape(out_path.suffix)}$")

    included: list[tuple[str, int, str]] = []  # (rel, size, block)
    binary_notes: list[str] = []
    skipped_large: list[str] = []
    skipped_excluded: list[str] = []
    unreadable: list[str] = []
    tree_paths: list[str] = []

    for dirpath, dirs, files in os.walk(root, topdown=True, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_DIRS)
        files.sort()

        for name in files:
            full = Path(dirpath) / name
            if full.is_symlink():
                continue
            resolved = full.resolve()
            if resolved == out_path or resolved == script_path:
                continue
            if resolved.parent == out_path.parent and part_pattern.match(name):
                continue

            rel = full.relative_to(root).as_posix()
            if not is_under_only(rel, prefixes):
                continue

            try:
                size = full.stat().st_size
            except OSError as e:
                unreadable.append(f"{rel} ({e})")
                continue

            if name in EXCLUDE_FILES:
                skipped_excluded.append(f"{rel} ({size} bytes)")
                continue

            tree_paths.append(rel)

            if full.suffix.lower() in BINARY_EXTS:
                if size <= MAX_HASH_BYTES:
                    try:
                        digest = sha256_file(full)
                        binary_notes.append(f"{rel}  ({size} bytes, sha256={digest})")
                    except OSError as e:
                        binary_notes.append(f"{rel}  ({size} bytes, hash error: {e})")
                else:
                    binary_notes.append(f"{rel}  ({size} bytes, not hashed >16 MiB)")
                continue

            try:
                if is_binary_sample(full):
                    binary_notes.append(f"{rel}  ({size} bytes, binary content)")
                    continue
                if size > max_file_bytes:
                    skipped_large.append(f"{rel} ({size} bytes > {max_file_bytes} bytes)")
                    continue
                text = full.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                unreadable.append(f"{rel} ({e})")
                continue

            lines = text.splitlines()
            if lines:
                numbered = "\n".join(f"{i:4d} | {ln}" for i, ln in enumerate(lines, start=1)) + "\n"
            else:
                numbered = "[EMPTY FILE]\n"

            block = f"\n{'=' * 80}\nFILE: {rel}  ({size} bytes, {len(lines)} lines)\n{'=' * 80}\n{numbered}"
            included.append((rel, size, block))

    # Build header with manifest & git state
    header_parts: list[str] = [
        f"REPO ROOT: {root}\n",
        f"INCLUDED TEXT FILES: {len(included)}\n",
        f"BINARY / FIXTURE FILES: {len(binary_notes)}\n",
        f"SKIPPED OVERSIZED (>{args.max_file_kb} KB): {len(skipped_large)}\n",
        f"SKIPPED BY NAME: {len(skipped_excluded)}\n",
        f"UNREADABLE: {len(unreadable)}\n",
        f"\n--- FILE TREE ({len(tree_paths)} entries) ---\n",
        "\n".join(tree_paths) + "\n",
    ]

    if binary_notes:
        header_parts.append("\n--- BINARY / FIXTURE FILES ---\n" + "\n".join(binary_notes) + "\n")
    if skipped_large:
        header_parts.append("\n--- SKIPPED OVERSIZED FILES ---\n" + "\n".join(skipped_large) + "\n")
    if skipped_excluded:
        header_parts.append("\n--- SKIPPED EXCLUDED FILES ---\n" + "\n".join(skipped_excluded) + "\n")
    if unreadable:
        header_parts.append("\n--- UNREADABLE FILES ---\n" + "\n".join(unreadable) + "\n")

    header_parts.append("\n--- GIT STATUS & IGNORE CHECK ---\n")
    header_parts.append(run_cmd(["git", "status", "--short", "--branch"], root, timeout=30))
    header_parts.append(run_cmd(["git", "diff", "--stat"], root, timeout=30))
    header_parts.append(run_cmd(["git", "ls-files", "crates/mgfs-core/tests/", "scripts/verify_mgfs_fixtures.py"], root, timeout=30))
    header_parts.append(run_cmd(["git", "check-ignore", "-v", "crates/mgfs-core/tests/generate_fixtures.rs", "crates/mgfs-core/tests/fixtures"], root, timeout=30))

    if args.with_tests:
        header_parts.append("\n--- VERIFICATION OUTPUT (--with-tests) ---\n")
        sums_path = root / "crates/mgfs-core/tests/fixtures/SHA256SUMS"
        if sums_path.is_file():
            first_line = next((ln.strip() for ln in sums_path.read_text(errors="replace").splitlines() if ln.strip()), "")
            parts = first_line.split(maxsplit=1)
            rel_target = parts[1].lstrip("*") if len(parts) == 2 else ""
            sums_cwd = root if "/" in rel_target else sums_path.parent
            header_parts.append(run_cmd(["sha256sum", "-c", str(sums_path)], sums_cwd, timeout=30))
        verify_py = root / "scripts/verify_mgfs_fixtures.py"
        if verify_py.is_file():
            header_parts.append(run_cmd(["python3", str(verify_py)], root, timeout=60))
        header_parts.append(run_cmd(["cargo", "check", "--workspace"], root, timeout=180))
        header_parts.append(run_cmd(["cargo", "test", "--workspace"], root, timeout=300))

    header = "".join(header_parts)
    file_blocks = [(rel, block) for rel, _, block in included]
    written = write_outputs(out_path, header, file_blocks, args.split_kb)

    total_out_bytes = sum(p.stat().st_size for p in written)
    print(f"Included: {len(included)} text files | Binary listed: {len(binary_notes)} | Skipped large: {len(skipped_large)}")
    print(f"Output ({len(written)} file(s), {total_out_bytes / 1024:.1f} KB total):")
    for p in written:
        print(f"  {p} ({p.stat().st_size / 1024:.1f} KB)")
    if skipped_large:
        print("Skipped oversized:")
        for item in skipped_large:
            print(f"  {item}")
    print("Top 10 largest included files:")
    for rel, size, _ in sorted(included, key=lambda x: x[1], reverse=True)[:10]:
        print(f"  {size / 1024:6.1f} KB  {rel}")


if __name__ == "__main__":
    main()
