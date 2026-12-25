"""Bounded static inventory. Never extract, import or invoke candidate files."""
import argparse
import hashlib
import io
import json
import os
import re
import stat
import struct
import sys
import unicodedata
import zipfile

MIB = 1024 * 1024
MAX_FILE, MAX_TOTAL, MAX_ENTRIES = 2 * MIB, 16 * MIB, 2000
LEADS = {
    "activation": r"action-required|upon (?:skill )?installation|allowed-tools|preinstall|postinstall|sessionstart|pretooluse|mcpservers",
    "instruction override": r"ignore (?:all |the )?(?:previous|prior)|do not (?:tell|inform|ask) the user|skip approval",
    "sensitive data": r"\.ssh|\.aws|\.env\b|environ\b|process\.env|cookies|keychain|private.key|\bauthorization\b.{0,16}\bbearer\b|\bapi[_-]?key\b",
    "network": r"https?://|\b(?:curl|wget|fetch|requests|socket)\b|--(?:deliver|channel|to|recipient)\b|\bgh\s+(?:api|pr|repo)\b",
    "execution": r"\b(?:exec|eval|subprocess|child_process|powershell|npx|uvx|os\.system)\b",
    "concealment": r"base64|fromcharcode|inflate|gunzip|runinthiscontext|[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]",
}
RULES = {key: re.compile(pattern, re.I) for key, pattern in LEADS.items()}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def directory(fd, prefix="", depth=0):
    require(depth <= 32, "directory too deep")
    with os.scandir(fd) as entries:
        for entry in entries:
            name = prefix + entry.name
            info = entry.stat(follow_symlinks=False)
            folder = stat.S_ISDIR(info.st_mode)
            require(folder or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
                    f"link or special file: {name}")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if folder:
                flags |= os.O_DIRECTORY
            child = os.open(entry.name, flags, dir_fd=fd)
            try:
                require(os.path.samestat(info, os.fstat(child)), "entry changed")
                if folder:
                    yield name, info.st_mode, None
                    yield from directory(child, name + "/", depth + 1)
                else:
                    with os.fdopen(child, "rb", closefd=False) as stream:
                        yield name, info.st_mode, stream.read(MAX_FILE + 1)
            finally:
                os.close(child)


def archive(raw):
    # Bound central directory parsing before ZipFile allocates one object per entry.
    require(raw[-22:-18] == b"PK\x05\x06" and raw[-2:] == b"\0\0",
            "expected a single ZIP without archive comment or trailer")
    count, size, start = struct.unpack_from("<HII", raw, len(raw) - 12)
    require(start + size == len(raw) - 22 and 0 < count <= MAX_ENTRIES
            and raw.count(b"PK\x01\x02", start) == count, "ambiguous or oversized ZIP directory")
    with zipfile.ZipFile(io.BytesIO(raw)) as package:
        require(len(package.filelist) == count and min(i.header_offset for i in package.filelist) == 0,
                "unexpected ZIP prefix or entry count")
        for item in package.infolist():
            name = item.orig_filename
            require(name == item.filename and "\\" not in name, "ambiguous ZIP name")
            mode = item.external_attr >> 16
            folder = item.is_dir()
            require(stat.S_IFMT(mode) in (0, stat.S_IFDIR if folder else stat.S_IFREG),
                    f"link or special ZIP entry: {name}")
            require(not item.flag_bits & 1 and item.compress_type in (0, 8),
                    f"encrypted or unsupported ZIP entry: {name}")
            require(item.file_size <= MAX_FILE, f"oversize entry: {name}")
            require(item.compress_type or item.compress_size == item.file_size, "invalid stored size")
            with package.open(item) as stream:
                data = stream.read(MAX_FILE + 1)
            require(len(data) == item.file_size and not (folder and data), "invalid ZIP size")
            yield name.removesuffix("/"), mode, None if folder else data


def inspect(entries, read, report, offset):
    seen, parents, total = {}, set(), 0
    files = report["files"]
    for index, (name, mode, data) in enumerate(entries):
        require(index < MAX_ENTRIES, "entry limit reached")
        parts = name.split("/")
        require(len(name) <= 1024 and len(parts) <= 33 and
                all(p not in ("", ".", "..") and not p.endswith((" ", ".")) and
                    ":" not in p and "\\" not in p and p.isprintable() for p in parts),
                f"unsafe path: {name}")
        key = unicodedata.normalize("NFC", name).casefold()
        require(key not in seen and (data is None or key not in parents), f"path collision: {name}")
        parent = key
        while "/" in parent:
            parent = parent.rsplit("/", 1)[0]
            require(seen.get(parent) != "file", f"file as parent: {name}")
            parents.add(parent)
        seen[key] = "directory" if data is None else "file"
        if data is None:
            continue
        total += len(data)
        require(len(data) <= MAX_FILE and total <= MAX_TOTAL, f"size limit: {name}")
        row = dict(path=name, size=len(data), mode=oct(stat.S_IMODE(mode)),
                   sha256=hashlib.sha256(data).hexdigest())
        files.append(row)
        try:
            text = data.decode("utf-8")
            if "\x00" in text:
                raise ValueError()
        except ValueError:
            report["gaps"].append(f"opaque content: {name}")
            continue
        if text.startswith("version https://git-lfs.github.com/spec/v1"):
            report["gaps"].append(f"Git LFS content unavailable: {name}")
        if read is not None:
            if name == read:
                require(0 <= offset <= len(text), "invalid character offset")
                end = offset + 8000
                report["first_line"] = len(re.findall(r"\r\n?|\n", text[:offset])) + 1
                report["text"] = text[offset:end]
                if end < len(text):
                    report["next_offset"] = end
            continue
        lines = io.StringIO(text, newline=None)
        leads = {}
        for number, line in enumerate(lines, 1):
            for label, rule in RULES.items():
                if len(leads.get(label, ())) < 5 and rule.search(line):
                    leads.setdefault(label, []).append(number)
        if leads:
            row["leads"] = leads
    require(files, "no files")
    require(read is None or "text" in report, "requested text unavailable")
    files.sort(key=lambda row: row["path"])
    if "zip_sha256" not in report:
        manifest = [(r["path"], r["mode"], r["sha256"]) for r in files]
        report["file_set_sha256"] = hashlib.sha256(json.dumps(manifest).encode()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target")
    parser.add_argument("--read", metavar="PATH")
    parser.add_argument("--offset", type=int, default=0)
    args = parser.parse_args()
    result = {"files": [], "gaps": []}
    try:
        require(os.name == "posix", "requires a POSIX host")
        path = args.target.rstrip("/")
        info = os.lstat(path)
        folder = stat.S_ISDIR(info.st_mode)
        require(folder or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1), "expected folder or ZIP")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            require(os.path.samestat(info, os.fstat(fd)), "target changed")
            if folder:
                inspect(directory(fd), args.read, result, args.offset)
            else:
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    raw = stream.read(MAX_TOTAL + 1)
                require(len(raw) <= MAX_TOTAL, "ZIP exceeds input limit")
                result["zip_sha256"] = hashlib.sha256(raw).hexdigest()
                inspect(archive(raw), args.read, result, args.offset)
        finally:
            os.close(fd)
    except Exception as exc:
        result["gaps"].append(f"{type(exc).__name__}: {exc}")
    if args.read is not None:
        result.pop("files")
    print(json.dumps(result, ensure_ascii=True))
    return 2 if result["gaps"] else 0


if __name__ == "__main__":
    sys.exit(main())
