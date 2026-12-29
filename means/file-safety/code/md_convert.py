#!/usr/bin/env python3
"""Disposable PDF/DOCX/HTML/EPUB -> Markdown converter; stdout is exactly one JSON.

Run as fs-triage, never in the intake process holding the bot token. outdir
must be a private, empty directory. Parsers inherit the uid's network policy.
"""
import codecs
import ctypes
import hashlib
import itertools
import json
import os
import posixpath
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.parse
import uuid
import xml.etree.ElementTree as ET
import zipfile
import zlib
from html import unescape
from html.parser import HTMLParser
from xml.parsers import expat

# Bound parser work and expanded DOCX/PDF media: small inputs can expand to GBs.
MAX_PAGES = 200
MAX_OUTPUT_BYTES = 50 * 1024 * 1024
MAX_MEDIA_COUNT = 200
MAX_ADDRESS_SPACE = 1024 * 1024 * 1024
MAX_CPU_SECONDS = 30
MAX_OPEN_FILES = 256
CLEANUP_TIMEOUT = 2  # Retry-loop budget, not a bound on convert()/file cleanup.
SCAN_TIMEOUT = 1
SIGNAL_TIMEOUT = 1  # Reserved afresh after each scan, including an expired scan.
OUTPUT_POLL_SECONDS = 0.2
CONVERT_TIMEOUT = 60  # One budget shared by all tools, validation and ZIP writing.
# Sized for intake_poller.ATTACHMENT_NAME_BYTES plus the ".md" suffix.
MAX_ARCHIVE_MD_NAME_BYTES = 180 + len(".md")


class OutputCap(Exception):
    pass


class ConvertTimeout(Exception):
    pass


class NoOutput(Exception):
    pass


class SubreaperUnavailable(Exception):
    pass


class CleanupUnknown(Exception):
    pass


def become_subreaper():
    # Orphaned parser grandchildren (including setsid/double-fork daemons)
    # must be adopted here rather than escape to init under the shared uid.
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
            raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")
    except (OSError, AttributeError) as exc:
        raise SubreaperUnavailable() from exc


def descendants(deadline=None):
    """Best-effort PPID snapshot plus unreadable entries; keep known children."""
    children, errors = {}, []
    me = os.getpid()
    found, pending = {me}, [me]
    try:
        with os.scandir("/proc") as entries:
            for entry in entries:
                if deadline is not None and time.monotonic() >= deadline:
                    errors.append("deadline")
                    break
                if not entry.name.isdigit():
                    continue
                try:
                    with open(entry.path + "/stat", "rb") as stream:
                        fields = stream.read().rsplit(b")", 1)[1].split()
                    pid, parent = int(entry.name), int(fields[1])
                    children.setdefault(parent, []).append(pid)
                    # Keep already proven descendants even if the scan expires
                    # before the graph phase (especially direct/adopted children).
                    if parent in found and pid not in found:
                        found.add(pid)
                        pending.append(pid)
                except (FileNotFoundError, ProcessLookupError):
                    continue
                except (OSError, ValueError, IndexError):
                    errors.append(entry.name)
    except OSError:
        errors.append("proc")
    while pending:
        if deadline is not None and time.monotonic() >= deadline:
            errors.append("graph_deadline")
            break
        parent = pending.pop()
        for pid in children.get(parent, ()):
            if deadline is not None and time.monotonic() >= deadline:
                errors.append("graph_deadline")
                return found - {me}, errors
            if pid not in found:
                found.add(pid)
                pending.append(pid)
    return found - {me}, errors


def reap_descendants():
    deadline = time.monotonic() + CLEANUP_TIMEOUT
    unknown = False
    empty_scans = 0
    while time.monotonic() < deadline:
        children, errors = descendants(min(deadline, time.monotonic() + SCAN_TIMEOUT))
        # Scanning cannot spend the budget reserved for known PIDs.
        signal_deadline = time.monotonic() + SIGNAL_TIMEOUT
        unknown |= bool(errors)
        for pid in children:
            if time.monotonic() >= signal_deadline:
                raise CleanupUnknown()
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                unknown = True
        for pid in children:
            if time.monotonic() >= signal_deadline:
                raise CleanupUnknown()
            try:
                os.waitpid(pid, os.WNOHANG)
            except (ChildProcessError, ProcessLookupError):
                pass  # Deeper children may only be adopted on the next scan.
            except OSError:
                unknown = True
        empty_scans = empty_scans + 1 if not children else 0
        if empty_scans >= 2:
            if unknown:
                raise CleanupUnknown()
            return
        time.sleep(min(0.01, max(0, deadline - time.monotonic())))
    raise CleanupUnknown()


def safe_stem(src):
    stem = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.splitext(os.path.basename(src))[0])[:100]
    return stem if stem and stem not in (".", "..") else "file"


def parser_limits():
    for key, value in (
        (resource.RLIMIT_AS, MAX_ADDRESS_SPACE),
        (resource.RLIMIT_FSIZE, MAX_OUTPUT_BYTES),
        (resource.RLIMIT_CPU, MAX_CPU_SECONDS),
        (resource.RLIMIT_NOFILE, MAX_OPEN_FILES),
    ):
        resource.setrlimit(key, (value, value))


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise ConvertTimeout()
    return seconds


def check_live_output(outdir, deadline):
    """Count all output, even unexpected names, without following directory links."""
    total = files = directories = 0

    def visit(fd, depth):
        nonlocal total, files, directories
        if depth > 64:
            raise OutputCap()
        with os.scandir(fd) as entries:
            for entry in entries:
                remaining(deadline)
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    directories += 1
                    if directories > MAX_MEDIA_COUNT + 1:
                        raise OutputCap()
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    try:
                        visit(child, depth + 1)
                    finally:
                        os.close(child)
                else:
                    files += 1
                    total += info.st_size
                    if files > MAX_MEDIA_COUNT + 1 or total > MAX_OUTPUT_BYTES:
                        raise OutputCap()
    fd = os.open(outdir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        visit(fd, 0)
    finally:
        os.close(fd)


def run_tool(args, outdir, deadline):
    # A separate process group is killed on cap/timeout, before subreaper cleanup.
    remaining(deadline)
    proc = subprocess.Popen(
        args, cwd=outdir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        preexec_fn=parser_limits, start_new_session=True,
    )
    try:
        while True:
            check_live_output(outdir, deadline)
            try:
                code = proc.wait(timeout=min(OUTPUT_POLL_SECONDS, remaining(deadline)))
                check_live_output(outdir, deadline)
                if code == -signal.SIGXFSZ:
                    raise OutputCap()
                return code
            except subprocess.TimeoutExpired:
                remaining(deadline)
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        # No unbounded wait even after SIGKILL; outer cleanup handles descendants.
        try:
            proc.wait(timeout=CLEANUP_TIMEOUT)
        except subprocess.TimeoutExpired as exc:
            raise CleanupUnknown() from exc


# Mirror file_safety_check.py's ZIP quotas. The disposable converter is installed
# separately from the static gate.
EPUB_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
EPUB_MAX_ENTRIES = 10_000
EPUB_MAX_UNPACKED_BYTES = 500 * 1024 * 1024
EPUB_MAX_RATIO = 100
EPUB_MAX_DEPTH = 15
EPUB_CONTAINER = "META-INF/container.xml"
EPUB_ENCRYPTION = "META-INF/encryption.xml"
OCF = "{urn:oasis:names:tc:opendocument:xmlns:container}"
OPF = "{http://www.idpf.org/2007/opf}"
DC = "{http://purl.org/dc/elements/1.1/}"
ENC = "{http://www.w3.org/2001/04/xmlenc#}"
IDPF_FONT = "http://www.idpf.org/2008/embedding"
ADOBE_FONT = "http://ns.adobe.com/pdf/enc#RC"
XML_ENCODING = re.compile(r"""^<\?xml\s+[^?]*?\bencoding\s*=\s*(['"])([\w.-]+)\1""")
NOT_TEXT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
STRAY_TO_SPACE = {code: " " for code in range(0xa0) if NOT_TEXT.match(chr(code))}
BOMS = (codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE, codecs.BOM_UTF32_BE)  # UTF-32LE starts as UTF-16LE
MARKUP = re.compile(r"<(?:[!?]|[^\W\d_]|_)")
BLOCKS = set("""address article aside blockquote body br caption dd details dialog div dl dt
                fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 header hgroup hr
                li main nav ol p pre section summary table tbody td th thead tr ul""".split())
RAW_BODIES = set(("script", "style"))
LABELS = set("a h1 h2 h3 h4 h5 h6".split())  # what an EPUB2 contents page consists of


class EpubRefusal(Exception):
    pass


def epub_target(base, href):
    try:
        uri = urllib.parse.urlsplit(href or "")
        path = urllib.parse.unquote(uri.path, errors="strict")
    except ValueError:
        return None
    if uri.scheme or uri.netloc or not path or path.startswith("/") or "\\" in path:
        return None
    path = posixpath.normpath(posixpath.join(posixpath.dirname(base), path))
    return path if path not in (".", "..") and not path.startswith("../") else None


def epub_decode(raw):
    for bom, encoding in ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
                          (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"),
                          (codecs.BOM_UTF8, "utf-8-sig")):
        if raw.startswith(bom):
            return raw.decode(encoding)
    for encoding in ("utf-32-le", "utf-32-be", "utf-16-le", "utf-16-be"):
        if raw.startswith("<?xml".encode(encoding)):
            text = raw.decode(encoding)
            match = XML_ENCODING.match(text)
            family = encoding.rsplit("-", 1)[0]
            if match and codecs.lookup(match[2]).name in (encoding, family):
                return text
            raise UnicodeError("Invalid wide XML declaration")
    # Only the declaration itself is ASCII: <?xml-stylesheet ...?> may name a file in any script.
    match = XML_ENCODING.match(raw[:raw.index(b"?>") + 2].decode("ascii")) if (
        re.match(rb"<\?xml\s", raw) and b"?>" in raw) else None
    return raw.decode(match[2] if match else "utf-8")


def epub_font(header, size):
    signature = header[:4]
    if signature in (b"wOFF", b"wOF2"):
        minimum = 44 if signature == b"wOFF" else 48
        return (len(header) >= minimum and int.from_bytes(header[8:12], "big") == size
                and int.from_bytes(header[12:14], "big") > 0 and header[14:16] == b"\0\0")
    if signature == b"ttcf":
        count = int.from_bytes(header[8:12], "big")
        return header[4:8] in (b"\0\1\0\0", b"\0\2\0\0") and 0 < count <= (size - 12) // 4
    count = int.from_bytes(header[4:6], "big")
    return signature in (b"\0\1\0\0", b"OTTO", b"true", b"typ1") and 0 < count <= (size - 12) // 16


def epub_binary(raw):
    head = raw[:48]
    return (epub_font(head, len(raw))
            or head.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a",
                                b"II*\0", b"MM\0*", b"\0\0\1\0", b"\0\0\2\0",
                                b"\0\0\0\x0cjP  \r\n\x87\n", b"\x1aE\xdf\xa3", b"OggS\0",
                                b"fLaC", b"MThd\0\0\0\x06", b"\0\0\1\xba", b"\0\0\1\xb3"))
            or (head[:4] == b"RIFF" and head[8:12] in (b"WEBP", b"WAVE", b"AVI "))
            or (head[:4] == b"FORM" and head[8:12] in (b"AIFF", b"AIFC"))
            or (head[:2] == b"BM" and len(head) >= 14 and head[6:10] == b"\0" * 4)
            or (head[4:8] == b"ftyp" and 16 <= int.from_bytes(head[:4], "big") <= len(raw))
            or (head.startswith(b"ID3") and len(head) >= 10 and head[3] in (2, 3, 4)
                and all(byte < 128 for byte in head[6:10]))
            or (len(head) >= 4 and head[0] == 255 and head[1] & 0xe0 == 0xe0
                and head[1] & 0x18 != 8 and head[1] & 6 and head[2] >> 4 not in (0, 15)
                and head[2] & 12 != 12))


class EpubText(HTMLParser):
    def __init__(self, html=False):
        super().__init__(convert_charrefs=True)
        self.html = html
        self.parts = []
        self.root = ""
        self.raw_depth = 0
        self.bodies = dict.fromkeys(RAW_BODIES, 0)
        self.nav_depth = self.head_depth = 0
        self.has_nav = self.outside_nav = False
        self.label_depth = 0
        self.prose = False
        self.characters = 0

    def handle_starttag(self, tag, attrs):
        self.root = self.root or tag
        local = re.split("[}:]", tag)[-1].lower()
        if self.raw_depth:
            self.raw_depth += local in RAW_BODIES
            return
        self.nav_depth += local == "nav"
        self.head_depth += local == "head"
        self.has_nav |= local == "nav"
        self.label_depth += local in LABELS
        if local in BLOCKS:
            self.handle_data("\n")
        for name, value in attrs:
            if name in ("alt", "title") and value:
                self.handle_data(" " + value + " ")
        if local in RAW_BODIES:
            self.bodies[local] += 1
            self.raw_depth = 1
        if self.raw_depth or (self.html and tag == "textarea"):
            self.set_cdata_mode(tag)

    def handle_endtag(self, tag):
        local = re.split("[}:]", tag)[-1].lower()
        if local in RAW_BODIES and self.raw_depth:
            self.raw_depth -= 1
            self.clear_cdata_mode()
        elif not self.raw_depth:
            self.nav_depth -= local == "nav" and self.nav_depth > 0
            self.head_depth -= local == "head" and self.head_depth > 0
            self.label_depth -= local in LABELS and self.label_depth > 0
            if local in BLOCKS:
                self.handle_data("\n")
            if self.cdata_elem == tag:
                self.clear_cdata_mode()

    def handle_data(self, data):
        if self.cdata_elem == "textarea":
            data = unescape(data)
        if not self.raw_depth:
            self.characters += len(data)
            self.parts.append(data)
            self.outside_nav |= not self.nav_depth and not self.head_depth and bool(data.strip())
            self.prose |= not self.label_depth and not self.head_depth and bool(data.strip())

    def skipped_entity(self, name, is_parameter):
        if not is_parameter:
            raise expat.ExpatError("Unresolved entity")

    def parse_marked_section(self, i, report=1):
        try:
            return super().parse_marked_section(i, report)
        except AssertionError:
            self.handle_data("<")
            return i + 1

    def unknown_decl(self, data):
        if data.startswith("CDATA["):
            self.handle_data(data[6:])


def epub_extract(text, deadline):
    result = EpubText()
    if not MARKUP.match(text.lstrip()):
        result.handle_data(text)
        return result
    # XML preserves CDATA and character references exactly. HTMLParser handles
    # HTML void elements, HTML entities and imperfect markup when XML fails.
    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartElementHandler = lambda tag, attrs: result.handle_starttag(tag, attrs.items())
    parser.EndElementHandler = result.handle_endtag
    parser.CharacterDataHandler = result.handle_data
    parser.SkippedEntityHandler = result.skipped_entity
    try:
        for start in range(0, len(text), 64 * 1024):
            remaining(deadline)
            parser.Parse(text[start:start + 64 * 1024], False)
            if result.characters > max(MAX_OUTPUT_BYTES, len(text)):
                raise OutputCap()
        parser.Parse("", True)
    except expat.ExpatError:
        result = EpubText(html=True)
        result.feed(text)
        result.close()
        if result.cdata_elem == "textarea":
            result.handle_data(result.rawdata)
    return result


def epub_name(name):
    # One printable line, with Markdown syntax and control/bidi characters escaped.
    escaped = "".join(ch if ch.isprintable() and ch not in "%#\\<>&*`[]~|"
                      else "".join(f"%{byte:02X}" for byte in ch.encode("utf-8"))
                      for ch in name[:160])
    if len(escaped) > 120 or len(name) > 160:
        return escaped[:100] + "… " + hashlib.sha256(name.encode()).hexdigest()[:12]
    return escaped


def epub_summary(documents, characters, no_text, unread, bodies, notes):
    def names(entries):
        shown = ", ".join(entries[:8])
        return shown + (f", … ({len(entries) - 8} more)" if len(entries) > 8 else "")
    # Unread goes first: the chat shows only the beginning of this summary.
    return (f"EPUB extraction\nUnread members: {len(unread)}"
            + (f", encrypted or not text ({names(unread)})" if unread else "")
            + f"\nDocuments read: {documents}\nCharacters: {characters}\n"
            f"Members with no text: {len(no_text)}" + (f" ({names(no_text)})" if no_text else "")
            + f"\nScript bodies skipped: {bodies['script']}\nStyle bodies skipped: {bodies['style']}\n"
            + (f"Package notes: {names(notes)}\n" if notes else ""))


def epub_package(package, path, members, notes):
    manifest = {}
    for item in package.findall(f"{OPF}manifest/{OPF}item"):
        ident = item.get("id")
        target = epub_target(path, item.get("href"))
        if (target and target not in members) or not ident or ident in manifest:
            notes.add("inconsistent manifest")
        manifest.setdefault(ident, target)
    order = {}
    for ref in package.findall(f"{OPF}spine/{OPF}itemref"):
        target = manifest.get(ref.get("idref"))
        if target in members:
            order.setdefault(members[target], len(order))
        else:
            notes.add("unresolved spine reference")
    if not order:
        notes.add("no readable spine order")
    legacy_nav = {epub_target(path, ref.get("href")) for ref in package.findall(f"{OPF}guide/{OPF}reference")
                  if ref.get("type") == "toc"}
    uid = package.get("unique-identifier")
    identifiers = [node for node in package.findall(f"{OPF}metadata/{DC}identifier")
                   if uid and node.get("id") == uid]
    identifier = "".join(identifiers[0].itertext()).translate(str.maketrans("", "", " \t\r\n")) if (
        len(identifiers) == 1) else ""
    return order, legacy_nav, identifier


def epub_encryption(tree):
    # Anything but the two expected children is a declaration this code cannot read.
    if tree is None or any(child.tag not in (ENC + "EncryptedData", ENC + "EncryptedKey") for child in tree):
        return {EPUB_ENCRYPTION: None}
    targets, visited = {}, set()
    for record in tree.findall(".//" + ENC + "EncryptedData"):
        methods = record.findall(ENC + "EncryptionMethod")
        refs = record.findall(f"{ENC}CipherData/{ENC}CipherReference")
        if not refs:
            targets[EPUB_ENCRYPTION] = None
        for ref in refs:
            visited.add(ref)
            uri = ref.get("URI") or EPUB_ENCRYPTION
            path = epub_target("", uri) or uri
            algorithm = methods[0].get("Algorithm") if len(methods) == len(refs) == 1 else None
            targets[path] = algorithm if path not in targets else None
    if visited != set(tree.iter(ENC + "CipherReference")):
        targets[EPUB_ENCRYPTION] = None
    return targets


def convert_epub(src, md, deadline, result):
    unread, notes = [], set()
    bodies = dict.fromkeys(RAW_BODIES, 0)
    decoded = documents = characters = output_size = 0
    no_text, sections = [], []
    has_content = False
    with open(src, "rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size > EPUB_MAX_ARCHIVE_BYTES:
            raise EpubRefusal("archive_cap")
        with zipfile.ZipFile(stream) as archive:
            infos = archive.infolist()
            total = sum(info.file_size for info in infos)
            if len(infos) > EPUB_MAX_ENTRIES or any(i.filename.count("/") > EPUB_MAX_DEPTH for i in infos):
                raise EpubRefusal("entries_cap")
            if total > EPUB_MAX_UNPACKED_BYTES:
                raise EpubRefusal("unpacked_cap")
            if total > size * EPUB_MAX_RATIO:
                raise EpubRefusal("ratio_cap")
            members, cached = {}, {}
            for info in infos:
                if info.filename in members:
                    notes.add("duplicate member names")
                members.setdefault(info.filename, info)

            def read(info, key=None):
                nonlocal decoded
                remaining(deadline)
                try:
                    if info.flag_bits & 1:
                        raise UnicodeError("Encrypted ZIP entry")
                    raw = archive.read(info)
                    remaining(deadline)
                    if key:
                        header = bytes(byte ^ key[i % len(key)] for i, byte in enumerate(raw[:48]))
                        if not epub_font(header, len(raw)):
                            raise UnicodeError("Unverified encryption target")
                        return None
                    if not raw.startswith(BOMS) and epub_binary(raw):
                        return None
                    value = epub_decode(raw)
                    decoded += len(value) if value.isascii() else len(value.encode("utf-8"))
                    if decoded > EPUB_MAX_UNPACKED_BYTES:
                        raise EpubRefusal("decoded_cap")
                    # Scanned books keep stray controls such as 0x1F for a soft hyphen; one of them must
                    # not refuse a chapter. NUL or a dense scatter still means the bytes are not text.
                    # Count first and stop at the limit: replacing before the decision costs 24 MiB per MiB.
                    limit = len(value) // 100
                    stray = sum(1 for _ in itertools.islice(NOT_TEXT.finditer(value), limit + 1))
                    if "\0" in value or stray > limit:
                        raise UnicodeError("Binary control characters")
                    if stray:
                        value = value.translate(STRAY_TO_SPACE)
                        notes.add("stray control characters replaced by spaces")
                    return value
                except (UnicodeError, LookupError, OSError, zipfile.BadZipFile, RuntimeError, EOFError, zlib.error):
                    return False

            def metadata(path, tag):
                try:
                    info = members[path]
                    if info not in cached:
                        cached[info] = read(info)
                    value = cached[info]
                    tree = ET.fromstring(value) if value and "<!DOCTYPE" not in value else None
                    return tree if tree is not None and tree.tag == tag else None
                except (KeyError, ET.ParseError):
                    return None

            declarations = sum(info.filename == EPUB_ENCRYPTION for info in infos)
            # Two declarations: a reading app may obey the one not checked here.
            encrypted = epub_encryption(metadata(EPUB_ENCRYPTION, OCF + "encryption") if (
                declarations == 1) else None) if declarations else {}
            unread.extend(epub_name(name) for name in encrypted if name not in members)
            container = metadata(EPUB_CONTAINER, OCF + "container")
            paths = [epub_target("", node.get("full-path")) for node in
                     container.findall(f"{OCF}rootfiles/{OCF}rootfile")] if container is not None else []
            if not paths:
                notes.add("missing or unreadable container rootfile")
            if len(paths) > 1:
                notes.add("multiple packages")
            order, legacy_nav, keys = {}, set(), {}
            if paths:
                path = paths[0]
                package = metadata(path, OPF + "package") if path not in encrypted else None
                if package is None:
                    notes.add("missing or unreadable package")
                else:
                    order, legacy_nav, identifier = epub_package(package, path, members, notes)
                    if identifier and encrypted:
                        keys[IDPF_FONT] = hashlib.sha1(identifier.encode()).digest()
                        try:
                            keys[ADOBE_FONT] = uuid.UUID(identifier).bytes
                        except ValueError:
                            pass
            package_paths = set(paths)

            for info in sorted(infos, key=lambda info: order.get(info, len(order))):
                remaining(deadline)
                name = info.filename
                safe = epub_name(name)
                if name in encrypted:
                    key = keys.get(encrypted[name])
                    value = read(info, key) if key and info not in cached else False
                else:
                    value = cached.pop(info) if info in cached else read(info)
                if value is False:
                    unread.append(safe)
                    continue
                text = ""
                if value:
                    parsed = epub_extract(value, deadline)
                    text = "".join(parsed.parts).strip()
                    for kind in bodies:
                        bodies[kind] += parsed.bodies[kind]
                    metadata_only = (name == "mimetype" or name.startswith("META-INF/") or name in package_paths
                                     or parsed.root in (OPF[1:] + "package", "http://www.daisy.org/z3986/2005/ncx/}ncx"))
                    if text and not metadata_only:
                        has_content |= (parsed.outside_nav if parsed.has_nav
                                        else parsed.prose or name not in legacy_nav)
                if text:
                    documents += 1
                    characters += len(text)
                else:
                    no_text.append(safe)
                section = f"## {safe}\n\n{text}\n\n".encode("utf-8")
                output_size += len(section)
                if output_size > MAX_OUTPUT_BYTES:
                    raise OutputCap()
                sections.append(section)
    summary = epub_summary(documents, characters, no_text, unread, bodies, sorted(notes))
    result.update(epub_summary=summary, epub_unread=unread)
    if unread:
        raise EpubRefusal("unread")
    if not has_content:
        raise EpubRefusal("no_text")
    header = (summary + "\n").encode("utf-8")
    if len(header) + output_size > MAX_OUTPUT_BYTES:
        raise OutputCap()
    remaining(deadline)
    with open(md, "wb") as out:
        out.write(header)
        out.writelines(sections)


def output_files(md, media, flags, deadline=None):
    """lstat every entry; never descend into or archive a symlink/special file."""
    files = []
    total = 0
    media_count = 0

    def visit(path, is_media=False):
        nonlocal total, media_count
        if deadline is not None:
            remaining(deadline)
        info = os.lstat(path)
        if stat.S_ISREG(info.st_mode):
            total += info.st_size
            media_count += int(is_media)
            if total > MAX_OUTPUT_BYTES or media_count > MAX_MEDIA_COUNT:
                raise OutputCap()
            files.append(path)
        elif stat.S_ISDIR(info.st_mode) and is_media:
            with os.scandir(path) as entries:
                for entry in entries:
                    visit(entry.path, True)
        elif "convert_skipped_nonregular" not in flags:
            flags.append("convert_skipped_nonregular")

    visit(md)
    if os.path.lexists(media):
        visit(media, True)
    return files, media_count


def valid_md_name(name):
    try:
        size = len(name.encode("utf-8"))
    except UnicodeEncodeError:
        return False
    return (size <= MAX_ARCHIVE_MD_NAME_BYTES
            and len(name) > len(".md") and name.endswith(".md")
            and not any(ch in "/\\\0" or unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp")
                        for ch in name))


def make_archive(md, media, dest, flags, deadline, md_name=None):
    files, media_count = output_files(md, media, flags, deadline)
    root = os.path.dirname(md)
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            remaining(deadline)
            # ZipFile stores non-ASCII entry names as UTF-8 with bit 11 set.
            entry = md_name if path == md and md_name else os.path.relpath(path, root)
            # Stream in bounded chunks and check the common timeout while zipping.
            with open(path, "rb") as src, archive.open(entry, "w") as out:
                while True:
                    remaining(deadline)
                    chunk = src.read(64 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
    remaining(deadline)
    return media_count


def publish_epub(src, outdir, md_name, deadline, result, created):
    src, outdir = os.path.abspath(src), os.path.abspath(outdir)
    os.makedirs(outdir, mode=0o700, exist_ok=True)
    if os.listdir(outdir):
        raise FileExistsError("outdir must be empty")
    stem = safe_stem(src)
    md = os.path.join(outdir, stem + ".md")
    dest = md + ".zip"
    created.extend((md, dest))
    result["tool"] = "stdlib-epub"
    convert_epub(src, md, deadline, result)
    flags = result["flags"]
    if md_name is not None and not valid_md_name(md_name):
        flags.append("convert_invalid_md_name")
        md_name = None
    make_archive(md, os.path.join(outdir, stem + "_md"), dest, flags, deadline, md_name)
    with open(md, "rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    remaining(deadline)
    result.update(ok=True, md=md, zip=dest, md_sha256=digest, md_bytes=os.stat(md).st_size)
    return result


def convert(src, kind, outdir, md_name=None):
    result = {"ok": False, "md": "", "zip": "", "tool": "",
              "md_sha256": "", "md_bytes": 0, "media_count": 0, "flags": []}
    flags = result["flags"]
    created = []
    deadline = time.monotonic() + CONVERT_TIMEOUT
    subreaper = False
    try:
        if kind == "epub":
            return publish_epub(src, outdir, md_name, deadline, result, created)
        become_subreaper()
        subreaper = True
        _, proc_errors = descendants(time.monotonic() + SCAN_TIMEOUT)
        if proc_errors:
            raise CleanupUnknown()  # Fail before tools if /proc is incomplete.
        if kind not in ("pdf", "docx", "html"):
            raise ValueError("unknown kind")
        src, outdir = os.path.abspath(src), os.path.abspath(outdir)
        os.makedirs(outdir, mode=0o700, exist_ok=True)
        if os.listdir(outdir):
            raise FileExistsError("outdir must be empty")
        stem = safe_stem(src)
        md = os.path.join(outdir, stem + ".md")
        media = os.path.join(outdir, stem + "_md")
        dest = os.path.join(outdir, stem + ".md.zip")
        tools = ("pdftotext", "pdfimages") if kind == "pdf" else ("pandoc",)
        result["tool"] = "+".join(tools)
        for tool in tools:
            if shutil.which(tool) is None:
                flags.append("convert_tool_missing:" + tool)
        if flags:
            return result
        created = [md, media, dest]
        if kind == "docx":
            # Check declared expanded media size before invoking a ZIP parser.
            # Still validate actual parser output below; metadata is untrusted.
            with zipfile.ZipFile(src) as docx:
                images = [i for i in docx.infolist() if i.filename.startswith("word/media/")
                          and not i.is_dir()]
                if (sum(i.file_size for i in images) > MAX_OUTPUT_BYTES
                        or len(images) > MAX_MEDIA_COUNT):
                    raise OutputCap()
            codes = [run_tool(["pandoc", "-f", "docx", "-t", "gfm", "--sandbox",
                               "--extract-media=" + stem + "_md", "-o", md, src], outdir, deadline)]
        elif kind == "html":
            codes = [run_tool(["pandoc", "-f", "html", "-t", "gfm", "--sandbox",
                               "-o", md, src], outdir, deadline)]
        else:
            os.mkdir(media, mode=0o700)
            codes = [run_tool(["pdftotext", "-layout", "-l", str(MAX_PAGES), src, md],
                              outdir, deadline)]
            codes.append(run_tool(["pdfimages", "-png", "-l", str(MAX_PAGES), src,
                                   os.path.join(media, "img")], outdir, deadline))
        # Stop all remaining parser processes before inspecting their output.
        reap_descendants()
        # Preserve the output-cap diagnosis on partial oversized output, but do
        # not misreport a failed tool as a missing file.
        if os.path.lexists(md):
            files, _ = output_files(md, media, flags, deadline)
        else:
            files = []
        if any(codes):
            raise subprocess.CalledProcessError(next(c for c in codes if c), tools)
        if md not in files or os.stat(md).st_size == 0:
            raise NoOutput()
        if kind == "pdf":
            with open(md, "a", encoding="utf-8") as out:
                for path in sorted(files):
                    if path != md:
                        link = os.path.relpath(path, outdir).replace(os.sep, "/")
                        out.write(f"\n\n![{os.path.basename(path)}]({link})\n")
        if md_name is not None and not valid_md_name(md_name):
            flags.append("convert_invalid_md_name")
            md_name = None
        count = make_archive(md, media, dest, flags, deadline, md_name)
        with open(md, "rb") as stream:
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(64 * 1024), b""):
                remaining(deadline)
                digest.update(chunk)
        remaining(deadline)
        result.update(ok=True, md=md, zip=dest, md_sha256=digest.hexdigest(),
                      md_bytes=os.stat(md).st_size, media_count=count)
    except SubreaperUnavailable:
        flags.append("convert_subreaper_unavailable")
    except CleanupUnknown:
        flags.append("convert_cleanup_unknown")
    except NoOutput:
        flags.append("convert_no_output")
    except (ConvertTimeout, subprocess.TimeoutExpired):
        flags.append("convert_timeout")
    except OutputCap:
        flags.append("convert_output_cap")
    except EpubRefusal as exc:
        flags.append("convert_epub_" + str(exc))
    except Exception as exc:
        flags.append("convert_error:" + type(exc).__name__)
    finally:
        if subreaper:
            try:
                reap_descendants()
            except Exception as exc:
                result.update(ok=False, md="", zip="", md_sha256="", md_bytes=0, media_count=0)
                flag = ("convert_cleanup_unknown" if isinstance(exc, CleanupUnknown)
                        else "convert_cleanup_error:" + type(exc).__name__)
                if flag not in flags:
                    flags.append(flag)
        if not result["ok"]:
            for path in created:
                if os.path.isdir(path) and not os.path.islink(path):
                    shutil.rmtree(path, ignore_errors=True)
                else:
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
    return result


def main():
    if len(sys.argv) in (4, 5):
        if sys.argv[2] == "epub":
            def expire(signum, frame):
                raise ConvertTimeout()

            signal.signal(signal.SIGALRM, expire)
            signal.alarm(CONVERT_TIMEOUT)
        result = convert(*sys.argv[1:])
        if sys.argv[2] == "epub":
            signal.alarm(0)
    else:
        result = {"ok": False, "md": "", "zip": "", "tool": "", "md_sha256": "",
                  "md_bytes": 0, "media_count": 0, "flags": ["convert_error:ValueError"]}
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
