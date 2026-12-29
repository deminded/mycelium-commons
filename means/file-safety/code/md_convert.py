#!/usr/bin/env python3
"""Disposable PDF/DOCX/HTML/EPUB -> Markdown converter; stdout is exactly one JSON.

Run as fs-triage, never in the intake process holding the bot token. outdir
must be a private, empty directory. Parsers inherit the uid's network policy.
"""
import codecs
import ctypes
import hashlib
from html import unescape
from html.parser import HTMLParser
import json
import os
import re
import resource
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET
from xml.parsers import expat
import zipfile
import zlib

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

# Mirror the static gate's ZIP ceilings without importing the intake checker.
EPUB_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
EPUB_MAX_ENTRIES = 10_000
EPUB_MAX_UNPACKED_BYTES = 500 * 1024 * 1024
EPUB_MAX_RATIO = 100
# Bound the control trees in RAM and the anonymous chapter input on the work tmpfs.
EPUB_MAX_XML_BYTES = 8 * 1024 * 1024
EPUB_MAX_DOCUMENT_BYTES = 50 * 1024 * 1024
EPUB_CONTAINER = "META-INF/container.xml"
EPUB_ENCRYPTION = "META-INF/encryption.xml"
OCF = "{urn:oasis:names:tc:opendocument:xmlns:container}"
OPF = "{http://www.idpf.org/2007/opf}"
DC = "{http://purl.org/dc/elements/1.1/}"
XMLENC = "{http://www.w3.org/2001/04/xmlenc#}"
EPUB_HTML_TYPES = {"application/xhtml+xml", "text/html"}
SVG_TYPE = "image/svg+xml"
EPUB_DOCUMENT_SUFFIXES = (".xhtml", ".xht", ".xhtm", ".html", ".htm", ".svg")
EPUB_DOCUMENT_ROOTS = {"http://www.w3.org/1999/xhtml html", "http://www.w3.org/2000/svg svg"}
EPUB_BINARY_TYPES = {
    "application/font-sfnt", "application/font-woff", "application/pdf",
    "application/vnd.ms-opentype", "application/x-font-opentype", "application/x-font-truetype",
    "font/otf", "font/ttf", "font/woff", "font/woff2",
    "image/apng", "image/avif", "image/bmp", "image/gif", "image/jpeg",
    "image/png", "image/tiff", "image/webp",
    "audio/aac", "audio/mp4", "audio/mpeg", "audio/ogg", "audio/wav",
    "video/mp4", "video/mpeg", "video/ogg", "video/webm",
}
EPUB_FONT_SUFFIXES = (".otf", ".ttf", ".woff", ".woff2")
EPUB_FONT_OBFUSCATION = {"http://www.idpf.org/2008/embedding", "http://ns.adobe.com/pdf/enc#RC"}
EPUB_XML_ENCODING = re.compile(rb"""^<\?xml\s+[^?]*?\bencoding\s*=\s*(['"])([\w.-]+)\1""")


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


class EpubRefusal(Exception):
    pass


class EpubXMLTree(ET.TreeBuilder):
    def doctype(self, name, public_id, system_id):
        # Neither external lookups nor internal entity expansion belong in EPUB control XML.
        raise EpubRefusal("xml_dtd")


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


def run_tool(args, outdir, deadline, *, stdin=None, stdout=subprocess.DEVNULL):
    # A separate process group is killed on cap/timeout, before subreaper cleanup.
    remaining(deadline)
    proc = subprocess.Popen(
        args, cwd=outdir, stdin=stdin, stdout=stdout, stderr=subprocess.DEVNULL,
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


def html_command():
    return ["pandoc", "-f", "html", "-t", "gfm", "--sandbox"]


def epub_path(base, href):
    # Resolve URI references once, within the archive's root, using case-sensitive ZIP names.
    try:
        uri = urlsplit(href)
        path = unquote(uri.path, errors="strict")
    except ValueError as exc:
        raise EpubRefusal("path") from exc
    if (uri.scheme or uri.netloc or not path or path.startswith("/")
            or "\\" in path or any(ord(ch) < 32 for ch in href + path)):
        raise EpubRefusal("path")
    parts = base.split("/") if base else []
    for part in path.split("/"):
        if part == "..":
            if not parts:
                raise EpubRefusal("path")
            parts.pop()
        elif part != ".":
            parts.append(part)
    return "/".join(parts)


def epub_members(archive, archive_size, deadline):
    infos = archive.infolist()
    if len(infos) > EPUB_MAX_ENTRIES:
        raise EpubRefusal("entry_cap")
    unpacked = sum(info.file_size for info in infos)
    if unpacked > EPUB_MAX_UNPACKED_BYTES:
        raise EpubRefusal("unpacked_cap")
    if unpacked > EPUB_MAX_RATIO * archive_size:
        raise EpubRefusal("ratio_cap")
    members = {}
    for info in infos:
        remaining(deadline)
        # EPUB only uses stored/deflated members, which bound decompressor memory.
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise EpubRefusal("broken")
        name = info.filename.removesuffix("/")
        if (info.orig_filename != info.filename or "\\" in name
                or any(part in ("", ".", "..") for part in name.split("/"))):
            raise EpubRefusal("path")
        if name in members:
            raise EpubRefusal("broken")
        members[name] = info
    return {name: info for name, info in members.items() if not info.is_dir()}


def epub_xml(archive, member, deadline):
    remaining(deadline)
    if member.flag_bits & 1:
        raise EpubRefusal("encrypted")
    if member.file_size > EPUB_MAX_XML_BYTES:
        raise EpubRefusal("xml_cap")
    root = ET.fromstring(archive.read(member), parser=ET.XMLParser(target=EpubXMLTree()))
    remaining(deadline)
    return root


def epub_rendition(archive, members, opf_path, documents, ancillary, binary, listed, deadline):
    opf = epub_xml(archive, members[opf_path], deadline)
    metadata = opf.find(OPF + "metadata")
    manifest = opf.findall(f"{OPF}manifest/{OPF}item")
    spine = opf.findall(f"{OPF}spine/{OPF}itemref")
    if opf.tag != OPF + "package" or metadata is None or not manifest or not spine:
        raise EpubRefusal("broken")
    titles = ["".join(node.itertext()).strip() for node in metadata.findall(DC + "title")]
    descriptions = ["".join(node.itertext()).strip() for node in metadata.findall(DC + "description")]
    spine_ids = [item.attrib["idref"] for item in spine]
    in_spine = set(spine_ids)
    base = opf_path.rpartition("/")[0]
    paths = {}
    for item in manifest:
        remaining(deadline)
        ident = item.attrib["id"]
        if not ident or ident in paths:
            raise EpubRefusal("broken")
        media = item.attrib["media-type"].lower()
        required = media in EPUB_HTML_TYPES or (media == SVG_TYPE and ident in in_spine)
        href = item.attrib["href"]
        try:
            path = epub_path(base, href)
        except EpubRefusal:
            if required:
                raise
            path = None
        if required and path not in members:
            raise EpubRefusal("broken")
        paths[ident] = path
        if path not in members:
            continue
        listed.add(path)
        if media in EPUB_HTML_TYPES or media == SVG_TYPE:
            documents.add(path)
            if "nav" in item.get("properties", "").split():
                ancillary.add(path)
        elif media in EPUB_BINARY_TYPES:
            binary.add(path)
    for ref in opf.findall(f"{OPF}guide/{OPF}reference"):
        if ref.get("type") in {"toc", "title-page"}:
            try:
                ancillary.add(epub_path(base, ref.attrib["href"]))
            except EpubRefusal:
                pass  # The optional guide only labels documents already found in the archive.
    return titles, descriptions, [paths[ident] for ident in spine_ids]


def epub_package(archive, members, deadline):
    mimetype = members["mimetype"]
    if mimetype.flag_bits & 1:
        raise EpubRefusal("encrypted")
    mime = b"application/epub+zip"
    if mimetype.file_size != len(mime) or archive.read(mimetype) != mime:
        raise EpubRefusal("broken")
    container = epub_xml(archive, members[EPUB_CONTAINER], deadline)
    rootfiles = container.findall(f"{OCF}rootfiles/{OCF}rootfile")
    if container.tag != OCF + "container" or not rootfiles:
        raise EpubRefusal("broken")
    packages = dict.fromkeys(epub_path("", item.attrib["full-path"]) for item in rootfiles)
    documents = {name for name in members if name.lower().endswith(EPUB_DOCUMENT_SUFFIXES)}
    ancillary, binary = set(), set()
    listed = set(packages) | {EPUB_CONTAINER, EPUB_ENCRYPTION, "mimetype"}
    book_titles = set()
    for index, path in enumerate(packages):
        titles, descriptions, spine = epub_rendition(
            archive, members, path, documents, ancillary, binary, listed, deadline)
        book_titles.update(" ".join(title.split()) for title in titles)
        if index == 0:
            if not any(titles):
                raise EpubRefusal("broken")
            metadata = [text for text in titles + descriptions if text]
            first_spine = spine

    for name, member in members.items():
        if (name not in listed and name not in documents and not member.flag_bits & 1
                and epub_document_root(archive, member, deadline)):
            documents.add(name)
    epub_check_encryption(archive, members, documents, binary, deadline)
    ordered = dict.fromkeys(path for path in first_spine if path in documents)
    extra = [name for name in members if name in documents and name not in ordered]
    return metadata, ordered, extra, ancillary, book_titles


def epub_check_encryption(archive, members, documents, binary, deadline):
    if any(member.flag_bits & 1 and (name in documents or name not in binary)
           for name, member in members.items()):
        raise EpubRefusal("encrypted")
    if EPUB_ENCRYPTION not in members:
        return
    encryption = epub_xml(archive, members[EPUB_ENCRYPTION], deadline)
    entries = list(encryption.iter(XMLENC + "EncryptedData"))
    if encryption.tag != OCF + "encryption" or not entries:
        raise EpubRefusal("broken")
    for entry in entries:
        remaining(deadline)
        refs = entry.findall(f"{XMLENC}CipherData/{XMLENC}CipherReference")
        if len(refs) != 1:
            raise EpubRefusal("broken")
        target = epub_path("", refs[0].attrib["URI"])
        if target not in members:
            raise EpubRefusal("broken")
        method = entry.find(XMLENC + "EncryptionMethod")
        font = (target.lower().endswith(EPUB_FONT_SUFFIXES) and method is not None
                and method.get("Algorithm") in EPUB_FONT_OBFUSCATION)
        if target in documents or (target not in binary and not font):
            raise EpubRefusal("encrypted")


def epub_encoding(prefix):
    for signatures, encoding in (
        ((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE), "utf-32"),
        ((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE), "utf-16"),
        ((codecs.BOM_UTF8,), "utf-8-sig"),
        ((b"<\0\0\0",), "utf-32-le"),
        ((b"\0\0\0<",), "utf-32-be"),
        ((b"<\0?\0",), "utf-16-le"),
        ((b"\0<\0?",), "utf-16-be"),
    ):
        if prefix.startswith(signatures):
            return encoding
    declaration = EPUB_XML_ENCODING.match(prefix)
    return declaration[2].decode("ascii") if declaration else "utf-8"


def epub_text_chunks(archive, member, deadline, *, probe=False):
    with archive.open(member) as stream:
        remaining(deadline)
        chunk = stream.read(64 * 1024)
        encoding = epub_encoding(chunk)
        try:
            # Reject byte transforms offered by the codecs registry.
            b"".decode(encoding)
            decoder = codecs.getincrementaldecoder(encoding)("replace" if probe else "strict")
        except LookupError:
            if not probe:
                raise
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
        while chunk:
            yield decoder.decode(chunk)
            remaining(deadline)
            chunk = stream.read(64 * 1024)
        yield decoder.decode(b"", final=True)


def epub_document_root(archive, member, deadline):
    class FoundRoot(Exception):
        pass

    def start(name, attrs):
        raise FoundRoot(name)

    # Stop before parsing the body. Expat's external/parameter entity loading stays disabled.
    parser = expat.ParserCreate(namespace_separator=" ")
    parser.StartElementHandler = start
    try:
        for chunk in epub_text_chunks(archive, member, deadline, probe=True):
            parser.Parse(chunk, False)
    except FoundRoot as found:
        return found.args[0] in EPUB_DOCUMENT_ROOTS
    except (expat.ExpatError, UnicodeError, LookupError):
        pass
    return False


class EpubText(HTMLParser):
    # Match the HTML reader's treatment of head, scripts, styles and comments.
    # CSS and hidden/aria-hidden attributes do not suppress text in that reader.
    ignored = {"head", "script", "style", "title", "desc", "defs", "metadata"}
    blocks = set(("address article aside blockquote body br caption dd div dl dt figcaption figure footer form "
                  "h1 h2 h3 h4 h5 h6 header hr li main nav ol p pre section svg table td text textarea th tr ul").split())
    void = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
            "param", "source", "track", "wbr"}

    def __init__(self, book_titles):
        super().__init__()
        self.book_titles = book_titles
        self.parts = []
        self.fragments = []
        self.chapter_text = False
        self.root = None
        self.suppressed = self.ancillary = 0
        self.scopes = {}

    def flush(self):
        text = " ".join("".join(self.parts).split())
        self.parts.clear()
        if text:
            self.fragments.append(text)
            self.chapter_text |= not self.ancillary and text not in self.book_titles

    def handle_starttag(self, tag, attrs):
        tag = tag.rsplit(":", 1)[-1]
        if self.root is None:
            self.root = tag
        attrs = dict(attrs)
        suppressed = tag in self.ignored
        ancillary = (tag == "nav"
                     or bool({"titlepage", "toc"} & set((attrs.get("epub:type") or "").split()))
                     or bool({"title", "subtitle", "author", "titlepage"} & set((attrs.get("class") or "").split())))
        if tag in self.blocks or suppressed or ancillary:
            self.flush()
        if tag not in self.void and (suppressed or ancillary or tag in self.scopes):
            self.scopes.setdefault(tag, []).append((suppressed, ancillary))
            self.suppressed += suppressed
            self.ancillary += ancillary

    def handle_endtag(self, tag):
        tag = tag.rsplit(":", 1)[-1]
        if tag in self.blocks or tag in self.scopes:
            self.flush()
        if tag in self.scopes:
            suppressed, ancillary = self.scopes[tag].pop()
            self.suppressed -= suppressed
            self.ancillary -= ancillary
            if not self.scopes[tag]:
                del self.scopes[tag]

    def handle_data(self, data):
        if not self.suppressed:
            self.parts.append(data)

    def unknown_decl(self, data):
        if data.startswith("CDATA["):
            self.handle_data(data.removeprefix("CDATA["))


def epub_missing_text(fragments, markdown, deadline):
    # Compare prose in order, excluding HTML attributes and Markdown link destinations.
    # The bounded lookahead allows wrapping and markup. Ambiguous matches preserve source text.
    markdown = re.sub(r"(?<=\])\((?:\\.|[^()\\\n]|\([^()\n]*\))*\)", "", markdown)
    markdown = re.sub(r"<!--[^<]*?-->", "", markdown)
    markdown = re.sub(r"(?<!\\)</?([a-zA-Z][\w:-]*)(?:\s[^<>]*?)?\s*/?>",
                      lambda match: " " if match[1].lower() in EpubText.blocks else "", markdown)
    markdown = re.sub(r"(?m)^[ \t]*(?:(?:> ?)+|#{1,6} |(?:[-*+]|\d+[.)]) +)", "", markdown)
    markdown = re.sub(r"\\(.)|[*\x60]|~~|(?<!\w)_|_(?!\w)", lambda match: match[1] or "", markdown)
    markdown = " " + " ".join(unescape(markdown).split()) + " "
    offset = 0
    for fragment in fragments:
        remaining(deadline)
        key = " " + fragment + " "
        position = markdown.find(key, offset, offset + max(4096, 2 * len(key)))
        if position == -1:
            yield fragment
        else:
            offset = position + len(key) - 1


def epub_document(archive, member, out, outdir, deadline, budget, book_titles):
    if member.file_size > EPUB_MAX_DOCUMENT_BYTES:
        raise EpubRefusal("document_cap")
    text = EpubText(book_titles)
    # Pandoc gets normalized UTF-8 on stdin without exposing archive paths.
    with tempfile.TemporaryFile(dir=outdir) as source:
        for chunk in epub_text_chunks(archive, member, deadline):
            if "\0" in chunk:
                raise EpubRefusal("broken")
            data = chunk.encode("utf-8")
            if source.tell() + len(data) > EPUB_MAX_DOCUMENT_BYTES:
                raise EpubRefusal("document_cap")
            source.write(data)
            text.feed(chunk)
        text.close()
        text.flush()
        if text.root == "svg" and not text.fragments:
            return 0, 0, False
        size = source.tell()
        if size > budget:
            raise EpubRefusal("unpacked_cap")
        source.seek(0)
        start = out.tell()
        code = run_tool(html_command(), outdir, deadline, stdin=source, stdout=out)
        if code:
            if out.tell() >= MAX_OUTPUT_BYTES:
                raise OutputCap()
            return code, size, False
        end = out.tell()
        out.seek(start)
        markdown = out.read(end - start).decode("utf-8")
        missing = epub_missing_text(text.fragments, markdown, deadline)
        for index, fragment in enumerate(missing):
            if index == 0:
                out.write(b"\n\n## EPUB text recovered from source\n")
            literal = re.sub(r"([\\\x60*_\[\]<>#~|!&])", r"\\\1", fragment)
            out.write(("\n" + literal + "\n").encode("utf-8"))
            if out.tell() > MAX_OUTPUT_BYTES:
                raise OutputCap()
        return 0, size, text.chapter_text


def convert_epub(src, md, outdir, deadline):
    remaining(deadline)
    with open(src, "rb") as source:
        archive_size = os.fstat(source.fileno()).st_size
        if archive_size > EPUB_MAX_ARCHIVE_BYTES:
            raise EpubRefusal("archive_cap")
        try:
            with zipfile.ZipFile(source) as archive:
                members = epub_members(archive, archive_size, deadline)
                metadata, ordered, extra, ancillary, book_titles = epub_package(archive, members, deadline)
                budget = EPUB_MAX_UNPACKED_BYTES
                chapter_text = False
                with open(md, "w+b", buffering=0) as out:
                    out.write("\n\n".join(metadata).encode("utf-8"))
                    for heading, names in ((b"", ordered), (b"\n\n## Additional EPUB documents", extra)):
                        if names:
                            out.write(heading)
                        for name in names:
                            out.write(b"\n\n")
                            code, size, has_text = epub_document(
                                archive, members[name], out, outdir, deadline, budget, book_titles)
                            if code:
                                return code
                            budget -= size
                            chapter_text |= has_text and name not in ancillary
                    if not chapter_text:
                        raise EpubRefusal("no_text")
        except (ET.ParseError, LookupError, ValueError, EOFError, zipfile.BadZipFile, zlib.error) as exc:
            raise EpubRefusal("broken") from exc
    return 0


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


def convert(src, kind, outdir, md_name=None):
    result = {"ok": False, "md": "", "zip": "", "tool": "",
              "md_sha256": "", "md_bytes": 0, "media_count": 0, "flags": []}
    flags = result["flags"]
    created = []
    deadline = time.monotonic() + CONVERT_TIMEOUT
    subreaper = False
    try:
        become_subreaper()
        subreaper = True
        _, proc_errors = descendants(time.monotonic() + SCAN_TIMEOUT)
        if proc_errors:
            raise CleanupUnknown()  # Fail before tools if /proc is incomplete.
        if kind not in ("pdf", "docx", "html", "epub"):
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
            codes = [run_tool(html_command() + ["-o", md, src], outdir, deadline)]
        elif kind == "epub":
            codes = [convert_epub(src, md, outdir, deadline)]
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
        result = convert(*sys.argv[1:])
    else:
        result = {"ok": False, "md": "", "zip": "", "tool": "", "md_sha256": "",
                  "md_bytes": 0, "media_count": 0, "flags": ["convert_error:ValueError"]}
    print(json.dumps(result, ensure_ascii=True))


if __name__ == "__main__":
    main()
