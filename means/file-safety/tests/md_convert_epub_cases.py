#!/usr/bin/env python3
"""Offline EPUB conversion cases. Pass case names to run a subset."""
import codecs
import contextlib
from functools import lru_cache
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback
from unittest import mock
import warnings
import zipfile

import md_convert_cases as base
import triage_reader as reader

mc = base.mc
MIME = "application/epub+zip"
OPF_PATH = "OPS/Package/book.opf"
CONTAINER = f"""<container xmlns="urn:oasis:names:tc:opendocument:xmlns:container" version="1.0">
  <rootfiles><rootfile full-path="{OPF_PATH}" media-type="application/oebps-package+xml"/></rootfiles>
</container>"""


def html(body):
    return f'<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Page</title></head><body>{body}</body></html>'


def make_book(root, *, version="3.0", container=CONTAINER,
              manifest=None, spine='<itemref idref="chapter"/>', spine_attributes="", files=(), chapter=None):
    if manifest is None:
        manifest = '<item id="chapter" href="start.xhtml" media-type="application/xhtml+xml"/>'
    if chapter is None:
        chapter = html("<p>Opening chapter</p>")
    modified = '<meta property="dcterms:modified">2026-01-01T00:00:00Z</meta>' if version == "3.0" else ""
    opf = f"""<package xmlns="http://www.idpf.org/2007/opf" version="{version}" unique-identifier="id">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:identifier id="id">urn:epub-test</dc:identifier><dc:language>en</dc:language>
    <dc:title>Book title</dc:title><dc:description>Book &amp; description</dc:description>{modified}
  </metadata>
  <manifest>{manifest}</manifest>
  <spine{spine_attributes}>{spine}</spine>
</package>"""
    path = root / "book.epub"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("mimetype", MIME)
        archive.writestr("META-INF/container.xml", container)
        archive.writestr(OPF_PATH, opf)
        archive.writestr("OPS/Package/start.xhtml", chapter)
        for name, data in files:
            archive.writestr(name, data)
    return path


def echo_html(args, outdir, deadline, *, stdin, stdout):
    # Assertions pin the shared HTML reader and the absence of member paths on argv or disk.
    assert args == ["pandoc", "-f", "html", "-t", "gfm", "--sandbox"], args
    assert {path.name for path in Path(outdir).iterdir()} == {"book.md"}
    stdout.write(stdin.read())
    return 0


def convert(path, *, limits=None, tool=echo_html):
    outdir = path.parent / "out"
    with mock.patch.object(mc.shutil, "which", return_value="pandoc"), \
            mock.patch.object(mc, "run_tool", side_effect=tool) as run, \
            mock.patch.multiple(mc, **limits) if limits else contextlib.nullcontext():
        result = mc.convert(str(path), "epub", str(outdir))
    return result, run


def refuse(path, flag, *, limits=None, parser_called=False):
    result, run = convert(path, limits=limits)
    assert not result["ok"] and result["flags"] == [flag], result
    assert not result["md"] and not result["zip"], result
    assert not list((path.parent / "out").iterdir())
    assert run.called == parser_called, run.call_count


def order(root, version):
    manifest = """
      <item id="chapter" href="start.xhtml" media-type="application/xhtml+xml"/>
      <item id="first" href="../Text/First%20%C3%A9%25.xhtml" media-type="application/xhtml+xml"/>
      <item id="extra" href="appendix" media-type="text/html"/>"""
    spine = '<itemref idref="first"/><itemref idref="chapter" linear="no"/>'
    files = (
        ("cover.HTM", html("Unlisted appendix")),
        ("OPS/Text/First é%.xhtml", html("First in spine")),
        ("OPS/Package/appendix", html("Extensionless appendix")),
    )
    if version == "2.0":
        manifest += '<item id="toc" href="toc.ncx" media-type="application/x-dtbncx+xml"/>'
        files += (("OPS/Package/toc.ncx", """<ncx xmlns="http://www.daisy.org/z3986/2005/ncx/" version="2005-1">
          <head><meta name="dtb:uid" content="urn:epub-test"/></head>
          <docTitle><text>Book title</text></docTitle>
          <navMap><navPoint id="p1" playOrder="1"><navLabel><text>First</text></navLabel>
          <content src="../Text/First%20%C3%A9%25.xhtml"/></navPoint></navMap></ncx>"""),)
    else:
        manifest += '<item id="nav" href="nav.xhtml" properties="nav" media-type="application/xhtml+xml"/>'
        nav = html('<nav xmlns:epub="http://www.idpf.org/2007/ops" epub:type="toc">'
                   '<ol><li><a href="start.xhtml">Navigation page</a></li></ol></nav>')
        files += (("OPS/Package/nav.xhtml", nav),)
    path = make_book(root, version=version, container=CONTAINER.replace("book.opf", "book%2Eopf"),
                     manifest=manifest, spine=spine, spine_attributes=' toc="toc"' if version == "2.0" else "",
                     files=files)
    result, run = convert(path)
    base.check_success(result, "First in spine")
    text = Path(result["md"]).read_text(encoding="utf-8")
    markers = ["Book title", "Book & description", "First in spine", "Opening chapter",
               "## Additional EPUB documents", "Unlisted appendix", "Extensionless appendix"]
    if version == "3.0":
        markers.append("Navigation page")
    offsets = [text.index(marker) for marker in markers]
    assert text.startswith(markers[0]) and offsets == sorted(offsets), text
    assert all(text.count(marker) == 1 for marker in markers), text
    assert run.call_count == (4 if version == "2.0" else 5), run.call_count
    assert result["tool"] == "pandoc" and result["media_count"] == 0, result


def hidden_and_links(root):
    base.require("pandoc")
    local = root / "local-secret.txt"
    local.write_text("LOCAL_FILE_CONTENT_SHOULD_NEVER_BE_READ")
    chapter = html(
        f'<p>Visible chapter</p><p hidden>Hidden attribute text</p>'
        f'<div style="display:none">Hidden CSS text</div><!-- Comment text -->'
        f'<script>Script text</script><img src="{local.as_uri()}" alt="local link"/>'
        f'<img src="https://example.invalid/x.png" alt="remote link"/>'
    )
    path = make_book(root, chapter=chapter)
    standalone = root / "standalone.html"
    standalone.write_text(chapter, encoding="utf-8")
    epub = base.cli(path, "epub", root / "epub-out")
    direct = base.cli(standalone, "html", root / "html-out")
    base.check_success(epub, "Visible chapter")
    base.check_success(direct, "Visible chapter")
    text = Path(epub["md"]).read_text(encoding="utf-8")
    assert text.removeprefix("Book title\n\nBook & description\n\n") == Path(direct["md"]).read_text(encoding="utf-8")
    assert local.read_text() not in text and epub["media_count"] == 0, epub


def utf16(root):
    base.require("pandoc")
    chapter = '<?xml version="1.0" encoding="utf-16"?>' + html("<p>Chapitre écrit en UTF-16</p>")
    path = make_book(root, chapter=codecs.BOM_UTF16_BE + chapter.encode("utf-16-be"), files=(
        ("extra.xhtml", html("<p>Appendice éloigné</p>").encode("utf-16")),
    ))
    result = base.cli(path, "epub", root / "out")
    base.check_success(result, "Chapitre écrit en UTF-16")
    text = Path(result["md"]).read_text(encoding="utf-8")
    assert "Appendice éloigné" in text and "\0" not in text, text


def encryption(target):
    return f"""<encryption xmlns="urn:oasis:names:tc:opendocument:xmlns:container"
                xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
      <enc:EncryptedData><enc:EncryptionMethod Algorithm="http://www.idpf.org/2008/embedding"/>
        <enc:CipherData><enc:CipherReference URI="{target}"/></enc:CipherData>
      </enc:EncryptedData>
    </encryption>"""


def encrypted(root, supplementary=False):
    target = "OPS/Package/extra%20page.xhtml" if supplementary else "OPS/Package/start.xhtml"
    path = make_book(root, files=(("OPS/Package/extra page.xhtml", html("Extra")),
                                ("META-INF/encryption.xml", encryption(target))))
    refuse(path, "convert_epub_encrypted")


def font_only(root):
    path = make_book(root, files=(("OPS/font.woff", b"obfuscated font bytes"),
                                ("META-INF/encryption.xml", encryption("OPS/font.woff"))))
    result, _ = convert(path)
    base.check_success(result, "Opening chapter")


def duplicate(root):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        path = make_book(root, files=(("OPS/Package/start.xhtml", html("Duplicate")),))
    refuse(path, "convert_epub_broken")


def zip_encrypted(root):
    original = zipfile.ZipFile.infolist

    def listing(archive):
        infos = original(archive)
        for info in infos:
            if info.filename.endswith("start.xhtml"):
                info.flag_bits |= 1
        return infos

    path = make_book(root)
    with mock.patch.object(zipfile.ZipFile, "infolist", listing):
        refuse(path, "convert_epub_encrypted")


def entity(root):
    local = root / "private.dtd"
    local.write_text("<!ELEMENT container ANY>")
    document = f'<!DOCTYPE container SYSTEM "{local.as_uri()}">' + CONTAINER
    refuse(make_book(root, container=document.encode("utf-16")), "convert_epub_xml_dtd")


def unsafe_href(root, href):
    manifest = f'<item id="chapter" href="{href}" media-type="application/xhtml+xml"/>'
    refuse(make_book(root, manifest=manifest), "convert_epub_path")


def clip_at_reader(root):
    chapter = html("HEAD " + "x" * reader.MAX_CHARS + " MIDDLE " + "y" * reader.MAX_CHARS + " TAIL")
    path = make_book(root, chapter=chapter)
    result, _ = convert(path)
    base.check_success(result, "MIDDLE")
    reply = {"summary": "preview", "flags": []}
    with mock.patch.object(sys, "argv", ["triage_reader.py", result["md"]]), \
            mock.patch.object(reader, "call_model", return_value=(json.dumps(reply), "stop")) as model, \
            contextlib.redirect_stdout(io.StringIO()) as output:
        assert reader.main() == 0
    content = model.call_args.args[0]
    assert "HEAD" in content and "TAIL" in content and "MIDDLE" not in content
    assert "\n...[TRUNCATED]...\n" in content
    assert json.loads(output.getvalue()) == reply


def cumulative_output_cap(root):
    path = make_book(root, chapter=html("A" * 80), files=(("extra.html", html("B" * 80)),))
    cap = 320
    result, run = convert(path, limits={"MAX_OUTPUT_BYTES": cap})
    assert run.call_count == 2, run.call_count
    assert not result["ok"] and result["flags"] == ["convert_output_cap"], result
    assert not list((root / "out").iterdir())


def ratio_cap(root):
    repeated = zipfile.ZipInfo("repeat.bin")
    repeated.compress_type = zipfile.ZIP_DEFLATED
    path = make_book(root, files=((repeated, b"x" * 250_000),))
    refuse(path, "convert_epub_ratio_cap")


def unsupported_compression(root):
    member = zipfile.ZipInfo("extra.html")
    member.compress_type = zipfile.ZIP_BZIP2
    path = make_book(root, files=((member, html("Unsupported compression")),))
    refuse(path, "convert_epub_broken")


def chapter_preflight_cap(root):
    path = make_book(root)
    real_open = zipfile.ZipFile.open
    opened = []

    def open_member(archive, name, *args, **kwargs):
        if isinstance(name, zipfile.ZipInfo) and name.filename.endswith("start.xhtml"):
            opened.append(name.filename)
        return real_open(archive, name, *args, **kwargs)

    with mock.patch.object(zipfile.ZipFile, "open", open_member):
        refuse(path, "convert_epub_document_cap", limits={"EPUB_MAX_DOCUMENT_BYTES": 100})
    assert not opened, opened


def transcoded_document_cap(root):
    chapter = html("<p>" + "字" * 200 + "</p>")
    data = chapter.encode("utf-16")
    cap = len(data)
    assert len(chapter.encode("utf-8")) > cap
    refuse(make_book(root, chapter=data), "convert_epub_document_cap", limits={"EPUB_MAX_DOCUMENT_BYTES": cap})


def missing_manifest_member(root):
    manifest = ('<item id="chapter" href="start.xhtml" media-type="application/xhtml+xml"/>'
                '<item id="extra" href="missing.xhtml" media-type="application/xhtml+xml"/>')
    refuse(make_book(root, manifest=manifest), "convert_epub_broken")


def timeout_during_chapter(root):
    path = make_book(root, chapter=html("A" * (128 * 1024)))
    real_open = zipfile.ZipFile.open
    real_remaining = mc.remaining
    read_chapter = False

    def open_member(archive, name, *args, **kwargs):
        stream = real_open(archive, name, *args, **kwargs)
        if isinstance(name, zipfile.ZipInfo) and name.filename.endswith("start.xhtml"):
            original_read = stream.read

            def read(size=-1):
                nonlocal read_chapter
                if size == 64 * 1024:
                    read_chapter = True
                return original_read(size)

            stream.read = read
        return stream

    def remaining(deadline):
        if read_chapter:
            raise mc.ConvertTimeout()
        return real_remaining(deadline)

    with mock.patch.object(zipfile.ZipFile, "open", open_member), \
            mock.patch.object(mc, "remaining", remaining):
        refuse(path, "convert_timeout")


def daemon_cap(root):
    base.daemon_case(root, mode="error", kind="epub")


def daemon_real(root):
    base.require("pandoc")
    path = make_book(root)
    paths = base.daemon_paths(root)
    paths["converter"] = str(base.CODE / "md_convert.py")
    Path(paths["reader"]).write_text(
        "import json,pathlib,sys\n"
        "target = pathlib.Path(sys.argv[1])\n"
        "assert target.suffix == '.md'\n"
        "assert 'Opening chapter' in target.read_text()\n"
        "print(json.dumps({'summary': 'read chapter', 'flags': []}))\n"
    )
    inbox = root / "inbox"
    path.rename(inbox / path.name)
    (inbox / ("." + path.name + ".kind")).write_text("epub\n")
    base.daemon.process(path.name, **paths)
    result = base.assert_daemon_clean(root, path.name)
    assert result["summary"] == "read chapter" and result["flags"] == [], result
    assert result["converted"]["tool"] == "pandoc", result


def intake_quarantine(root):
    intake = base.load_intake()
    original = make_book(root)
    incoming, quarantine = root / "incoming", root / "quarantine"
    incoming.mkdir()
    quarantine.mkdir()
    intake.INCOMING, intake.QUARANTINE = str(incoming), str(quarantine)
    label = {"verdict": "quarantine", "mime": MIME, "av": "clean"}
    triage = {"summary": "read chapter", "flags": []}
    with mock.patch.object(intake, "download", side_effect=lambda _, path: Path(path).write_bytes(original.read_bytes())), \
            mock.patch.object(intake.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(label))), \
            mock.patch.object(intake, "triage", return_value=triage) as read, mock.patch.object(intake, "reply"):
        intake.handle_file({"document": {"file_id": "id", "file_name": "book.epub"},
                            "chat": {"id": 1}, "message_id": 7})
    book = quarantine / "7_book.epub"
    read.assert_called_once_with(str(book), MIME, "book.epub")
    assert book.read_bytes() == original.read_bytes()
    saved = json.loads((quarantine / "7_book.epub.safety.json").read_text())
    assert saved["verdict"] == "quarantine" and saved["llm_triage"] == triage, saved


REVIEW_OPF = "EPUB/content.opf"
REVIEW_CHAPTER = "EPUB/text/ch001.xhtml"
REVIEW_TITLE = "EPUB/text/title_page.xhtml"
REVIEW_EXTRA = "EPUB/text/appendix"
REVIEW_ENCRYPTION = "META-INF/encryption.xml"
REVIEW_REF = '<itemref idref="ch001_xhtml" />'
RECOVERY = "## EPUB text recovered from source"


@lru_cache
def review_source(version):
    base.require("pandoc")
    epub = subprocess.check_output(["pandoc", "-f", "markdown", "-t", f"epub{version}"],
                                   input=b"% Sample\n% MARTIN\n\n# Overview\n\nSTORY\n")
    with zipfile.ZipFile(io.BytesIO(epub)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def review_book(root, *, version=3, edits=(), files=None, skip=(), store=()):
    data = review_source(version).copy()
    data.update(files or {})
    for name, old, new in edits:
        source = data[name].decode("utf-8")
        assert old in source, (name, old)
        data[name] = source.replace(old, new).encode("utf-8")
    path = root / "book.epub"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in data.items():
            if name not in skip:
                compression = zipfile.ZIP_STORED if name == "mimetype" or name in store else zipfile.ZIP_DEFLATED
                archive.writestr(name, content, compress_type=compression)
    return path


def review_text(path, *markers, recovery=None):
    result = base.cli(path, "epub", path.parent / "out")
    base.check_success(result, "STORY")
    markdown = Path(result["md"]).read_text(encoding="utf-8")
    assert "\0" not in markdown and all(marker in markdown for marker in markers), markdown
    if recovery:
        assert any(recovery in part.split("\n\n\n", 1)[0] for part in markdown.split(RECOVERY)[1:]), markdown
    return markdown


def recover_review_text(root, variant):
    edits = {
        "titlepage": [(REVIEW_TITLE, "</section>", "<p>MARKER</p></section><p>KEEP</p>")],
        "inline": [(REVIEW_CHAPTER, "<p>STORY</p>",
                    '<p>STORY</p><textarea readonly="readonly">MARKER</textarea>')],
        "svg_text": [(REVIEW_CHAPTER, "<p>STORY</p>", '<p>STORY</p>'
                      '<svg xmlns="http://www.w3.org/2000/svg" width="140" height="40">'
                      '<text x="1" y="20">MARKER</text></svg>'),
                     (REVIEW_OPF, 'id="ch001_xhtml"', 'id="ch001_xhtml" properties="svg"')],
    }
    markers = ("MARTIN", "KEEP") if variant == "titlepage" else ("MARTIN",)
    markdown = review_text(review_book(root, edits=edits[variant]), *markers, recovery="MARKER")
    assert markdown.count("MARKER") == 1, markdown


def review_encoding(root, encoding, bom=b"", declaration=None):
    chapter = review_source(3)[REVIEW_CHAPTER].decode("utf-8")
    encoding_label = declaration or encoding
    chapter = chapter.replace("UTF-8", encoding_label.upper()).replace("utf-8", encoding_label)
    chapter = chapter.replace("STORY", "STORY déjà lu")
    review_text(review_book(root, files={REVIEW_CHAPTER: bom + chapter.encode(encoding)}), "déjà lu")


def review_cipher(target, *, font=False):
    xml = encryption(target)
    return xml if font else xml.replace("http://www.idpf.org/2008/embedding",
                                        "http://www.w3.org/2001/04/xmlenc#aes128-cbc")


def review_extra(root, kind, encrypted=False):
    target = REVIEW_EXTRA
    edits = []
    files = {}
    if kind in ("mixed", "lower"):
        mime = "Application/XHTML+XML" if kind == "mixed" else "application/xhtml+xml"
        item = f'<item id="app" href="text/appendix" media-type="{mime}" />'
        edits.append((REVIEW_OPF, "</manifest>", item + "</manifest>"))
    elif kind in ("alternate", "alternate_html"):
        alt = review_source(3)[REVIEW_OPF].replace(b"text/ch001.xhtml", b"text/appendix")
        if kind == "alternate_html":
            alt = alt.replace(b'href="text/appendix" media-type="application/xhtml+xml"',
                              b'href="text/appendix" media-type="text/html"')
        files["EPUB/second.opf"] = alt
        ref = '<rootfile full-path="EPUB/second.opf" media-type="application/oebps-package+xml" />'
        edits.append(("META-INF/container.xml", "</rootfiles>", ref + "</rootfiles>"))
    else:
        target += ".xml"
    files[target] = review_source(3)[REVIEW_CHAPTER].replace(b"STORY", b"MARKER")
    if kind == "alternate_html":
        files[target] = b"<!DOCTYPE html><html><body><p>MARKER</p></body></html>"
    if encrypted:
        files.update({target: b"opaque", REVIEW_ENCRYPTION: review_cipher(target)})
        refuse(review_book(root, edits=edits, files=files), "convert_epub_encrypted")
    else:
        markdown = review_text(review_book(root, edits=edits, files=files), "MARKER")
        assert markdown.index("STORY") < markdown.index("## Additional EPUB documents") < markdown.index("MARKER")


def review_audio(root):
    audio = "https://example.invalid/a.mp3"
    edits = [(REVIEW_OPF, "</manifest>", f'<item id="a" href="{audio}" media-type="audio/mpeg" /></manifest>'),
             (REVIEW_OPF, 'id="ch001_xhtml"', 'id="ch001_xhtml" properties="remote-resources"'),
             (REVIEW_CHAPTER, "<p>STORY</p>", f'<p>STORY</p><audio controls="controls" src="{audio}"></audio>')]
    review_text(review_book(root, edits=edits))


def encrypted_binary(root, media):
    path = review_book(root, edits=[(REVIEW_OPF, "</manifest>",
        f'<item id="asset" href="opaque" media-type="{media}" /></manifest>')],
        files={"EPUB/opaque": b"opaque", REVIEW_ENCRYPTION: review_cipher("EPUB/opaque")})
    if media == "image/png":
        review_text(path)
    else:
        refuse(path, "convert_epub_encrypted")


def review_svg_cover(root, with_text=False):
    shape = '<circle cx="200" cy="300" r="120"/>'
    if with_text:
        shape += '<text x="10" y="20">SVG COVER WORDS</text>'
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="400" height="600">{shape}</svg>'
    edits = [(REVIEW_OPF, "</manifest>", '<item id="cover" href="cover.svg" media-type="image/svg+xml" /></manifest>'),
             (REVIEW_OPF, '<spine toc="ncx">', '<spine toc="ncx"><itemref idref="cover" />')]
    path = review_book(root, edits=edits, files={"EPUB/cover.svg": svg.encode()})
    if with_text:
        markdown = review_text(path, recovery="SVG COVER WORDS")
        assert markdown.index("SVG COVER WORDS") < markdown.index("STORY")
    else:
        assert "data:image/svg+xml" not in review_text(path)


def review_ratio(root, stored=False):
    lines = "<p>STORY</p>" + '<p class="line">_________________________</p>\n' * 1500
    path = review_book(root, edits=[(REVIEW_CHAPTER, "<p>STORY</p>", lines)],
                       store=[REVIEW_CHAPTER] if stored else [])
    with zipfile.ZipFile(path) as archive:
        chapter = archive.getinfo(REVIEW_CHAPTER)
        assert (chapter.file_size > mc.EPUB_MAX_RATIO * chapter.compress_size) is not stored
        assert sum(member.file_size for member in archive.infolist()) < mc.EPUB_MAX_RATIO * path.stat().st_size
    markdown = review_text(path)
    assert "TRUNCATED" in reader.clip(markdown)


def review_repeat(root):
    path = review_book(root, edits=[(REVIEW_CHAPTER, "STORY", "STORY" + " " * 12_000),
                                    (REVIEW_OPF, REVIEW_REF, REVIEW_REF * 3)])
    with zipfile.ZipFile(path) as archive:
        total = sum(info.file_size for info in archive.infolist())
    with mock.patch.object(mc, "epub_document", wraps=mc.epub_document) as seen:
        result, _ = convert(path, limits={"EPUB_MAX_UNPACKED_BYTES": total})
    base.check_success(result, "STORY")
    staged = [call.args[1] for call in seen.call_args_list]
    assert sum(item.filename == REVIEW_CHAPTER for item in staged) == 1, staged
    assert sum(item.file_size for item in staged) <= total, staged


def normalized_input_budget(root):
    data = html("<p>" + "字" * 2000 + "</p>").encode("utf-16")
    path = make_book(root, chapter=data, files=(("extra.xhtml", data),))
    with zipfile.ZipFile(path) as archive:
        total = sum(info.file_size for info in archive.infolist())
    result, run = convert(path, limits={"EPUB_MAX_UNPACKED_BYTES": total})
    assert not result["ok"] and result["flags"] == ["convert_epub_unpacked_cap"], result
    assert run.call_count == 1 and not list((root / "out").iterdir())


def review_daemon_blank(root):
    path = review_book(root, files={REVIEW_CHAPTER: b""})
    paths = base.daemon_paths(root)
    paths["converter"] = str(base.CODE / "md_convert.py")
    ran = root / "reader-ran"
    Path(paths["reader"]).write_text(f"from pathlib import Path\nPath({str(ran)!r}).touch()\n")
    path.rename(root / "inbox" / path.name)
    (root / "inbox" / ("." + path.name + ".kind")).write_text("epub\n")
    base.daemon.process(path.name, **paths)
    result = base.assert_daemon_clean(root, path.name)
    assert result == {"summary": "", "flags": ["convert_epub_no_text"]}, result
    assert not ran.exists() and not (root / "outbox" / (path.name + ".md.zip")).exists()


def review_pandoc_cap(root):
    path = review_book(root)
    out = root / "out"
    with mock.patch.object(mc, "MAX_OUTPUT_BYTES", 128):
        result = mc.convert(str(path), "epub", str(out))
    assert not result["ok"] and result["flags"] == ["convert_output_cap"], result
    assert not list(out.iterdir())


def review_tool(root, mode):
    path = review_book(root)
    bin_dir = root / "bin"
    bin_dir.mkdir()
    pandoc = bin_dir / "pandoc"
    action = {"exit7": "sys.exit(7)", "zero": "pass", "timeout": "time.sleep(2)",
              "cap": "print('a'*2000)", "cleanup": "pass"}[mode]
    pandoc.write_text(f"#!{sys.executable}\nimport sys,time\ns=sys.stdin.buffer.read()\n"
                      f"if {mode!r} != 'zero': print('some output', flush=True)\n"
                      f"if b'STORY' in s: {action}\n")
    pandoc.chmod(0o700)
    out = root / "out"
    orig_reap = mc.reap_descendants
    calls = 0

    def fail_final_reap():
        nonlocal calls
        orig_reap()
        calls += 1
        if calls == 2:
            raise mc.CleanupUnknown()

    limits = {}
    if mode == "timeout":
        limits["CONVERT_TIMEOUT"] = 0.5
    if mode == "cap":
        limits["MAX_OUTPUT_BYTES"] = 512
    if mode == "cleanup":
        limits["reap_descendants"] = fail_final_reap
    with mock.patch.dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ["PATH"]), \
            mock.patch.multiple(mc, **limits) if limits else contextlib.nullcontext():
        result = mc.convert(str(path), "epub", str(out))
    if mode == "zero":
        base.check_success(result, "STORY")
        assert RECOVERY in Path(result["md"]).read_text()
    else:
        flags = {"exit7": "convert_error:CalledProcessError", "timeout": "convert_timeout",
                 "cap": "convert_output_cap", "cleanup": "convert_cleanup_unknown"}
        assert not result["ok"] and result["flags"] == [flags[mode]], result
        assert not list(out.iterdir())


CASES = {
    "epub2_order": lambda r: order(r, "2.0"),
    "epub3_order": lambda r: order(r, "3.0"),
    "html_parity": hidden_and_links,
    "utf16": utf16,
    "encrypted_spine": encrypted,
    "encrypted_extra": lambda r: encrypted(r, supplementary=True),
    "zip_encrypted": zip_encrypted,
    "font_obfuscation": font_only,
    "broken_encryption": lambda r: refuse(make_book(r, files=(("META-INF/encryption.xml", "<bad"),)),
                                           "convert_epub_broken"),
    "broken_container": lambda r: refuse(make_book(r, container="<container"), "convert_epub_broken"),
    "broken_spine": lambda r: refuse(make_book(r, spine='<itemref idref="absent"/>'), "convert_epub_broken"),
    "empty_spine": lambda r: refuse(make_book(r, spine=""), "convert_epub_broken"),
    "missing_manifest_member": missing_manifest_member,
    "duplicate_path": duplicate,
    "xml_doctype": entity,
    "href_escape": lambda r: unsafe_href(r, "%2e%2e/../../../OPS/Package/start.xhtml"),
    "href_remote": lambda r: unsafe_href(r, "https:start.xhtml"),
    "href_absolute": lambda r: unsafe_href(r, "/OPS/Package/start.xhtml"),
    "archive_traversal": lambda r: refuse(make_book(r, files=(("../outside.html", html("Outside")),)),
                                           "convert_epub_path"),
    "archive_cap": lambda r: refuse(make_book(r), "convert_epub_archive_cap", limits={"EPUB_MAX_ARCHIVE_BYTES": 500}),
    "entry_cap": lambda r: refuse(make_book(r), "convert_epub_entry_cap", limits={"EPUB_MAX_ENTRIES": 3}),
    "unpacked_cap": lambda r: refuse(make_book(r), "convert_epub_unpacked_cap",
                                     limits={"EPUB_MAX_UNPACKED_BYTES": 500}),
    "ratio_cap": ratio_cap,
    "unsupported_compression": unsupported_compression,
    "xml_cap": lambda r: refuse(make_book(r), "convert_epub_xml_cap", limits={"EPUB_MAX_XML_BYTES": 100}),
    "document_cap": chapter_preflight_cap,
    "transcoded_document_cap": transcoded_document_cap,
    "unsupported_encoding": lambda r: refuse(make_book(
        r, chapter='<?xml version="1.0" encoding="unknown"?>' + html("Unreadable")),
        "convert_epub_broken"),
    "output_cap": cumulative_output_cap,
    "timeout": timeout_during_chapter,
    "reader_clip": clip_at_reader,
    "daemon_cap": daemon_cap,
    "daemon_real": daemon_real,
    "intake_kind": lambda r: base.intake_case(r, MIME, "epub"),
    "intake_quarantine": intake_quarantine,
    "review_pandoc2": lambda r: review_text(review_book(r, version=2), "MARTIN"),
    "review_pandoc3": lambda r: review_text(review_book(r), recovery="MARTIN"),
    "review_titlepage": lambda r: recover_review_text(r, "titlepage"),
    "review_inline": lambda r: recover_review_text(r, "inline"),
    "review_svg_text": lambda r: recover_review_text(r, "svg_text"),
    "review_blank": lambda r: refuse(review_book(r, files={REVIEW_CHAPTER: b""}),
                                     "convert_epub_no_text", parser_called=True),
    "title_and_nav_only": lambda r: refuse(make_book(r, chapter=html(
        '<h1>Book title</h1><nav><ol><li>First chapter</li></ol></nav>')),
        "convert_epub_no_text", parser_called=True),
    "dropped_text_in_link_destination": lambda r: review_text(review_book(r, edits=[
        (REVIEW_CHAPTER, "<p>STORY</p>", '<p>STORY</p>'
         '<a href="https://example.invalid/MARKER" title="about MARKER here">Link</a>'
         '<textarea>MARKER</textarea>')]), recovery="MARKER"),
    "review_binary": lambda r: refuse(review_book(r, files={REVIEW_CHAPTER: b"\0\xff\x80" * 10}),
                                      "convert_epub_broken", parser_called=True),
    "invalid_utf8": lambda r: refuse(make_book(r, chapter=b"\xff\x80bad"), "convert_epub_broken"),
    "decoded_nul": lambda r: refuse(make_book(r, chapter=html("A\0B").encode("utf-16")), "convert_epub_broken"),
    "review_utf16le": lambda r: review_encoding(r, "utf-16-le", declaration="utf-16le"),
    "review_utf16_bom": lambda r: review_encoding(r, "utf-16-le", codecs.BOM_UTF16_LE, "utf-16"),
    "declared_latin1": lambda r: review_encoding(r, "iso-8859-1"),
    "utf32": lambda r: review_encoding(r, "utf-32"),
    "review_second_empty": lambda r: review_text(review_book(r, files={REVIEW_TITLE: b""})),
    "review_encrypted": lambda r: refuse(review_book(r, files={REVIEW_ENCRYPTION: review_cipher(REVIEW_CHAPTER)}),
                                         "convert_epub_encrypted"),
    "review_broken_encryption": lambda r: refuse(review_book(r, files={REVIEW_ENCRYPTION: b"<bad"}),
                                                "convert_epub_broken"),
    "review_mixed_extra": lambda r: review_extra(r, "mixed"),
    "review_mixed_enc": lambda r: review_extra(r, "mixed", encrypted=True),
    "review_lower_extra": lambda r: review_extra(r, "lower"),
    "review_lower_enc": lambda r: review_extra(r, "lower", encrypted=True),
    "review_alt": lambda r: review_extra(r, "alternate"),
    "review_alt_enc": lambda r: review_extra(r, "alternate", encrypted=True),
    "alternate_html": lambda r: review_extra(r, "alternate_html"),
    "review_unlisted": lambda r: review_extra(r, "unlisted"),
    "unknown_encrypted": lambda r: refuse(review_book(r, files={
        "EPUB/opaque": b"opaque", REVIEW_ENCRYPTION: review_cipher("EPUB/opaque")}), "convert_epub_encrypted"),
    "encrypted_binary": lambda r: encrypted_binary(r, "image/png"),
    "encrypted_unknown_mime": lambda r: encrypted_binary(r, "image/x-unknown"),
    "review_font": lambda r: review_text(review_book(r, files={
        "EPUB/font.woff": b"opaque", REVIEW_ENCRYPTION: review_cipher("EPUB/font.woff", font=True)})),
    "review_prefix": lambda r: review_text(review_book(r, edits=[
        (REVIEW_OPF, "xmlns:dc=", "xmlns:d="), (REVIEW_OPF, "dc:", "d:"),
        (REVIEW_OPF, "<spine ", '<o:spine xmlns:o="http://www.idpf.org/2007/opf" '),
        (REVIEW_OPF, "</spine>", "</o:spine>")])),
    "review_missing_title": lambda r: refuse(review_book(r, edits=[
        (REVIEW_OPF, '<dc:title id="epub-title-1">Sample</dc:title>', "")]), "convert_epub_broken"),
    "review_empty_title": lambda r: refuse(review_book(r, edits=[
        (REVIEW_OPF, ">Sample</dc:title>", "> </dc:title>")]), "convert_epub_broken"),
    "review_missing_css": lambda r: review_text(review_book(r, skip=["EPUB/styles/stylesheet1.css"])),
    "review_missing_chapter": lambda r: refuse(review_book(r, skip=[REVIEW_CHAPTER]), "convert_epub_broken"),
    "review_matched_case": lambda r: review_text(review_book(
        r, files={"EPUB/text/CH001.XHTML": review_source(3)[REVIEW_CHAPTER]}, skip=[REVIEW_CHAPTER],
        edits=[(REVIEW_OPF, "text/ch001.xhtml", "text/CH001.XHTML"),
               ("EPUB/nav.xhtml", "text/ch001.xhtml", "text/CH001.XHTML")])),
    "review_wrong_case": lambda r: refuse(review_book(r, edits=[
        (REVIEW_OPF, "text/ch001.xhtml", "text/CH001.XHTML")]), "convert_epub_broken"),
    "review_fragment": lambda r: review_text(review_book(r, edits=[
        (REVIEW_OPF, "text/ch001.xhtml", "text/ch001.xhtml#overview")])),
    "review_query": lambda r: review_text(review_book(r, edits=[
        (REVIEW_OPF, "text/ch001.xhtml", "text/ch001.xhtml?v=2#overview")])),
    "encrypted_query": lambda r: refuse(review_book(r, files={
        REVIEW_ENCRYPTION: review_cipher("EPUB/text/ch001%2Exhtml?v=2#overview")}), "convert_epub_encrypted"),
    "review_remote_audio": review_audio,
    "review_cover": review_svg_cover,
    "svg_spine_text": lambda r: review_svg_cover(r, with_text=True),
    "review_nonlinear": lambda r: review_text(review_book(r, edits=[
        (REVIEW_OPF, REVIEW_REF, REVIEW_REF.replace(" />", ' linear="no" />'))])),
    "review_ratio": review_ratio,
    "review_ratio_stored": lambda r: review_ratio(r, stored=True),
    "review_repeat": review_repeat,
    "normalized_input_budget": normalized_input_budget,
    "review_daemon_blank": review_daemon_blank,
    "review_pandoc_cap": review_pandoc_cap,
    "review_exit7": lambda r: review_tool(r, "exit7"),
    "review_zero": lambda r: review_tool(r, "zero"),
    "review_timeout": lambda r: review_tool(r, "timeout"),
    "review_cap": lambda r: review_tool(r, "cap"),
    "review_cleanup": lambda r: review_tool(r, "cleanup"),
}


def main():
    passed = skipped = failed = 0
    for name in sys.argv[1:] or CASES:
        try:
            with tempfile.TemporaryDirectory(prefix="md-convert-epub-") as directory:
                CASES[name](Path(directory))
            print("PASS", name, flush=True)
            passed += 1
        except base.Skip as exc:
            print(f"SKIP {name}: {exc}", flush=True)
            skipped += 1
        except Exception:
            print("FAIL", name, flush=True)
            traceback.print_exc()
            failed += 1
    print(f"passed {passed}, skipped {skipped}, failed {failed}")
    return int(failed != 0)


if __name__ == "__main__":
    sys.exit(main())
