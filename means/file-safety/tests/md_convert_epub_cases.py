#!/usr/bin/env python3
"""Offline EPUB regressions from both review repro scripts and refusal mutations."""
import codecs
from contextlib import nullcontext
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
import tracemalloc
from unittest import mock
import uuid
import warnings
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "code"))
import file_safety_check as gate
import md_convert as mc
from md_convert_cases import intake_case
import triage_daemon as daemon
import triage_reader as reader

OP = "EPUB/content.opf"
CH = "EPUB/text/ch001.xhtml"
TI = "EPUB/text/title_page.xhtml"
NAV = "EPUB/nav.xhtml"
EN = "META-INF/encryption.xml"
CO = "META-INF/container.xml"
CSS = "EPUB/styles/stylesheet1.css"
REF = '<itemref idref="ch001_xhtml" />'
ITEM = '<item id="ch001_xhtml" href="text/ch001.xhtml" media-type="application/xhtml+xml" />'
MIME = "application/epub+zip"
ROOT = None
SOURCES = json.loads(Path(__file__).with_name("epub_review_sources.json").read_text())
base = SOURCES["3"]

UNREAD = {
    "binary": CH, "encrypted": CH, "broken-encryption": EN, "mixed-enc": "EPUB/text/appendix",
    "lower-enc": "EPUB/text/appendix", "alt-enc": "EPUB/text/appendix", "enc-font": "EPUB/font.woff",
    "conflict-enc": "EPUB/app.xml", "exact-enc": "EPUB/app.xml",
}
MARKERS = set("""titlepage inline svg-text mixed-extra lower-extra unlisted alt link-valid clipped
                  unlisted-control xml-book xml-suffix mime-extra defs-cover defs svg-direct spine-xml""".split())
EMPTY = {"blank": CH, "second-empty": TI, "cover": "EPUB/cover.svg", "date2": CH,
         "date-control": CH, "title2": CH, "title3": CH}
PACKAGE_NOTES = {"missing-css": "inconsistent manifest", "missing-chapter": "unresolved spine reference",
                 "name-case": "unresolved spine reference", "spine-miss": "unresolved spine reference",
                 "alt": "multiple packages"}
NO_STORY = {"blank", "missing-chapter", "date2", "date-control", "headonly", "title2", "title3"}


def source(version, date=False):
    return SOURCES[f"{version}-dated" if date else str(version)]


def html(body):
    return re.sub("<body.*?</body>", lambda _: "<body>" + body + "</body>", base[CH], flags=re.S)


def enc(name, algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"):
    return f"""<encryption xmlns="urn:oasis:names:tc:opendocument:xmlns:container"
          xmlns:e="http://www.w3.org/2001/04/xmlenc#">
          <e:EncryptedData><e:EncryptionMethod Algorithm="{algorithm}"/>
          <e:CipherData><e:CipherReference URI="{name}"/></e:CipherData></e:EncryptedData>
          </encryption>"""


def make(key, files=None, edits=(), v=3, skip=(), store=()):
    book = source(v).copy()
    book.update(files or {})
    for name, old, new in edits:
        assert old in book[name], (key, name, old)
        book[name] = book[name].replace(old, new)
    src = ROOT / (key + ".epub")
    with zipfile.ZipFile(src, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in book.items():
            if name not in skip and content is not None:
                compression = zipfile.ZIP_STORED if name == "mimetype" or name in store else zipfile.ZIP_DEFLATED
                archive.writestr(name, content, compress_type=compression)
    return src


def convert(src, out=None):
    if out is None:
        out = src.with_suffix("")
    with mock.patch.object(mc.subprocess, "Popen", side_effect=AssertionError("EPUB launched a subprocess")), \
         mock.patch.object(mc, "reap_descendants", side_effect=AssertionError("EPUB ran parser cleanup")):
        result = mc.convert(src, "epub", out)
    if not result["ok"]:
        assert not list(out.iterdir()), result
        return result, ""
    text = reader.read_target(result["md"])
    assert text.startswith(result["epub_summary"] + "\n"), result
    assert reader.clip(text).startswith(result["epub_summary"])
    with zipfile.ZipFile(result["zip"]) as archive:
        assert archive.read(Path(result["md"]).name) == text.encode()
    return result, text


def run(key, *args, **kwargs):
    path = make(key, *args, **kwargs)
    with path.open("rb") as stream:
        assert gate.static_gate(stream.fileno(), MIME, path.stat().st_size)[0] == "ok", key
    result, text = convert(path)
    if key in UNREAD:
        assert result["flags"] == ["convert_epub_unread"], result
        assert result["epub_unread"] == [UNREAD[key]], result
    else:
        assert result["ok"], (key, result)
        assert "STORY" in text if key not in NO_STORY else "STORY" not in text, key
        if key in MARKERS:
            assert text.count("MARKER") == 1, (key, text)
        if key in EMPTY:
            assert EMPTY[key] in next(line for line in text.splitlines() if line.startswith("Members with no text:"))
        if key in PACKAGE_NOTES:
            assert PACKAGE_NOTES[key] in result["epub_summary"], (key, result)
        if key in ("pandoc2", "pandoc3", "title2", "title3"):
            assert "MARTIN" in text.split(f"## {TI}", 1)[1].split("\n## ", 1)[0]
        if key == "titlepage":
            assert "KEEP" in text
        if key == "link-valid":
            assert text.count("STORY MARKER now.") == 1
        if key == "date2":
            assert "1 Jan 2026" in text
    print("PASS", key)
    return text


def review_one():
    check = run
    op, ch, co, en, title, ref = OP, CH, CO, EN, TI, REF
    body = base[CH]
    check("pandoc2",v=2)
    check("pandoc3")
    check("titlepage",edits=[(title,'</section>','<p>MARKER</p></section><p>KEEP</p>')])
    check("inline",edits=[(ch,'<p>STORY</p>','<p>STORY</p><textarea readonly="readonly">MARKER</textarea>')])
    check("svg-text",edits=[(ch,'<p>STORY</p>','<p>STORY</p><svg xmlns="http://www.w3.org/2000/svg" width="140" height="40"><text x="1" y="20">MARKER</text></svg>'),
        (op,'id="ch001_xhtml"','id="ch001_xhtml" properties="svg"')])
    check("blank",{ch:b""})
    check("binary",{ch:b"\x00\xff\x80"*10})
    check("utf16le",{ch:body.replace('UTF-8','UTF-16LE').replace('utf-8','utf-16le').encode("utf-16le")})
    check("utf16-bom",{ch:codecs.BOM_UTF16_LE+body.replace('UTF-8','UTF-16').replace('utf-8','utf-16').encode("utf-16le")})
    check("second-empty",{title:b""})
    check("encrypted",{en:enc(ch)})
    check("broken-encryption",{en:'<bad'})
    extra="EPUB/text/appendix"
    item='<item id="app" href="text/appendix" media-type="application/xhtml+xml" />'
    for tp in ["application/xhtml+xml","Application/XHTML+XML"]:
        tag="mixed" if tp.startswith("A") else "lower"
        for encrypted in (False, True):
            edits=[(op,"</manifest>",item.replace("application/xhtml+xml",tp)+"</manifest>")]
            check(tag+("-enc" if encrypted else "-extra"),{extra:body.replace("STORY","MARKER")} if not encrypted else {extra:b"opaque",en:enc(extra)},edits)
    check("enc-font",{"EPUB/font.woff":b"opaque",en:enc("EPUB/font.woff").replace("http://www.w3.org/2001/04/xmlenc#aes128-cbc","http://www.idpf.org/2008/embedding")})
    check("unlisted",{"EPUB/text/appendix.xml":body.replace("STORY","MARKER")})
    second="EPUB/second.opf"
    alt=base[op].replace("text/ch001.xhtml","text/appendix")
    root='<rootfile full-path="EPUB/second.opf" media-type="application/oebps-package+xml" />'
    for encrypted in (False,True):
        files={second:alt,extra:body.replace('STORY','MARKER')}
        if encrypted:
            files.update({en:enc(extra),extra:b"opaque"})
        check("alt-enc" if encrypted else "alt",files,[(co,"</rootfiles>",root+"</rootfiles>")])
    check("prefix",edits=[(op,"xmlns:dc=", "xmlns:d="),(op,"dc:","d:"),(op,'<spine ', '<o:spine xmlns:o="http://www.idpf.org/2007/opf" '),(op,"</spine>", "</o:spine>")])
    check("missing-title",edits=[(op,'<dc:title id="epub-title-1">Sample</dc:title>',"")])
    check("empty-title",edits=[(op,">Sample</dc:title>","> </dc:title>")])
    check("missing-css",skip=["EPUB/styles/stylesheet1.css"])
    check("missing-chapter",skip=[ch])
    check("matched-case",{"EPUB/text/CH001.XHTML":base[ch]},edits=[(op,"text/ch001.xhtml","text/CH001.XHTML"),("EPUB/nav.xhtml","text/ch001.xhtml","text/CH001.XHTML")],skip=[ch])
    check("name-case",edits=[(op,"text/ch001.xhtml","text/CH001.XHTML")])
    check("fragment",edits=[(op,"text/ch001.xhtml","text/ch001.xhtml#overview")])
    check("query",edits=[(op,"text/ch001.xhtml","text/ch001.xhtml?v=2#overview")])
    check("remote-audio",edits=[(op,"</manifest>",'<item id="a" href="https://example.invalid/a.mp3" media-type="audio/mpeg" /></manifest>'),
        (op,'id="ch001_xhtml"','id="ch001_xhtml" properties="remote-resources"'),
        (ch,'<p>STORY</p>','<p>STORY</p><audio controls="controls" src="https://example.invalid/a.mp3"></audio>')])
    cover='<svg xmlns="http://www.w3.org/2000/svg" width="400" height="600"><circle cx="200" cy="300" r="120"/></svg>'
    check("cover",{"EPUB/cover.svg":cover},[(op,"</manifest>",'<item id="cover" href="cover.svg" media-type="image/svg+xml" /></manifest>'),
        (op,'<spine toc="ncx">','<spine toc="ncx"><itemref idref="cover" />')])
    check("nonlinear",edits=[(op,ref,ref.replace(" />",' linear="no" />'))])
    lines = '<p>STORY</p>'+('<p class="line">_________________________</p>\n'*1500)
    check("ratio",edits=[(ch,"<p>STORY</p>",lines)])
    check("ratio-stored",edits=[(ch,"<p>STORY</p>",lines)],store=[ch])
    repeat = make("repeat",{ch:body.replace("STORY","STORY"+" "*12000)},[(op,ref,ref*3)])
    with zipfile.ZipFile(repeat) as archive:
        total = sum(info.file_size for info in archive.infolist())
    opened = []
    original = zipfile.ZipFile.open

    def track(archive, name, mode="r", *args, **kwargs):
        if archive.filename == str(repeat) and mode == "r":
            opened.append(name.filename)
        return original(archive, name, mode, *args, **kwargs)

    with mock.patch.object(mc, "EPUB_MAX_UNPACKED_BYTES", total), \
         mock.patch.object(zipfile.ZipFile, "open", track):
        result, text = convert(repeat)
    assert result["ok"] and text.count("STORY") == 1 and len(opened) == len(set(opened)) == 9, result
    print("PASS repeat")


def document_cases():
    svg='<svg xmlns="http://www.w3.org/2000/svg" width="300" height="80" xmlns:xlink="http://www.w3.org/1999/xlink"><defs><text id="word" x="5" y="30">MARKER</text></defs><use xlink:href="#word"/></svg>'
    svg_edits=[(OP,ITEM,ITEM+'<item id="c" href="cover.svg" media-type="image/svg+xml"/>'),(OP,REF,'<itemref idref="c"/>'+REF)]
    dated=source(2,date=True)
    run('date2',{**dated,CH:''},v=2)
    run('date-control',{CH:''},v=2)
    run('headonly',{CH:base[CH].replace('<p>STORY</p>','')})
    run('guide-control',edits=[(CH,'<div id="overview"','<div id="start"><h1>Sample</h1></div><div id="overview"')],v=2)
    run('link-valid',edits=[(CH,'<p>STORY</p>','<p>STORY <a href="#overview">MARKER</a> now.</p>')])
    body=''.join(f'<p>Section {i}. Read the <a href="#overview">introduction</a> to learn about the local wildlife and the birds you might encounter on the path.</p><p>End of section {i}.</p>' for i in range(130))
    md=run('clipped',edits=[(CH,'<p>STORY</p>',body+'<p>STORY MARKER</p>')])
    assert md.count('Read the') == 130
    assert 'MARKER' in reader.clip(md)
    run('unlisted-control',{'EPUB/app.xml':html('<p>MARKER</p>')})
    run('xml-book',{'EPUB/app.xml':html('<p>MARKER</p>')},[(OP,ITEM,ITEM+'<item id="app" href="app.xml" media-type="application/xml"/>')])
    run('xml-suffix',{'EPUB/app.xhtml':html('<p>MARKER</p>')},[(OP,ITEM,ITEM+'<item id="app" href="app.xhtml" media-type="application/xml"/>')])
    run('mime-extra',{'EPUB/app.xml':html('<p>MARKER</p>')},[(OP,ITEM,ITEM+'<item id="app" href="app.xml" media-type="application/xhtml+xml; charset=UTF-8"/>')])
    run('defs-cover',{'EPUB/cover.svg':svg},svg_edits)
    run('defs',edits=[(OP,ITEM,ITEM.replace('id=', 'properties="svg" id=')),(CH,'</section>',svg+'</section>')])
    run('svg-direct',{'EPUB/cover.svg':svg.replace('<defs>','').split('</defs>')[0]+'</svg>'},svg_edits)
    run('spine-xml',{'EPUB/app.xml':html('<p>MARKER</p>')},
        [(OP,ITEM,ITEM+'<item id="app" href="app.xml" media-type="application/xml"/>'),(OP,REF,REF+'<itemref idref="app"/>')])
    wrong_type='application/xhtml+xml; charset=UTF-8'
    encrypted="""<encryption xmlns="urn:oasis:names:tc:opendocument:xmlns:container" xmlns:e="http://www.w3.org/2001/04/xmlenc#">
        <e:EncryptedData><e:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
        <e:CipherData><e:CipherReference URI="EPUB/app.xml"/></e:CipherData></e:EncryptedData></encryption>"""
    for key,media in [('conflict-enc',wrong_type),('exact-enc','application/xhtml+xml')]:
        one=base[OP].replace(ITEM,ITEM+f'<item id="app" href="app.xml" media-type="{media}"/>').replace(REF,REF+'<itemref idref="app"/>')
        alt=base[OP].replace(ITEM,ITEM+'<item id="asset" href="app.xml" media-type="image/png"/>')
        run(key,{OP:one,'EPUB/app.xml':b'opaque',EN:encrypted,'EPUB/second.opf':alt},
            [(CO,'</rootfiles>','<rootfile full-path="EPUB/second.opf" media-type="application/oebps-package+xml"/></rootfiles>')])

def package_cases():
    run('title2',{CH:''},[(TI,' class="author"','')],v=2)
    run('title3',{CH:''},[(TI,'epub:','ops:'),(TI,'xmlns:epub','xmlns:ops'),(TI,' class="author"',''),(TI,' class="titlepage"','')])
    run('only-nav',{NAV:base[NAV].replace('</body>','<section id="overview"><h1>Overview</h1><p>STORY</p></section></body>').replace("text/ch001.xhtml#overview","#overview"),CH:None},
        [(OP,'<reference type="toc" title="Sample" href="nav.xhtml" />','<reference type="text" title="Story" href="nav.xhtml#overview" />'),(OP,ITEM,''),(OP,REF,'<itemref idref="nav" />'),('EPUB/toc.ncx','text/ch001.xhtml','nav.xhtml')])
    run('guide-frag',edits=[(OP,'</guide>','<reference type="title-page" href="text/ch001.xhtml#start" /></guide>'),(CH,'<div id="overview"','<div id="start"><h1>Sample</h1></div><div id="overview"')],v=2)
    run('spine-miss',edits=[(OP,ITEM,ITEM+'<item id="app" href="text/missing.xhtml" media-type="application/xhtml+xml; charset=utf-8"/>'),(OP,REF,REF+'<itemref idref="app"/>')])

def big(n,lines):
    book={}
    items=[]; refs=[]
    for i in range(1,n+1):
        name=f'text/ch{i:03}.xhtml'
        ident=f'ch{i:03}_xhtml'
        items.append(f'<item id="{ident}" href="{name}" media-type="application/xhtml+xml" />')
        refs.append(f'<itemref idref="{ident}" />')
        body=''.join(f'<p>On day {i} I walked along the shore and watched the birds. There were {j+i} of them.</p>' for j in range(lines))
        book['EPUB/'+name]=base[CH].replace('STORY',f'STORY {i}</p>'+body+'<p>End.')
    started = time.monotonic()
    md = run(f'big-{n}x{lines}',book,[(OP,ITEM,'\n'.join(items)),(OP,REF,'\n'.join(refs))])
    elapsed = time.monotonic() - started
    assert md.count("I walked along the shore") == n * lines
    assert elapsed < 10, elapsed
    print(f"  {n} × {lines} end-to-end in {elapsed:.2f} s")


def refusal(key, files=None, edits=(), *, flag, skip=(), v=3, **limits):
    path = make(key, files, edits, skip=skip, v=v)
    with mock.patch.multiple(mc, **limits) if limits else nullcontext():
        result, _ = convert(path)
    assert not result["ok"] and result["flags"] == [flag], (key, result)
    print("PASS", key)
    return result


def daemon_case(key, files, *, refused, version=3):
    path = make(key, files, v=version)
    inbox, outbox, work = [ROOT / f"{key}-{name}" for name in ("inbox", "outbox", "work")]
    for directory in (inbox, outbox, work):
        directory.mkdir()
    shutil.copyfile(path, inbox / path.name)
    (inbox / f".{path.name}.kind").write_text("epub\n")
    stub = ROOT / f"{key}-reader.py"
    stub.write_text(
        "import json,sys,pathlib\n"
        "text=pathlib.Path(sys.argv[1]).read_text()\n"
        f"assert {CH!r} in text.splitlines()[4] and 'STORY' not in text\n"
        "print(json.dumps({'summary':'empty chapter reported','flags':[]}))\n"
    )
    daemon.process(path.name, inbox=inbox, outbox=outbox, work_root=work,
                   reader=stub, converter=Path(mc.__file__).resolve())
    reply = json.loads((outbox / f"{path.name}.json").read_text())
    if refused:
        assert reply["flags"] == ["convert_epub_unread"], reply
        assert reply["epub_unread"] == [CH] and CH in reply["epub_summary"], reply
        assert reply["summary"] == "", reply
        assert not (outbox / f"{path.name}.md.zip").exists()
    else:
        assert reply["summary"] == "empty chapter reported" and "converted" in reply, reply
        assert (outbox / f"{path.name}.md.zip").exists()
    assert not list(work.iterdir())
    print("PASS", key)


def quota_and_timeout():
    path = make("limits")
    with zipfile.ZipFile(path) as archive:
        count = len(archive.infolist())
        expanded = sum(info.file_size for info in archive.infolist())
    refusal("archive-cap", flag="convert_epub_archive_cap", EPUB_MAX_ARCHIVE_BYTES=path.stat().st_size - 1)
    refusal("entry-cap", flag="convert_epub_entries_cap", EPUB_MAX_ENTRIES=count - 1)
    refusal("nesting-cap", {"a/" * 16 + "b": "deep"}, flag="convert_epub_entries_cap")
    refusal("unpacked-cap", flag="convert_epub_unpacked_cap", EPUB_MAX_UNPACKED_BYTES=expanded - 1)
    refusal("ratio-cap", flag="convert_epub_ratio_cap", EPUB_MAX_RATIO=1)

    latin1 = '<?xml version="1.0" encoding="iso-8859-1"?><p>' + 'é' * 500 + '</p>'
    before = expanded - len(base[CH].encode()) + len(latin1.encode("latin1"))
    refusal("decoded-cap", {CH: latin1.encode("latin1")}, flag="convert_epub_decoded_cap",
            EPUB_MAX_UNPACKED_BYTES=before)

    opened = []
    original = open

    def observe(path, mode="r", *args, **kwargs):
        if "w" in mode:
            opened.append(path)
        return original(path, mode, *args, **kwargs)

    with mock.patch.object(mc, "open", observe, create=True):
        refusal("pandoc-cap", flag="convert_output_cap", MAX_OUTPUT_BYTES=128)
        path = make("cap-recovery", {CH: html('<p>STORY</p><textarea readonly="readonly">'
                                              + '*' * 30_000 + '</textarea>')})
        with mock.patch.object(mc, "MAX_OUTPUT_BYTES", 32768):
            result, text = convert(path)
        assert result["flags"] == ["convert_output_cap"] and not opened, result
        print("PASS cap-recovery")
        result, text = convert(path, ROOT / "cap-recovery-funded")
        assert result["ok"] and "*" * 30_000 in text, result
        opened.clear()
        refusal("output-cap", {CH: html("<textarea>" + "*" * 34_000 + "</textarea>")},
                flag="convert_output_cap", MAX_OUTPUT_BYTES=32768)
    assert not opened, opened
    refusal("timeout", flag="convert_timeout", CONVERT_TIMEOUT=0)
    refusal("probe-cap", flag="convert_output_cap", MAX_OUTPUT_BYTES=512)
    start = time.monotonic()
    original_archive = mc.make_archive

    def late_archive(*args, **kwargs):
        count = original_archive(*args, **kwargs)
        clock.return_value = start + 61
        return count

    with mock.patch.object(mc.time, "monotonic", return_value=start) as clock, \
         mock.patch.object(mc, "make_archive", late_archive):
        refusal("late", flag="convert_timeout")
    # The original exit7, zero, timeout, cap, cleanup fixtures changed the
    # behavior of Pandoc or its reaper. All now use the same successful EPUB.
    for mode in ("exit7", "zero", "timeout", "cap", "cleanup"):
        bin_dir = ROOT / ("bin-" + mode)
        bin_dir.mkdir()
        stub = bin_dir / "pandoc"
        behavior = {"exit7": "exit 7", "zero": "exit 0", "timeout": "sleep 2",
                    "cap": "printf '%02000d' 0", "cleanup": "echo some output"}[mode]
        stub.write_text("#!/bin/sh\n" + behavior + "\n")
        stub.chmod(0o700)
        with mock.patch.dict("os.environ", {"PATH": str(bin_dir)}):
            run("pandoc-probe-" + mode)


def content_cases():
    result, text = convert(make("content", {
        CH: html('<title>BOOK_TITLE</title><div hidden="hidden">HIDDEN</div>'
                 '<img alt="ALT_TEXT" title="IMAGE_TITLE"/><script title="SCRIPT_TITLE">DROP_SCRIPT</script>'
                 '<style>DROP_STYLE</style><textarea>TEXTAREA &amp; text</textarea>'
                 '<svg xmlns="http://www.w3.org/2000/svg"><defs><text>DEFS</text></defs>'
                 '<text><![CDATA[SVG <raw>]]></text></svg><p>first</p><p>second</p>'),
        "odd.png": "text with an image suffix",
        "legacy": '<?xml version="1.0" encoding="iso-8859-1"?><p>déjà lu</p>'.encode("latin1"),
        "utf32": "<p>UTF-32 text</p>".encode("utf-32"),
        "loose.html": "<img alt=ALT><textarea>A <b>literal</b> &amp; safe</textarea>",
        "image.xhtml": b"\x89PNG\r\n\x1a\n\0",
        "audio": b"RIFF\x11\0\0\0WAVE",
        "video": b"\0\0\0\x10ftypisom\0\0\0\0",
        "dir/": "",
    }))
    assert result["ok"], result
    for marker in ("BOOK_TITLE", "HIDDEN", "ALT_TEXT", "IMAGE_TITLE", "SCRIPT_TITLE",
                   "TEXTAREA & text", "DEFS", "SVG <raw>", "first\n\nsecond",
                   "text with an image suffix", "déjà lu", "UTF-32 text", "A <b>literal</b> & safe"):
        assert marker in text, marker
    assert "DROP_" not in text and "Script bodies skipped: 1" in text and "Style bodies skipped:" in text
    print("PASS content")

    no_story = {CH: None, TI: None, CSS: None}
    refusal("navigation-only", no_story, flag="convert_epub_no_text")
    # EPUB2 has no nav element: its contents page counts as text and is read.
    result, _ = convert(make("navigation-only-epub2", no_story, v=2))
    assert result["ok"] and "Members with no text" in result["epub_summary"], result
    mixed = {**no_story, NAV: base[NAV].replace("</body>", "<p>EXTRA PROSE</p></body>")}
    result, text = convert(make("mixed-navigation", mixed))
    assert result["ok"] and "EXTRA PROSE" in text, result
    result, text = convert(make("broken-package", {OP: "<bad", CO: "<broken", "odd": "EXTRA PROSE"}))
    assert result["ok"] and text.index("## mimetype") < text.index("## " + CH) < text.index("## odd")
    assert "missing or unreadable container rootfile" in result["epub_summary"]
    result, text = convert(make("spine-order", edits=[(OP, REF, ""),
        (OP, '<itemref idref="title_page_xhtml" linear="yes" />',
         REF + '<itemref idref="title_page_xhtml" linear="yes" />')]))
    assert result["ok"] and text.index("## " + CH) < text.index("## " + TI) < text.index("## mimetype")
    result = refusal("unsafe-name", {"a\n## forged\u202e.xml": b"\xff"}, flag="convert_epub_unread")
    assert result["epub_unread"] == ["a%0A%23%23 forged%E2%80%AE.xml"], result
    refusal("unknown-codec", {CH: b'<?xml version="1.0" encoding="invalid"?><p>Story</p>'},
            flag="convert_epub_unread")
    refusal("decoded-nul", {CH: "<p>A\0B</p>".encode("utf-16")}, flag="convert_epub_unread")
    # A scanned book: 0x1F where the soft hyphen was. The chapter stays readable and the change is named.
    result, text = convert(make("stray-control", {CH: html("<p>" + "STORY word " * 40 + "2\x1fe izd</p>")}))
    assert result["ok"] and "2 e izd" in text and "\x1f" not in text, result
    assert "stray control characters" in result["epub_summary"], result
    refusal("dense-control", {CH: html("<p>" + "a\x1f" * 400 + "</p>")}, flag="convert_epub_unread")
    refusal("single-nul", {CH: html("<p>" + "STORY word " * 40 + "\0</p>")}, flag="convert_epub_unread")
    refusal("missing-encrypted-target", {EN: enc("EPUB/missing")}, flag="convert_epub_unread")
    refusal("encrypted-known-binary", {"cover": b"\x89PNG\r\n\x1a\n", EN: enc("cover")},
            flag="convert_epub_unread")
    refusal("encrypted-query", {EN: enc("EPUB/text/ch001%2Exhtml?v=2#overview")},
            flag="convert_epub_unread")
    path = make("zip-encrypted")
    data = bytearray(path.read_bytes())
    with zipfile.ZipFile(path) as archive:
        data[archive.getinfo(CH).header_offset + 6] |= 1
    offset = data.find(b"PK\x01\x02")
    while offset != -1:
        name_size = int.from_bytes(data[offset + 28:offset + 30], "little")
        if data[offset + 46:offset + 46 + name_size] == CH.encode():
            data[offset + 8] |= 1
            break
        offset = data.find(b"PK\x01\x02", offset + 46 + name_size)
    path.write_bytes(data)
    result, _ = convert(path)
    assert result["flags"] == ["convert_epub_unread"] and result["epub_unread"] == [CH], result
    print("PASS zip-encrypted")

    identifier = re.search(r'<dc:identifier[^>]*>([^<]+)', base[OP])[1]
    woff = b"wOFFOTTO" + (64).to_bytes(4, "big") + b"\0\1" + b"\0" * 50
    for alg, key in ((mc.IDPF_FONT, hashlib.sha1(identifier.encode()).digest()),
                     (mc.ADOBE_FONT, uuid.UUID(identifier).bytes)):
        obfuscated = bytes(byte ^ key[i % len(key)] for i, byte in enumerate(woff))
        result, _ = convert(make("verified-font-" + alg.rsplit("/", 1)[-1],
                                 {"obfuscated": obfuscated, EN: enc("obfuscated", alg)}))
        assert result["ok"] and "obfuscated" in result["epub_summary"], result
    print("PASS font-obfuscation")


def third_review_cases():
    chapter = base[CH].split("\n", 1)[1]
    # A BOM decides before the MPEG header check: FF FE 20 00 used to pass for audio.
    for key, body in (("bom-space", " " + chapter), ("bom-plain", chapter)):
        result, text = convert(make(key, {CH: codecs.BOM_UTF16_LE + body.encode("utf-16le")}))
        assert result["ok"] and text.count("STORY") == 1, (key, result)
    refusal("bom-nul", {CH: codecs.BOM_UTF16_LE + (" " + chapter + "\0").encode("utf-16le")},
            flag="convert_epub_unread")
    result, text = convert(make("pi-cyrillic", {CH: '<?xml-stylesheet href="стиль.css"?>\n' + chapter}))
    assert result["ok"] and "STORY" in text, result

    two = source(2)
    opf = re.sub(r' *<item id="(stylesheet1|title_page_xhtml|ch001_xhtml)"[^>]+/>', "", two[OP])
    opf = re.sub(r"<spine.*?</spine>", '<spine toc="ncx"><itemref idref="nav" /></spine>', opf, flags=re.S)
    prose = two[NAV].replace("</body>", '<div><h1>One</h1><p><a id="opening">STORY</a></p></div></body>')
    for key, nav, fragment in (("toc2", two[NAV], ""), ("toc2-frag", two[NAV], "#toc"),
                               ("mix2", prose, ""), ("mix2-frag", prose, "#toc")):
        package = re.sub(r'(<reference type="toc"[^>]*href=")[^"]*', lambda m: m[1] + "nav.xhtml" + fragment, opf)
        assert f'href="nav.xhtml{fragment}"' in package, key
        files = {OP: package, NAV: nav, CH: None, TI: None, CSS: None}
        result, text = convert(make(key, files, v=2))
        assert result["ok"] and text.count("STORY") == ("mix" in key), (key, result)

    refusal("enc-namespace", {EN: enc(CH).replace("<e:", "<").replace("</e:", "</")}, flag="convert_epub_unread")
    path = make("enc-duplicate", {EN: '<encryption xmlns="urn:oasis:names:tc:opendocument:xmlns:container"/>'})
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(path, "a") as archive:
            archive.writestr(EN, enc(CH))
    result, _ = convert(path)
    assert result["flags"] == ["convert_epub_unread"], result
    empty = {EN: '<encryption xmlns="urn:oasis:names:tc:opendocument:xmlns:container"/>'}
    result, _ = convert(make("enc-empty", empty))
    assert result["ok"], result

    images = {f"EPUB/images/{i}" + "-photo" * 7 + ".png": b"\x89PNG\r\n\x1a\n" for i in range(8)}
    result = refusal("chat-preview", {**images, CH: b"\xff"}, flag="convert_epub_unread")
    assert CH in result["epub_summary"][:120], result
    # 12 MiB of controls used to take 24 MiB of memory per MiB before the refusal.
    source_path = make("controls-memory", {CH: b"ab\x1f" * (4 << 20)}, store=(CH,))
    tracemalloc.start()
    result, _ = convert(source_path)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert result["flags"] == ["convert_epub_unread"] and peak < 80 << 20, (peak, result)
    print("PASS third review")


def main():
    global ROOT
    with tempfile.TemporaryDirectory(prefix="md-convert-epub-") as directory:
        ROOT = Path(directory)
        review_one()
        document_cases()
        package_cases()
        quota_and_timeout()
        content_cases()
        third_review_cases()
        daemon_case("daemon-blank", {CH: b""}, refused=False)
        daemon_case("daemon-date2", {**source(2, date=True), CH: ""}, refused=False, version=2)
        daemon_case("daemon-unread", {CH: b"\xff"}, refused=True)
        intake_root = ROOT / "intake"
        intake_root.mkdir()
        intake_case(intake_root, MIME, "epub")
        print("PASS intake kind")
        big(100, 500)
        big(1000, 50)
        big(3000, 16)


if __name__ == "__main__":
    main()
