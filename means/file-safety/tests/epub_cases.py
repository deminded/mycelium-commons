"""#2771: EPUB through the gate as a zip container. Usage: epub_cases.py <empty fixture dir> <check> [real.epub]

Each case runs the CLI check (AV included) one after another — two scans at once load two
engines of ~1 GB each.
"""
import io, json, os, subprocess, sys, zipfile

FX, CHECK = sys.argv[1], sys.argv[2]
REAL = sys.argv[3] if len(sys.argv) > 3 else None
os.makedirs(FX, exist_ok=True)
EPUB = "application/epub+zip"

CONTAINER = (b'<?xml version="1.0"?><container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
             b'<rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles></container>')
OPF = (b'<?xml version="1.0" encoding="utf-8"?><package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="id">'
       b'<metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:x</dc:identifier><dc:title>T</dc:title>'
       b'<dc:language>ru</dc:language></metadata><manifest><item id="c1" href="c1.xhtml" media-type="application/xhtml+xml"/>'
       b'</manifest><spine><itemref idref="c1"/></spine></package>')
XHTML = '<?xml version="1.0" encoding="utf-8"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>T</title></head><body><p>{}</p></body></html>'
TEXT = "Глава первая. " * 40


def epub(extra=None, mimetype_first=True, chapter=TEXT):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        if mimetype_first:
            z.writestr("mimetype", "application/epub+zip", compress_type=zipfile.ZIP_STORED)
        z.writestr("META-INF/container.xml", CONTAINER)
        z.writestr("OEBPS/content.opf", OPF)
        z.writestr("OEBPS/c1.xhtml", XHTML.format(chapter).encode())
        for name, data in (extra or {}).items():
            z.writestr(name, data)
        if not mimetype_first:
            z.writestr("mimetype", "application/epub+zip")
    return out.getvalue()


def inner_zip_with(name, data):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr(name, data)
    return b.getvalue()


def inner_zip():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("a.txt", "a")
    return b.getvalue()


# The test signature, assembled so this source file itself carries no match.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()
CT_VBA = (b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          b'<Default Extension="xml" ContentType="application/xml"/>'
          b'<Override PartName="/OEBPS/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/></Types>')

cases = [
    # name, want verdict, want mime (None = don't care), the reason that must be among
    # static reasons or in the AV token (a refusal for another reason proves nothing:
    # before #2771 every EPUB was refused as not whitelisted), bytes
    ("E1_minimal_book", "quarantine", EPUB, None, epub()),
    ("E2_mimetype_not_first", "quarantine", "application/zip", None, epub(mimetype_first=False)),
    ("E3_bomb_ratio", "reject", EPUB, "zip_ratio_", epub({"OEBPS/zero.xhtml": b"\0" * (40 * 1024 * 1024)})),
    ("E4_nested_zip", "reject", EPUB, "nested_archive:", epub({"OEBPS/extra.zip": inner_zip()})),
    ("E5_eicar_inside", "reject", EPUB, "INFECTED:", epub({"OEBPS/e.txt": EICAR})),
    ("E6_opc_manifest_vba_part", "reject", EPUB, "ooxml_active_content_type", epub({"[Content_Types].xml": CT_VBA, "OEBPS/vbaProject.bin": b"\xd0\xcf\x11\xe0"})),
    # named cost: ".otf" is also an OpenDocument template extension, so a font named so is refused
    ("E7_otf_font_named_cost", "reject", EPUB, "nested_archive:", epub({"OEBPS/fonts/f.otf": b"OTTO" + b"\0" * 60})),
    # a book inside a book or inside a plain zip escapes the quotas like any nested archive
    ("E9_book_in_book_mixed_case", "reject", EPUB, "nested_archive:", epub({"OEBPS/inner/Book.EPUB": epub()})),
    ("E10_book_in_zip", "reject", "application/zip", "nested_archive:", inner_zip_with("book.epub", epub())),
]
if REAL:
    cases.append(("E8_real_book", "quarantine", EPUB, None, open(REAL, "rb").read()))

ok_all, executed = True, 0
env = dict(os.environ, FILE_SAFETY_JOURNAL=os.path.join(FX, "journal.test.log"), PYTHONDONTWRITEBYTECODE="1")
for name, want, want_mime, why, data in cases:
    executed += 1
    p = os.path.join(FX, name + ".epub")
    open(p, "wb").write(data)
    r = subprocess.run([sys.executable, "-I", CHECK, p], capture_output=True, text=True, env=env)
    try:
        lab = json.loads(r.stdout)
    except Exception:
        print("НЕТ JSON", name, r.stderr[-300:]); ok_all = False; continue
    good = lab["verdict"] == want and (want_mime is None or lab["mime"] == want_mime)
    if why == "INFECTED:":
        good &= str(lab.get("av")).startswith(why)
    elif why:
        good &= any(r.startswith(why) for r in lab["static_reasons"])
    if want == "quarantine":
        # passed means the static gate passed and the antivirus finished clean
        good &= lab.get("static") == "ok" and lab.get("av") == "clean"
    ok_all &= good
    print("OK  " if good else "FAIL", name, "| ждал", want, want_mime or "", why or "", "| вышло", lab["verdict"], lab["mime"],
          "|", lab["static_reasons"], "| av", lab.get("av"))
ok_all &= executed > 0   # an empty run proves nothing (review #2729 r2, P2)
print("ИТОГ:", "все сошлись" if ok_all else "ЕСТЬ РАСХОЖДЕНИЯ", f"(выполнено {executed} из {len(cases)} случаев)")
sys.exit(0 if ok_all else 1)
