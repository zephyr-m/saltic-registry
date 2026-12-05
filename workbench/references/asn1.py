# Эталон для asn1: DER-обходчик X.690 на Python — своего DER-читателя в стандартной
# библиотеке нет, поэтому здесь короткий свой (read / children / примитивы), а
# данные сверяются с тем, что даёт стандартная библиотека: ssl (CPython) — из трёх
# первых сертификатов /etc/ssl/certs/ca-certificates.crt: серийный номер и
# notBefore (через ssl._ssl._test_decode_cert), плюс векторы X.690 из RFC/стандарта.
# Пишет cases.saltic — группу CASES; строки-случаи (первое поле — вид):
#   ["cert", hex DER, tree, oid подписи, hex серийного номера, notBefore текстом]
#       tree — обход в глубину: на каждый узел «глубина класс тег составной начало
#       длина|» подряд (класс 0 universal…3 private, составной 0/1, начало и длина —
#       позиции в DER от начала буфера)
#   ["tree", hex DER, tree] — то же для произвольного буфера
#   ["small", hex DER, знак «+» или «-», модуль десятичным текстом]
#   ["unsigned", hex DER, hex буфера]; ["oid", hex DER, текст]
#   ["bits", hex DER, hex буфера]; ["words", hex DER, hex буфера]
#   ["octets", hex DER, hex буфера]
#   ["bad", вид навыка, hex DER] — навык (element, unsigned, small, oid, bits, words)
#       обязан дать BadDer; для вида не element сначала element(data, 0) — тоже вход
# Запуск (из корня реестра, без -I соседние файлы ломают import):
#   python3 -I workbench/references/asn1.py
import datetime, os, re, ssl, tempfile
from collections import namedtuple

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "data", "encoding", "asn1", "checks")
CA_FILE = "/etc/ssl/certs/ca-certificates.crt"

Node = namedtuple("Node", "tag kind built head start length end")


class BadDer(Exception):
    pass


def read(der, at):
    n = len(der)

    def byte(pos):
        if pos < 0 or pos >= n:
            raise BadDer("за концом буфера")
        return der[pos]

    first = byte(at)
    kind, built, tag = first >> 6, (first >> 5) & 1, first & 31
    pos = at + 1
    if tag == 31:
        tag = 0
        for _ in range(5):
            low = byte(pos)
            pos += 1
            if tag == 0 and low == 0x80:
                raise BadDer("тег: лишний 0x80 в начале")
            tag = tag * 128 + (low & 127)
            if low < 128:
                break
        else:
            raise BadDer("тег длиннее 5 байт")
        if tag < 31:
            raise BadDer("тег: длинная форма для короткого номера")
    lead = byte(pos)
    if lead == 0x80:
        raise BadDer("неопределённая длина")
    if lead < 128:
        length, start = lead, pos + 1
    else:
        size = lead - 128
        if size > 4:
            raise BadDer("длина больше 4 байт")
        if byte(pos + 1) == 0:
            raise BadDer("длина: лишний ведущий 0x00")
        value = 0
        for i in range(size):
            value = value * 256 + byte(pos + 1 + i)
        if value < 128:
            raise BadDer("длина: неминимальная длинная форма")
        length, start = value, pos + 1 + size
    if start + length > n:
        raise BadDer("значение выходит за конец данных")
    return Node(tag, kind, built, at, start, length, start + length)


def children(der, parent):
    if not parent.built:
        raise BadDer("у примитивного нет детей")
    made, pos = [], parent.start
    while pos < parent.end:
        child = read(der, pos)
        if child.end > parent.end:
            raise BadDer("ребёнок длиннее родителя")
        made.append(child)
        pos = child.end
    return made


def expect(node, wanted):
    if not (node.kind == 0 and node.tag == wanted and not node.built):
        raise BadDer("не тот тег")


def unsigned(der, node):
    expect(node, 2)
    if node.length == 0:
        raise BadDer("пустой INTEGER")
    first = der[node.start]
    if first >= 128:
        raise BadDer("отрицательный")
    skip = 0
    if first == 0:
        if node.length == 1:
            return der[node.start:node.start + 1]
        if der[node.start + 1] < 128:
            raise BadDer("лишний 0x00")
        skip = 1
    return der[node.start + skip:node.end]


def small(der, node):
    expect(node, 2)
    if node.length == 0 or node.length > 7:
        raise BadDer("размер INTEGER не 1…7")
    first = der[node.start]
    if node.length >= 2:
        second = der[node.start + 1]
        if first == 0 and second < 128:
            raise BadDer("лишний 0x00")
        if first == 255 and second >= 128:
            raise BadDer("лишний 0xFF")
    value = 0
    for b in der[node.start:node.end]:
        value = value * 256 + b
    if first >= 128:
        value -= 1 << (8 * node.length)
    return value


def oid(der, node):
    expect(node, 6)
    body = der[node.start:node.end]
    if not body:
        raise BadDer("пустой OID")
    subs, value, run = [], 0, 0
    for b in body:
        if run == 0 and b == 0x80:
            raise BadDer("OID: лишний 0x80")
        if run >= 8:
            raise BadDer("OID: число длиннее 8 байт")
        value = value * 128 + (b & 127)
        run += 1
        if b < 128:
            subs.append(value)
            value, run = 0, 0
    if run != 0:
        raise BadDer("OID обрезан")
    first = subs[0]
    if first >= 80:
        arcs = [2, first - 80]
    elif first >= 40:
        arcs = [1, first - 40]
    else:
        arcs = [0, first]
    return ".".join(str(x) for x in arcs + subs[1:])


def bits(der, node):
    expect(node, 3)
    if node.length == 0:
        raise BadDer("пустой BIT STRING")
    if der[node.start] > 7:
        raise BadDer("неиспользуемых бит больше 7")
    return der[node.start + 1:node.end]


WORD_TAGS = (12, 19, 22, 23, 24)


def words(der, node):
    if not (node.kind == 0 and node.tag in WORD_TAGS and not node.built):
        raise BadDer("не строка")
    return der[node.start:node.end]


def octets(der, node):
    return der[node.start:node.end]


def walk(der, node, depth, out):
    out.append(f"{depth} {node.kind} {node.tag} {node.built} {node.start} {node.length}|")
    if node.built:
        for child in children(der, node):
            walk(der, child, depth + 1, out)
    return out


def tree_text(der, node=None):
    return "".join(walk(der, node or read(der, 0), 0, []))


def check_bad(kind, der):
    """Для вида bad: вход — element(der, 0), затем навык; обязан быть BadDer."""
    try:
        node = read(der, 0)
        if kind != "element":
            {"unsigned": unsigned, "small": small, "oid": oid, "bits": bits, "words": words}[kind](der, node)
        return False
    except BadDer:
        return True


def cert_row(der):
    root = read(der, 0)
    tbs = children(der, root)[0]
    kids = children(der, tbs)
    i = 1 if (kids[0].kind == 2 and kids[0].tag == 0) else 0
    serial, sigalg, validity = kids[i], kids[i + 1], kids[i + 3]
    sig = oid(der, children(der, sigalg)[0])
    not_before = words(der, children(der, validity)[0]).decode("ascii")
    return ["cert", der.hex(), tree_text(der), sig, der[serial.start:serial.end].hex(), not_before]


def stdlib_check(pem_text, serial_hex, not_before):
    """Сверка серийного номера и notBefore с ssl._ssl._test_decode_cert (CPython)."""
    fd, path = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(__file__)), suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(pem_text)
        info = ssl._ssl._test_decode_cert(path)
    finally:
        os.remove(path)
    assert int(info["serialNumber"], 16) == int(serial_hex, 16), "серийный номер не сошёлся"
    fmt = "%Y%m%d%H%M%SZ" if len(not_before) == 15 else "%y%m%d%H%M%SZ"
    when = datetime.datetime.strptime(not_before, fmt)
    text = f"{when.strftime('%b')} {when.day:>2} {when.strftime('%H:%M:%S %Y')} GMT"
    assert info["notBefore"] == text, f"notBefore: {info['notBefore']} != {text}"


# Ручные векторы X.690 — проверяются сразу, до записи cases
assert small(bytes.fromhex("020100"), read(bytes.fromhex("020100"), 0)) == 0
assert small(bytes.fromhex("02017f"), read(bytes.fromhex("02017f"), 0)) == 127
assert small(bytes.fromhex("02020080"), read(bytes.fromhex("02020080"), 0)) == 128
assert small(bytes.fromhex("02020100"), read(bytes.fromhex("02020100"), 0)) == 256
assert small(bytes.fromhex("0201ff"), read(bytes.fromhex("0201ff"), 0)) == -1
assert small(bytes.fromhex("020180"), read(bytes.fromhex("020180"), 0)) == -128
assert small(bytes.fromhex("0202ff7f"), read(bytes.fromhex("0202ff7f"), 0)) == -129
OID_SIG = bytes.fromhex("06092a864886f70d01010b")
assert oid(OID_SIG, read(OID_SIG, 0)) == "1.2.840.113549.1.1.11"
OID_CN = bytes.fromhex("0603550403")
assert oid(OID_CN, read(OID_CN, 0)) == "2.5.4.3"
OID_BIG = bytes.fromhex("06038837" "03")
assert oid(OID_BIG, read(OID_BIG, 0)) == "2.999.3"
BITS = bytes.fromhex("0303" "00dead")
assert bits(BITS, read(BITS, 0)) == bytes.fromhex("dead")
ch = bytes((i * 7 + 3) % 256 for i in range(300))
LONG200 = b"\x04\x81\xc8" + ch[:200]
LONG300 = b"\x04\x82\x01\x2c" + ch
assert octets(LONG200, read(LONG200, 0)) == ch[:200]
assert octets(LONG300, read(LONG300, 0)) == ch
NESTED = bytes.fromhex("3105" "3003" "020105")
assert tree_text(NESTED) == "0 0 17 1 2 5|1 0 16 1 4 3|2 0 2 0 6 1|"

# Плохие: каждый обязан давать BadDer
BAD = [
    ("element", bytes.fromhex("308000000000")),
    ("element", bytes.fromhex("02810501020304")),
    ("element", bytes.fromhex("0405" "0102")),
    ("unsigned", bytes.fromhex("02020005")),
    ("small", bytes.fromhex("0202ff80")),
    ("bits", bytes.fromhex("030208ff")),
    ("oid", bytes.fromhex("06028001")),
]
for kind, der in BAD:
    assert check_bad(kind, der), f"не BadDer: {kind} {der.hex()}"

# Случаи
rows = []

# Сертификаты: три первых из системного пакета корней
text = open(CA_FILE, encoding="utf-8").read()
pems = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n", text, re.S)[:3]
assert len(pems) == 3, "в ca-certificates меньше трёх сертификатов"
for pem in pems:
    der = ssl.PEM_cert_to_DER_cert(pem)
    row = cert_row(der)
    stdlib_check(pem, row[4], row[5])
    rows.append(row)

rows.append(["tree", NESTED.hex(), tree_text(NESTED)])
rows.append(["tree", LONG200.hex(), tree_text(LONG200)])
rows.append(["tree", LONG300.hex(), tree_text(LONG300)])
rows.append(["octets", LONG200.hex(), ch[:200].hex()])
rows.append(["octets", LONG300.hex(), ch.hex()])
for raw, value in [("020100", 0), ("02017f", 127), ("02020080", 128), ("02020100", 256),
                   ("0201ff", -1), ("020180", -128), ("0202ff7f", -129)]:
    der = bytes.fromhex(raw)
    assert small(der, read(der, 0)) == value
    rows.append(["small", raw, "-" if value < 0 else "+", str(abs(value))])
for raw, want in [("020100", "00"), ("02020080", "80"), ("02020100", "0100"), ("02017f", "7f")]:
    der = bytes.fromhex(raw)
    assert unsigned(der, read(der, 0)).hex() == want
    rows.append(["unsigned", raw, want])
rows.append(["bad", "unsigned", "0201ff"])
rows.append(["oid", OID_SIG.hex(), "1.2.840.113549.1.1.11"])
rows.append(["oid", OID_CN.hex(), "2.5.4.3"])
rows.append(["oid", OID_BIG.hex(), "2.999.3"])
rows.append(["bits", BITS.hex(), "dead"])
bits0 = bytes.fromhex("030100")
rows.append(["bits", bits0.hex(), ""])
words_utf = bytes.fromhex("0c0474657374")
rows.append(["words", words_utf.hex(), "74657374"])
words_pr = bytes.fromhex("13024341")
rows.append(["words", words_pr.hex(), "4341"])
for kind, der in BAD:
    rows.append(["bad", kind, der.hex()])

lines = ["-- cases — эталоны для asn1 (делает workbench/references/asn1.py, руками не править).", "",
         "CASES = ["]
for i, row in enumerate(rows):
    tail = "," if i < len(rows) - 1 else ""
    lines.append("    [" + ", ".join('"' + v + '"' for v in row) + "]" + tail)
lines.append("]")
lines.append("")
os.makedirs(HERE, exist_ok=True)
with open(os.path.join(HERE, "cases.saltic"), "w", encoding="utf-8") as out:
    out.write("\n".join(lines))
print("asn1: случаев", len(rows), "→", os.path.join(HERE, "cases.saltic"))
