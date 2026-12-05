# Эталоны для dns: сообщения DNS (RFC 1035) собраны по стандарту на struct —
# своего DNS в стандартной библиотеке Python нет. Запрос A с RD, ответы со
# сжатием имён (указатели 0xC0), CNAME перед A, несколько A, чужие типы (AAAA,
# MX), NXDOMAIN, SERVFAIL, чужой id, не ответ (QR 0), обрезанный (TC).
# Пишет cases.saltic — группу CASES:
#   [«query», имя, id, hex запроса]
#   [«answers», hex ответа, id, адреса через «,» или «», ошибка или «»]
#   [«badname», имя] — запрос должен дать BadName
#   python3 -I workbench/references/dns.py
import struct, os, random

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "network", "transport", "dns", "checks")
rng = random.Random(2026_12_04)

def name(text):
    made = b""
    for label in text.rstrip(".").split("."):
        made += bytes([len(label)]) + label.encode()
    return made + b"\x00"

def query(text, ident):
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 0) + name(text) + struct.pack(">HH", 1, 1)

def record(owner, kind, data, ttl=300):
    return owner + struct.pack(">HHIH", kind, 1, ttl, len(data)) + data

def ip(text):
    return bytes(int(p) for p in text.split("."))

def answer(ident, text, records, flags=0x8180):
    head = struct.pack(">HHHHHH", ident, flags, 1, len(records), 0, 0)
    return head + name(text) + struct.pack(">HH", 1, 1) + b"".join(records)

POINTER = b"\xc0\x0c"  # имя вопроса — сразу после заголовка в 12 байт

rows = []
def row_query(text, ident):
    rows.append(["query", text, str(ident), query(text, ident).hex()])
def row_answers(message, ident, addresses, error=""):
    rows.append(["answers", message.hex(), str(ident), ",".join(addresses), error])

for text in ["example.com", "api.binance.com", "a.b.c.d.e", "xn--80ak6aa92e.com", "x" * 63 + ".io", "localhost"]:
    row_query(text, rng.randrange(65536))
row_query("example.com.", 4660)

row_answers(answer(4660, "example.com", [record(POINTER, 1, ip("93.184.215.14"))]), 4660, ["93.184.215.14"])
row_answers(answer(1, "many.test", [record(POINTER, 1, ip("10.0.0.1")), record(POINTER, 1, ip("10.0.0.2")), record(POINTER, 1, ip("10.0.0.3"))]), 1, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
def after_question(text):
    return 12 + len(name(text)) + 4

cname_at = after_question("www.shop.test") + 2 + 10
row_answers(answer(77, "www.shop.test", [record(POINTER, 5, name("edge.cdn.test")), record(bytes([0xc0, cname_at]), 1, ip("203.0.113.7"))]), 77, ["203.0.113.7"])
row_answers(answer(9, "mixed.test", [record(POINTER, 28, bytes(16)), record(POINTER, 15, b"\x00\x0a" + POINTER), record(POINTER, 1, ip("198.51.100.1"))]), 9, ["198.51.100.1"])
row_answers(answer(5, "full.test", [record(name("full.test"), 1, ip("192.0.2.55"))]), 5, ["192.0.2.55"])
row_answers(answer(6, "none.test", []), 6, [])
row_answers(answer(7, "nope.test", [], flags=0x8183), 7, [], "NoSuchName")
row_answers(answer(8, "fail.test", [], flags=0x8182), 8, [], "ServerFailed")
row_answers(answer(10, "other.test", [record(POINTER, 1, ip("1.2.3.4"))]), 11, [], "WrongAnswer")
row_answers(answer(12, "ask.test", [], flags=0x0100), 12, [], "WrongAnswer")
row_answers(answer(13, "cut.test", [], flags=0x8380), 13, [], "Truncated")
row_answers(answer(14, "short.test", [record(POINTER, 1, ip("1.2.3.4"))])[:-2], 14, [], "BadMessage")
row_answers(b"\x00\x0e\x81", 14, [], "BadMessage")

for bad in ["", "a..b", "x" * 64 + ".com", ".".join(["abcdefghi"] * 26)]:
    rows.append(["badname", bad])

lines = ["-- cases — эталоны для dns (делает workbench/references/dns.py, руками не править).", "", "CASES = ["]
for i, row in enumerate(rows):
    tail = "," if i < len(rows) - 1 else ""
    lines.append("    [" + ", ".join('"' + v + '"' for v in row) + "]" + tail)
lines.append("]")
lines.append("")
os.makedirs(HERE, exist_ok=True)
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines))
print("dns: случаев", len(rows), "→", os.path.join(HERE, "cases.saltic"))
