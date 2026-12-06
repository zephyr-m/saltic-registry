# Эталоны для x509: сертификаты X.509 (RFC 5280) — корневые из системы
# (/etc/ssl/certs/ca-certificates.crt, каждый шестой) и свои от openssl: EC P-256
# с именами и звёздочкой, RSA без имён, CA с pathlen и сроком после 2049
# (GeneralizedTime), P-384, с keyUsage, extendedKeyUsage и критическим своим
# расширением (с x509 4). Поля достаёт короткий обходчик DER ниже и сверяет
# с разбором стандартной библиотеки (ssl._ssl._test_decode_cert): CN выдавшего
# и владельца, сроки, серийный номер, имена DNS, версия.
# Пишет cases.saltic — группу CASES:
#   [«cert», hex DER, версия, hex серийного, OID подписи, CN выдавшего, CN
#    владельца, с, по (ГГГГММДДЧЧММССZ), OID ключа, OID кривой или «», hex ключа,
#    имена через «,», CA yes/no, pathlen или -1, начало TBS, длина TBS, hex подписи,
#    keyUsage — первый байт битов или -1, OID extendedKeyUsage через «,», OID
#    критических расширений через «,»]
#   [«host», имена через «,», хост, yes/no] — совпадение имени (RFC 6125)
#   [«bad», hex] — не сертификат: разбор должен дать ошибку
#   python3 -I workbench/references/x509.py
import os, ssl, subprocess, tempfile, time
import ipaddress

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "security", "vouch", "x509", "checks")
BUNDLE = "/etc/ssl/certs/ca-certificates.crt"

def walk(data, at):
    tag, pos = data[at], at + 1
    lead = data[pos]
    pos += 1
    if lead < 128:
        length = lead
    else:
        size = lead - 128
        length = int.from_bytes(data[pos:pos + size], "big")
        pos += size
    return tag, pos, pos + length

def kids(data, start, end):
    found, at = [], start
    while at < end:
        node = walk(data, at)
        found.append(node)
        at = node[2]
    return found

def oid(raw):
    parts, value = [], 0
    for b in raw:
        value = value * 128 + (b & 127)
        if b < 128:
            parts.append(value)
            value = 0
    first = parts[0]
    head = [2, first - 80] if first >= 80 else [first // 40, first % 40]
    return ".".join(str(p) for p in head + parts[1:])

def moment(data, node):
    text = data[node[1]:node[2]].decode()
    if node[0] == 0x17:
        return ("20" if int(text[:2]) < 50 else "19") + text
    return text

def common(data, name):
    for rdn in kids(data, name[1], name[2]):
        for atv in kids(data, rdn[1], rdn[2]):
            pair = kids(data, atv[1], atv[2])
            if oid(data[pair[0][1]:pair[0][2]]) == "2.5.4.3":
                return data[pair[1][1]:pair[1][2]].decode("utf-8", "replace")
    return ""

def fields(der):
    top = walk(der, 0)
    tbs, alg, sig = kids(der, top[1], top[2])
    parts = kids(der, tbs[1], tbs[2])
    version = 1
    if parts[0][0] == 0xA0:
        inner = walk(der, parts[0][1])
        version = int.from_bytes(der[inner[1]:inner[2]], "big") + 1
        parts = parts[1:]
    serial, _, issuer, validity, subject, spki = parts[:6]
    since, until = kids(der, validity[1], validity[2])
    keyalg, keybits = kids(der, spki[1], spki[2])
    algparts = kids(der, keyalg[1], keyalg[2])
    curve = ""
    if len(algparts) > 1 and algparts[1][0] == 0x06:
        curve = oid(der[algparts[1][1]:algparts[1][2]])
    names, authority, path = [], "no", -1
    usage, purposes, critical = -1, [], []
    for extra in parts[6:]:
        if extra[0] != 0xA3:
            continue
        holder = walk(der, extra[1])
        for ext in kids(der, holder[1], holder[2]):
            bits = kids(der, ext[1], ext[2])
            ident = oid(der[bits[0][1]:bits[0][2]])
            value = bits[-1]
            inside = walk(der, value[1])
            if len(bits) == 3 and bits[1][0] == 0x01 and der[bits[1][1]] != 0:
                critical.append(ident)
            if ident == "2.5.29.15":
                usage = der[inside[1] + 1] if inside[2] - inside[1] > 1 else 0
            if ident == "2.5.29.37":
                purposes = [oid(der[p[1]:p[2]]) for p in kids(der, inside[1], inside[2])]
            if ident == "2.5.29.17":
                for general in kids(der, inside[1], inside[2]):
                    if general[0] == 0x82:
                        names.append(der[general[1]:general[2]].decode())
            if ident == "2.5.29.19":
                for item in kids(der, inside[1], inside[2]):
                    if item[0] == 0x01 and der[item[1]] != 0:
                        authority = "yes"
                    if item[0] == 0x02:
                        path = int.from_bytes(der[item[1]:item[2]], "big")
    return [str(version), der[serial[1]:serial[2]].hex(), oid(der[kids(der, alg[1], alg[2])[0][1]:kids(der, alg[1], alg[2])[0][2]]),
            common(der, issuer), common(der, subject), moment(der, since), moment(der, until),
            oid(der[algparts[0][1]:algparts[0][2]]), curve, der[keybits[1] + 1:keybits[2]].hex(),
            ",".join(names), authority, str(path), "", "", der[sig[1] + 1:sig[2]].hex(),
            str(usage), ",".join(purposes), ",".join(critical)]

def stamp(text):
    return time.strftime("%Y%m%d%H%M%SZ", time.strptime(text, "%b %d %H:%M:%S %Y GMT"))

def cross(pem, row, work):
    path = os.path.join(work, "one.pem")
    with open(path, "w") as out:
        out.write(pem)
    told = ssl._ssl._test_decode_cert(path)
    cn = lambda part: next((v for rdn in told.get(part, ()) for k, v in rdn if k == "commonName"), "")
    assert row[3] == cn("issuer"), (row[3], cn("issuer"))
    assert row[4] == cn("subject"), (row[4], cn("subject"))
    assert row[5] == stamp(told["notBefore"]) and row[6] == stamp(told["notAfter"]), (row[5], told["notBefore"])
    assert int(row[1], 16) == int(told["serialNumber"], 16)
    assert row[0] == str(told["version"])
    dns = [v for k, v in told.get("subjectAltName", ()) if k == "DNS"]
    assert row[10] == ",".join(dns), (row[10], dns)

def made(work, name, key, subject, days, extras):
    keyfile, certfile = os.path.join(work, name + ".key"), os.path.join(work, name + ".pem")
    command = ["openssl", "req", "-x509", "-nodes", "-keyout", keyfile, "-out", certfile, "-days", str(days), "-subj", subject] + key
    for extra in extras:
        command += ["-addext", extra]
    subprocess.run(command, check=True, capture_output=True)
    return open(certfile).read()

rows = []
with tempfile.TemporaryDirectory() as work:
    pems = []
    blocks = open(BUNDLE, encoding="utf-8").read().split("-----END CERTIFICATE-----")
    for block in blocks[:-1][::6]:
        pems.append(block[block.index("-----BEGIN CERTIFICATE-----"):] + "-----END CERTIFICATE-----\n")
    pems.append(made(work, "ec", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "/CN=example.test", 30, ["subjectAltName=DNS:example.test,DNS:*.wild.test,DNS:api.example.test", "basicConstraints=critical,CA:FALSE"]))
    pems.append(made(work, "rsa", ["-newkey", "rsa:2048"], "/O=Saltic/CN=nosan.test", 30, []))
    pems.append(made(work, "ca", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "/CN=Saltic Test CA", 30000, ["basicConstraints=critical,CA:TRUE,pathlen:1"]))
    pems.append(made(work, "p384", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384"], "/CN=p384.test", 30, ["subjectAltName=DNS:p384.test"]))
    pems.append(made(work, "usage", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "/CN=usage.test", 30, ["subjectAltName=DNS:usage.test", "keyUsage=critical,digitalSignature,keyEncipherment", "extendedKeyUsage=serverAuth,clientAuth", "1.3.6.1.4.1.55555.1=critical,ASN1:NULL"]))
    for pem in pems:
        der = ssl.PEM_cert_to_DER_cert(pem)
        row = fields(der)
        cross(pem, row, work)
        top = walk(der, 0)
        tbs = walk(der, top[1])
        row[13] = str(top[1])
        row[14] = str(tbs[2] - top[1])
        rows.append(["cert", der.hex()] + row)
    last = ssl.PEM_cert_to_DER_cert(pems[-5])

def matches(names, host):
    host = host.lower().rstrip(".")
    for name in names:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*.") and "." in host:
            if host.split(".", 1)[1] == name[2:] and host.split(".", 1)[0] != "":
                return True
    return False

hosts = [
    ("example.test,*.wild.test,api.example.test", "example.test"), ("example.test,*.wild.test,api.example.test", "API.Example.Test"),
    ("example.test,*.wild.test,api.example.test", "a.wild.test"), ("example.test,*.wild.test,api.example.test", "wild.test"),
    ("example.test,*.wild.test,api.example.test", "a.b.wild.test"), ("example.test,*.wild.test,api.example.test", "other.test"),
    ("example.test", "example.test."), ("*.binance.com", "api.binance.com"), ("*.binance.com", "binance.com"), ("", "example.test"),
]
for names, host in hosts:
    rows.append(["host", names, host, "yes" if matches([n for n in names.split(",") if n], host) else "no"])

# с x509 6 — адреса IP в subjectAltName (RFC 5280 §4.2.1.6: GeneralName [7], 4 байта IPv4,
# 16 — IPv6; RFC 6125: хост-адрес сверяется байтами, имена DNS и «*» к нему не идут):
#   [«addresses», hex DER, hex адресов через «,», имена DNS через «,»] — разбор; адреса
#    сверены с ssl (subjectAltName «IP Address» → ipaddress.packed)
#   [«sited», имена через «,», hex адресов через «,», хост, yes/no] — хост-адрес IPv4 или
#    IPv6 в любой записи («::», регистр, хвост IPv4, «[…]») — ipaddress, иначе имя — matches
def sited(names, addresses, host):
    plain = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        wanted = ipaddress.ip_address(plain).packed
    except ValueError:
        return matches(names, host)
    return wanted in addresses

with tempfile.TemporaryDirectory() as work:
    for name, san in [("v4", "IP:127.0.0.1,IP:10.0.0.2"), ("v6", "IP:2001:db8::1,IP:::1,IP:::ffff:127.0.0.1"),
                      ("mixed", "DNS:mixed.test,IP:192.168.1.10,DNS:*.mixed.test,IP:fe80::abcd")]:
        pem = made(work, name, ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"], "/CN=" + name + ".test", 30, ["subjectAltName=" + san])
        der = ssl.PEM_cert_to_DER_cert(pem)
        row = fields(der)
        cross(pem, row, work)
        path = os.path.join(work, "one.pem")
        told = ssl._ssl._test_decode_cert(path)
        packed = [ipaddress.ip_address(v.strip()).packed for k, v in told.get("subjectAltName", ()) if k == "IP Address"]
        assert [ipaddress.ip_address(v[3:]).packed for v in san.split(",") if v.startswith("IP:")] == packed, (name, packed)
        rows.append(["addresses", der.hex(), ",".join(p.hex() for p in packed), row[10]])

four = [ipaddress.ip_address(a).packed for a in ["127.0.0.1", "10.0.0.2"]]
six = [ipaddress.ip_address(a).packed for a in ["2001:db8::1", "::1", "::ffff:127.0.0.1"]]
both = [ipaddress.ip_address(a).packed for a in ["192.168.1.10", "fe80::abcd"]]
places = [
    ("", four, "127.0.0.1"), ("", four, "10.0.0.2"), ("", four, "10.0.0.3"), ("", four, "127.0.0.1."),
    ("", four, "localhost"), ("", four, "::ffff:127.0.0.1"), ("", four, "0127.0.0.1"),
    ("", six, "::1"), ("", six, "0:0:0:0:0:0:0:1"), ("", six, "[::1]"), ("", six, "2001:DB8::1"),
    ("", six, "2001:db8:0:0:0:0:0:1"), ("", six, "2001:0db8:0000::0001"), ("", six, "2001:db8::2"), ("", six, "::"),
    ("", six, "::ffff:127.0.0.1"), ("", six, "::FFFF:7f00:1"), ("", six, "127.0.0.1"), ("", six, "1::2::3"),
    ("", six, "12345::1"), ("", six, "1:2:3:4:5:6:7:8:9"), ("", six, "[::1"),
    ("mixed.test,*.mixed.test", both, "192.168.1.10"), ("mixed.test,*.mixed.test", both, "192.168.1.11"),
    ("mixed.test,*.mixed.test", both, "fe80::abcd"), ("mixed.test,*.mixed.test", both, "[FE80:0:0:0:0:0:0:ABCD]"),
    ("mixed.test,*.mixed.test", both, "mixed.test"), ("mixed.test,*.mixed.test", both, "a.mixed.test"),
    ("mixed.test,*.mixed.test", both, "::ffff:192.168.1.10"),
    ("127.0.0.1,*.0.0.1", [], "127.0.0.1"), ("127.0.0.1,*.0.0.1", [], "1.0.0.1"),
]
for names, addresses, host in places:
    rows.append(["sited", names, ",".join(a.hex() for a in addresses), host,
                 "yes" if sited([n for n in names.split(",") if n], addresses, host) else "no"])

rows.append(["bad", last[:40].hex()])
rows.append(["bad", "020101"])
rows.append(["bad", "3003020101"])

lines = ["-- cases — эталоны для x509 (делает workbench/references/x509.py, руками не править).", "", "CASES = ["]
for i, row in enumerate(rows):
    tail = "," if i < len(rows) - 1 else ""
    lines.append("    [" + ", ".join('"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"' for v in row) + "]" + tail)
lines.append("]")
lines.append("")
os.makedirs(HERE, exist_ok=True)
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines))
print("x509: случаев", len(rows), "(сертификатов", len(pems), ") →", os.path.join(HERE, "cases.saltic"))
