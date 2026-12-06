# Эталоны для mlkem (FIPS 203): официальные векторы NIST ACVP — репозиторий
# usnistgov/ACVP-Server, gen-val/json-files: ML-KEM-keyGen-FIPS203 и
# ML-KEM-encapDecap-FIPS203. Своего ML-KEM здесь нет: скрипт только переносит
# векторы. internalProjection.json несёт и вход, и ответ; если рядом отдать
# expectedResults.json — ответы сверяются с ним по tcId (prompt.json не нужен).
# Скачать в отдельную папку (недоверенные данные, ничего оттуда не запускать):
#   curl -fL -o <папка>/<набор>/<файл> \
#     https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/gen-val/json-files/<набор>/<файл>
#   python3 -I workbench/references/mlkem.py <пути к json>
# Пишет registry/libraries/security/agree/mlkem/checks/cases.saltic, hex строчный:
#   KEYGEN [size, d, z, ek, dk]; ENCAPS [size, ek, m, c, K];
#   DECAPS [size, dk, c, K, «valid» | «modified»] — испорченный c даёт K = J(z ‖ c);
#   PUBLIC [size, ek, «yes» | «KeyModulus»]; PRIVATE [size, dk, «yes» | «KeyHash»]
# SIZES — какие наборы брать.
import json, os, sys

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "security", "agree", "mlkem", "checks")
SIZES = [512, 768, 1024]
LENGTHS = {512: (800, 1632, 768), 768: (1184, 2400, 1088), 1024: (1568, 3168, 1568)}

projections = {}
answers = {}
for path in sys.argv[1:]:
    with open(path) as source:
        data = json.load(source)
    name = os.path.basename(path)
    if name == "internalProjection.json":
        projections[data["mode"]] = data
    elif name == "expectedResults.json":
        answers[data["mode"]] = data
    else:
        sys.exit("чужой файл: " + path)
for mode in ("keyGen", "encapDecap"):
    if mode not in projections:
        sys.exit("нет internalProjection.json режима " + mode)


def tests(mode):
    """[(набор, функция, тест)] по выбранным наборам."""
    out = []
    for group in projections[mode]["testGroups"]:
        size = int(group["parameterSet"].split("-")[-1])
        if size in SIZES:
            out += [(size, group.get("function", "keyGen"), test) for test in group["tests"]]
    return out


def expected(mode):
    """tcId → ответ из expectedResults.json."""
    if mode not in answers:
        return {}
    return {test["tcId"]: test for group in answers[mode]["testGroups"] for test in group["tests"]}


def low(text, size, kind):
    if kind is not None:
        length = LENGTHS[size][kind]
        assert len(text) == 2 * length, (size, kind, len(text))
    return text.lower()


checked = 0
keygen, encaps, decaps, public, private = [], [], [], [], []
truth = expected("keyGen")
for size, _, t in tests("keyGen"):
    if t["tcId"] in truth:
        assert truth[t["tcId"]]["ek"] == t["ek"] and truth[t["tcId"]]["dk"] == t["dk"]
        checked += 1
    keygen.append((size, low(t["d"], size, None), low(t["z"], size, None), low(t["ek"], size, 0), low(t["dk"], size, 1)))
truth = expected("encapDecap")
for size, function, t in tests("encapDecap"):
    answer = truth.get(t["tcId"])
    if function == "encapsulation":
        if answer:
            assert answer["c"] == t["c"] and answer["k"] == t["k"]
            checked += 1
        encaps.append((size, low(t["ek"], size, 0), low(t["m"], size, None), low(t["c"], size, 2), low(t["k"], size, None)))
    elif function == "decapsulation":
        if answer:
            assert answer["k"] == t["k"]
            checked += 1
        tag = "valid" if t["reason"] == "valid decapsulation" else "modified"
        assert tag == "valid" or t["reason"] == "modified ciphertext", t["reason"]
        decaps.append((size, low(t["dk"], size, 1), low(t["c"], size, 2), low(t["k"], size, None), tag))
    elif function == "encapsulationKeyCheck":
        public.append((size, low(t["ek"], size, 0), "yes" if t["testPassed"] else "KeyModulus"))
    elif function == "decapsulationKeyCheck":
        private.append((size, low(t["dk"], size, 1), "yes" if t["testPassed"] else "KeyHash"))
    else:
        sys.exit("чужая функция: " + function)


def rows(name, table):
    out = [name + " = ["]
    for i, row in enumerate(table):
        comma = "," if i < len(table) - 1 else ""
        cells = [str(cell) if isinstance(cell, int) else '"' + cell + '"' for cell in row]
        out.append("    [" + ", ".join(cells) + "]" + comma)
    return out + ["]"]


lines = ["-- cases — эталоны для mlkem: векторы NIST ACVP (делает workbench/references/mlkem.py, руками не править).", ""]
lines += rows("KEYGEN", keygen) + [""]
lines += rows("ENCAPS", encaps) + [""]
lines += rows("DECAPS", decaps) + [""]
lines += rows("PUBLIC", public) + [""]
lines += rows("PRIVATE", private)
os.makedirs(HERE, exist_ok=True)
with open(os.path.join(HERE, "cases.saltic"), "w") as out:
    out.write("\n".join(lines) + "\n")
print("наборы", SIZES, ": KeyGen", len(keygen), "Encaps", len(encaps), "Decaps", len(decaps),
      "проверка ek", len(public), "проверка dk", len(private), "; сверено с expectedResults:", checked)
