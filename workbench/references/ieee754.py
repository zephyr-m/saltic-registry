# Случаи для сверки ieee754 с железом: Python (x86-64, IEEE 754 без сброса
# субнормальных) считает a op b. Зерно закреплено — файлы воспроизводятся:
#   python3 workbench/references/ieee754.py
# Строка: «операция a b ответ», числа — биты в hex старшим вперёд; NaN — слово
# NAN (биты NaN у разных машин разные, сверяется только «это NaN»).
# float32: считаем в double и округляем в float32 — для + − × ÷ это точно
# (53 ≥ 2·24 + 2, двойное округление не мешает).
# Ещё: compare32/64.txt — сравнения, decimal32/64.txt — разбор десятичной
# записи (описание — у build_compare и build_decimal).
import math, random, struct, os

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "registry", "libraries", "ieee754", "checks", "cases")
COUNT = 1000

def pick_bits(rng, width):
    roll = rng.random()
    total = width * 8
    if roll < 0.45:
        return rng.getrandbits(total)
    if roll < 0.75:
        value = rng.uniform(-4.0, 4.0) * 10 ** rng.randint(-3, 3)
    elif roll < 0.85:
        value = rng.choice([0.0, -0.0, 1.0, -1.0, math.inf, -math.inf, math.nan, 2.0, 0.5, 3.0])
    else:
        exponent_bits = 8 if width == 4 else 11
        fraction_bits = total - 1 - exponent_bits
        field = rng.choice([0, 1, 2, (1 << exponent_bits) - 2])
        return (rng.getrandbits(1) << (total - 1)) | (field << fraction_bits) | rng.getrandbits(fraction_bits)
    fmt = ">f" if width == 4 else ">d"
    return int.from_bytes(struct.pack(fmt, value), "big")

def value_of(bits, width):
    fmt = ">f" if width == 4 else ">d"
    return struct.unpack(fmt, bits.to_bytes(width, "big"))[0]

def text_of(value, width):
    if math.isnan(value):
        return "NAN"
    fmt = ">f" if width == 4 else ">d"
    return struct.pack(fmt, value).hex().upper()

def apply(op, a, b):
    try:
        if op == "+": return a + b
        if op == "-": return a - b
        if op == "*": return a * b
        if b == 0.0:
            if a == 0.0 or math.isnan(a): return math.nan
            sign = math.copysign(1.0, a) * math.copysign(1.0, b)
            return math.copysign(math.inf, sign)
        return a / b
    except OverflowError:
        return math.copysign(math.inf, a)

def build(width, name, seed):
    rng = random.Random(seed)
    lines = []
    for _ in range(COUNT):
        op = rng.choice("+-*/")
        a_bits, b_bits = pick_bits(rng, width), pick_bits(rng, width)
        a, b = value_of(a_bits, width), value_of(b_bits, width)
        result = apply(op, a, b)
        if width == 4 and not math.isnan(result):
            try:
                result = struct.unpack(">f", struct.pack(">f", result))[0]
            except OverflowError:
                result = math.copysign(math.inf, result)
        digits = width * 2
        lines.append(f"{op} {a_bits:0{digits}X} {b_bits:0{digits}X} {text_of(result, width)}")
    with open(os.path.join(HERE, name), "w") as out:
        out.write("\n".join(lines) + "\n")

build(4, "f32.txt", 2026_11_22)
build(8, "f64.txt", 2026_11_23)

# Сравнения: строка «a b отношение меньше меньше_или_равно равно», отношение —
# L, E, G или U (неупорядочено — с NaN); три последних — 1 / 0 по <, <=, ==
# Python. Пары — те же pick_bits, плюс равные, −x и соседи по биту.
def relation_of(a, b):
    if math.isnan(a) or math.isnan(b): return "U"
    if a < b: return "L"
    if a == b: return "E"
    return "G"

def build_compare(width, name, seed):
    rng = random.Random(seed)
    lines = []
    total = width * 8
    for _ in range(COUNT):
        a_bits = pick_bits(rng, width)
        roll = rng.random()
        if roll < 0.15:
            b_bits = a_bits
        elif roll < 0.3:
            b_bits = a_bits ^ (1 << (total - 1))
        elif roll < 0.45:
            b_bits = (a_bits + rng.choice([1, -1])) % (1 << total)
        else:
            b_bits = pick_bits(rng, width)
        a, b = value_of(a_bits, width), value_of(b_bits, width)
        flags = " ".join("1" if x else "0" for x in (a < b, a <= b, a == b))
        digits = width * 2
        lines.append(f"{a_bits:0{digits}X} {b_bits:0{digits}X} {relation_of(a, b)} {flags}")
    with open(os.path.join(HERE, name), "w") as out:
        out.write("\n".join(lines) + "\n")

build_compare(4, "compare32.txt", 2026_12_05)
build_compare(8, "compare64.txt", 2026_12_06)

# Десятичная запись: строка «запись биты». float64 — float() Python (точный
# разбор). float32 — точное округление дроби Fraction к ближайшему чётному
# (nearest); nearest сверяется с float() на каждой записи float64, иначе стоп.
from fractions import Fraction

def nearest(value, width):
    exponent_bits = 8 if width == 4 else 11
    fraction_bits = width * 8 - 1 - exponent_bits
    bias = (1 << (exponent_bits - 1)) - 1
    sign = (1 << (width * 8 - 1)) if value < 0 else 0
    size = abs(value)
    if size == 0:
        return sign
    lead = size.numerator.bit_length() - size.denominator.bit_length()
    if Fraction(2) ** lead > size: lead -= 1
    if Fraction(2) ** (lead + 1) <= size: lead += 1
    lead = max(lead, 1 - bias)
    scaled = size / Fraction(2) ** (lead - fraction_bits)
    kept, rest = divmod(scaled.numerator, scaled.denominator)
    twice = 2 * rest
    if twice > scaled.denominator or (twice == scaled.denominator and kept % 2 == 1):
        kept += 1
    if kept == 1 << (fraction_bits + 1):
        kept //= 2
        lead += 1
    if lead > bias:
        return sign | (((1 << exponent_bits) - 1) << fraction_bits)
    if kept < 1 << fraction_bits:
        return sign | kept
    return sign | ((lead + bias) << fraction_bits) | (kept - (1 << fraction_bits))

def bits_of(text, width):
    negative = text.startswith("-")
    found = nearest(Fraction(text.lstrip("-") or "0"), width)
    if negative:
        found |= 1 << (width * 8 - 1)
    if width == 8:
        hardware = int.from_bytes(struct.pack(">d", float(text)), "big")
        assert found == hardware, (text, hex(found), hex(hardware))
    return f"{found:0{width * 2}X}"

HARD = [
    "123", "0.1", "1e-7", "0", "-0", "0.0", "-0.0", "1.", ".5", "-.5", "1E5", "1e+5", "1e-0",
    "00001.0000", "0.30000000000000004", "1e23", "9007199254740993", "9007199254740995",
    "9007199254740993.0000000000000000000000001", "1.7976931348623157e308",
    "1.7976931348623158e308", "1.7976931348623159e308", "-1.7976931348623159e308",
    "1e308", "1e309", "1e400", "-1e400", "1e-400", "-1e-400", "5e-324", "-5e-324",
    "4.9406564584124654e-324", "2.4703282292062328e-324", "2.4703282292062327e-324",
    "2.4703282292062327208828439643411068618252990130716238221279284125033775363510437593264991818081799618989828234772285886546332835517796989819938739800539093906315035659515570226392290858392449105184435931802849936536152500319370457678249219365623669863658480757001585769269903706311928279558551332927834338409351978015531246597263579574622766465272827220056374006485499977096599470454020828166226237857393450736339007967761930577506740176324673600968951340535537458516661134223766678604162159680461914467291840300530057530849048765391711386591646239524912623653881879636239373280423891018672348497668235089863388587925628302755995657524455507255189313690836254779186948667994968324049705821028513185451396213837722826145437693412532098591327667236328125e-324",
    "2.47032822920623272088284396434110686182529901307162382212792841250337753635104375932649918180817996189898282347722858865463328355177969898199387398005390939063150356595155702263922908583924491051844359318028499365361525003193704576782492193656236698636584807570015857692699037063119282795585513329278343384093519780155312465972635795746227664652728272200563740064854999770965994704540208281662262378573934507363390079677619305775067401763246736009689513405355374585166611342237666786041621596804619144672918403005300575308490487653917113865916462395249126236538818796362393732804238910186723484976682350898633885879256283027559956575244555072551893136908362547791869486679949683240497058210285131854513962138377228261454376934125320985913276672363281251e-324",
    "2.2250738585072011e-308", "2.2250738585072012e-308", "2.2250738585072014e-308",
    "4.4501477170144023e-308", "8.98846567431158e307",
    "3.14159265358979323846264338327950288419716939937510582097494459",
    "0.000000000000000000000000000000000000000000001",
    "123456789012345678901234567890123456789012345678901234567890",
    "3.4028234663852886e38", "3.4028235677973366e38", "3.4028235677973367e38", "1e39",
    "1.4e-45", "1.401298464324817e-45", "7.006492321624085e-46", "7.006492321624086e-46",
    "1e-46", "1.1754943508222875e-38", "1.1754942807573643e-38",
    "16777217", "16777217.000000000000000000001", "16777219", "0.1e-1", "100e-2",
]

def pick_text(rng, width):
    count = rng.randint(1, 45)
    digits = "".join(rng.choice("0123456789") for _ in range(count))
    place = rng.randint(0, count)
    text = digits[:place] + "." + digits[place:] if rng.random() < 0.6 else digits
    if text == ".": text = "0."
    reach = 50 if width == 4 else 330
    if rng.random() < 0.7:
        text += rng.choice("eE") + rng.choice(["", "+", "-"]) + str(rng.randint(0, reach))
    if rng.random() < 0.3:
        text = "-" + text
    return text

def build_decimal(width, name, seed):
    rng = random.Random(seed)
    texts = HARD + [pick_text(rng, width) for _ in range(500)]
    lines = [f"{text} {bits_of(text, width)}" for text in texts]
    with open(os.path.join(HERE, name), "w") as out:
        out.write("\n".join(lines) + "\n")

build_decimal(4, "decimal32.txt", 2026_12_07)
build_decimal(8, "decimal64.txt", 2026_12_08)
