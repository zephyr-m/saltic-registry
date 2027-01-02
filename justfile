set shell := ["bash", "-uc"]
set positional-arguments

# saltic-registry — пакеты Saltic. Язык, полка и craft.testing берутся из дома
# Saltic: SALTIC_HOME, по умолчанию соседняя папка ../saltic.
saltic := env_var_or_default("SALTIC_HOME", justfile_directory() + "/../saltic")
export SALTIC_HOME := saltic
compiler := saltic + "/bootstrap/saltic"

default:
    just --list

# Проверки пакетов: собрать родным x86-64 каждую программу реестра (registry/**/*.saltic с
# program()) и прогнать те, что в checks/, — программа workbench/check/checks.saltic. Сначала — лимиты
# канона (стены файла и навыка, шапка, скобки, немота) инструментом языка с храповиком —
# known/laws.txt корня и пакетов-проектов (решения автора 25.12.2026 и 01.01.2027, ZEP-349)
checks:
    mkdir -p .cache/build/tools
    {{compiler}} {{saltic}}/workbench/check/limits/main.saltic .cache/build/tools/limits 536870912 x86_64
    .cache/build/tools/limits
    {{compiler}} workbench/check/checks.saltic .cache/build/tools/checks 268435456 x86_64
    .cache/build/tools/checks

# Долгие проверки (workbench/check/long.txt, решение автора 25.12.2026, ZEP-334) — только они, все
checks-long:
    mkdir -p .cache/build/tools
    {{compiler}} workbench/check/checks.saltic .cache/build/tools/checks 268435456 x86_64
    CHECKS_LONG=1 CHECKS_ALL=1 .cache/build/tools/checks

# Проверки железа (registry/**/hardware/*.saltic): нужна своя машина — видеокарта
# Intel, окно Wayland; нет железа — «пропущено: причина». Страж checks их не берёт
hardware:
    mkdir -p .cache/build/tools
    {{compiler}} workbench/check/hardware.saltic .cache/build/tools/hardware 268435456 x86_64
    .cache/build/tools/hardware
