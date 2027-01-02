# JTML — шесть атомов

**Решение автора, 08.11.2026** (пятый атом `circle` — 18.11.2026, шестой `line` — 07.12.2026). Интерфейс
Saltic строится по атомарному дизайну: в JTML ровно шесть фундаментальных
примитивов, всё остальное — их сборки. Дизайн-система вырастает из JTML, а не наоборот.

| атом | что это |
|---|---|
| `box` | компонует и хранит в себе что угодно: колонка или ряд, отступы, промежутки, рамка, доля свободного места (`grow`) |
| `text` | текст; с `id` — цель щелчка |
| `field` | поле для текста |
| `slider` | ползунок: `value`, `min`, `max` |
| `circle` | круг, кольцо или дуга: `size` (поперечник), `border` (толщина кольца), `sweep` (градусы дуги, 0…360, по умолчанию 360) и `start` (откуда, −90 — 12 часов), `fill`, `edge`; дети — в центре круга; `sweep` вне 0…360 — `BadSweep` |
| `line` | линия с наконечником, всегда свободная: `at` — начало, `to` — конец (оба `[x, y]` от угла внутренности родителя), `border` — толщина (1), `tone` — цвет (без него — `line`), `head` — `none` / `end` / `both`; детей нет; края сглажены, обрезка по краю экрана; ошибки — `BadAt`, `BadTo`, `BadBorder`, `UnknownHead` |

Кнопка — это `box` с рамкой и `text` внутри, флажок — `box` в `box`, вкладки —
ряд `box` с текстом. У компонентов нет своего рисующего кода. Чужой тег при
чтении — ошибка `UnknownAtom`.

```json
{"box": {"flow": "row", "gap": 8, "padding": 12, "border": 1, "children": [
    {"text":   {"value": "Громкость"}},
    {"slider": {"id": "volume", "value": 40, "min": 0, "max": 100}},
    {"field":  {"id": "name", "value": "Зефир"}}
]}}
```

## Слои

**Решение автора, 16.11.2026.** Наложение — только явными слоями, а не
«детьми друг на друге». У `box` либо `children` (раскладываются рядом), либо
`layers` (каждый слой на всю внутреннюю площадь, рисуются по порядку, первый —
внизу). Слой — не атом, а часть `box`, с обязательным именем:

```json
{"box": {"layers": [
  {"layer": {"name": "сетка", "children": [ ... ]}},
  {"layer": {"name": "свечи", "flow": "row", "gap": 3, "children": [ ... ]}},
  {"layer": {"name": "цена",  "children": [ ... ]}}
]}}
```

Ошибки чтения: `ChildrenAndLayers`, `NamelessLayer`, `NotLayer`.

## Свойства: всё, что умеет CSS, без его лишнего

**Решение автора, 16.11.2026.** JTML не уступает CSS по возможностям, но не
повторяет его свойства: одна раскладка вместо пяти, один отступ, одна единица,
слои вместо position и z-index, стили по имени вместо каскада.

| что | свойства | заменяет в CSS |
|---|---|---|
| раскладка `box` | `flow` row/column, `wrap`, `justify` start/center/end/between, `align` start/center/end/stretch, `gap` | flex, grid, float, table, inline |
| отступ | `padding` числом или `[верх, право, низ, лево]`; между детьми — `gap` родителя | margin, padding, схлопывание |
| размер | `width`, `height` в пикселях, `grow` — доля свободного | px, em, rem, %, vh, flex-basis |
| вид `box` | `fill` (фон), `edge` (цвет рамки), `border` (толщина), `radius`, `shadow` | background, border-*, border-radius, box-shadow |
| текст | `size` normal/big/huge, `weight` regular/bold, `cut` — обрезать с «...», `tone`, `align` | font-*, text-overflow, color |
| наложение | `layers` | position, z-index |
| стили | `style` — имя стиля из словаря `styles` страницы; свойства узла поверх стиля, наследования нет | class, каскад, специфичность |
| состояния | `hover`, `focus`, `press` — свойства, которые меняются в этом состоянии | :hover, :focus, :active |

Цвета — имена из палитры экрана (`tone`, `fill`, `edge`). Единица — пиксель и
доля `grow`, других нет. Старый `tone` у `box` (фон без рамки, цвет рамки при
`border` 1, заливка при толще) работает, пока программы не переедут на `fill` и
`edge`.

Делается по шагам, каждый виден на бирже Acer: текст → вид `box` → раскладка
→ стили → состояния. Прокрутка, отзывчивость и движение — потом.

## Где живёт

UIEngine — библиотека реестра (`git@github.com:zephyr-m/saltic-registry.git`,
пути ниже — внутри него); в Saltic приезжает пакетом tarantul, программы пишут
`use tarantul.uiengine.…`.

- `registry/libraries/graphics/draw/uiengine/jtml.saltic` — лицо: раскладка, Runtime (значения полей и
  ползунков, фокус, цели щелчков), рисование. Tab — следующий в фокус,
  стрелки двигают ползунок, щелчок ставит его положение.
- `registry/libraries/graphics/draw/uiengine/jtml/atom.saltic` — атомы: виды узлов, Node, конструкторы.
- `registry/libraries/graphics/draw/uiengine/jtml/slider.saltic` — ползунок без дерева: пределы, шаг, щелчок,
  рисунок.
- `registry/libraries/graphics/draw/uiengine/jtml/read/` — текст JTML → дерево атомов (main; дети properties, residents, charts, plots).
- `registry/libraries/graphics/draw/uiengine/jtml/reader.saltic` — разбор JSON-подмножества (переехал из
  uiengine).
- Проверка — `uiengine/checks/jtml.saltic` (разбор, жители) и `uiengine/checks/lines/line.saltic` (атом LINE).

- `registry/libraries/graphics/draw/uiengine/jtml/calls.saltic` — вызов жителя из программы
  (`calls.call(имя, свойства)`), `jtml/measure.saltic` — размеры.

## Разбор (jtml/read)

Свойства каждого тега (ошибки и API — шапка `jtml/read/main.saltic`):

```text
  {"box": {"id" (цель касания по всей площади), "flow": "row" | "column", "width", "height", "grow", "padding"
           (число или [верх, право, низ, лево]), "gap", "border", "tone",
           "fill", "edge", "radius", "shadow" (размытие), "inset" (внутренняя тень),
           "icon" (значок Lucide по имени), "ink" (его цвет),
           "corners": "all" | "top" | "bottom" | "left" | "right" (углы radius),
           "at": [x, y] (свободное место от угла внутренности родителя, вне раскладки),
           "scroll": "x" | "y" | "xy" (окно прокрутки), "offset_x", "offset_y" (сдвиг детей),
           "share", "whole", "chart" (полоска-доля: длину считает атлас — jtml/read/charts),
           "plot": {"points": [числа], "ceiling", "tone", "border"} (ломаная по значениям:
           точки считает атлас — jtml/read/plots; нужны width и height),
           "cache": "yes" (рисовать один раз в растр, дальше — перенос: draw/rasters),
           "justify": "start" | "center" |
           "end" | "between", "align": "start" | "center" | "end" | "stretch",
           "children": [узлы]
           или "layers": [{"layer": {"name", "flow", "padding", "gap",
                                     "justify", "align", "tone", "fill",
                                     "children": [узлы]}}]}}
  {"text": {"value", "id", "align": "start" | "center" | "end", "grow", "tone",
            "size": "normal" | "big" | "huge" или число пикселей, "leading",
            "fade" (второй цвет переливания), "weight": "regular" | "bold",
            "cut", "caps", "mono": "yes" | "no"}}
  {"field": {"id", "value", "grow"}}
  {"slider": {"id", "value", "min", "max"}}
  {"circle": {"id", "size" (поперечник), "fill", "edge", "border", "sweep"
             (градусы дуги, 0…360), "start" (откуда, −90 — 12 часов), "at",
             "children": [узлы — в центре круга]}}; sweep вне 0…360 — BadSweep
  {"line": {"at": [x, y] (начало), "to": [x, y] (конец) — от угла внутренности
           родителя, "border" (толщина, 1), "tone", "head": "none" | "end" | "both"}};
```

## Узел (jtml/atom)

Что значат поля `atom.Node` (их список и конструкторы — шапка `jtml/atom.saltic`):

```text
value — текст TEXT и FIELD; size (normal, big, huge), weight (regular,
bold), cut (обрезать с «...», если не влезает), caps (прописные мелким
кеглем с разрядкой — подписи) и mono (моноширинный шрифт — цифры), pixels —
кегль числом (0 — по size), leading — высота строки (0 — по шрифту), fade —
второй цвет: буквы переливаются от tone к fade слева направо — у TEXT; у BOX: sides —
padding по сторонам [верх, право, низ, лево] (пусто — padding со всех),
fill / edge — имена цветов фона и рамки, radius; shadow — мягкая тень
(размытие в пикселях, сдвиг вниз — треть), inset — внутренняя тень сверху
(глубина в пикселях), icon — значок Lucide по имени (os/icons) посреди
box, кегль — меньшая сторона внутри padding, ink — его цвет (имя тона);
corners — какие углы скругляет radius у fill: all, top, bottom, left, right;
at — [x, y]: свободное место box от угла внутренности родителя (решение
автора 17.11.2026, холст Нодуса); такой box вне раскладки родителя —
соседей не сдвигает, его размер не меняет; [] — в раскладке;
justify (start, center, end, between) — вдоль flow, cross (start, center,
end, stretch) — поперёк; natural — ширина текста по шрифту экрана
(ставит рисовальщик, не JTML);
level, least, most — положение и пределы SLIDER; tone — имя цвета из
палитры экрана (у TEXT — буквы, у BOX — рамка или заливка), "" — свой;
layers — слои BOX (решение автора 16.11.2026): каждый — BOX с именем в id,
на всю внутреннюю площадь, рисуются по порядку (первый — внизу); у BOX
либо дети (рядом), либо слои (друг на друге), не вместе; sweep, start —
дуга CIRCLE в градусах; scroll — у BOX (решение автора 03.12.2026): «x»,
«y» или «xy» — коробка-окно прокрутки: по этим осям её свой размер не
растёт от детей (его дают родитель, grow, width/height), дети раскладываются
во всю свою ширину/высоту, сдвинуты на offset_x / offset_y точек (их держит
программа — jtml/scrolls; лишнее движок срезает до края) и рисуются только
внутри коробки; цели детей за её краями не ловятся; share, whole, chart —
полоска-доля у BOX (решение автора 04.12.2026: пиксели считает атлас, а не
программа): в ряду ширина = свободное место × share / whole; whole 0 —
наибольшая share среди узлов страницы с тем же chart (jtml/read/charts); to, head —
конец и наконечник LINE (место узла в раскладке — его начало, размер 0 × 0); cache — у BOX:
рисовать один раз в растр (draw/rasters)
```

## Рисовальщик (draw/atoms)

Как атомы ложатся на экран (Palette и API — шапка `draw/atoms/main.saltic`):

```text
Раскладка общая (jtml.children_layout, jtml.mount), atoms — мерка текста шрифтами
lettering и рисунок. Цвет атома — имя tone из палитры экрана (up, down,
accent, quiet, info, ink, line, ground, panel, select, keyword, string,
number, comment, name, use, value, gutter, raise, up_soft, down_soft — фон
полосок глубины под цифрами, well — колодец внутри панели; mustard,
watermelon и их *_edge — кнопки окна «свернуть» и «закрыть», во всех темах одни); тёмная палитра —
«три ступени тьмы» пульта (docs/site/private/CONSOLE-LOOK.html): ground, panel,
well; без tone рамка толщиной 1 — линия, толще — заливка
цветом ink, у box без рамки с tone — фон; текст с «# » — заголовок.
Текст: size normal — 8×16, big — 12×24, huge — 16×32; weight bold — второй
проход со сдвигом на точку (+1 к ширине); cut — не влезает в ширину —
обрезается по буквам и кончается «...». Ширина TEXT, заданная в узле, — его.
Шрифты TTF (with_fonts): палитра держит Inter и Inter Bold с диска Acer
(screen/typeface); fitted мерит текст ими, draw рисует гладкими буквами —
normal 15, big и «# » 22, huge 34 пикселя, bold — свой файл; caps — 12 px
прописными с разрядкой CAPS_SPACING, mono — JetBrains Mono (ровные столбцы цифр); поле — скруглённая
рамка и текст Inter, ручка ползунка — круг. Без шрифтов — только аварийный Spleen (шрифт без файла).
Вид box (рисует screen/shapes): shadow — мягкая тень цветом palette.shadow,
inset — внутренняя тень сверху; fill —
фон, edge — рамка толщиной border (не меньше 1), radius — скругление всего
этого; без fill и edge — прежний tone.
Окно прокрутки (box со scroll, jtml/atom): дети рисуются на холсте-окне — куске
того же буфера размером с коробку (как draw/regions), примитивы сами не
рисуют за его краями (windowed); сетка точек — в координатах экрана (shift).
Язык вида (docs/standards/biome/0018-design.md, решение автора 17.11.2026) — у палитры с
lit: панель (box с fill panel и скруглением; плоские полосы — нет) рисуется с рамкой rim — на ступень светлее
line, вместо edge line или без edge — и светом сверху (shapes.sheen); под
всем draw кладёт сетку точек цветом rim, затухающую к краям (shapes.dots),
и box с fill ground кладёт её же на свою площадь — фон остаётся фоном.
lit — у тёмной палитры; светлая, сайт, алхимия и «Броня» — без него.
LINE (draw/atoms/lines): тело — четырёхугольник толщиной border, наконечник — треугольник,
оба — выпуклые многоугольники: обходятся только точки, которых они касаются, доля
точки — по расстоянию её центра до краёв (сглаживание); до рисунка отрезок
обрезается по краю экрана с запасом; без tone — цвет line.
```

## Жители

Компоненты UIEngine — жители закрытой библиотеки
`registry/libraries/graphics/draw/uiengine/library/level-2…4/*.jtml`, строго по этажам
(решение автора 17.11.2026): 2-й — только из атомов, 3-й — только из жителей
2-го, 4-й — только из жителей 3-го; `box` без вида (полка) — раскладка, можно
везде. Сборщик `library/build.saltic` пишет `library.saltic` и падает
`LevelBroken`, если житель берёт не со своего этажа. Темы — `themes/`, выбор
по имени (`themes.named`). Язык вида — `docs/standards/biome/0018-design.md` в репозитории Saltic.

Счётчик кадров (uiengine 48, решение автора 07.12.2026: один житель вместо трёх
самодельных — пульт, Тессеракт, Сцена) — житель `frame-counter` (3-й этаж: pane,
readout, hint, gap, trend, mono-cut) и его хозяин `library/frames.saltic`: `Frames {}`
копит кадры — `frame_counted([[имя, мс], …])` (кадр — сумма частей, к/с — за прошлую
секунду, история — `SPAN` кадров по кругу, `history()` — их мс, старые первыми) — и
отдаёт JTML жителя `frame_jtml(x, y)` размером `frames.WIDE × frames.HIGH`. История —
ломаная `trend` (uiengine 49, решение автора 07.12.2026: «как в диспетчере задач» вместо
92 столбиков `bar`) с потолком `CEILING` мс; цвет — по худшему кадру истории: до 16 мс
`accent`, до 33 — `mustard`, дольше — `down`. Покой (uiengine 51, решение автора 07.12.2026: окно
рисует только по событию): кадров не было или последний старше `CALM` = 1000 мс — вместо
к/с «покой», цена и разбивка — последнего кадра; до первого кадра — «кадр —». `rate` и `cost`
жителя — готовый текст (его пишет `frame_jtml`):

```json
{"frame-counter": {"at": [1084, 768], "width": 300, "height": 116, "rate": "59 к/с",
  "cost": "кадр 17 мс", "points": [12, 9, 31, 17], "ceiling": 50, "span": 276, "tone": "mustard",
  "split": "текст и разбор 6 · мерка 3 · места 2 · стрелки 0 · рисунок 6"}}
```

Житель `trend` (2-й этаж) — ломаная по значениям: `{"trend": {"points": [числа],
"ceiling": 0, "width", "height", "tone"}}`; ceiling 0 — по наибольшему значению; под
графиком — тонкая черта `line`. Точки считает атлас (box `plot`, jtml/read/plots).

Проверки — `checks/residents/frames.saltic`, `checks/lines/trend.saltic`.

## Геймпад

Житель `gamepad` (uiengine 62, решение автора 01.01.2027: «и силуэт, и подписи») и его хозяин
`library/gamepad.saltic` — окошко для любой программы, размер — `size` в процентах от 120 × 94
(обычный 200: «в 4 раза больше», решение автора 01.01.2027; с uiengine 64 сверху шапка): геймпад подключён — окошко
есть, зажатое загорается, стики двигаются, курки наполняются, внизу — имена зажатых через
«+» (SBL-0017 G-34). Откуда нажатия, житель не знает — программа отдаёт их сама (в Linux —
адаптер `evdev`) и сама ставит окошко на место:

```text
window.pad_called("DualSense", "playstation")           — имя в шапку и чьи буквы (library/faces: KINDS)
window.pad_turned()                                     — следующая раскладка: щелчок по шапке, id "gamepad-turn"
window.pad_felt(["A", "LB"], [0, 0], [0, 0], [0, 70])   — зажатые, левый и правый стик, курки [LT, RT]
window.gamepad_jtml(x, y)                               — JTML жителя; "" — не подключён
window.gamepad_corner(width, height, right, below)      — то же в правом нижнем углу площади
window.pad_lost()                                       — отключился
```

Буквы на кнопках — по месту: верхняя — Y у Xbox, X у Nintendo, △ у PlayStation. Геймпад,
который назвался чужим именем, сам не узнаётся: человек меняет раскладку щелчком по шапке.
«NS*» — буквы Nintendo у геймпада, что шлёт коды по букве, а не по месту.

Проверка — `checks/residents/gamepad.saltic`.

## Рабочий стол программы

Жители для SalticIDE и похожих программ (uiengine 75, ZEP-499): программа даёт данные, раскладку
держат они. Шапка — `window-head` (`icon-button`, `word-button`, `search-box`), полоса внизу —
`mode-bar` (`mode`, `mode-active`), страница — `window-page`, части в ряд — `row-deck`. Сборка —
`log-panel`; правки — `scroll-list`, `code-column`; дерево — `marked-row`; мастер — `step-head`,
`card-row`, `choice-card`, `labeled-row`, `typed-field`, `listing`; редактор — `greeting`,
`code-gloss`. Проверка — `checks/residents/desk.saltic`.

## Кэш растра (draw/rasters)

**Решение автора, 07.12.2026** (uiengine 50: Mind перерисовывал 44 карточки каждый кадр).
Box с `"cache": "yes"` рисуется один раз в свой растр, дальше в кадре — перенос
(`graphics.canvas_copy` с прозрачностью). Ключ — отпечаток поддерева: все поля узлов, что
меняют рисунок и раскладку, и размер места (масштаб уже в размерах); место на экране в
ключ не входит — прокрутка и тяга попадают в кэш, правка любого узла даёт новый ключ,
устаревшего вида не бывает. Не кэшируется поддерево с полем, ползунком, box с fill
ground, LINE и свободным at внутри. Прозрачность тени и края — из двух рисунков (на чёрном
и на белом); итог отличается от рисунка заново не больше чем на 4 в канале (округление
смешений). Память — кусок `rasters.POOL` точек (32 МБ, memfd; нет — рисуется как раньше),
место — первая подходящая дыра, нет её — вытесняется давний; растр больше `rasters.MOST`
— не в кэш. Кэш живёт в палитре (`palette.rasters`). Житель `piece` кэшируется сам:

```json
{"box": {"id": "piece-0", "at": [120, 80], "cache": "yes", "width": 260, "gap": 0,
  "children": [{"sheet": {"radius": 14, "width": 260, "grow": 0, "children": [ ... ]}}]}}
```

Свет за мышью — пятно радиусом `shapes.TORCH` = 150 точек, окно на него не влияет;
`atoms.glow_area(palette)` — его прямоугольник: при движении мыши программа рисует заново
только два пятна — `regions.redraw(screen, runtime, palette, regions.merged([было, стало], …))`.
Проверка — `checks/rasters.saltic`.

## Старый uiengine

`soft/system/acer_bench/uiengine` (canvas, fonts, icons, shapes) — остаток прежнего движка с
рисуемыми компонентами, мусор по решению автора. Он уходит в `.archive/`,
когда его последние пользователи (программы Acer: chat, web, jumper, clay, cube, land и другие) переедут на
JTML.

## GodMode

**Решение автора, 10.11.2026.** Обычно программа собирается только из
закрытой библиотеки компонентов (замысел — около 10 тысяч, сейчас 141 житель,
все из атомов) и
рисуется в дизайн-системе пользователя: так везде один вид, а тёмным паттернам
негде жить. Для тех, кому этого мало, в движке интерфейса будет особый режим
**GodMode**: он снимает ограничения закрытой библиотеки и даёт полную свободу
рисовать что угодно.

Как он включается, кто вправе его давать и как пользователь видит, что
программа рисует сама, — пока не решено.
