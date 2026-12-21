"""Автономные SVG и HTML. Все числа поступают из измерений текущей серии."""
from collections import Counter
from html import escape
import math

COLORS = {"star": "#1653ac", "ring": "#b44519"}
PAIRED = {
    "convergence_ms": "Холодная сходимость",
    "lookup_duration_ms": "Поиск неизвестной цели",
    "initial_build_ms": "Построение туннеля",
    "first_ack_ms": "Первое сообщение",
    "warm_ack_ms": "Активная сессия",
    "relay_recovery_to_ack_ms": "От отказа до APP_ACK",
}
EXTRA = {
    "success_pct": "Успех FIND_NODE, %",
    "lookup_rpc_count": "RPC на поиск",
    "lookup_iterations": "Итерации на поиск",
    "partial_pct": "Неполные таблицы, %",
    "initial_setup_ms": "Подготовка с поиском",
    "restored_build_ms": "Новое построение",
    "restored_setup_ms": "Новая подготовка с поиском",
    "recovered_ack_ms": "Первый ACK после замены",
    "holder_before_ms": "Чтение до отказа хранителя",
    "holder_after_ms": "Чтение после отказа хранителя",
    "candidate_lookup_ms": "Поиск при отказе кандидата",
}
FAILURES = {}
for code, name in (("relay", "Ретранслятор"), ("holder", "Хранитель"),
                   ("candidate", "Кандидат"), ("bootstrap", "Узел B")):
    FAILURES[code + "_detected_ms"] = name + " · обнаружение"
    FAILURES[code + "_last_removal_ms"] = name + " · удаление"


def num(value):
    if value is None:
        return "—"
    return f"{value:.4f}".rstrip("0").rstrip(".").replace(".", ",")


def label(x, y, value, size=17, color="#19304b", bold=False, align="start"):
    return (f'<text x="{x}" y="{y}" text-anchor="{align}" font-size="{size}" '
            f'font-weight="{700 if bold else 400}" fill="{color}">{escape(str(value))}</text>')


def canvas(title, note, height, parts):
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="1120" height="{height}" '
        f'viewBox="0 0 1120 {height}" role="img">',
        f'<title>{escape(title)}</title><desc>{escape(note)}</desc>',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<g font-family="Arial, DejaVu Sans, sans-serif">',
        label(34, 43, title, 26, bold=True), label(34, 76, note, 16, "#4a6078"),
        *parts, "</g></svg>", "",
    ])


def duration_graph(title, metrics, stats):
    """На общей оси внутри пары показываем фактический размах и медиану."""
    parts = [label(x, 119, name, 15, "#496079", True, anchor) for x, name, anchor in (
        (34, "Показатель", "start"), (342, "Схема", "start"), (428, "0", "start"),
        (776, "Предел шкалы", "end"), (855, "n", "end"), (1082, "Медиана, мс", "end"))]
    for i, (key, name) in enumerate(metrics.items()):
        y = 132 + i * 94
        if not i % 2:
            parts.append(f'<rect x="18" y="{y}" width="1084" height="94" rx="8" fill="#f2f6fb"/>')
        high = max((group.get(key, {}).get("max", 0) for group in stats.values()), default=0)
        step = 10 ** math.floor(math.log10(high or 1))
        limit = max(step, math.ceil(high / step) * step)
        parts.append(label(34, y + 52, name, 17, bold=True))
        parts.append(label(776, y + 14, num(limit), 13, "#52677e", align="end"))
        for j, (s, color) in enumerate(COLORS.items()):
            v, cy = stats[s].get(key), y + 30 + 36 * j
            parts.append(label(342, cy + 6, s, 17, color, True))
            if not v:
                parts.append(label(428, cy + 6, "Нет наблюдателей"))
                continue
            lo, mid, hi = [round(430 + 344 * v[f] / limit, 2) for f in ("min", "median", "max")]
            parts.extend([
                f'<path d="M430 {cy}H774" stroke="#cfdae6" stroke-width="2"/>',
                f'<path d="M{lo} {cy}H{hi}" stroke="{color}" stroke-width="5" stroke-linecap="round"/>',
                f'<circle cx="{mid}" cy="{cy}" r="7" stroke="white" stroke-width="1.5" fill="{color}"/>',
                label(855, cy + 6, v["n"], 16, align="end"),
                label(1082, cy + 6, num(v["median"]), 19, color, True, "end"),
            ])
    return canvas(title, "Линия от минимума до максимума, точка на медиане. У каждой пары своя шкала в мс.",
                  150 + 94 * len(metrics), parts)


def lookup_graph(samples):
    parts, y = [], 120
    for key, title in (("lookup_rpc_count", "Запросы RPC"), ("lookup_iterations", "Итерации")):
        hist = {s: Counter(group[key]) for s, group in samples.items()}
        parts.extend([label(34, y, title, 21, bold=True),
                      label(1080, y, "Число поисков / n", 16, "#52677e", True, "end")])
        y += 14
        for category in sorted(set().union(*hist.values())):
            parts.append(label(42, y + 44, category, 20, bold=True))
            for j, (s, color) in enumerate(COLORS.items()):
                top = y + 12 + j * 29
                n, count = len(samples[s][key]), hist[s][category]
                parts.extend([label(114, top + 16, s, 17, color, True),
                              f'<rect x="188" y="{top}" width="676" height="18" rx="3" fill="#edf2f7"/>',
                              f'<rect x="188" y="{top}" width="{676 * count / n:.2f}" height="18" '
                              f'rx="3" fill="{color}"/>',
                              label(1080, top + 16, f"{count} / {n}", 17, color, True, "end")])
            y += 75
        y += 38
    return canvas("Число RPC и итераций на один FIND_NODE",
                  "Только неизвестные цели. Длина полосы равна доле поисков с указанным числом RPC или итераций.",
                  y - 10, parts)


def charts(stats, samples):
    return {
        "latency.svg": duration_graph("От запуска сети до подтверждения сообщения", PAIRED, stats),
        "lookup.svg": lookup_graph(samples),
        "failures.svg": duration_graph("Обнаружение отказа и последнее удаление контакта", FAILURES, stats),
    }


STYLE = """
*{box-sizing:border-box} body{margin:0;background:#f2f5f9;color:#142d47;font:16px/1.55 Arial,sans-serif}
main{max-width:1150px;margin:0 auto;padding:24px} header,section{padding:32px;background:white;
border:1px solid #dfe6ef;border-radius:14px;margin-bottom:20px} header{background:#102e49;color:white}
h1,h2,h3{line-height:1.2;margin:0 0 14px} h1{font-size:clamp(28px,4vw,44px)}h2{font-size:26px}
h3{margin-top:24px;font-size:19px}p{margin:10px 0;max-width:92ch} header p{color:#d8e6f4}
small{display:block;color:#9be0d5;font-weight:bold;letter-spacing:1.2px;margin-bottom:14px}
nav{display:flex;flex-wrap:wrap;margin-top:16px} a{color:#175690}nav a{color:#fff;margin:4px 22px 4px 0}
.scroll{overflow:auto} table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums;
font-size:15px;margin:8px 0 16px} th,td{padding:8px 10px;text-align:right;white-space:nowrap;
border-bottom:1px solid #dae4ed}th{background:#edf3f9;color:#284563}th:first-child,td:first-child{text-align:left}
.star{color:#1653ac;font-weight:bold}.ring{color:#b44519;font-weight:bold}
svg{display:block;width:100%;min-width:790px;height:auto}aside{background:#f0f6fb;border-left:4px solid #1653ac;
padding:14px 18px;margin:16px 0}code{font-size:.92em;overflow-wrap:anywhere}
@media(max-width:720px){main{padding:8px}section,header{padding:16px}}
@media print{body{background:white;font-size:10pt}main,section,header{padding:0;border:0}
header,header p,small{background:white;color:#142d47}nav{display:none}svg{min-width:0}
.scroll{overflow:visible}table{font-size:9pt}th,td{padding:3px}tr,svg{break-inside:avoid}
h2,h3{break-after:avoid}thead{display:table-header-group}}
"""


def table(headers, rows):
    def cell(value):
        style = f' class="{value}"' if value in ("star", "ring") else ""
        return f"<td{style}>{escape(str(value))}</td>"

    head = "".join(f"<th>{escape(title)}</th>" for title in headers)
    body = "".join("<tr>" + "".join(map(cell, row)) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def statistics(metrics, stats):
    rows = []
    for key, name in metrics.items():
        for s in COLORS:
            entry = stats[s].get(key, {"n": 0})
            rows.append([name, s, entry["n"]] + [num(entry.get(f)) for f in ("min", "max", "median", "mean", "p95")])
    return table(["Метрика", "Схема", "n", "Мин.", "Макс.", "Медиана", "Среднее", "p95"], rows)


def comparison(stats, pairs):
    rows = []
    for key, label_text in PAIRED.items():
        a, b = [v[key]["median"] for v in stats.values()]
        diff = num(round(100 * (b - a) / a, 2)) + " %" if a else "—"
        changes = [r["ring_minus_star"] for r in pairs if r["metric"] == key]
        rows.append([label_text, num(a), num(b), diff, f"{sum(x < 0 for x in changes)} из {len(changes)}"])
    return table(["Медиана, мс", "star", "ring", "Δ к star", "ring быстрее в парах"], rows)


def page(m, stats, pairs, buckets, charts):
    p, cfg = m["parameters"], m["settings"]
    runs = p["runs"]
    queries = sum(s["lookup_duration_ms"]["n"] for s in stats.values())
    warm = sum(s["warm_ack_ms"]["n"] for s in stats.values())
    members = [(v["trial"].split("-")[0], v["bucket"], v["members"], v["size"])
               for v in buckets if v["trial"].endswith("-01-relay") and v["node"] == "A"]
    env = escape(f'{m["platform"]} · Python {m["python"]} · {m["openssl"]}')
    origin = escape(str(m["started_utc"]))
    code = escape(str(m["source_sha256"]))
    low, high = min(v["total"] for v in buckets), max(v["total"] for v in buckets)
    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecureOverlay · Сравнение star и ring</title><style>{STYLE}</style></head>
<body><main><header><small>SECUREOVERLAY · FULL PASS · {len(m['trials'])} ИСПЫТАНИЙ</small>
<h1>Две схемы входа в P2P-сеть</h1>
<p>{p['nodes']} процессов на IPv4 loopback · k = {cfg['k']} · α = {cfg['alpha']} · R = {cfg['replication_factor']}
<br>{runs} парных повторов · {queries} поисков неизвестных целей · {warm} сообщений по активной сессии</p>
<nav><a href="#summary">Сравнение</a><a href="#dht">Поиск</a><a href="#fault">Отказы</a>
<a href="#stats">Все метрики</a><a href="#source">Методика</a></nav></header>
<section id="summary"><h2>Как меняется медиана</h2>
<p>В звезде начальный контакт остальных узлов — B. В кольце каждый входит через следующего.
Обе схемы работают на одном компьютере с одинаковой IP-достижимостью.</p>
{comparison(stats, pairs)}
<aside>Δ = 100 × (ring − star) / star. Отрицательная разница означает меньшее время в кольце.
В столбцах star и ring приведены медианы всех наблюдений. Последний столбец сравнивает
медианы внутри каждого парного повтора. Равенство не считается выигрышем.</aside>
<div class="scroll">{charts['latency.svg']}</div>
<p>Построение включает внутренний TLS и контрольный обмен. Для первого и последующих сообщений
измерено время до прикладного подтверждения по готовому туннелю. Отсчёт восстановления
начинается с команды остановки посредника и заканчивается получением результата контрольной отправки.</p></section>
<section id="dht"><h2>Как находили неизвестную цель</h2>
<p>В {queries} из {queries} запросов цель отсутствовала и в основной таблице, и в резерве.
Её адрес вернул промежуточный узел. В следующем или более позднем раунде ответила сама цель.
Один раунд допускает до трёх параллельных RPC.</p>
<div class="scroll">{charts['lookup.svg']}</div>
<h3>Содержимое k-bucket узла A в первом повторе relay</h3>
{table(["Схема", "Индекс", "Соседи в порядке таблицы", "Контактов"], members)}
<p>По всем снимкам после сходимости в основных таблицах было от {low} до {high} контактов
при {p['nodes'] - 1} возможных. Таблица показывает занятые корзины. Буквы взяты из topology.json
конкретного испытания. Резерв в размеры корзин не входит.</p></section>
<section id="fault"><h2>Что произошло после остановки процесса</h2>
<p>В каждой схеме выполнено по {runs} остановок каждого типа. После потери хранителя
читатель без локальной копии нашёл запись. Поиск при обрыве запроса к кандидату завершился успешно.
После отключения B все {p['nodes']-1} оставшихся участников выполнили FIND_NODE и FIND_VALUE.
После отключения посредника сообщение получило APP_ACK по новому пути.</p>
<div class="scroll">{charts['failures.svg']}</div>
<aside>Обнаружение измеряется для каждого соседа, знавшего отключённый узел.
Последнее удаление — максимум времени удаления у этих соседей в одном испытании.
У показателей разные объёмы выборок. Доставка может возобновиться до очистки всех таблиц.</aside></section>
<section id="stats"><h2>Статистика по схемам</h2>
<p>Время указано в миллисекундах. Для процентных показателей единица обозначена в названии.
Успех отдельного поиска равен 0 или 100 %. Его среднее даёт долю успешных поисков.
p95 — элемент с рангом ⌈0,95n⌉ в упорядоченном ряду при n ≥ 20. Прочерк означает отсутствие оценки.</p>
<h3>Основная серия relay</h3>{statistics(PAIRED, stats)}
<h3>Поиск, подготовка маршрута и чтение записей</h3>{statistics(EXTRA, stats)}
<h3>Отказ и очистка таблиц</h3>{statistics(FAILURES, stats)}</section>
<section id="source"><h2>Как воспроизвести сравнение</h2>
<p>{env}<br>Старт по UTC · {origin}<br>SHA-256 исходного кода стенда · <code>{code}</code></p>
<p>Для каждой пары использованы одинаковые NodeID, контрольные пары сходимости и seed.
Серия начинается с seed {p['seed']}. Перед каждым отказом процессы запускаются заново. Для сравнения
сходимости взяты только прогоны relay. Нужны два раунда подряд с успехом не ниже 95 % и
размахом числа контактов до 10 % от начала окна длиной не менее {num(p['window'])} с.</p>
<p>Неизвестные цели выбираются по текущим таблицам. В двух схемах они могут различаться.
Повторные сообщения в одном туннеле и поиски в одной сети зависимы. Число независимых пар
равно {runs}. Разницы описывают эту серию на loopback. Нагрузку ОС и выбор конкретных посредников
эксперимент по отдельности не измеряет.</p>
<p>Файлы рядом с отчётом содержат все оценки (metrics.csv), парные медианы и разницы (pairs.csv)
и состав занятых корзин (buckets.csv). Источники в родительской папке — manifest.json и
raw.json, topology.json, routing_tables.json каждого испытания.</p></section></main></body></html>
"""
