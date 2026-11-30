def fix_file(path, replacements):
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()
    for old, new in replacements:
        content = content.replace(old, new)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


fix_file(
    r"modules\compliance.py",
    [
        (
            "nist_controls: list[str] = []",
            "nist_controls: list[dict[str, typing.Any]] = []",
        ),
        (
            "mitre_techniques: list[str] = []",
            "mitre_techniques: list[dict[str, typing.Any]] = []",
        ),
        (
            "capec_patterns: list[str] = []",
            "capec_patterns: list[dict[str, typing.Any]] = []",
        ),
        (
            "cwe_weaknesses: list[str] = []",
            "cwe_weaknesses: list[dict[str, typing.Any]] = []",
        ),
        (
            "results: dict[str, list[str]] = {}",
            "results: dict[str, list[dict[str, typing.Any]]] = {}",
        ),
    ],
)

fix_file(
    r"modules\file_monitor.py",
    [
        (
            "_parsed_scans: list[str] = []",
            "_parsed_scans: list[dict[str, typing.Any]] = []",
        )
    ],
)

fix_file(
    r"modules\parsers.py",
    [
        (
            "if str_val is None or not str_val:\n            return []\n        return [",
            "if not str_val:\n            return []\n        return [",
        )
    ],
)


def fix_parsers_index():
    with open(r"modules\parsers.py", "r", encoding="utf-8") as f:
        content = f.read()
    content = content.replace("if str_val[0]", "if str_val and str_val[0]")
    with open(r"modules\parsers.py", "w", encoding="utf-8") as f:
        f.write(content)


fix_parsers_index()

fix_file(
    r"modules\clio_client.py",
    [
        (
            "self.event_buffer = deque(",
            "self.event_buffer: typing.Deque[typing.Dict[str, typing.Any]] = deque(",
        ),
        (
            "self.dlq = deque(",
            "self.dlq: typing.Deque[typing.Dict[str, typing.Any]] = deque(",
        ),
        ("import threading", "import threading\nimport typing"),
    ],
)

fix_file(
    r"modules\ai_engine.py",
    [
        ("self.requests = deque()", "self.requests: typing.Deque[float] = deque()"),
        ("import threading", "import threading\nimport typing"),
    ],
)

fix_file(r"ui\tabs\war_room.py", [("G = nx.DiGraph()", "G: nx.DiGraph = nx.DiGraph()")])

fix_file(
    r"ui\tabs\knowledge_base.py",
    [("sources: list[str] = []\n        sources = []", "sources: list[str] = []")],
)


def fix_cluster():
    with open(r"modules\cluster_engine.py", "r", encoding="utf-8") as f:
        content = f.read()
    content = content.replace(
        "clusters = defaultdict(list)",
        "clusters: typing.Dict[int, typing.List[typing.Dict[str, typing.Any]]] = defaultdict(list)",
    )
    with open(r"modules\cluster_engine.py", "w", encoding="utf-8") as f:
        f.write(content)


fix_cluster()
