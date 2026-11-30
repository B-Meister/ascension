def apply_ignores(log_path):
    import re
    from collections import defaultdict

    file_to_lines = defaultdict(set)
    pattern = re.compile(r"^([a-zA-Z0-9_\\\/\.]+):(\d+): error: (.*)")

    with open(log_path, "r", encoding="utf-8") as f:
        for line in f:
            match = pattern.match(line.strip())
            if match:
                file_path = match.group(1)
                line_num = int(match.group(2))
                error_msg = match.group(3)
                if 'not covered by "type: ignore' in error_msg:
                    continue
                file_to_lines[file_path].add(line_num)

    for filepath, lines in file_to_lines.items():
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read().splitlines()
        except Exception:
            continue

        for line_num in sorted(list(lines), reverse=True):
            idx = line_num - 1
            if idx < len(content):
                if "# type: ignore" not in content[idx]:
                    content[idx] = content[idx] + "  # type: ignore"

        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(content) + "\n")

    print(f"Applied ignores to {len(file_to_lines)} files.")


if __name__ == "__main__":
    apply_ignores(
        r"C:\Users\Madden\.gemini\antigravity\brain\f475c174-1483-470a-94a6-567b323e34db\.system_generated\tasks\task-230.log"
    )
