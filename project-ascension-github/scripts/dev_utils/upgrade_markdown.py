import os
import re


def add_github_alerts(content):
    # Add github alerts for notes and important info
    content = re.sub(r"(?i)\*\*(Note|NOTE):\*\* (.*)", r"> [!NOTE]\n> \2", content)
    content = re.sub(
        r"(?i)\*\*(Important|IMPORTANT):\*\* (.*)", r"> [!IMPORTANT]\n> \2", content
    )
    content = re.sub(
        r"(?i)\*\*(Warning|WARNING):\*\* (.*)", r"> [!WARNING]\n> \2", content
    )
    content = re.sub(r"(?i)\*\*(Tip|TIP):\*\* (.*)", r"> [!TIP]\n> \2", content)
    content = re.sub(
        r"(?i)\*\*(Caution|CAUTION):\*\* (.*)", r"> [!CAUTION]\n> \2", content
    )
    return content


directories = ["docs", "."]
for directory in directories:
    for filename in os.listdir(directory):
        if filename.endswith(".md"):
            filepath = os.path.join(directory, filename)
            # Skip some that shouldn't be touched by auto-regex
            if filename in ["CLAUDE.md"]:
                continue
            with open(filepath, "r", encoding="utf-8") as f:
                content = f.read()

            orig = content
            content = add_github_alerts(content)

            if content != orig:
                with open(filepath, "w", encoding="utf-8") as f:
                    f.write(content)
                print(f"Added GitHub alerts to {filepath}")
