import os
import re


def fix_implicit_optionals(directory):
    count = 0
    pattern1 = re.compile(
        r"(\b\w+\s*:\s*)((?:dict|list)\[[^\]]+\](?:\[[^\]]+\])?)\s*=\s*None"
    )
    pattern2 = re.compile(
        r"(\b\w+\s*:\s*)((?:Dict|List)\[[^\]]+\](?:\[[^\]]+\])?)\s*=\s*None"
    )
    pattern3 = re.compile(r"(\b\w+\s*:\s*)(str|int|float|bool)\s*=\s*None")

    for root, _, files in os.walk(directory):
        for f in files:
            if not f.endswith(".py"):
                continue
            path = os.path.join(root, f)
            with open(path, "r", encoding="utf-8") as file:
                content = file.read()

            orig = content
            content = pattern1.sub(r"\1Optional[\2] = None", content)
            content = pattern2.sub(r"\1Optional[\2] = None", content)
            content = pattern3.sub(r"\1Optional[\2] = None", content)

            if content != orig:
                if (
                    "from typing import " not in content
                    and "import typing" not in content
                ):
                    # just insert Optional
                    if "from typing import" in content:
                        pass  # too complex to guess
                # Actually, many files already import Optional, or they'll get a NameError.
                # Let's ensure Optional is imported.
                if (
                    "Optional" in content
                    and "Optional" not in orig
                    and "from typing import Optional" not in content
                ):
                    lines = content.split("\n")
                    for i, line_text in enumerate(lines):
                        if line_text.startswith("from typing import "):
                            lines[i] = line_text.replace(
                                "from typing import ", "from typing import Optional, "
                            )
                            content = "\n".join(lines)
                            break

                with open(path, "w", encoding="utf-8") as file:
                    file.write(content)
                count += 1
                print(f"Fixed {path}")
    print(f"Fixed {count} files")


if __name__ == "__main__":
    fix_implicit_optionals("modules")
