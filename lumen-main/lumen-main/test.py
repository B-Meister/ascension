import json
import urllib.request
import urllib.error

import os
from pathlib import Path


def _load_token():
    """Token comes from the LM_TOKEN env var, else secrets.local.json (gitignored) next to this file."""
    token = os.environ.get("LM_TOKEN")
    if token:
        return token
    path = Path(__file__).with_name("secrets.local.json")
    try:
        return json.loads(path.read_text(encoding="utf-8"))["token"]
    except (OSError, KeyError, ValueError):
        raise SystemExit("No token found. Set LM_TOKEN or copy secrets.example.json to secrets.local.json and fill it in.")


TOKEN = _load_token()
agent_id = "2f715717-3eba-4f20-895b-2a98784628da"
url = f"https://api.ai.us.lmco.com/api/v1/agents/{agent_id}/chat/completions"

payload = {
    "messages": [
        {
            "role": "user",
            "content": "Hello. Please reply with a short confirmation that you are working.",
        }
    ]
}

request = urllib.request.Request(
    url,
    data=json.dumps(payload).encode("utf-8"),
    headers={
        "Authorization": f"Bearer {TOKEN}",
        "Content-Type": "application/json",
        "OpenAI-Organization": "e491882-us-lmco-com",
    },
    method="POST",
)

try:
    with urllib.request.urlopen(request, timeout=60) as response:
        body = response.read().decode("utf-8")
        print("HTTP status:", response.status)
        print(json.dumps(json.loads(body), indent=2))
except urllib.error.HTTPError as error:
    print("HTTP status:", error.code)
    print(error.read().decode("utf-8"))
except Exception as error:
    print("Request failed:", error)