# Junior Developer Onboarding Guide

Welcome to **Project ASCENSION**! If you're new to the team, or even new to software engineering, this document is designed specifically for you. We know that jumping into a new codebase with AI models, databases, and cybersecurity jargon can be intimidating. 

Take a deep breath. You're going to do great. Let's break this down into simple, digestible pieces.

---

## 1. What does this project actually do?

Imagine a cybersecurity penetration tester (a "good hacker" who tests security defenses). After they finish hacking, they have to spend hours—sometimes days—writing a massive Word document explaining exactly what they found. It's tedious, boring, and time-consuming.

**Project ASCENSION automates that boring paperwork.**

Our application takes the raw, messy data from hacking tools (like Nmap or Burp Suite) and uses an AI (a Large Language Model, or LLM) to automatically write a professional, formatted report about the vulnerabilities.

---

## 2. The Glossary (What do these acronyms mean?)

When reading the code, you will see a lot of jargon. Here is your cheat sheet:

- **LLM / llama-server**: A Large Language Model (like ChatGPT, but running entirely on our own local machine so we don't leak secret data to the internet). By default we use **`llama-server`** (from the PrismML llama.cpp fork) to run our model, Ternary Bonsai 27B; Ollama is also supported for other models.
- **RAG (Retrieval-Augmented Generation)**: A fancy term for "giving the AI a textbook to read before asking it a question." We feed the AI our cybersecurity policies so it can write reports that follow our specific rules.
- **Qdrant**: A special kind of database (a "Vector Database") used for RAG. It stores text mathematically so the AI can quickly find similar paragraphs.
- **Streamlit**: The Python framework we use to build the web interface. It turns python scripts into web apps very quickly.
- **CVSS (Common Vulnerability Scoring System)**: A standard formula used to rate how severe a software bug is on a scale of 0 to 10. (e.g., 9.8 is Critical, 3.2 is Low).

> [!NOTE]
> Don't worry if you forget these acronyms! Keep this guide open while you explore the codebase.

---

## 3. How does the architecture fit together?

At a high level, the project is divided into three main pieces:

1. **The User Interface (`ui/`)**: Built with Streamlit. This is what the user clicks on.
2. **The Brain (`modules/ai_engine.py`)**: This is the orchestrator. It talks to the local AI model to generate text.
3. **The Storage (`data/pentest.db`)**: A standard SQLite database that saves all the findings and reports.

> [!IMPORTANT]
> The database is configured with WAL (Write-Ahead Logging) mode. This means multiple processes can read and write to the database simultaneously without locking each other out.

### A Day in the Life of a Request
If a user uploads a scan file and clicks "Generate Report", here is exactly what happens:

```mermaid
flowchart TD
    A[User clicks 'Generate'] --> B[ui/app.py catches click]
    B --> C[modules/parsers.py extracts data]
    C --> D[modules/ai_engine.py packages prompt]
    D --> E[llama-server writes summary]
    E --> F[modules/reporting/database.py saves to SQLite]
    F --> G[UI Refreshes with new report]
    classDef flow fill:#1f2937,stroke:#3b82f6,stroke-width:2px,color:#fff;
    class A,B,C,D,E,F,G flow;
```

---

## 4. The "Gotchas" of Streamlit

Streamlit is an amazing tool, but it has one massive quirk that confuses almost every junior developer:

> [!WARNING]
> **Streamlit runs the entire script from top to bottom every single time you click a button or type in a text box.**

If you put `print("Hello!")` at the top of a Streamlit file, and the user clicks 5 buttons, "Hello!" will print 5 times in your terminal.

**How do we save data between clicks?**
We use `st.session_state`. This is a special dictionary in Streamlit that survives the top-to-bottom reruns. If you need a variable to "stay alive" when the user clicks a button, you *must* save it in `st.session_state`. 
*(Look at `ui/app.py` for examples of this!)*

---

## 5. Your First Task: Where to start reading

Don't try to read the whole codebase at once. Start here, in this order:

1. **`main.py`**: This is the front door. Notice how short it is? It just sets up the page and calls the UI.
2. **`ui/app.py`**: Look at how the tabs are created. Notice the `st.session_state` initializations.
3. **`modules/parsers.py`**: Pick one function, like `parse_nmap_xml`. Read the comments. See how it turns raw XML into a simple Pandas DataFrame.
4. **`modules/ai_engine.py`**: Look at the `generate_report` function. See how we construct a "prompt" (a string of text) to send to the AI.

## 6. How to Make a Change Safely

1. **Run the app locally**: Open your terminal and run `streamlit run main.py`. Make sure it works.
2. **Make a tiny change**: Find a typo in a string or add a `st.write("Hello World")` to `ui/app.py`. Save the file, and watch the web page update automatically.
3. **Run the tests**: Before committing code, type `pytest tests/` in your terminal. This runs our automated test suite to ensure your new change didn't accidentally break an old feature.
4. **Ask questions!**: Never be afraid to ask a senior engineer why something was built a certain way. We were all juniors once!

> [!TIP]
> The codebase is fully documented with PEP257-compliant docstrings. Hover over any function in your IDE to see exactly what arguments it expects and what it returns!

Happy coding!
