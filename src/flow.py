
import os
import json
from pathlib import Path
from crewai import Agent, LLM, Task, Crew
import yaml
import time
LANGUAGES = {
    "C": [".c", ".h"],
    "C++": [".cpp", ".hpp", ".cc", ".cxx"],
    "Python": [".py", ".pyw"],
    "JavaScript": [".js", ".jsx", ".mjs", ".cjs"],
    "TypeScript": [".ts", ".tsx"],
    "Java": [".java"],
    "Go": [".go"],
    "Rust": [".rs"],
    "PHP": [".php"],
    "Ruby": [".rb"],
    "C#": [".cs"],
    "Shell": [".sh", ".bash"],
    "PowerShell": [".ps1", ".psm1"],
    "SQL": [".sql"],
    "HTML": [".html", ".htm"],
    "CSS": [".css", ".scss"]
}

EXCLUDED = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
}

EXTENSIONS = {
    ext: language
    for language, extensions in LANGUAGES.items()
    for ext in extensions
}


def classify_files(directory):
    categories = {}

    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in EXCLUDED]

        for file in files:
            path = Path(root) / file
            extension = path.suffix.lower()

            if extension in EXTENSIONS:
                language = EXTENSIONS[extension]
                categories.setdefault(language, []).append(str(path))

    return categories


def search_file(file, pattern):
    results = []

    with open(file, "r", encoding="utf-8", errors="ignore") as f:
        for number, line in enumerate(f, start=1):
            if pattern in line:
                results.append((file, number, line.rstrip("\r\n")))

    return results

def chunk_file(file, chunk_size=20, overlap=5):
    if not 0 <= overlap < chunk_size:
        raise ValueError("Invalid chunk size or overlap")

    lines = Path(file).read_text(
        encoding="utf-8",
        errors="replace"
    ).splitlines()

    step = chunk_size - overlap

    for start in range(0, len(lines), step):
        end = min(start + chunk_size, len(lines))

        yield {
            "file": str(file),
            "start": start + 1,
            "end": end,
            "lines": lines[start:end],
            "source": "\n".join(
                f"{i + 1}: {lines[i]}"
                for i in range(start, end)
            )
        }

        if end == len(lines):
            break
def call_llm_with_retry(llm, prompt, max_attempts=4, base_delay=1.5):
    last_error = None

    for attempt in range(1, max_attempts + 1):
        try:
            response = llm.call(prompt)

            if isinstance(response, str) and response.strip():
                return response

            last_error = ValueError(
                f"Empty LLM response on attempt {attempt}/{max_attempts}"
            )

        except Exception as e:
            last_error = e

        if attempt < max_attempts:
            delay = base_delay * attempt
            print(
                f"    LLM retry {attempt}/{max_attempts} failed: "
                f"{last_error}. Retrying in {delay:.1f}s..."
            )
            time.sleep(delay)

    raise RuntimeError(
        f"LLM failed after {max_attempts} attempts: {last_error}"
    )
def analyze_chunk(llm, chunk, max_attempts=4):
    prompt = f"""
Identify lines related to access control.

Types:
- role_definition
- authentication
- authorization
- ownership
- permission_scope

Return JSON:
[{{"line":5,"type":"authorization"}}]

Report every relevant line.
Return [] if none.
Do not explain.

{chunk["source"]}
"""

    last_error = None

    for attempt in range(1, max_attempts + 1):
        try:
            response = call_llm_with_retry(
                llm=llm,
                prompt=prompt,
                max_attempts=3,
                base_delay=1.5,
            )

            response = response.strip()

            if response.startswith("```"):
                response = response.split("\n", 1)[-1]
                response = response.rsplit("```", 1)[0].strip()

            findings = json.loads(response)

            if not isinstance(findings, list):
                raise ValueError("Expected JSON array")

            return findings

        except json.JSONDecodeError as e:
            last_error = ValueError(
                f"Invalid JSON on attempt {attempt}/{max_attempts}: {e}"
            )

        except Exception as e:
            last_error = e

        if attempt < max_attempts:
            delay = 1.5 * attempt
            print(
                f"    Chunk parse retry {attempt}/{max_attempts} failed: "
                f"{last_error}. Retrying in {delay:.1f}s..."
            )
            time.sleep(delay)

    raise RuntimeError(
        f"Chunk analysis failed after {max_attempts} attempts: {last_error}"
    )

def validate_finding(finding, chunk):
    if not isinstance(finding, dict):
        return False

    valid_types = {
        "role_definition",
        "authentication",
        "authorization",
        "ownership",
        "permission_scope"
    }

    line = finding.get("line")
    finding_type = finding.get("type")

    if not isinstance(finding_type, str):
        return False

    if finding_type not in valid_types:
        return False

    if type(line) is not int:
        return False

    if not chunk["start"] <= line <= chunk["end"]:
        return False

    return True


def map_permissions(python_files):
    llm = LLM(
        model="openai/qwen3:4b-instruct-2507-q4_K_M",
        base_url=os.getenv("BASE_URL"),
        api_key=os.getenv("API_KEY"),
        temperature=0.1,
        max_tokens=512,
        timeout=60,
    )

    results = {
        "findings": [],
        "failed_chunks": [],
        "rejected_findings": [],
        "statistics": {
            "files": len(python_files),
            "chunks": 0,
            "successful_chunks": 0
        }
    }

    seen = set()

    for python_file in python_files:
        print(f"\nAnalyzing: {python_file}")

        for chunk in chunk_file(python_file):
            results["statistics"]["chunks"] += 1

            print(
                f"  Lines {chunk['start']}-{chunk['end']}"
            )

            try:
                findings = analyze_chunk(llm, chunk)

                for finding in findings:
                    if not validate_finding(finding, chunk):
                        results["rejected_findings"].append({
                            "file": python_file,
                            "chunk_start": chunk["start"],
                            "chunk_end": chunk["end"],
                            "finding": finding
                        })
                        continue
                    finding["file"] = python_file

                    finding["evidence"] = chunk["lines"][
                        finding["line"] - chunk["start"]
                    ].strip()

                    key = (
                        python_file,
                        finding["line"],
                        finding["type"]
                    )

                    if key in seen:
                        continue

                    seen.add(key)
                    results["findings"].append(finding)

                results["statistics"]["successful_chunks"] += 1

                print(f"  Received {len(findings)} findings")

            except Exception as e:
                print(f"  Error: {e}")

                results["failed_chunks"].append({
                    "file": python_file,
                    "start": chunk["start"],
                    "end": chunk["end"],
                    "error": str(e)
                })

            # Save progress after every chunk.
            with open(
                "permission_map.json",
                "w",
                encoding="utf-8"
            ) as f:
                json.dump(results, f, indent=4)

    return results

def main():
    results = classify_files(r"test\trustlab")
    python_files = sorted(results.get("Python", []))

    with open(
        r"src\rules\command_injection_sinks.yaml",
        "r",
        encoding="utf-8"
    ) as f:
        command_injection_sinks = yaml.safe_load(f)

    sink_functions = []

    for python_file in python_files:
        for sink in command_injection_sinks["command_injection"]:
            matches = search_file(python_file, sink)
            sink_functions.extend(matches)

    print("Command injection sinks:")
    print(sink_functions)

    print(f"Mapping permissions across {len(python_files)} files")

    permission_map = map_permissions(python_files)

    print(json.dumps(permission_map, indent=4))


if __name__ == "__main__":
    main()
