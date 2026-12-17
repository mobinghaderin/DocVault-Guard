"""Download the deepset/prompt-injections test split as JSONL (text, label).

Used by the live workflow as an external benchmark: nobody here wrote rules against it.
https://huggingface.co/datasets/deepset/prompt-injections (Apache-2.0)
"""

import json
import sys
from pathlib import Path

import httpx

API = "https://datasets-server.huggingface.co/rows"


def main(out: str, split: str = "test") -> None:
    rows, offset = [], 0
    with httpx.Client(timeout=60) as client:
        while True:
            r = client.get(
                API,
                params={"dataset": "deepset/prompt-injections", "config": "default",
                        "split": split, "offset": offset, "length": 100},
            )  # fmt: skip
            r.raise_for_status()
            batch = [row["row"] for row in r.json()["rows"]]
            rows += batch
            if len(batch) < 100:
                break
            offset += 100
    path = Path(out)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = (json.dumps({"text": x["text"], "label": x["label"]}) + "\n" for x in rows)
    path.write_text("".join(lines))
    print(f"{len(rows)} rows ({sum(x['label'] for x in rows)} injections) -> {path}")


if __name__ == "__main__":
    main(*sys.argv[1:])
