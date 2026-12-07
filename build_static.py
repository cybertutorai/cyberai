import ast
import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parent
OUTPUT_DIR = ROOT / "public"


def main():
    module = ast.parse((ROOT / "cyai.py").read_text(encoding="utf-8"))
    page = None
    for node in module.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "PAGE"
            for target in node.targets
        ):
            page = ast.literal_eval(node.value)
            break
    if not isinstance(page, str):
        raise RuntimeError("Could not find the embedded PAGE document in cyai.py.")

    OUTPUT_DIR.mkdir(exist_ok=True)
    (OUTPUT_DIR / "index.html").write_text(page, encoding="utf-8")
    shutil.copyfile(ROOT / "jod-ai-mark.svg", OUTPUT_DIR / "jod-ai-mark.svg")


if __name__ == "__main__":
    main()
