"""
Every passive decoder names who reverse-engineered it.

  - a function tagged @passive_decoder has "Contributed by: @handle" in its
    docstring
  - a brand(...) line ends with a "# @handle" comment

    python3 -m unittest discover -s tests
"""
import ast
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASSIVE = os.path.join(ROOT, "decoders", "passive.py")
CREDIT = re.compile(r"Contributed by:\s*@[A-Za-z0-9-]+")


def _is_passive_decoder(node):
    for d in node.decorator_list:
        f = d.func if isinstance(d, ast.Call) else d
        if getattr(f, "id", None) == "passive_decoder" or getattr(f, "attr", None) == "passive_decoder":
            return True
    return False


class DecoderCreditTests(unittest.TestCase):
    def setUp(self):
        with open(PASSIVE, encoding="utf-8") as f:
            self.source = f.read()

    def test_every_decoder_function_is_credited(self):
        tree = ast.parse(self.source)
        missing = [n.name for n in tree.body
                   if isinstance(n, ast.FunctionDef) and _is_passive_decoder(n)
                   and not CREDIT.search(ast.get_docstring(n) or "")]
        self.assertEqual(missing, [], "add 'Contributed by: @handle' to the docstring of: "
                         + ", ".join(missing))

    def test_every_brand_line_is_credited(self):
        missing = [line for line in self.source.splitlines()
                   if line.startswith("brand(") and not re.search(r"#\s*@[A-Za-z0-9-]+", line)]
        self.assertEqual(missing, [], "end these brand() lines with '# @handle':\n" + "\n".join(missing))


if __name__ == "__main__":
    unittest.main()
