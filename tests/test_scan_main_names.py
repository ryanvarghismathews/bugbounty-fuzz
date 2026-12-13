"""Guard for scan.main: the list handed to the final finalize() call must only ever collect findings.
(A same-named local in the backlog code once replaced it with repo names and crashed live batches.)"""
import ast
import unittest
from pathlib import Path

SRC = (Path(__file__).resolve().parent.parent / "scan.py").read_text()


class MainNames(unittest.TestCase):
    def test_final_list_is_never_reassigned(self):
        main = next(n for n in ast.parse(SRC).body if isinstance(n, ast.FunctionDef) and n.name == "main")
        finals = [c for c in ast.walk(main) if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "finalize"
                  and any(k.arg == "final" for k in c.keywords)]
        self.assertEqual(len(finals), 1)
        name = finals[0].args[0].id
        plain = [n for n in ast.walk(main) if isinstance(n, (ast.Assign, ast.AnnAssign))
                 and any(isinstance(t, ast.Name) and t.id == name
                         for t in (n.targets if isinstance(n, ast.Assign) else [n.target]))]
        self.assertEqual(len(plain), 1, f"{name} is assigned more than once in main()")
        self.assertIsInstance(plain[0], ast.AnnAssign)

    def test_every_finalize_call_gets_ctx(self):
        main = next(n for n in ast.parse(SRC).body if isinstance(n, ast.FunctionDef) and n.name == "main")
        calls = [c for c in ast.walk(main) if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "finalize"]
        self.assertGreaterEqual(len(calls), 4)
        self.assertTrue(all(len(c.args) >= 2 and getattr(c.args[1], "id", "") == "ctx" for c in calls))


if __name__ == "__main__":
    unittest.main()
