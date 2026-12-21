"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import array
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import secp256k1 as curve  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "schnorr-recovery.json").read_text(encoding="utf-8"))
REUSED = FIXTURE["reused_nonce"]
ROWS = FIXTURE["bip340_rows"]
ROW_0 = FIXTURE["row_0"]
SOLUTION = (ROOT / "solutions" / "reused_nonce.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "reused_nonce.py").read_text(encoding="utf-8")
DIVISION = "x = (s1 - s2) * pow(e1 - e2, -1, N) % N"
# The control: one signature alone, so the nonce k still hides the key.
CONTROL = SOLUTION.replace(DIVISION, "x = s1 * pow(e1, -1, N) % N")


def number(hex_text):
    return int(hex_text, 16)


def key(value):
    return value.to_bytes(32, "big")


def fixture_pair():
    """The fixture's broken-signer pair, made by the kit's own signer."""
    return oracle.sign_pair("reused-nonce", number(REUSED["secret_key"]), number(REUSED["nonce"]))


def rows_pair():
    """Published BIP 340 rows 15 and 16, made by the kit's own BIP-340 signer."""
    messages = (bytes.fromhex(ROWS["message_15"]), bytes.fromhex(ROWS["message_16"]))
    return oracle.sign_pair("bip340-nonce", number(ROWS["secret_key"]), messages=messages)


def small_key_pair():
    """Row 0 has the private key 3, so 3 + n still fits in 32 bytes."""
    public = bytes.fromhex(ROW_0["public_key"])
    message = bytes.fromhex(ROW_0["message"])
    signature = bytes.fromhex(ROW_0["signature"])
    return oracle.Pair(3, public, (message, message), (signature, signature))


def load(source):
    """Compile a program the way run_game.py does, from text instead of a file."""
    code = compile(source, "<program>", "exec")

    def start():
        namespace = {"__name__": "__student__"}
        exec(code, namespace)
        return namespace["recover"]

    return start


class CurveTests(unittest.TestCase):
    def test_published_rows_and_the_fixture_are_reproduced(self):
        for secret, public, aux, message, signature in (
            (ROW_0["secret_key"], ROW_0["public_key"], ROW_0["aux_rand"], ROW_0["message"], ROW_0["signature"]),
            (ROWS["secret_key"], ROWS["public_key"], ROWS["aux_rand"], ROWS["message_15"], ROWS["signature_15"]),
            (ROWS["secret_key"], ROWS["public_key"], ROWS["aux_rand"], ROWS["message_16"], ROWS["signature_16"]),
        ):
            self.assertEqual(curve.public_key(number(secret)).hex(), public)
            made = curve.sign(number(secret), bytes.fromhex(message), bytes.fromhex(aux))
            self.assertEqual(made.hex(), signature)
            self.assertTrue(curve.verify(bytes.fromhex(public), bytes.fromhex(message), made))
            self.assertFalse(curve.verify(bytes.fromhex(public), bytes.fromhex(message) + b"x", made))
        self.assertEqual(curve.N, number(FIXTURE["n"]))

        pair = fixture_pair()
        self.assertEqual(pair.public_key.hex(), REUSED["public_key"])
        self.assertEqual([s.hex() for s in pair.signatures], [REUSED["signature_1"], REUSED["signature_2"]])
        self.assertEqual([m.hex() for m in pair.messages], [REUSED["message_1"], REUSED["message_2"]])
        self.assertEqual(pair.secret, number(REUSED["recovered_key"]))
        for index, name in ((0, "challenge_1"), (1, "challenge_2")):
            r = pair.signatures[index][:32]
            self.assertEqual(curve.challenge(r, pair.public_key, pair.messages[index]), number(REUSED[name]))
            self.assertTrue(curve.verify(pair.public_key, pair.messages[index], pair.signatures[index]))
        self.assertTrue(oracle.same_r(pair))

        published = rows_pair()
        self.assertEqual([s.hex() for s in published.signatures], [ROWS["signature_15"], ROWS["signature_16"]])
        self.assertFalse(oracle.same_r(published))


class GameTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        pair = fixture_pair()
        d = pair.secret
        self.assertEqual(oracle.check(key(d), pair), (True, True))
        self.assertEqual(oracle.check(key(curve.N - d), pair), (True, True))
        self.assertEqual(oracle.check(key(d + 1), pair), (True, False))
        self.assertEqual(oracle.check(key(0), pair), (False, False))
        self.assertEqual(oracle.check(key(curve.N), pair), (False, False))
        small = small_key_pair()
        self.assertEqual(oracle.check(key(3), small), (True, True))
        self.assertEqual(oracle.check(key(curve.N + 3), small), (False, True))
        self.assertEqual(oracle.check(key(4), small), (True, False))

    def test_titles_name_the_first_thing_that_went_wrong(self):
        pair = fixture_pair()
        cases = (
            (pair.secret, pair, True, "Private key recovered"),
            (curve.N - pair.secret, pair, True, "Private key recovered"),
            (0, pair, False, "Not a private key"),
            (curve.N + 3, small_key_pair(), False, "Not a private key"),
            (number(REUSED["control_value"]), pair, False, "This key does not match the public key"),
            (number(ROWS["reuse_algebra_value"]), rows_pair(), False, "This key does not match the public key"),
        )
        for value, against, won, title in cases:
            result = oracle.Game("reused-nonce", against).finish(key(value))
            self.assertEqual((result.won, result.title), (won, title), title)
        self.assertIn("n - x", oracle.judge(key(curve.N - pair.secret), pair).detail)
        self.assertIn("e1 and e2", oracle.judge(key(number(REUSED["control_value"])), pair).detail)
        self.assertIn("different R values", oracle.judge(key(number(ROWS["reuse_algebra_value"])), rows_pair()).detail)

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        pair = fixture_pair()
        facts = oracle.Game("reused-nonce", pair).info()
        self.assertEqual(set(facts), {"public_key", "message_1", "signature_1", "message_2", "signature_2"})
        self.assertEqual(facts["public_key"].hex(), REUSED["public_key"])
        self.assertEqual(facts["signature_2"].hex(), REUSED["signature_2"])
        everything = b"".join(facts.values()).hex()
        for secret in (REUSED["secret_key"], REUSED["recovered_key"], REUSED["nonce"]):
            self.assertNotIn(secret, everything)
        for exercise in oracle.EXERCISES:
            first, second = oracle.create_game(exercise).info(), oracle.create_game(exercise).info()
            self.assertNotEqual(first["public_key"], second["public_key"])
            self.assertNotEqual(first["signature_1"][:32], second["signature_1"][:32])
            self.assertEqual(first["signature_1"][:32] == first["signature_2"][:32], exercise == "reused-nonce")
            self.assertEqual((first["message_1"], first["message_2"]), oracle.MESSAGES)

    def test_wrong_answers_and_extra_calls_stop_the_game(self):
        for wrong in (None, "", "00" * 32, b"", bytes(31), bytes(33), 7, 2**300, True, [0] * 32, (bytes(16), bytes(16))):
            with self.assertRaises(TypeError):
                oracle.Game("reused-nonce", fixture_pair()).finish(wrong)
        for right in (bytearray(key(fixture_pair().secret)), memoryview(key(fixture_pair().secret)),
                      memoryview(key(fixture_pair().secret)).cast("Q")):
            self.assertTrue(oracle.Game("reused-nonce", fixture_pair()).finish(right).won)
        # 32 items of four bytes each are 128 bytes: an error, as on the page, not a loss.
        with self.assertRaisesRegex(TypeError, "it returned 128 bytes"):
            oracle.Game("reused-nonce", fixture_pair()).finish(memoryview(array.array("I", [7] * 32)))
        with self.assertRaisesRegex(TypeError, "returned a number"):
            oracle.Game("reused-nonce", fixture_pair()).finish(1.5)
        for wrong in (("please",), (False,), (None, None), ([1],), ("",), (b"",), ({},), (0,), ([None],)):
            with self.assertRaises(TypeError):
                oracle.Game("reused-nonce", fixture_pair()).info(*wrong)
        game = oracle.Game("reused-nonce", fixture_pair())
        for empty in ((), (None,), ([],), ((),)):  # as on the page, these all mean no argument
            game.info(*empty)
        for _ in range(oracle.INFO_LIMIT - 4):
            game.info()
        with self.assertRaises(RuntimeError):
            game.info()
        # The ninth call is refused for its number before its argument is looked at, as on the page.
        late = oracle.Game("reused-nonce", fixture_pair())
        for _ in range(oracle.INFO_LIMIT):
            late.info()
        with self.assertRaises(RuntimeError):
            late.info("please")

    def test_the_program_sees_only_info_and_a_caught_error_still_ends_the_game(self):
        game = oracle.create_game("reused-nonce")
        self.assertEqual([name for name in dir(game) if not name.startswith("_")], ["finish", "info"])
        seen, _ = run_game.open_oracle(game)
        self.assertEqual(repr(seen), "<oracle: info>")
        with self.assertRaises(AttributeError):
            seen.finish  # noqa: B018
        cheat = SOLUTION.replace("    info = oracle.info()\n", "    try:\n        oracle.info('please')\n    except TypeError:\n        pass\n    info = oracle.info()\n")
        self.assertNotEqual(cheat, SOLUTION)
        with self.assertRaises(TypeError):
            run_game.play(load(cheat)(), "reused-nonce")


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_and_starter_do_not(self):
        self.assertNotEqual(CONTROL, SOLUTION)
        for _ in range(2):
            self.assertTrue(run_game.play(load(SOLUTION)(), "reused-nonce").won)
            self.assertEqual(run_game.play(load(CONTROL)(), "reused-nonce").title, "This key does not match the public key")
            self.assertEqual(run_game.play(load(SOLUTION)(), "bip340-nonce").title, "This key does not match the public key")
        start = run_game.load_program(ROOT / "solutions" / "reused_nonce.py")
        self.assertTrue(run_game.play(start(), "reused-nonce").won)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, extra, line in (
            ("solutions", [], "reused-nonce: 1/1 wins"),
            ("starters", [], "reused-nonce: 0/1 wins"),
            ("solutions", ["--exercise", "bip340-nonce"], "bip340-nonce: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "reused_nonce.py"), "--trials", "1", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)
        self.assertIn("Not a private key", subprocess.run(
            [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / "starters" / "reused_nonce.py"), "--trials", "1"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout)


if __name__ == "__main__":
    unittest.main()
