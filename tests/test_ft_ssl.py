"""Black-box mandatory tests. Run after building ./ft_ssl."""

import hashlib
import pathlib
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
EXE = ROOT / "ft_ssl"


def run_ssl(*args, input_bytes=b""):
    if not EXE.is_file():
        raise AssertionError("Build ft_ssl first with `make`")
    return subprocess.run(
        [str(EXE), *args], input=input_bytes, capture_output=True, timeout=10
    )


class MandatoryCLI(unittest.TestCase):
    def test_known_vectors_and_padding_boundaries(self):
        for command in ("md5", "sha256"):
            for payload in (b"", b"abc", *(b"a" * n for n in (55, 56, 63, 64, 65, 1000))):
                with self.subTest(command=command, length=len(payload)):
                    expected = hashlib.new(command, payload).hexdigest().encode()
                    result = run_ssl(command, "-q", input_bytes=payload)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, expected + b"\n")

    def test_string_formats(self):
        for command, label in (("md5", b"MD5"), ("sha256", b"SHA256")):
            value = "42 is nice"
            digest = hashlib.new(command, value.encode()).hexdigest().encode()
            cases = (
                (("-s", value), label + b' ("42 is nice") = ' + digest + b"\n"),
                (("-r", "-s", value), digest + b' "42 is nice"\n'),
                (("-q", "-s", value), digest + b"\n"),
            )
            for args, expected in cases:
                with self.subTest(command=command, args=args):
                    result = run_ssl(command, *args)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, expected)

    def test_file_streaming_binary_and_order(self):
        data = bytes(range(256)) * 40
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "binary.bin"
            path.write_bytes(data)
            for command, label in (("md5", "MD5"), ("sha256", "SHA256")):
                digest = hashlib.new(command, data).hexdigest()
                result = run_ssl(command, "-q", "-s", "abc", str(path))
                expected = hashlib.new(command, b"abc").hexdigest() + "\n" + digest + "\n"
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected.encode())
                result = run_ssl(command, str(path))
                self.assertEqual(result.stdout, f"{label} ({path}) = {digest}\n".encode())
                result = run_ssl(command, "-r", str(path))
                self.assertEqual(result.stdout, f"{digest} {path}\n".encode())

    def test_default_stdin(self):
        payload = b"42 is nice\n"
        for command in ("md5", "sha256"):
            result = run_ssl(command, input_bytes=payload)
            digest = hashlib.new(command, payload).hexdigest().encode()
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"(stdin)= " + digest + b"\n")

    def test_explicit_operand_does_not_hash_stdin(self):
        result = run_ssl("md5", "-q", "-s", "abc", input_bytes=b"ignored")
        self.assertEqual(result.stdout, hashlib.md5(b"abc").hexdigest().encode() + b"\n")

    def test_p_echoes_stdin_and_quiet_digest(self):
        payload = b"hello\n"
        digest = hashlib.sha256(payload).hexdigest().encode()
        result = run_ssl("sha256", "-q", "-p", input_bytes=payload)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, payload + digest + b"\n")
        result = run_ssl("sha256", "-p", input_bytes=payload)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b'("hello")= ' + digest + b"\n")

    def test_flags_after_file_are_paths(self):
        for command in ("md5", "sha256"):
            result = run_ssl(command, "-q", "/dev/null", "-s", "/dev/null")
            digest = hashlib.new(command, b"").hexdigest().encode()
            self.assertEqual(result.returncode, 1)
            self.assertIn(b": -s:", result.stderr)
            self.assertEqual(result.stdout, (digest + b"\n") * 2)

    def test_errors_are_controlled(self):
        for args in ((), ("unknown",), ("md5", "-s"), ("sha256", "/no/such/ft_ssl/file")):
            with self.subTest(args=args):
                result = run_ssl(*args)
                self.assertGreater(result.returncode, 0)
                self.assertTrue(result.stderr or result.stdout, "expected usage or diagnostic")


if __name__ == "__main__":
    unittest.main()
