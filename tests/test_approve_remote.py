"""tools/approve_remote.sh: one command on the owner's device asks the host, shows the text, signs exactly it and
gives the signature back; nothing is signed without a yes (SPEC §3: the host still verifies everything)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "tools" / "approve_remote.sh"
REQUEST = "autopilot approval\nid: 0123abcd4567\naction: resume\nticket: o/r#7\nnonce: ffee\n"


@unittest.skipUnless(shutil.which("ssh-keygen") and shutil.which("bash"), "needs ssh-keygen and bash")
class ApproveRemoteTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.key = self.root / "owner"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.key)], check=True)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        # "ssh HOST CMD": runs CMD here, as the host's shell would, and notes the host it was given.
        (bin_dir / "ssh").write_text(textwrap.dedent(f"""\
            #!/usr/bin/env bash
            while [[ "$1" == -* ]]; do [[ "$1" == "--" ]] && {{ shift; break; }}; [[ "$1" == -o ]] && shift; shift; done
            echo "$1" >> {self.root}/hosts
            shift
            exec bash -c "$*"
            """))
        (bin_dir / "ssh").chmod(0o755)
        self.gate = self.root / "gate"
        self.gate.write_text(textwrap.dedent(f"""\
            #!/usr/bin/env bash
            printf '%s\\n' "$*" >> {self.root}/calls
            if [[ "$2" == ask ]]; then printf 'Sign the text above...\\n{REQUEST}'; exit 0; fi
            cat > {self.root}/given.sig
            """))
        self.gate.chmod(0o755)
        self.env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", AP_REMOTE=str(self.gate))

    def run_script(self, answer: str, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", str(SCRIPT), "the-host", str(self.key), *args], input=answer, text=True,
                              capture_output=True, env=self.env, timeout=60)  # fmt: skip

    def test_a_yes_signs_exactly_the_request_and_gives_it_back(self) -> None:
        done = self.run_script("y\n", "resume", "o/r#7")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("ticket: o/r#7", done.stdout)  # the whole text was shown before the question
        calls = (self.root / "calls").read_text().splitlines()
        self.assertEqual(calls, ["approve ask --config /etc/autopilot/host.toml resume o/r#7",
                                 "approve give --config /etc/autopilot/host.toml 0123abcd4567"])  # fmt: skip
        self.assertEqual(set((self.root / "hosts").read_text().split()), {"the-host"})
        signers = self.root / "signers"
        signers.write_text("owner " + (self.root / "owner.pub").read_text())
        verify = subprocess.run(
            ["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", "owner", "-n", "autopilot-approval",
             "-s", str(self.root / "given.sig")], input=REQUEST, text=True, capture_output=True,
        )  # fmt: skip
        self.assertEqual(verify.returncode, 0, verify.stderr)  # the signature is over the request text itself

    def test_anything_but_yes_signs_nothing(self) -> None:
        for answer in ("\n", "n\n", "yes please\n", ""):
            done = self.run_script(answer, "resume", "o/r#7")
            self.assertNotEqual(done.returncode, 0)
            self.assertFalse((self.root / "given.sig").exists())

    def test_an_answer_without_a_request_stops(self) -> None:
        self.gate.write_text("#!/usr/bin/env bash\necho 'o/r#7 is running, not waiting for the owner' >&2; exit 0\n")
        done = self.run_script("y\n", "resume", "o/r#7")
        self.assertEqual(done.returncode, 65)
        self.assertFalse((self.root / "given.sig").exists())

    def test_a_request_with_control_characters_is_neither_shown_nor_signed(self) -> None:
        for trick in ("\\r", "\\033[2K", "\\302\\233", "\\342\\200\\256", "\\377"):  # CR, ESC, C1 CSI, RLO, bad UTF-8
            self.gate.write_text(textwrap.dedent(f"""\
                #!/usr/bin/env bash
                if [[ "$2" == ask ]]; then
                    printf 'autopilot approval\\nid: 0123abcd4567\\nwhat: merge{trick}resume\\n'; exit 0
                fi
                cat > {self.root}/given.sig
                """))
            done = self.run_script("y\n", "resume", "o/r#7")
            self.assertEqual(done.returncode, 65, trick)
            self.assertNotIn("what:", done.stdout)
            self.assertFalse((self.root / "given.sig").exists())

    def test_the_host_command_cannot_eat_the_answer(self) -> None:
        # A real ssh client reads ahead on its standard input: the y/N answer must still reach the question.
        self.gate.write_text(self.gate.read_text().replace("then printf", "then cat > /dev/null; printf"))
        done = self.run_script("y\n", "resume", "o/r#7")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue((self.root / "given.sig").exists())


if __name__ == "__main__":
    unittest.main()
