#
#
#

from os import environ, pathsep
from pathlib import Path
from shutil import copytree
from subprocess import run
from tempfile import TemporaryDirectory
from unittest import TestCase

SCRIPT_DIR = Path(__file__).resolve().parent.parent / 'script'


class TestUpdateRequirements(TestCase):
    def run_script(self, *args):
        '''
        Run a copy of the script with a stub for proviso, returns the process,
        the arguments proviso was called with, None if it wasn't, and what's in
        requirements.txt afterwards.
        '''
        with TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            # the script works in the directory above its own
            copytree(SCRIPT_DIR, tmp / 'script')
            requirements = tmp / 'requirements.txt'
            requirements.write_text('octodns==1.0.0\n')
            bin_dir = tmp / 'env' / 'bin'
            bin_dir.mkdir(parents=True)
            (bin_dir / 'activate').touch()
            called = tmp / 'called'
            proviso = bin_dir / 'proviso'
            proviso.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$CALLED"\n')
            proviso.chmod(0o755)
            process = run(
                [tmp / 'script' / 'update-requirements', *args],
                env={
                    **environ,
                    'CALLED': str(called),
                    'PATH': f'{bin_dir}{pathsep}{environ["PATH"]}',
                    'VENV_NAME': str(tmp / 'env'),
                },
                capture_output=True,
                text=True,
            )
            return (
                process,
                called.read_text().splitlines() if called.exists() else None,
                requirements.read_text(),
            )

    def test_other_output_rejected(self):
        for args in (
            ('--filename', 'other.txt'),
            ('--filename=other.txt',),
            ('--file=other.txt',),
            ('--f', 'other.txt'),
            ('--directory', 'other'),
            ('--directory=other',),
            ('--dir=other',),
            ('--di', 'other'),
            # not only as the first one
            ('--level=INFO', '--filename=other.txt'),
        ):
            with self.subTest(args=args):
                process, called, requirements = self.run_script(*args)
                self.assertNotEqual(0, process.returncode)
                self.assertIn('isn\'t supported while', process.stderr)
                self.assertIsNone(called)
                self.assertEqual('octodns==1.0.0\n', requirements)

    def test_pins_octodns(self):
        process, called, requirements = self.run_script('--level=INFO')
        self.assertEqual(0, process.returncode, process.stderr)
        self.assertEqual('--level=INFO', called[-1])
        self.assertTrue(
            requirements.startswith(
                'octodns @ git+https://github.com/octodns/octodns.git@'
            )
        )
