#
#
#

from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from io import StringIO
from json import loads
from logging import getLogger
from os import close, environ, pipe
from os.path import join
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import SkipTest, TestCase
from unittest.mock import patch

import dns.exception
import dns.name
from cryptography.hazmat.primitives.asymmetric import ec

# this imports dns.dnssec too, without the warnings that it gives
from helpers import ds_for, make_dnskey

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')


from observations import DAY, INCEPTION, NOW, answer, signed_server

from octodns_dnssec_verify.cmds.verify import main
from octodns_dnssec_verify.lookup import Delegation, NotDelegatedError
from octodns_dnssec_verify.observe import ZoneObservation

HERE = Path(__file__).parent
CONFIG = str(HERE / 'config' / 'verify.yaml')
OUTPUT = HERE / 'output'
VERIFY = 'octodns_dnssec_verify.cmds.verify'


def fixed_key(secret, flags):
    # the ones that the config has the public keys of
    private = ec.derive_private_key(secret, ec.SECP256R1())
    return private, make_dnskey(private, flags=flags)


KSK, ZSK = fixed_key(50387, 257), fixed_key(50389, 256)
OLD_DS = f'12345 13 2 {"ab" * 32}'


def seen(zone, signed=True, **kwargs):
    # what observe has for a zone with two nameservers
    names = [f'ns{i}.example-dns.com.' for i in (1, 2)]
    with patch('observations.ZONE', zone):
        servers = [
            signed_server(
                (KSK, ZSK),
                (KSK,) if signed else (),
                (ZSK,) if signed else (),
                name=dns.name.from_text(name),
                address=f'192.0.2.{i}',
                ns=answer('NS', names, ()),
                **({} if signed else {'dnskey': answer('DNSKEY', (), ())}),
            )
            for i, name in enumerate(names, 1)
        ]
    return ZoneObservation(
        zone,
        **{
            'servers': tuple(servers),
            'delegation': Delegation(
                dns.name.from_text(zone).parent(),
                [dns.name.from_text(name) for name in names],
                {},
                False,
            ),
            **kwargs,
        },
    )


class CommandTestCase(TestCase):
    maxDiff = None

    def setUp(self):
        # what's in live DNS, an exception for what fails
        self.zones = {
            'example.com.': (seen('example.com.'), []),
            'example.net.': (seen('example.net.'), [OLD_DS]),
            'example.org.': (seen('example.org.', signed=False), []),
            'failing.example.': (
                seen('failing.example.'),
                [ds_for('failing.example.', KSK)],
            ),
            'xn--dj-kia8a.example.': (
                seen('xn--dj-kia8a.example.', signed=False),
                [],
            ),
        }
        self.asked = []

    def run_main(self, *args, config=CONFIG, stdout=None):
        def observe(zone_name, method, budget):
            self.asked.append((zone_name, method, budget.seconds))
            found = self.zones[zone_name][0]
            if isinstance(found, Exception):
                raise found
            return found

        def parent_ds(zone_name, method):
            self.assertEqual((zone_name, method), self.asked[-1][:2])
            found = self.zones[zone_name][1]
            if isinstance(found, Exception):
                raise found
            return found

        logger = getLogger()
        handlers, level = list(logger.handlers), logger.level
        text, err = StringIO(), StringIO()
        out = stdout or text
        argv = ['octodns-dnssec-verify', '--config-file', config, *args]
        try:
            with (
                patch('sys.argv', argv),
                # it's imported by name
                patch(f'{VERIFY}.stdout', out),
                patch('octodns.cmds.args.stderr', err),
                patch(f'{VERIFY}.observe', observe),
                patch(f'{VERIFY}.parent_ds', parent_ds),
                patch(f'{VERIFY}.time', lambda: NOW),
                redirect_stdout(out),
                redirect_stderr(err),
            ):
                try:
                    status = main()
                except SystemExit as e:
                    status = e.code
        finally:
            logger.handlers[:] = handlers
            logger.setLevel(level)
        return status, text.getvalue(), err.getvalue()


class TestOutput(CommandTestCase):
    BOTH = ('example.com.', 'example.net.')

    def assert_output(self, name, *args):
        _, out, err = self.run_main(*args)
        self.assertEqual('', err)
        if environ.get('UPDATE_GOLDEN'):
            (OUTPUT / name).write_text(out)
        self.assertEqual((OUTPUT / name).read_text(), out)
        return out

    def test_text(self):
        self.assert_output('verify.txt')

    def test_text_options(self):
        self.assert_output('verify-brief.txt', '--brief')
        self.assert_output('verify-problems-only.txt', '--problems-only')
        self.zones['example.com.'] = Exception('nope'), None
        out = self.assert_output(
            'verify-brief-problems-only.txt',
            '--brief',
            '--problems-only',
            'example.com.',
            'example.net.',
            'example.org.',
        )
        self.assertNotIn('example.org.', out)
        # one that's fine but for a finding
        _, out, _ = self.run_main(
            '--brief', '--problems-only', 'failing.example.'
        )
        self.assertEqual('failing.example. Secure\n', out)

    def test_json(self):
        out = self.assert_output('verify.json', '--output-format', 'json')
        data = loads(out)
        self.assertEqual([*self.BOTH], list(data['zones']))

        # it has what the text has
        _, text, _ = self.run_main()

        def strings(value):
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for key, found in value.items():
                    if key not in ('check', 'code', 'reasons', 'status'):
                        yield from strings(found)
            elif isinstance(value, list):
                for found in value:
                    yield from strings(found)

        for string in strings(data):
            self.assertIn(string, text)

    def test_json_options(self):
        _, out, _ = self.run_main('--output-format', 'json', '--brief')
        data = loads(out)
        self.assertEqual({'glossary', 'zones'}, set(data))
        for zone in data['zones'].values():
            self.assertEqual({'error', 'verdict'}, set(zone))

        _, out, _ = self.run_main(
            '--output-format', 'json', '--problems-only', *self.BOTH
        )
        data = loads(out)
        self.assertEqual(['example.net.'], list(data['zones']))
        self.assertEqual(
            {'problem'},
            {f['status'] for f in data['zones']['example.net.']['findings']},
        )

    def test_no_zones(self):
        with patch('octodns.manager.Manager.dnssec_details', lambda _: {}):
            status, out, _ = self.run_main()
            self.assertEqual(0, status)
            self.assertTrue(out.startswith('There are no zones to check.'))
            _, out, _ = self.run_main('--output-format', 'json')
            self.assertEqual({'zones': {}, 'glossary': {}}, loads(out))

    def test_readme(self):
        # its examples are real output
        readme = (HERE.parent / 'README.md').read_text()
        for language, name in (('text', 'verify.txt'), ('json', 'verify.json')):
            known = (OUTPUT / name).read_text().splitlines()
            _, *blocks = readme.split(f'```{language}\n')
            self.assertTrue(blocks)
            for block in blocks:
                for line in block.split('```')[0].splitlines():
                    if line.strip() != '...':
                        self.assertIn(line, known)


class TestZones(CommandTestCase):
    def zones_asked(self, *args):
        self.asked = []
        self.run_main('--brief', *args)
        return [zone for zone, _, _ in self.asked]

    def test_selection(self):
        # those that have it enabled
        self.assertEqual(['example.com.', 'example.net.'], self.zones_asked())
        # any that's named
        self.assertEqual(['example.org.'], self.zones_asked('example.org.'))
        # each once, whichever way it's named
        self.assertEqual(
            ['xn--dj-kia8a.example.', 'example.org.'],
            self.zones_asked(
                'déjà.example.',
                'example.org.',
                'xn--dj-kia8a.example.',
                'example.org.',
            ),
        )

    def test_options(self):
        self.run_main('example.com.')
        self.assertEqual([('example.com.', 'resolver', 60)], self.asked)
        self.asked = []
        self.run_main(
            '--method', 'authoritative', '--timeout', '2.5', 'example.com.'
        )
        self.assertEqual([('example.com.', 'authoritative', 2.5)], self.asked)

    def zone(self, name):
        _, out, err = self.run_main('--output-format', 'json', name)
        return loads(out)['zones'][name], err

    def test_provider(self):
        # its key's DS record is the one to publish
        zone, _ = self.zone('example.com.')
        self.assertTrue(zone['first_ds']['go'])
        self.assertEqual(
            [ds_for('example.com.', KSK)], zone['first_ds']['records']
        )
        self.assertIn('dnskey-provider', {f['check'] for f in zone['findings']})
        # there's nothing to go by without one that signs
        zone, _ = self.zone('example.org.')
        self.assertIsNone(zone['first_ds'])
        self.assertEqual('insecure', zone['verdict']['status'])
        self.assertNotIn(
            'dnskey-provider', {f['check'] for f in zone['findings']}
        )
        # or when it fails, the zone is checked all the same
        zone, _ = self.zone('failing.example.')
        self.assertEqual('secure', zone['verdict']['status'])
        (found,) = (
            f for f in zone['findings'] if f['check'] == 'dnskey-provider'
        )
        self.assertEqual('skipped', found['status'])
        self.assertIn('403 Forbidden', found['details'][0])

    def test_parent_ds_fails(self):
        failed = dns.exception.DNSException('no\n\x1bway')
        self.zones['example.com.'] = seen('example.com.'), failed
        zone, err = self.zone('example.com.')
        self.assertEqual('unverified', zone['verdict']['status'])
        self.assertEqual(['ds-unknown'], zone['verdict']['reasons'])
        self.assertIn('zone=example.com., the lookup failed: no \\027way', err)

        # it's expected to when the zone isn't there
        self.zones['example.com.'] = (
            seen(
                'example.com.',
                servers=(),
                delegation=None,
                delegation_error=NotDelegatedError(
                    'nope', dns.name.from_text('com.'), False
                ),
            ),
            failed,
        )
        zone, err = self.zone('example.com.')
        self.assertEqual('undelegated', zone['verdict']['status'])
        self.assertEqual('', err)

    def test_errors(self):
        # one zone's doesn't keep the others from being checked
        self.zones['example.org.'] = ValueError('no\x1b[2Jway'), None
        self.zones['failing.example.'] = KeyError(), None
        status, out, _ = self.run_main(
            'nope.example.', 'example.org.', 'failing.example.', 'example.com.'
        )
        self.assertEqual(2, status)
        for expected in (
            'nope.example. Not checked\n'
            '  Requested zone "nope.example." not found in config\n',
            'example.org. Not checked\n  ValueError: no\\027[2Jway\n',
            'failing.example. Not checked\n  KeyError\n',
            'example.com. Not protected yet\n',
            'Zones: 3 not checked, 1 not protected yet.\n',
        ):
            self.assertIn(expected, out)

        zone, _ = self.zone('example.org.')
        self.assertEqual(
            {
                'error': 'ValueError: no\\027[2Jway',
                'verdict': None,
                'findings': [],
                'first_ds': None,
            },
            zone,
        )

    def test_invalid_ds(self):
        for record in ('1 13 2 nope', '1 13'):
            self.zones['example.com.'] = seen('example.com.'), [OLD_DS, record]
            zone, _ = self.zone('example.com.')
            self.assertTrue(
                zone['error'].startswith(
                    f'the DS record "{record}" from the parent zone isn\'t '
                    'valid: '
                )
            )
        # core has checked the provider's, unless something's wrong with that
        with patch(
            f'{VERIFY}.provider_keys',
            lambda _: type('Keys', (), {'candidates': ('nope',)}),
        ):
            zone, _ = self.zone('example.com.')
        self.assertIn(
            'the DS record "nope" from your DNS provider isn\'t valid',
            zone['error'],
        )


class TestExitStatus(CommandTestCase):
    def test_status(self):
        for zones, expected in (
            # not protected yet, or not at all
            (['example.com.'], 0),
            (['example.org.'], 0),
            (['example.com.', 'example.org.'], 0),
            (['example.net.'], 1),
            (['nope.example.'], 2),
            (['nope.example.', 'example.com.'], 2),
            # a broken one counts more
            (['nope.example.', 'example.net.', 'example.com.'], 1),
        ):
            for more in (
                [],
                ['--brief'],
                ['--problems-only'],
                ['--output-format', 'json'],
            ):
                status, _, _ = self.run_main(*more, *zones)
                self.assertEqual(expected, status, (zones, more))

    def test_others(self):
        # states that aren't failures
        gone = NotDelegatedError('nope', dns.name.from_text('com.'), True)
        for found, expected in (
            ((seen('example.com.'), None), 'Not verified'),
            (
                (
                    seen(
                        'example.com.',
                        servers=(),
                        delegation=None,
                        delegation_error=gone,
                    ),
                    [],
                ),
                'Not delegated',
            ),
            ((seen('example.com.'), [ds_for('example.com.', KSK)]), 'Secure'),
        ):
            self.zones['example.com.'] = found
            status, out, _ = self.run_main('--brief', 'example.com.')
            self.assertEqual((0, f'example.com. {expected}\n'), (status, out))

    def test_expired(self):
        # it's judged at the current time
        with patch(
            'test_octodns_dnssec_verify_cmds_verify.NOW', INCEPTION - DAY
        ):
            self.zones['example.com.'] = (
                seen('example.com.'),
                [ds_for('example.com.', KSK)],
            )
            status, _, _ = self.run_main('example.com.')
        self.assertEqual(1, status)


class TestArguments(CommandTestCase):
    def test_help(self):
        status, out, _ = self.run_main('--help')
        self.assertEqual(0, status)
        for expected in ('--timeout SECONDS', 'exit status:', '--quiet'):
            self.assertIn(expected, out)

    def test_invalid(self):
        for args, expected in (
            (('--timeout', '0'), 'must be more than 0: 0'),
            (('--timeout', 'nan'), 'must be more than 0: nan'),
            (('--timeout', 'soon'), 'invalid seconds value: \'soon\''),
            (('--method', 'guess'), 'invalid choice: \'guess\''),
            (('--output-format', 'xml'), 'invalid choice: \'xml\''),
        ):
            status, out, err = self.run_main(*args)
            self.assertEqual((2, ''), (status, out))
            self.assertIn(expected, err)
        self.assertEqual([], self.asked)

    def test_invalid_logging_config(self):
        with TemporaryDirectory() as directory:
            path = join(directory, 'logging.yaml')
            for content, expected in (
                (None, 'FileNotFoundError: '),
                ('version: [', 'ParserError: '),
                ('version: 7', 'ValueError: Unsupported version: 7'),
                ('', 'TypeError: '),
            ):
                if content is not None:
                    with open(path, 'w') as fh:
                        fh.write(content)
                status, out, err = self.run_main('--logging-config', path)
                # not the one for a broken zone
                self.assertEqual((2, ''), (status, out))
                self.assertEqual(1, err.count('\n'), err)
                self.assertTrue(
                    err.startswith(f'octodns-dnssec-verify: error: {expected}'),
                    err,
                )
        # so can syslog
        with patch(
            'octodns.cmds.args.SysLogHandler', side_effect=OSError('no\x1b')
        ):
            status, _, err = self.run_main('--log-syslog')
        self.assertEqual(
            (2, 'octodns-dnssec-verify: error: OSError: no\\027\n'),
            (status, err),
        )
        self.assertEqual([], self.asked)

    def test_output_fails(self):
        # whoever read it is gone
        read, write = pipe()
        close(read)
        out = open(write, 'w')
        status, _, err = self.run_main('example.com.', stdout=out)
        self.assertEqual(2, status)
        self.assertIn('error: BrokenPipeError: ', err)
        self.assertEqual(1, err.count('\n'))
        # Python tries what's left again when it exits, that goes nowhere
        out.close()

    def test_invalid_config(self):
        for args in ((), ('--output-format', 'json')):
            status, out, err = self.run_main(*args, config='/does/not/exist')
            self.assertEqual((2, ''), (status, out))
            self.assertTrue(
                err.startswith(
                    'octodns-dnssec-verify: error: FileNotFoundError: '
                )
            )
