#
#
#

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from importlib.util import find_spec
from io import StringIO
from json import dumps, loads
from logging import FileHandler, Handler, Logger, getLogger
from os import close, environ, pipe
from os.path import join
from pathlib import Path
from re import findall
from tempfile import TemporaryDirectory
from threading import Thread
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


import test_octodns_dnssec_verify_explain as explain_tests
from observations import DAY, INCEPTION, NOW, answer, signed_server

from octodns.yaml import safe_load

from octodns_dnssec_verify import explain as explain_module
from octodns_dnssec_verify import texts
from octodns_dnssec_verify.cmds.verify import _parent_ds, main
from octodns_dnssec_verify.lookup import Delegation, NotDelegatedError
from octodns_dnssec_verify.observe import UNREACHABLE, ZoneObservation
from octodns_dnssec_verify.verdict import NO_CANDIDATES

HERE = Path(__file__).parent
CONFIG = str(HERE / 'config' / 'verify.yaml')
OUTPUT = HERE / 'output'
VERIFY = 'octodns_dnssec_verify.cmds.verify'
FILE_HANDLER = FileHandler.__init__


def fixed_key(secret, flags):
    # the ones that the config has the public keys of
    private = ec.derive_private_key(secret, ec.SECP256R1())
    return private, make_dnskey(private, flags=flags)


KSK, ZSK = fixed_key(50387, 257), fixed_key(50389, 256)
OLD_DS = f'12345 13 2 {"ab" * 32}'
SIGNING = {'example.com.': {'signing': True}}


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
                # it's put back after this
                patch.object(Logger, 'callHandlers', Logger.callHandlers),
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

    @contextmanager
    def config(self, changes, **signer):
        # one like the usual one but for some of its parts
        with TemporaryDirectory() as directory:
            data = safe_load(Path(CONFIG).read_text(), enforce_order=False)
            data['providers']['signer'].update(signer)
            data.update(changes)
            path = Path(directory) / 'config.yaml'
            path.write_text(dumps(data))
            yield str(path)


class TestOutput(CommandTestCase):
    BOTH = ('example.com.', 'example.net.')

    def assert_output(self, name, *args):
        _, out, err = self.run_main(*args)
        self.assertEqual('', err)
        if environ.get('UPDATE_GOLDEN') == '1':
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

    def test_left_out(self):
        # that some addresses weren't checked is no problem, but it's something
        # that couldn't be
        found = seen('example.com.')
        away = [
            replace(
                s,
                address=f'2001:db8::{i}',
                status=UNREACHABLE,
                no_route=True,
                soa=None,
                dnskey=None,
                ns=None,
                error='no route',
            )
            for i, s in enumerate(found.servers)
        ]
        ds = [ds_for('example.com.', KSK)]
        for servers, shown in (
            ((*found.servers, *away), True),
            (found.servers, False),
        ):
            self.zones['example.com.'] = replace(found, servers=servers), ds
            _, out, _ = self.run_main('--problems-only', 'example.com.')
            self.assertEqual(shown, 'example.com. Secure' in out)
            self.assertEqual(shown, '[Note] Every nameserver answered' in out)
            _, out, _ = self.run_main(
                '--problems-only', '--output-format', 'json', 'example.com.'
            )
            zones = loads(out)['zones']
            self.assertEqual(shown, bool(zones))
            if shown:
                self.assertEqual(
                    ['family-unreachable'],
                    [f['code'] for f in zones['example.com.']['findings']],
                )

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
        out = self.assert_output(
            'verify-brief.json', '--output-format', 'json', '--brief'
        )
        data = loads(out)
        self.assertEqual({'glossary', 'zones'}, set(data))
        for zone in data['zones'].values():
            self.assertEqual({'error', 'verdict'}, set(zone))

        out = self.assert_output(
            'verify-problems-only.json',
            '--output-format',
            'json',
            '--problems-only',
            *self.BOTH,
        )
        data = loads(out)
        self.assertEqual(['example.net.'], list(data['zones']))
        self.assertEqual(
            {'problem'},
            {f['status'] for f in data['zones']['example.net.']['findings']},
        )

    def test_no_zones(self):
        with self.config({'zones': {'example.org.': {}}}) as config:
            status, out, _ = self.run_main(config=config)
            self.assertEqual(0, status)
            self.assertTrue(out.startswith('There are no zones to check.'))
            _, out, _ = self.run_main('--output-format', 'json', config=config)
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

    def test_all_texts(self):
        # the ones that only the command has, the others are in the tests of
        # what explains a zone
        def run(*args, **changes):
            with self.config(changes) as config:
                _, out, err = self.run_main(*args, config=config)
            marked.see(out + err)

        zone = {'targets': ['signer'], 'dnssec': {'enabled': True}}
        lists = {
            'signer': {
                'class': 'signers.DnssecProvider',
                'keys': {'invalid.example.': [{'ds': ['1 13 3 ab']}]},
            },
            'plain': {'class': 'signers.PlainProvider'},
            'names': {
                'class': 'signers.ListProvider',
                'zones': ['', '*.a.', 5],
            },
        }
        with explain_tests.marked_texts() as marked:
            run()
            self.zones['example.com.'] = seen('example.com.', servers=()), []
            self.zones['example.net.'] = seen('example.net.'), ['1 13']
            run()
            run(zones={})
            run(
                providers=lists,
                zones={
                    '': {**zone, 'sources': ['plain']},
                    '*': {**zone, 'sources': ['names']},
                    'invalid.example.': {**zone, 'sources': ['plain']},
                },
            )
            run(
                providers=lists,
                zones={
                    '*.fails.': {**zone, 'sources': ['plain']},
                    '*': {**zone, 'sources': ['names']},
                    'alias.example.': {'alias': 'nope.example.'},
                },
            )
            run(providers=lists, zones={'*': {**zone, 'sources': ['names']}})
            run(
                'nope.example.',
                providers=lists,
                zones={'*.fails.': {**zone, 'sources': ['plain']}},
            )
        self.assertEqual(set(), explain_tests.OF_COMMAND & marked.unseen)

    def test_readme_codes(self):
        # it has all codes that scripts can go by
        readme = (HERE.parent / 'README.md').read_text()
        _, reasons = readme.split('`reasons` has any of the following: ')
        self.assertEqual(
            sorted(
                {
                    *texts.VERDICT_REASONS,
                    *(reason for _, reason in texts.VERDICTS if reason),
                }
            ),
            findall('`(.*?)`', reasons.splitlines()[0]),
        )
        _, table = readme.split("| `check` | What it's about | `code` |\n")
        found = set()
        for line in table.split('\n\n')[0].splitlines()[1:]:
            _, check, _, codes, _ = line.split('|')
            (check,) = findall('`(.*?)`', check)
            found |= {(check, code) for code in findall('`(.*?)`', codes)}
        self.assertEqual(set(texts.FINDINGS), found)
        # and what's in the way of a first DS record
        _, table = readme.split("| `reasons` | What's in the way |\n")
        reasons = findall(r'(?m)^\| `(.*?)` \|', table.split('\n\n')[0])
        # without a DS record there's what the closest one would need
        needs = {
            reason
            for reason in explain_tests.pending_reasons()
            if reason not in explain_module._OF_ZONE
        }
        self.assertEqual(
            sorted(
                {*texts.BLOCKERS, *texts.PROVIDER_BLOCKERS, *needs}
                # without candidates the command has either what's in the way
                # at the provider in place of this, or no first_ds
                - {NO_CANDIDATES}
            ),
            reasons,
        )
        # and all statuses
        _, table = readme.split('| Status | JSON | Meaning |\n')
        self.assertEqual(
            {
                (title, status)
                for status, title in (
                    *texts.STATUSES.items(),
                    ('null', texts.ZONE_NOT_CHECKED),
                )
            },
            set(
                findall(
                    r'(?m)^\| ([^|]*) \| `(.*?)` \|', table.split('\n\n')[0]
                )
            ),
        )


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
        self.assertEqual([], zone['first_ds']['reasons'])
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

    def test_invalid_provider_ds(self):
        # core takes it, dnspython knows how long that digest has to be
        with self.config(
            {}, keys={'example.com.': [{'ds': ['1 13 3 ab']}]}
        ) as config:
            status, out, _ = self.run_main('example.com.', config=config)
        self.assertEqual(2, status)
        self.assertIn(
            '  the DS record "1 13 3 ab" from your DNS provider ("signer") isn\'t '
            'valid: ',
            out,
        )
        self.assertEqual([], self.asked)

    def test_all_zones(self):
        # what's wrong with one zone doesn't keep the others from being checked
        enabled = {'enabled': True}
        good = {'sources': ['plain'], 'targets': ['signer']}
        zones = {
            'example.net.': {**good, 'dnssec': enabled},
            'unknown.example.': {
                **good,
                'dnssec': enabled,
                'targets': ['nope'],
            },
            'typo.example.': {**good, 'dnssec': {'enable': True}},
            'odd.example.': {**good, 'dnssec': 'yes'},
            'both.example.': {'alias': 'example.net.', 'dnssec': enabled},
            'null.example.': {'alias': 'example.net.', 'dnssec': None},
            'same.example.': {
                'alias': 'example.net.',
                'dnssec': {'enabled': False},
            },
            'blank.example.': {'alias': 'example.net.', 'dnssec': {}},
            'number.example.': {'alias': 5},
            'list.example.': {'alias': ['example.net.']},
            'idna.example.': {'alias': 'd\xe9 j\xe0.example.'},
            'none.example.': None,
            # its source could be one of the dynamic zones that failed
            'lost.example.': {'alias': 'nope.example.'},
            # these don't have it enabled
            'off.example.': {**good, 'dnssec': {'enabled': False}},
            'listed.example.': {
                **good,
                'dnssec': {'enabled': False, 'targets': ['signer']},
            },
            'empty.example.': {**good, 'dnssec': {}},
            'plain.example.': good,
            # it follows its source, one that's dynamic too
            'example.com.': {'alias': 'example.org.'},
            '*.org.': {
                'sources': ['lister'],
                'targets': ['signer'],
                'glob': '*.org.',
                'dnssec': enabled,
            },
            '*.fails.': {
                'sources': ['plain'],
                'targets': ['signer'],
                'dnssec': enabled,
            },
        }
        changes = {
            'zones': zones,
            'providers': {
                'signer': {'class': 'signers.DnssecProvider'},
                'plain': {'class': 'signers.PlainProvider'},
                'lister': {
                    'class': 'signers.ListProvider',
                    'zones': ['example.org.', 'example.net.'],
                },
            },
        }
        with self.config(changes) as config:
            with patch('signers.ListProvider.asked', []) as asked:
                status, out, _ = self.run_main(
                    '--output-format', 'json', config=config
                )
                # once, whatever it has later on
                self.assertEqual(['lister'], asked)
        self.assertEqual(1, status)
        found = loads(out)['zones']
        self.assertEqual(
            {'example.net.', 'example.com.', 'example.org.'},
            {zone for zone, _, _ in self.asked},
        )
        self.assertEqual('broken', found['example.net.']['verdict']['status'])
        errors = {n: z['error'] for n, z in found.items() if z['error']}
        for zone, expected in (
            ('unknown.example.', 'unknown target: nope'),
            ('typo.example.', 'unknown keys: enable'),
            ('odd.example.', 'must be a mapping'),
            ('both.example.', 'cannot set dnssec'),
            ('null.example.', 'cannot set dnssec'),
            ('same.example.', 'cannot set dnssec'),
            ('blank.example.', 'cannot set dnssec'),
            ('number.example.', 'Error: '),
            ('list.example.', 'Error: '),
            ('idna.example.', 'IdnaError: Codepoint'),
            ('none.example.', 'not found in config'),
            ('lost.example.', '*.fails. couldn\'t be expanded: '),
            ('*.fails.', 'does not support `list_zones`'),
        ):
            self.assertIn(expected, errors.pop(zone))
        self.assertEqual({}, errors)
        self.assertEqual(16, len(found))

    def test_nameless(self):
        # core can't look up any zone when there's one, wherever it's from
        zone = {
            'sources': ['lister'],
            'targets': ['signer'],
            'dnssec': {'enabled': True},
        }
        changes = {
            'providers': {
                'signer': {'class': 'signers.DnssecProvider'},
                'lister': {'class': 'signers.ListProvider', 'zones': ['']},
            }
        }
        for name, error in (
            ('', 'The config has a zone without a name'),
            ('*', 'The source "lister" lists a zone without a name'),
        ):
            changes['zones'] = {name: zone, 'example.net.': zone}
            with self.config(changes) as config:
                for args, all in (((), True), (('example.net.',), False)):
                    status, out, _ = self.run_main(*args, config=config)
                    self.assertEqual(1, status)
                    self.assertIn('example.net. Broken\n', out)
                    self.assertEqual(
                        all, f'"" Not checked\n  {error}\n' in out, out
                    )

    def test_wrong_dynamic_zone(self):
        # when one fails another one doesn't get its zones: that has other
        # targets, and with those it would be ready for a first DS record
        enabled = {'enabled': True}
        first = {
            'sources': ['lister'],
            'targets': ['signer', 'other'],
            'glob': '*.com.',
            'dnssec': enabled,
        }
        signer = safe_load(Path(CONFIG).read_text(), enforce_order=False)
        signer = signer['providers']['signer']
        changes = {
            'providers': {
                'signer': signer,
                'other': signer,
                'plain': {'class': 'signers.PlainProvider'},
                'lister': {
                    'class': 'signers.ListProvider',
                    'zones': ['example.com.'],
                },
                'raises': {'class': 'signers.ListProvider', 'zones': None},
            }
        }
        for change, status, reason in (
            # as it's meant to be
            ({}, 0, 'can sign the zone ("signer", "other")'),
            ({'sources': ['lister', 'raises']}, 2, 'not iterable'),
            ({'glob': None, 'regex': '['}, 2, 'unterminated character set'),
        ):
            changes['zones'] = {
                '*.com.': {**first, **change},
                '*': {
                    'sources': ['lister'],
                    'targets': ['other'],
                    'dnssec': enabled,
                },
            }
            for names in ((), ('example.com.',)):
                with (
                    self.subTest(change=change, names=names),
                    self.config(changes) as config,
                ):
                    self.asked = []
                    found, out, _ = self.run_main(*names, config=config)
                    self.assertEqual(status, found)
                    self.assertNotIn('First DS: go', out)
                    self.assertIn(reason, out)
                    if not status:
                        continue
                    self.assertEqual([], self.asked)
                    self.assertIn('*.com.', out)
                    for name in names or ('*.com.', '*'):
                        self.assertIn(f'{name} Not checked\n', out)

    def test_no_first_ds(self):
        # there's no DS record to list, it's told why
        with self.config({}, keys={}, state=SIGNING) as config:
            _, out, _ = self.run_main('example.com.', config=config)
        self.assertIn('example.com. Not protected yet\n', out)
        self.assertNotIn('First DS', out)
        self.assertIn('octoDNS didn\'t get the zone\'s keys from your', out)

        ksk, zsk = (key[1].to_text() for key in (KSK, ZSK))
        for signer, expected in (
            (
                {
                    'keys': {
                        'example.com.': [{'dnskey': ksk, 'state': 'published'}]
                    }
                },
                '"signer" reports no key that\'s ready',
            ),
            (
                {
                    'keys': {
                        'example.com.': [{'dnskey': zsk, 'state': 'active'}]
                    }
                },
                '"signer" reports no key that octoDNS has a DS record for',
            ),
            (
                {'error': {'example.com.': 'no\nway'}},
                'because looking that up failed (no way)',
            ),
            (
                {
                    'state': {
                        'example.com.': {
                            'signing': True,
                            'ds_withdrawal_requested': True,
                        }
                    }
                },
                '"signer" isn\'t ready for a DS record, it has asked the parent '
                'zone to withdraw the zone\'s DS records.',
            ),
        ):
            with self.config({}, **{'state': SIGNING, **signer}) as config:
                _, out, _ = self.run_main('example.com.', config=config)
            self.assertIn('First DS: no go\n', out)
            self.assertIn(expected, out)
            self.assertNotIn('no DS record to publish yet', out)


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


class TestWrite(CommandTestCase):
    @contextmanager
    def closed_pipe(self, **kwargs):
        # whoever read it is gone
        read, write = pipe()
        close(read)
        out = open(write, 'w', **kwargs)
        yield out
        # Python tries what's left again when it exits, that goes nowhere
        out.close()

    def test_closed_pipe(self):
        for zones, expected in (
            (['example.com.'], 2),
            # what was found counts
            (['example.net.', 'example.com.'], 1),
            (['example.com.', 'example.net.'], 2),
        ):
            for more in ([], ['--brief']):
                with self.closed_pipe() as out:
                    status, _, err = self.run_main(*more, *zones, stdout=out)
                # that's no error
                self.assertEqual((expected, ''), (status, err))
        # it's all there by then
        with self.closed_pipe() as out:
            status, _, _ = self.run_main('--output-format', 'json', stdout=out)
        self.assertEqual(1, status)

    def test_disk_full(self):
        for zone, expected in (('example.com.', 2), ('example.net.', 1)):
            with self.closed_pipe() as out:
                full = OSError(28, 'No space left on device')
                with patch.object(out, 'flush', side_effect=full):
                    status, _, err = self.run_main(zone, stdout=out)
            self.assertEqual(expected, status)
            self.assertEqual(
                'octodns-dnssec-verify: error: OSError: [Errno 28] No space '
                'left on device\n',
                err,
            )

    def test_other_broken_pipe(self):
        # one that isn't the output's is told
        with patch(f'{VERIFY}.Manager', side_effect=BrokenPipeError('nope')):
            status, _, err = self.run_main()
        self.assertEqual(2, status)
        self.assertIn('BrokenPipeError: nope', err)

    def test_ascii(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'out'
            for args, expected in (
                (['--brief'], 'n\\xf6pe. Not checked\n'),
                ([], 'Requested zone "n\\xf6pe." not found in config\n'),
                (['--output-format', 'json'], '"n\\u00f6pe."'),
            ):
                with open(path, 'w', encoding='ascii') as out:
                    status, _, err = self.run_main(
                        *args, 'example.net.', 'n\xf6pe.', stdout=out
                    )
                self.assertEqual((1, ''), (status, err))
                self.assertIn(expected, path.read_text())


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

    def test_json_logs(self):
        # they would end up in the JSON
        status, out, err = self.run_main(
            '--output-format', 'json', '--log-stream-stdout'
        )
        self.assertEqual((2, ''), (status, out))
        self.assertIn('error: --log-stream-stdout can\'t be used with', err)
        self.assertEqual([], self.asked)
        status, _, _ = self.run_main('--log-stream-stdout', 'example.com.')
        self.assertEqual(0, status)

    def test_invalid_config(self):
        for args in ((), ('--output-format', 'json')):
            status, out, err = self.run_main(*args, config='/does/not/exist')
            self.assertEqual((2, ''), (status, out))
            self.assertTrue(
                err.startswith(
                    'octodns-dnssec-verify: error: FileNotFoundError: '
                )
            )


class Falsy(object):
    def __bool__(self):
        return False

    def __str__(self):
        return 'no\x1bway'


class Broken(object):
    def __str__(self):
        raise ValueError('nope')


class TestUntrusted(CommandTestCase):
    '''
    Whatever comes from somewhere else and wherever it goes, it can't do
    anything there.
    '''

    ODD = 'x\x1b[2J\ny\\z'
    ESCAPED = 'x\\027[2J\\010y\\\\z'

    def assert_safe(self, *outputs):
        for output in outputs:
            for c in output:
                self.assertTrue(c.isprintable() or c == '\n', repr(output))
            # nothing passes for a line of its own, or for something escaped
            self.assertNotRegex(output, r'(?m)^y')
            self.assertNotRegex(output, r'(?<!\\)\\z')

    def outputs(self, *args, **kwargs):
        # all ways out
        for more in (
            [],
            ['--brief'],
            ['--output-format', 'json'],
            ['--debug'],
            ['--debug', '--log-stream-stdout'],
        ):
            _, out, err = self.run_main(*more, *args, **kwargs)
            self.assert_safe(out, err)
            if 'json' in more:
                loads(out)
            yield out + err

    def test_arguments(self):
        for args in (
            [f'--bogus={self.ODD}'],
            ['--timeout', self.ODD],
            ['--method', self.ODD],
            ['--output-format', self.ODD],
            ['--logging-config', self.ODD],
        ):
            status, out, err = self.run_main(*args)
            self.assertEqual((2, ''), (status, out))
            self.assertRegex(err, r'\\(027|x1b)\[2J')
            self.assert_safe(err)
        status, _, err = self.run_main(config=self.ODD)
        self.assertEqual(2, status)
        self.assertRegex(err, r'\\(027|x1b)\[2J')
        self.assert_safe(err)

    def test_zone(self):
        for output in self.outputs(self.ODD):
            self.assertIn('\\027[2J', output)

    def test_distinct_zones(self):
        # one that has what another one is escaped to isn't the same
        zones = ['a\x1b.', 'a\\027.', 'a\\\\027.']
        status, out, _ = self.run_main('--output-format', 'json', *zones)
        self.assertEqual(2, status)
        self.assertEqual(
            ['a\\027.', 'a\\\\027.', 'a\\\\\\\\027.'], list(loads(out)['zones'])
        )
        _, out, _ = self.run_main('--brief', *zones)
        self.assertEqual(3, len(set(out.splitlines())))

    def test_config(self):
        # names in it, of a zone, a target and a provider
        key = {'dnskey': KSK[1].to_text(), 'state': 'active'}
        odd = {'class': 'signers.DnssecProvider', 'keys': {}}
        good = {'sources': ['plain'], 'dnssec': {'enabled': True}}
        with self.config({}) as path:
            data = loads(Path(path).read_text())
        providers = {**data['providers'], self.ODD: odd}
        for zones in (
            {f'{self.ODD}.': {**good, 'targets': ['signer']}},
            {'example.com.': {**good, 'targets': [self.ODD]}},
            {'example.com.': {**good, 'targets': [f'{self.ODD}2']}},
            {f'*.{self.ODD}': {**good, 'targets': ['signer']}},
        ):
            for keys in (
                {},
                {'example.com.': [key]},
                {'example.com.': [{'ds': ['1 13 3 ab']}]},
            ):
                odd['keys'] = keys
                self.zones[f'{self.ODD}.'] = Exception('nope'), None
                with self.config(
                    {'zones': zones, 'providers': providers}
                ) as config:
                    list(self.outputs(config=config))

    def test_provider(self):
        # what its API says, and keys that it makes up
        for error in (self.ODD, f'%s {self.ODD} %d'):
            with self.config({}, error={'example.com.': error}) as config:
                for output in self.outputs('example.com.', config=config):
                    # core logs it before it's told
                    self.assertIn('\\027[2J', output)
        for key in (
            {'dnskey': self.ODD},
            {'ds': [self.ODD]},
            {'state': self.ODD, 'ds': [OLD_DS]},
            {self.ODD: 1},
        ):
            with self.config({}, keys={'example.com.': [key]}) as config:
                list(self.outputs('example.com.', config=config))

    def test_ids(self):
        # it isn't told in another way in an error than elsewhere
        for id, told in (
            (self.ODD, f'"{self.ESCAPED}"'),
            ('q"u', '"q\\"u"'),
            ('foo", "bar', '"foo\\", \\"bar"'),
            ('\\"', '"\\\\\\""'),
            ('', '""'),
        ):
            with self.subTest(id=id):
                self.assert_id(id, told)

    def assert_id(self, id, told):
        zone = {
            'sources': ['plain'],
            'targets': [id],
            'dnssec': {'enabled': True},
        }
        for key, expected in (
            ({'ds': ['1 13 3 ab']}, f'your DNS provider ({told})'),
            (
                {
                    'dnskey': fixed_key(50391, 256)[1].to_text(),
                    'state': 'active',
                },
                f'but {told} reports it.',
            ),
        ):
            providers = {
                'plain': {'class': 'signers.PlainProvider'},
                id: {
                    'class': 'signers.DnssecProvider',
                    'keys': {'example.com.': [key]},
                },
            }
            with self.config(
                {'zones': {'example.com.': zone}, 'providers': providers}
            ) as config:
                _, out, _ = self.run_main(config=config)
                _, as_json, _ = self.run_main(
                    '--output-format', 'json', config=config
                )
            self.assertIn(expected, out)
            self.assertIn(dumps(expected)[1:-1], as_json)
        # one that has the zones
        for listed, zone_told, error in (
            (
                None,
                'None (NoneType)',
                'lists None (NoneType), that isn\'t text, so it\'s no name of a '
                'zone',
            ),
            ('*q"', '*q"', 'lists "*q\\"", that\'s no name of a zone'),
        ):
            providers = {
                'signer': {'class': 'signers.DnssecProvider'},
                id: {'class': 'signers.ListProvider', 'zones': [listed]},
            }
            zone = {**zone, 'sources': [id], 'targets': ['signer']}
            with self.config(
                {'zones': {'*': zone}, 'providers': providers}
            ) as config:
                status, out, _ = self.run_main(config=config)
            self.assertEqual(2, status)
            self.assertIn(
                f'{zone_told} Not checked\n  The source {told} {error}\n', out
            )

    def test_dns(self):
        odd = dns.exception.DNSException(self.ODD)
        gone = seen(
            'example.com.', servers=(), delegation=None, delegation_error=odd
        )
        errors = {dns.name.from_text('ns3.'): self.ODD}
        for found in (
            (odd, None),
            (ValueError(self.ODD), None),
            (seen('example.com.'), odd),
            (seen('example.com.'), [self.ODD]),
            (gone, None),
            (seen('example.com.', nameserver_errors=errors), []),
        ):
            self.zones['example.com.'] = found
            full, *_ = self.outputs('example.com.')
            self.assertIn('\\027[2J', full)

    def test_logging_config(self):
        # whatever handlers and formatters that sets up
        with TemporaryDirectory() as directory:
            log = join(directory, 'log')
            path = join(directory, 'logging.yaml')
            config = {
                'version': 1,
                'disable_existing_loggers': False,
                'formatters': {
                    'own': {'format': '%(message)s'},
                    'extra': {'format': 'extra %(upstream)s'},
                },
                'handlers': {
                    'own': {
                        'class': 'logging.FileHandler',
                        'filename': log,
                        'formatter': 'own',
                    },
                    'extra': {
                        'class': 'logging.FileHandler',
                        'filename': log,
                        'formatter': 'extra',
                    },
                },
                # like one of a provider
                'loggers': {'extra': {'handlers': ['extra']}},
                'root': {'level': 'DEBUG', 'handlers': ['own']},
            }
            Path(path).write_text(dumps(config))
            logger = getLogger('test')

            def fail(*args):
                try:
                    raise ValueError(self.ODD)
                except ValueError:
                    logger.warning('%s', self.ODD, exc_info=True)
                    # it's a mistake, that's told as well
                    logger.warning('%d %d', self.ODD)
                    logger.warning(self.ODD, stack_info=True)
                    # these are put in last
                    for extra in (self.ODD, ValueError(self.ODD), Broken()):
                        getLogger('extra').warning(
                            'x', extra={'upstream': extra}
                        )
                    logger.warning(Broken())
                    raise

            handlers = []
            with patch(f'{VERIFY}.check_zone', fail):
                with patch(
                    'logging.FileHandler.__init__',
                    lambda h, *a, **k: handlers.append(h)
                    or FILE_HANDLER(h, *a, **k),
                ):
                    status, out, err = self.run_main(
                        '--logging-config', path, 'example.com.'
                    )
            for handler in handlers:
                handler.close()
            written = Path(log).read_text()
        self.assertEqual((2, ''), (status, err))
        self.assert_safe(out, written)
        self.assertIn(self.ESCAPED, written.splitlines())
        self.assertIn('ValueError: x\\027[2J', written)
        self.assertEqual(2, written.splitlines().count(f'extra {self.ESCAPED}'))
        self.assertIn('extra Broken (ValueError)', written)
        self.assertIn('Broken (ValueError) ()', written)
        self.assertIn('%d %d (', written)

    def test_records(self):
        # formatters can use any of what a record has
        records = []

        class Keep(Handler):
            def emit(self, record):
                records.append(record)

        def fail(*args):
            getLogger().addHandler(Keep())
            thread = Thread(
                target=getLogger().warning, args=('x',), name='a\\b\x1b'
            )
            thread.start()
            thread.join()
            try:
                raise ValueError(self.ODD)
            except ValueError:
                getLogger(self.ODD).warning(
                    '%s',
                    self.ODD,
                    exc_info=True,
                    stack_info=True,
                    extra={
                        'a': self.ODD,
                        'b': [self.ODD],
                        'c': 5,
                        'd': None,
                        'e': Falsy(),
                    },
                )

        with patch(f'{VERIFY}.check_zone', fail):
            self.run_main('--debug', 'example.com.')
        # that's no text of a DNS record, its backslashes stay as they are
        self.assertEqual('a\\b\\027', records[0].threadName)
        record = next(r for r in records if hasattr(r, 'a'))
        self.assertEqual((), record.args)
        self.assertIsNone(record.exc_info)
        for value in (
            record.name,
            record.msg,
            record.exc_text,
            record.stack_info,
            record.a,
            record.b,
        ):
            self.assertTrue(value.isprintable(), value)
        # once
        self.assertEqual(
            [self.ESCAPED] * 3, [record.name, record.msg, record.a]
        )
        self.assertEqual((5, None), (record.c, record.d))
        self.assertEqual('no\\027way', record.e)
        self.assertEqual(__file__, record.pathname)

    def test_escaped_once(self):
        # names in messages of our own too
        self.zones['example.com.'] = (
            seen('example.com.'),
            dns.exception.DNSException('no\x1bway'),
        )
        _, _, err = self.run_main('--debug', 'a\x1b.', 'example.com.')
        self.assertIn('check_zones: zone=a\\027., failed', err)
        self.assertIn('the lookup failed: no\\027way', err)
        self.assertNotIn('\\\\027', err)

        # the handlers' part of it is the only one
        nope = dns.exception.DNSException('no\x1bway')
        with (
            patch(f'{VERIFY}.parent_ds', side_effect=nope),
            self.assertLogs('DnssecVerify') as logs,
        ):
            self.assertIsNone(
                _parent_ds('a\x1b.', 'resolver', seen('example.com.'))
            )
        self.assertIn('zone=a\x1b., ', logs.output[0])
