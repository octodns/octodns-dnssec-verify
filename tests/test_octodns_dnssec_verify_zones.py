#
#
#

from contextlib import contextmanager
from importlib.util import find_spec
from json import dumps
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import SkipTest, TestCase
from unittest.mock import patch

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')

from signers import DnssecProvider, ListProvider

from octodns.manager import Manager

from octodns_dnssec_verify.zones import each_zone_details, zone_details

ENABLED = {'enabled': True}
GOOD = {'sources': ['plain'], 'targets': ['signer']}
ON = {**GOOD, 'dnssec': ENABLED}
ORG = {'sources': ['lister'], 'targets': ['signer'], 'dnssec': ENABLED}
OTHER = {**ORG, 'targets': ['other']}
OFF = {'enabled': False, 'targets': ['signer']}

#: Configs that core has no problem with.
CONFIGS = {
    'nothing': {},
    'plain': {'a.example.': ON, 'b.example.': GOOD, 'c.example.': ON},
    'order': {'b.example.': ON, 'a.example.': ON, 'aa.example.': ON},
    'off': {
        'a.example.': {**GOOD, 'dnssec': {'enabled': False}},
        'b.example.': {**GOOD, 'dnssec': {}},
        'c.example.': {**GOOD, 'dnssec': None},
        'd.example.': {**GOOD, 'dnssec': OFF},
        'e.example.': ON,
    },
    'alias': {
        'a.example.': {'alias': 'c.example.'},
        'b.example.': {'alias': 'd.example.'},
        'c.example.': ON,
        'd.example.': GOOD,
        'e.example.': {'alias': 'f.example.'},
        'f.example.': {**GOOD, 'dnssec': OFF},
    },
    # these are off to core, that's sync's business
    'alias to missing': {
        'a.example.': ON,
        'b.example.': {'alias': 'nope.example.'},
    },
    'alias chain': {
        'a.example.': {'alias': 'b.example.'},
        'b.example.': {'alias': 'c.example.'},
        'c.example.': ON,
    },
    'false alias': {
        'a.example.': ON,
        'b.example.': {**GOOD, 'alias': None},
        'c.example.': {**ON, 'alias': False},
        'd.example.': {**ON, 'alias': ''},
    },
    'case and idna': {
        'A.Example.': ON,
        'd\xe9j\xe0.example.': ON,
        'b.example.': {'alias': 'xn--dj-kia8a.EXAMPLE.'},
        'c.example.': {'alias': 'a.EXAMPLE.'},
    },
    'signing targets': {
        'a.example.': {
            **GOOD,
            'targets': ['signer', 'other', 'plain'],
            'dnssec': {'enabled': True, 'targets': ['other']},
        },
        'b.example.': {**ON, 'targets': ['plain']},
    },
    'dynamic': {
        '*.org.': {**ORG, 'glob': '*.org.'},
        '*.net.': {**OTHER, 'regex': r'\.net\.$'},
        # what's left
        '*': {**ORG, 'dnssec': {'enabled': False}},
    },
    # the first one gets it, and one that's there already isn't one of them
    'dynamic overlap': {
        'one.org.': GOOD,
        '*.org.': {**ORG, 'glob': '*.org.'},
        '*.more.': {**OTHER, 'glob': '*.*'},
    },
    'dynamic alias': {
        'a.example.': {'alias': 'one.org.'},
        '*.org.': {**ORG, 'glob': '*.org.'},
    },
    'two sources': {
        '*': {**ORG, 'sources': ['lister', 'more']},
        '*.org.': {**OTHER, 'sources': ['more']},
    },
}
#: Whatever is asked for the second time around, it's something else.
LISTS = [
    ['one.org.', 'TWO.org.', 'one.net.', 'd\xe9j\xe0.org.'],
    ['three.org.', 'one.net.', 'three.net.'],
]


class TestZoneDetails(TestCase):
    @contextmanager
    def manager(self, zones, lists=LISTS, **providers):
        data = {
            'providers': {
                'signer': {'class': 'signers.DnssecProvider'},
                'other': {'class': 'signers.DnssecProvider'},
                'plain': {'class': 'signers.PlainProvider'},
                'lister': {'class': 'signers.ListProvider', 'zones': []},
                'more': {'class': 'signers.ListProvider', 'zones': []},
                **providers,
            },
            'zones': zones,
        }
        asked = []
        state = DnssecProvider._dnssec_state

        def ask(provider, zone):
            asked.append((provider.id, zone.name))
            return state(provider, zone)

        with TemporaryDirectory() as directory:
            path = Path(directory) / 'config.yaml'
            path.write_text(dumps(data))
            manager = Manager(str(path))
        listed = {}

        def list_zones(provider):
            n = listed[provider.id] = listed.get(provider.id, 0) + 1
            return lists[(n - 1) % len(lists)]

        with (
            patch.object(DnssecProvider, '_dnssec_state', ask),
            patch.object(ListProvider, 'list_zones', list_zones),
        ):
            yield manager, asked, listed

    def test_as_core(self):
        # one after the other it's the same as core has all at once
        for name, zones in CONFIGS.items():
            with self.subTest(name), self.manager(zones) as found:
                manager, asked, listed = found
                config = manager.config['zones']
                before = repr(config)
                expected = manager.dnssec_details()
                expected_asked = sorted(asked)
                asked.clear()
                listed.clear()
                results = each_zone_details(manager)
                self.assertEqual(
                    list(expected.items()), [(n, d) for n, d, _ in results]
                )
                self.assertEqual({}, self.errors(results))
                self.assertEqual(expected_asked, sorted(asked))
                # each source once
                self.assertLessEqual({*listed.values()}, {1})
                self.assertIs(config, manager.config['zones'])
                self.assertEqual(before, repr(config))

    def test_all_at_once(self):
        # nothing but core when that has no problem
        with (
            self.manager(CONFIGS['dynamic']) as (manager, _, listed),
            patch(
                'octodns_dnssec_verify.zones.each_zone_details',
                side_effect=AssertionError,
            ),
        ):
            config = manager.config['zones']
            with patch.object(
                manager, 'dnssec_details', wraps=manager.dnssec_details
            ) as details:
                found = zone_details(manager)
                details.assert_called_once_with()
                self.assertEqual(
                    ['one.net.', 'one.org.', 'two.org.', 'xn--dj-kia8a.org.'],
                    [name for name, _, _ in found],
                )
                self.assertEqual({'lister': 1}, listed)
                details.reset_mock()
                # nor for ones that are named
                names = ['two.org.', 'ONE.org.']
                listed.clear()
                found = zone_details(manager, names)
                details.assert_called_once_with(names)
                self.assertEqual(
                    ['two.org.', 'one.org.'], [name for name, _, _ in found]
                )
            self.assertIs(config, manager.config['zones'])

    def errors(self, found):
        return {name: str(e) for name, _, e in found if e is not None}

    def test_own_error(self):
        # whatever's wrong with a zone is its result
        for config, expected in (
            ({'alias': 'on.example.', 'dnssec': None}, 'cannot set dnssec'),
            ({'alias': 'on.example.', 'dnssec': {}}, 'cannot set dnssec'),
            (
                {'alias': 'on.example.', 'dnssec': {'enabled': False}},
                'cannot set dnssec',
            ),
            ({'alias': 'on.example.', 'dnssec': ENABLED}, 'cannot set dnssec'),
            ({'alias': 5}, ''),
            ({'alias': ['on.example.']}, ''),
            ({'alias': 'd\xe9 j\xe0.example.'}, 'Codepoint'),
            ({**ON, 'targets': ['nope']}, 'unknown target: nope'),
            ({**GOOD, 'dnssec': 'yes'}, 'must be a mapping'),
            (
                {**GOOD, 'dnssec': {'targets': ['signer']}},
                'targets requires enabled',
            ),
            ('odd', ''),
        ):
            zones = {
                'on.example.': ON,
                'bad.example.': config,
                'off.example.': {**GOOD, 'dnssec': OFF},
                'alias.example.': {'alias': 'on.example.'},
                'other.example.': {'alias': 'off.example.'},
            }
            with (
                self.subTest(config),
                self.manager(zones) as (manager, asked, _),
            ):
                with self.assertRaises(Exception):
                    manager.dnssec_details()
                asked.clear()
                found = each_zone_details(manager)
                self.assertEqual(
                    ['alias.example.', 'bad.example.', 'on.example.'],
                    [name for name, _, _ in found],
                )
                errors = self.errors(found)
                self.assertEqual(['bad.example.'], list(errors))
                self.assertIn(expected, errors['bad.example.'])
                # the ones that are off aren't asked for
                self.assertEqual(
                    {('signer', 'on.example.'), ('signer', 'alias.example.')},
                    {*asked},
                )

    def test_disabled(self):
        # also when one that's enabled is wrong, and for its alias
        zones = {
            'a.example.': {**GOOD, 'dnssec': OFF},
            'b.example.': {'alias': 'a.example.'},
            'c.example.': {
                **GOOD,
                'targets': ['signer', 'nope'],
                'dnssec': OFF,
            },
        }
        with self.manager(zones) as (manager, asked, _):
            self.assertEqual([], zone_details(manager))
            self.assertEqual([], each_zone_details(manager))
            self.assertEqual([], asked)

    def test_dynamic(self):
        # one that fails doesn't keep the others from being expanded, and they
        # see the same zones although the source has others by then
        zones = {
            '*.org.': {**ORG, 'glob': '*.org.'},
            '*.odd.': {**ORG, 'regex': '['},
            '*.plain.': {**ORG, 'sources': ['plain']},
            '*.nope.': {**ORG, 'sources': ['nope']},
            '*': {**OTHER, 'regex': 'org|net'},
        }
        with self.manager(zones) as (manager, asked, listed):
            found = each_zone_details(manager)
        self.assertEqual({'lister': 1}, listed)
        errors = self.errors(found)
        self.assertEqual(['*.odd.', '*.plain.', '*.nope.'], list(errors))
        self.assertIn('list_zones', errors['*.plain.'])
        self.assertEqual(
            {
                ('signer', 'one.org.'),
                ('signer', 'two.org.'),
                ('signer', 'xn--dj-kia8a.org.'),
                ('other', 'one.net.'),
            },
            {*asked},
        )

    def test_dynamic_source_fails(self):
        # it's asked once, that's what's wrong with each
        zones = {
            'a.example.': ON,
            '*.org.': {**ORG, 'glob': '*.org.'},
            '*': ORG,
        }
        asked = []

        def fail(provider):
            asked.append(provider.id)
            raise ValueError('nope')

        with (
            self.manager(zones) as (manager, _, _),
            patch.object(ListProvider, 'list_zones', fail),
        ):
            found = each_zone_details(manager)
        self.assertEqual(['lister'], asked)
        self.assertEqual({'*.org.': 'nope', '*': 'nope'}, self.errors(found))
        self.assertEqual('a.example.', found[0][0])

    def test_dynamic_name(self):
        # a source has a name that can't be a zone's, that's only told when
        # it's one that the config is for
        bad = 'd\xe9 j\xe0.org.'
        for glob, told in (('*.org.', [bad]), ('*.net.', [])):
            zones = {'*': {**ORG, 'glob': glob}, '*.more.': ORG}
            if not told:
                del zones['*.more.']
            with self.manager(zones, [['one.org.', 'one.net.', bad]]) as found:
                manager, _, _ = found
                details = each_zone_details(manager)
            self.assertEqual(told, list(self.errors(details)))
            self.assertIn(f'one{glob[1:]}', [name for name, _, _ in details])

    def test_named(self):
        # one that has nothing to do with a dynamic one that's wrong
        zones = {
            'a.example.': ON,
            'b.example.': {'alias': 5},
            '*.org.': {**ORG, 'glob': '*.org.'},
            '*.plain.': {**ORG, 'sources': ['plain']},
        }
        names = ['one.org.', 'b.example.', 'A.example.', 'a.example.']
        with self.manager(zones, LISTS[:1]) as (manager, _, _):
            found = zone_details(manager, [*names, 'x.plain.', 'd\xe9 j\xe0.'])
        self.assertEqual(
            [
                'one.org.',
                'b.example.',
                'a.example.',
                'x.plain.',
                'd\xe9 j\xe0.',
            ],
            [name for name, _, _ in found],
        )
        errors = self.errors(found)
        self.assertEqual(
            ['b.example.', 'x.plain.', 'd\xe9 j\xe0.'], list(errors)
        )
        # it may be one of those
        self.assertTrue(
            errors['x.plain.'].startswith(
                'Requested zone "x.plain." not found in config. These dynamic '
                'zones couldn\'t be looked up (*.plain.: dynamic zone=*.plain. '
            )
        )
        # it isn't when there are none that failed
        del zones['*.plain.']
        with self.manager(zones, LISTS[:1]) as (manager, _, _):
            found = zone_details(manager, ['x.plain.'])
        self.assertEqual(
            {'x.plain.': 'Requested zone "x.plain." not found in config'},
            self.errors(found),
        )
