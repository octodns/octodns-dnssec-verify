#
#
#

from contextlib import contextmanager
from copy import deepcopy
from importlib.util import find_spec
from json import dumps
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import SkipTest, TestCase
from unittest.mock import Mock, patch

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')

# this imports dns.dnssec too, without the warnings that it gives
from helpers import KSK_TEXT, ZSK_TEXT
from signers import DnssecProvider, ListProvider, PlainProvider

from octodns.manager import Manager, ManagerException

from octodns_dnssec_verify.zones import zone_details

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
    'sub zones': {
        'example.': ON,
        'a.example.': ON,
        'b.a.example.': GOOD,
        'c.a.example.': {'alias': 'a.example.'},
        '*.org.': {**ORG, 'glob': '*.org.'},
        'sub.one.org.': ON,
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


#: What signer has.
KEYS = {
    name: [
        {'dnskey': KSK_TEXT, 'state': 'active'},
        {'dnskey': ZSK_TEXT, 'state': 'published'},
    ]
    for name in ('a.example.', 'c.a.example.', 'one.org.')
}


class TestZoneDetails(TestCase):
    @contextmanager
    def manager(self, zones, lists=LISTS, **providers):
        data = {
            'providers': {
                'signer': {'class': 'signers.DnssecProvider', 'keys': KEYS},
                'other': {
                    'class': 'signers.DnssecProvider',
                    'keys': {'one.net.': [{'dnskey': ZSK_TEXT}]},
                    'error': {'three.net.': 'nope'},
                },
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

    @contextmanager
    def one_by_one(self, manager):
        # has core fail for all zones once it has expanded the dynamic ones
        details = manager.dnssec_details
        first = [True]

        def fail_first(names=()):
            if first:
                first.clear()
                # core private: _preprocess_zones
                manager._preprocess_zones(deepcopy(manager.config['zones']))
                raise ManagerException('nope')
            return details(names)

        with patch.object(manager, 'dnssec_details', fail_first):
            yield
        self.assertEqual([], first)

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
                with self.one_by_one(manager):
                    results = zone_details(manager)
                self.assertEqual(
                    list(expected.items()), [(n, d) for n, d, _ in results]
                )
                self.assertEqual({}, self.errors(results))
                self.assertEqual(expected_asked, sorted(asked))
                # each source once, also when core had asked it before
                self.assertLessEqual({*listed.values()}, {1})
                self.assertIs(config, manager.config['zones'])
                self.assertEqual(before, repr(config))

    def test_named_as_core(self):
        # each zone that there is on its own and all of them, whether or not
        # they have it enabled
        for name, zones in CONFIGS.items():
            with self.subTest(name), self.manager(zones, LISTS[:1]) as found:
                manager, asked, _ = found
                # there's one that core refuses when it's asked for it
                refused = {
                    'alias to missing': {'b.example.'},
                    'alias chain': {'a.example.'},
                }.get(name, set())
                config = deepcopy(manager.config['zones'])
                names = sorted({*manager._preprocess_zones(config)} - refused)
                for some in ([n] for n in names):
                    self.assert_named(manager, asked, some)
                if names:
                    self.assert_named(manager, asked, names[::-1])
                for n in refused:
                    with self.assertRaises(ManagerException) as raised:
                        manager.dnssec_details([n])
                    self.assertEqual(
                        {n: str(raised.exception)},
                        self.errors(zone_details(manager, [n])),
                    )

    def assert_named(self, manager, asked, names):
        asked.clear()
        expected = manager.dnssec_details(names)
        expected_asked = list(asked)
        asked.clear()
        with self.one_by_one(manager):
            found = zone_details(manager, names)
        self.assertEqual([(n, d, None) for n, d in expected.items()], found)
        self.assertEqual(expected_asked, asked)

    def test_keys(self):
        # so there's something to compare
        with (
            self.manager(CONFIGS['sub zones']) as (manager, _, _),
            self.one_by_one(manager),
        ):
            found = zone_details(manager)
        self.assertEqual(
            {'a.example.': 2, 'c.a.example.': 2, 'one.org.': 2},
            {
                name: len(details['targets']['signer']['keys'])
                for name, details, _ in found
                if details['targets']['signer']['keys']
            },
        )

    def test_private_api_of_core(self):
        # what the fallback uses, other tests would fail in less clear ways
        for name in (
            '_get_sources',
            '_preprocess_zones',
            '_zone_dnssec_config',
        ):
            self.assertTrue(callable(getattr(Manager, name, None)), name)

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
                found = zone_details(manager)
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
            self.assertEqual([], zone_details(manager))
            self.assertEqual([], asked)

    def test_dynamic(self):
        # a dynamic zone gets the zones that no earlier one is for. Once one
        # fails it isn't known what's left for the later ones.
        for config, expected in (
            ({**ORG, 'regex': '['}, 'unterminated character set'),
            ({**ORG, 'sources': ['plain']}, 'list_zones'),
            ({**ORG, 'sources': ['lister', 'plain']}, 'list_zones'),
            ({**ORG, 'sources': ['nope']}, 'unknown source: nope'),
        ):
            zones = {
                'a.example.': ON,
                '*.org.': {**ORG, 'glob': '*.org.'},
                '*.odd.': config,
                '*.net.': {**OTHER, 'glob': '*.net.'},
                '*': OTHER,
                # it's one for sure
                'b.example.': {'alias': 'one.org.'},
                # it may be one
                'c.example.': {'alias': 'one.net.'},
            }
            with (
                self.subTest(config),
                self.manager(zones, LISTS[:1]) as (manager, asked, listed),
            ):
                found = zone_details(manager)
                self.assertLessEqual({*listed.values()}, {1})
                errors = self.errors(found)
                self.assertEqual(
                    ['c.example.', '*.odd.', '*.net.', '*'], list(errors)
                )
                self.assertIn(expected, errors['*.odd.'])
                self.assertEqual(
                    'Source zone "one.net." of the alias zone not found in '
                    'config. It may be one that a dynamic zone stands for, '
                    '*.odd. or a later one, and *.odd. couldn\'t be expanded: '
                    + errors['*.odd.'],
                    errors['c.example.'],
                )
                for name in ('*.net.', '*'):
                    self.assertEqual(
                        'Not expanded, because the dynamic zone *.odd. comes '
                        'before it and couldn\'t be: ' + errors['*.odd.'],
                        errors[name],
                    )
                self.assertEqual(
                    {
                        ('signer', 'a.example.'),
                        ('signer', 'b.example.'),
                        ('signer', 'one.org.'),
                        ('signer', 'two.org.'),
                        ('signer', 'xn--dj-kia8a.org.'),
                    },
                    {*asked},
                )
                # also when they're named
                asked.clear()
                listed.clear()
                names = ['one.net.', 'one.org.', 'a.example.', 'c.example.']
                errors = self.errors(zone_details(manager, names))
                self.assertEqual(['one.net.', 'c.example.'], list(errors))
                self.assertIn('*.odd. couldn\'t be', errors['one.net.'])
                self.assertEqual(
                    {('signer', 'a.example.'), ('signer', 'one.org.')}, {*asked}
                )

    def test_dynamic_source_fails(self):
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
            found = zone_details(manager)
        self.assertEqual(['lister'], asked)
        errors = self.errors(found)
        self.assertEqual(['*.org.', '*'], list(errors))
        self.assertEqual('nope', errors['*.org.'])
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
                details = zone_details(manager)
            self.assertEqual(told, list(self.errors(details)))
            self.assertIn(f'one{glob[1:]}', [name for name, _, _ in details])

    def test_listed_once(self):
        # what a source had at first is what's looked up, whether or not core
        # can do that for all of them, and it's asked again the next time
        bad = 'd\xe9 j\xe0.org.'
        for first, expected in (
            (['one.org.', 'two.org.'], ['one.org.', 'two.org.']),
            (['one.org.', 'two.org.', bad], ['one.org.', 'two.org.', bad]),
        ):
            for names in ((), ['two.org.']):
                with (
                    self.subTest(first=first, names=names),
                    self.manager(
                        {'*.org.': {**ORG, 'glob': '*.org.'}, '*': ORG},
                        [first, ['one.org.']],
                    ) as (manager, _, listed),
                ):
                    found = zone_details(manager, names)
                    self.assertEqual({'lister': 1}, listed)
                    self.assertEqual(
                        names or expected, [name for name, _, _ in found]
                    )
                    self.assertNotIn(
                        'list_zones', vars(manager.providers['lister'])
                    )
                    self.assertEqual(
                        ['one.org.'], [n for n, _, _ in zone_details(manager)]
                    )
                    self.assertEqual({'lister': 2}, listed)

    def test_own_list_zones(self):
        # one that a source has itself is put back
        with self.manager({'*': ORG}) as (manager, _, _):
            source = manager.providers['lister']
            own = source.list_zones = lambda: iter(['one.org.'])
            found = zone_details(manager)
            self.assertEqual(['one.org.'], [name for name, _, _ in found])
            self.assertIs(own, source.list_zones)

    def test_refuses(self):
        # one whose list_zones can't be put back exactly is asked by core and
        # once more after that, and all are left the way that they were
        def zones(provider):
            return provider.asked_for_zones()

        class ReadOnly(PlainProvider):
            list_zones = property(zones)

        class Settable(PlainProvider):
            own = None

            def set(self, value):
                self.own = value

            list_zones = property(lambda s: s.own or zones(s), set)

        class Slot(PlainProvider):
            __slots__ = ('list_zones',)

        class Strict(PlainProvider):
            def __setattr__(self, name, value):
                if name == 'list_zones':
                    raise TypeError('no')
                super().__setattr__(name, value)

            def list_zones(self):
                return zones(self)()

        class Fails(PlainProvider):
            @property
            def list_zones(self):
                raise ValueError('no')

        class Raises(PlainProvider):
            def __getattr__(self, name):
                if name == 'list_zones':
                    raise ValueError('no')
                raise AttributeError(name)

        class Keeps(PlainProvider):
            # has one of its own from when it's first looked for
            def __getattr__(self, name):
                if name != 'list_zones':
                    raise AttributeError(name)
                names = zones(self)()
                self.list_zones = lambda: names
                return self.list_zones

        class Cached(PlainProvider):
            # makes a new one when there's none yet
            own = None

            def get(self):
                if self.own is None:
                    names = zones(self)()
                    self.own = lambda: names
                return self.own

            def set(self, value):
                self.own = value

            list_zones = property(get, set)

        class Plain(PlainProvider):
            def list_zones(self):
                return zones(self)()

        for cls, times in (
            (ReadOnly, 2),
            (Settable, 2),
            (Slot, 2),
            (Cached, 1),
            (Keeps, 1),
            (Strict, 1),
            (Plain, 1),
            (Fails, 0),
            (Raises, 0),
        ):
            asked = []
            names = ['one.org.']

            def list_zones():
                # whether it has something of ours
                asked.append('list_zones' in vars(provider))
                return list(names)

            cls.asked_for_zones = lambda _: list_zones
            with self.subTest(cls), self.manager({'*': ORG}) as found:
                manager, _, _ = found
                manager.providers['lister'] = provider = cls('lister')
                if cls is Slot:
                    provider.list_zones = list_zones
                before = dict(vars(provider))
                # it needs both ways of looking them up
                with self.one_by_one(manager):
                    details = zone_details(manager)
                self.assertEqual(
                    [times == 1 and cls not in (Cached, Keeps)] * times, asked
                )
                if cls is Cached:
                    # that's its own doing
                    del provider.own
                self.assertEqual(before, vars(provider))
                if not times:
                    self.assertEqual({'*': 'no'}, self.errors(details))
                    continue
                self.assertEqual(['one.org.'], [n for n, _, _ in details])
                # the next run sees what it has by then
                names[:] = ['two.org.']
                with self.one_by_one(manager):
                    details = zone_details(manager)
                self.assertEqual(['two.org.'], [n for n, _, _ in details])

    def test_refuses_and_changes(self):
        # One that's asked again when core failed. A zone that it only has later
        # on doesn't get the config of a later dynamic zone.
        for replies in (
            [ValueError('no'), [], ['x.org.']],
            [ValueError('no'), ValueError('no'), ['x.org.']],
        ):
            left = list(replies)

            def list_zones():
                reply = left.pop(0)
                if isinstance(reply, Exception):
                    raise reply
                return reply

            class ReadOnly(PlainProvider):
                pass

            ReadOnly.list_zones = property(lambda _: list_zones)
            both = {**ORG, 'targets': ['signer', 'other']}
            with (
                self.subTest(replies=replies),
                self.manager(
                    {'*.org.': {**both, 'glob': '*.org.'}, '*': OTHER}
                ) as (manager, _, _),
            ):
                manager.providers['lister'] = ReadOnly('lister')
                found = zone_details(manager)
                self.assertNotIn('x.org.', [n for n, _, _ in found])
                self.assertEqual([['x.org.']], left)

    def test_two_ids(self):
        # the same provider twice is left the way that it was
        with self.manager({'a.example.': ON}) as (manager, _, _):
            source = manager.providers['lister']
            manager.providers['again'] = source
            before = dict(vars(source))
            zone_details(manager)
            self.assertEqual(before, vars(source))

    def test_error_lines(self):
        # one with several lines is told in one
        with self.manager({'*': ORG, '*.org.': ORG}) as (manager, _, _):
            manager.providers['lister'].list_zones = Mock(
                side_effect=ValueError('one\n  two')
            )
            errors = self.errors(zone_details(manager))
        self.assertIn('one two', errors['*.org.'])

    def test_none_of_its_own(self):
        # that's put back too, it isn't the same as having none
        with self.manager({'a.example.': ON}) as (manager, _, _):
            source = manager.providers['lister']
            source.list_zones = None
            zone_details(manager)
            self.assertIn('list_zones', vars(source))
            self.assertIsNone(source.list_zones)

    def test_not_a_name(self):
        # core fails for one of these whether or not the dynamic zone has a
        # rule that it could match
        for odd, label in ((None, 'None (NoneType)'), (5, '5 (int)')):
            for rule in ({}, {'glob': '*.org.'}, {'regex': 'org'}):
                with (
                    self.subTest(odd=odd, rule=rule),
                    self.manager(
                        {'*': {**ORG, **rule}}, [['one.org.', odd]]
                    ) as (manager, _, _),
                ):
                    with self.assertRaises(Exception):
                        manager.dnssec_details()
                    found = zone_details(manager)
                    self.assertEqual(
                        ['one.org.', label], [n for n, _, _ in found]
                    )
                    self.assertEqual(
                        {
                            label: f'The source "lister" lists {label}, that '
                            'isn\'t text, so it\'s no name of a zone'
                        },
                        self.errors(found),
                    )

    def test_shared_config(self):
        # with a YAML anchor two dynamic zones have the same config. Core takes
        # the rule out of it when it expands the first one, so the second one
        # gets all that's left.
        def shared(manager):
            config = {**ORG, 'glob': '*.org.'}
            zones = {'*.a.': config, 'a.example.': ON, '*.b.': config}
            manager.config['zones'] = zones
            return deepcopy(zones)

        names = ['one.org.', 'one.net.']
        with self.manager({}, [names]) as (manager, _, _):
            shared(manager)
            expected = list(manager.dnssec_details())
            self.assertEqual(['a.example.', 'one.net.', 'one.org.'], expected)
            before = shared(manager)
            with patch.object(
                manager,
                'dnssec_details',
                side_effect=[
                    ManagerException('nope'),
                    *[{n: {}} for n in expected],
                ],
            ):
                found = zone_details(manager)
            self.assertEqual([(n, {}, None) for n in expected], found)
            self.assertEqual(before, manager.config['zones'])
        # one that's wrong for any of them is told once
        bad = 'd\xe9 j\xe0.net.'
        with self.manager({}, [[*names, bad, 5]]) as (manager, _, _):
            before = shared(manager)
            found = zone_details(manager)
            self.assertEqual(
                [*expected, '5 (int)', bad], [n for n, _, _ in found]
            )
            self.assertEqual(['5 (int)', bad], list(self.errors(found)))
            self.assertEqual(before, manager.config['zones'])

    def test_odd_names(self):
        # whatever a zone is called, the others are looked up
        dot = 'missing ending dot'
        no_name = 'that\'s no name of a zone'
        nameless = 'a zone without a name'
        not_text = 'that isn\'t text, so it\'s no name of a zone'
        for odd, error, in_config in (
            ('', nameless, True),
            ('*', no_name, False),
            ('*.org.', no_name, False),
            (None, not_text, False),
            (5, not_text, False),
            (['one.org.'], not_text, False),
            ('d\xe9 j\xe0.org.', 'Codepoint', False),
            ('xn--\xe9.org.', 'disallowed hyphens', False),
            ('plain', dot, True),
            ('5', dot, True),
            ('a..org.', 'double dot', True),
            ('a b.org.', 'whitespace', True),
            # core takes these
            ('.', None, True),
            ('.org.', None, True),
            ('x' * 70 + '.org.', None, True),
            ('\x1b.org.', None, True),
            ('three.org.', None, True),
            # it's there already
            ('ONE.org.', None, False),
            ('xn--dj-kia8a.org.', None, False),
        ):
            static = {'a.example.': ON, 'b.example.': {'alias': 5}}
            names = ['one.org.', 'D\xe9j\xe0.org.', 'one.net.']
            others = ['a.example.', 'one.net.', 'one.org.', 'xn--dj-kia8a.org.']
            dynamic = {'*.net.': {**ORG, 'glob': '*.net.'}, '*': ORG}
            origins = [({**static, **dynamic}, [odd, *names, odd])]
            if in_config:
                origins += [
                    ({odd: ON, **static, **dynamic}, names),
                    ({**static, **dynamic, odd: ON}, names),
                ]
            for zones, listed in origins:
                with (
                    self.subTest(odd=odd, zones=list(zones)),
                    self.manager(zones, [listed]) as (manager, _, _),
                ):
                    found = zone_details(manager)
                    errors = self.errors(found)
                    del errors['b.example.']
                    if error is None:
                        self.assertEqual({}, errors)
                    else:
                        label = odd
                        if error == not_text:
                            label = f'{odd!r} ({type(odd).__name__})'
                        self.assertEqual([label], list(errors))
                        self.assertIn(error, errors[label])
                    looked_up = {n for n, d, _ in found if d is not None}
                    self.assertLessEqual({*others}, looked_up)
                    if error is None:
                        self.assertIn(str(odd).lower(), looked_up)
                    # each once, also when it's named
                    self.assertEqual(
                        len(found), len({name for name, _, _ in found})
                    )
                    self.assertEqual(
                        [(n, None) for n in others],
                        [(n, e) for n, _, e in zone_details(manager, others)],
                    )

    def test_same_odd_name(self):
        # one that isn't text isn't taken for the zone that's written like it
        with self.manager({'*': ORG}, [['5', 5, 5, 'one.org.']]) as found:
            manager, _, _ = found
            details = zone_details(manager)
        self.assertEqual(
            ['5', 'one.org.', '5 (int)'], [n for n, _, _ in details]
        )
        # the other one has an error of its own
        self.assertEqual(['5', '5 (int)'], list(self.errors(details)))

    def test_same_labels(self):
        # ones that are told the same way each have a result and their error
        class Odd(object):
            def __repr__(self):
                return 'd\xe9 j'

        first, second = Odd(), Odd()
        for listed, expected in (
            (['5 (int)', 5, 'one.org.'], ['5 (int)', '5 (int) (2)']),
            ([5, '5 (int)', 'one.org.', 5], ['5 (int)', '5 (int) (2)']),
            (
                # the next one is taken as well
                [5, 'one.org.', '5 (int)', '5 (int) (2)', '*5 (int)'],
                ['5 (int)', '5 (int) (2)', '5 (int) (3)', '*5 (int)'],
            ),
            (
                # two that aren't the same, and text that only failed here
                [first, 'one.org.', second, first, 'd\xe9 j (Odd)'],
                ['d\xe9 j (Odd)', 'd\xe9 j (Odd) (2)', 'd\xe9 j (Odd) (3)'],
            ),
        ):
            with (
                self.subTest(listed=listed),
                self.manager({'*': ORG}) as (manager, _, _),
            ):
                manager.providers['lister'].list_zones = lambda: listed
                found = zone_details(manager)
                names = [n for n, _, _ in found]
                self.assertEqual(sorted(['one.org.', *expected]), sorted(names))
                errors = self.errors(found)
                self.assertEqual({*expected}, {*errors})
                not_text = [
                    name
                    for name in names
                    if 'isn\'t text' in errors.get(name, '')
                ]
                self.assertEqual(
                    len({id(o) for o in listed if not isinstance(o, str)}),
                    len(not_text),
                )

    def test_same_in_two_sources(self):
        # each source is told of, once
        with self.manager(
            {'*': {**ORG, 'sources': ['lister', 'more']}, '*.org.': ORG}
        ) as (manager, _, _):
            for id in ('lister', 'more'):
                manager.providers[id].list_zones = lambda: [
                    None,
                    'one.org.',
                    None,
                ]
            errors = self.errors(zone_details(manager))
        told = 'lists None (NoneType), that isn\'t text, so it\'s no name of a zone'
        self.assertEqual(
            {
                'None (NoneType)': f'The source "lister" {told}',
                'None (NoneType) (2)': f'The source "more" {told}',
            },
            errors,
        )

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
                'Requested zone "x.plain." not found in config. It may be one '
                'that a dynamic zone stands for, *.plain. or a later one, and '
                '*.plain. couldn\'t be expanded: dynamic zone=*.plain. '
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
