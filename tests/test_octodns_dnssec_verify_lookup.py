#
#
#

import sys
from importlib import import_module
from importlib.util import find_spec
from unittest import SkipTest, TestCase
from unittest.mock import patch

import dns.exception
import dns.flags
import dns.name
import dns.rcode
import dns.resolver
from helpers import FakeAuthoritativeServers, dns_referral, fake_resolve, rrset

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')

from octodns.dnssec import DsLookupError

from octodns_dnssec_verify.lookup import (
    Addresses,
    Delegation,
    NotDelegatedError,
    _resolver_parent_servers,
    find_delegation,
    nameserver_addresses,
)

ZONE = 'unit.tests.'
NAME = dns.name.from_text(ZONE)
TESTS = dns.name.from_text('tests.')
# two root servers, IPv4 and IPv6
ROOTS = (('a.root.', '10.0.0.1', 'fd00::1'), ('b.root.', '10.0.0.2', 'fd00::2'))
ROOT = '10.0.0.1'
ROOT2 = '10.0.0.2'
# the tests. TLD's server
TLD = '10.1.0.1'
NS1 = 'ns1.unit.tests.'

# what finds the tests. TLD's server with the system's resolver
RESOLVE = {('tests.', 'NS'): ['ns.tests.'], ('ns.tests.', 'A'): [TLD]}


def to_tests(name='tests.', rdtype='NS', address=ROOT):
    # the root refers name to the tests. TLD, a zone's delegation is looked up
    # one label at a time so it's only asked about tests. itself
    return {
        (address, name, rdtype): dns_referral(
            'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
        )
    }


class LookupTestCase(TestCase):
    def setUp(self):
        # core's own walk and the one here each have the root servers
        for target in (
            'octodns.dnssec.ROOT_SERVERS',
            'octodns_dnssec_verify.lookup.ROOT_SERVERS',
        ):
            patcher = patch(target, ROOTS)
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_with(self, func, replies=None, answers=None):
        '''
        Call func with DNS faked, returns what it returned or raised, the
        servers, the resolver's mock and the log lines.
        '''
        servers = FakeAuthoritativeServers(replies or {})
        with (
            servers.patch(),
            patch(
                'dns.resolver.resolve', side_effect=fake_resolve(answers or {})
            ) as resolve_mock,
            patch('octodns_dnssec_verify.lookup.log') as log_mock,
        ):
            try:
                ret = func()
            except dns.exception.DNSException as e:
                ret = e
        logs = [c.args[0] % c.args[1:] for c in log_mock.info.call_args_list]
        return ret, servers, resolve_mock, logs


class TestFindDelegation(LookupTestCase):
    def test_delegation(self):
        referral = dns_referral(
            ZONE,
            [NS1, 'ns2.other.tests.', 'ns3.example.'],
            {
                NS1: ['10.2.0.1', 'fd00::2:1'],
                'ns2.other.tests.': ['10.2.0.2'],
                # out of the parent's bailiwick, not used
                'ns3.example.': ['10.2.0.3'],
                # not one of the nameservers, not used
                'other.unit.tests.': ['10.2.0.4'],
            },
        )
        # an additional record that isn't an address, not used
        referral['additional'].append(rrset(NS1, 'TXT', '"nope"'))
        expected = Delegation(
            parent=TESTS,
            # in DNSSEC's name order, by the labels from the right
            nameservers=[
                dns.name.from_text(n)
                for n in ('ns3.example.', 'ns2.other.tests.', NS1)
            ],
            glue={
                dns.name.from_text(NS1): ['10.2.0.1', 'fd00::2:1'],
                dns.name.from_text('ns2.other.tests.'): ['10.2.0.2'],
            },
            shared=False,
        )
        replies = {**to_tests(), (TLD, ZONE, 'NS'): referral}

        # from the root, without the system's resolver
        found, servers, resolve_mock, logs = self.run_with(
            lambda: find_delegation(ZONE, 'authoritative'), replies
        )
        self.assertEqual(expected, found)
        resolve_mock.assert_not_called()
        # the zone's own servers weren't asked
        self.assertEqual(
            [('udp', ROOT, 'tests.', 'NS'), ('udp', TLD, ZONE, 'NS')],
            servers.asked,
        )
        for query in servers.queries:
            self.assertFalse(query.flags & dns.flags.RD)
        self.assertEqual(
            [
                'lookup: zone=unit.tests., 10.0.0.1, for ., referred '
                'tests. NS to tests.: ns.tests.',
                'lookup: zone=unit.tests., 10.1.0.1, for tests., referred '
                'unit.tests. NS to unit.tests.: ns3.example., '
                'ns2.other.tests., ns1.unit.tests.',
            ],
            logs,
        )

        # the resolver finds the parent's servers, they're asked directly
        found, servers, _, _ = self.run_with(
            lambda: find_delegation(ZONE), replies, RESOLVE
        )
        self.assertEqual(expected, found)
        self.assertEqual([('udp', TLD, ZONE, 'NS')], servers.asked)

    def test_not_delegated(self):
        for method in ('authoritative', 'resolver'):
            # the parent says it doesn't exist
            e, _, _, logs = self.run_with(
                lambda: find_delegation(ZONE, method),
                {
                    **to_tests(),
                    (TLD, ZONE, 'NS'): {
                        'aa': True,
                        'rcode': dns.rcode.NXDOMAIN,
                    },
                },
                RESOLVE,
            )
            self.assertIsInstance(e, NotDelegatedError)
            self.assertEqual(
                'the authoritative servers for tests. say unit.tests. '
                'doesn\'t exist, it isn\'t delegated in public DNS',
                str(e),
            )
            self.assertEqual(TESTS, e.parent)
            self.assertFalse(e.exists)
            self.assertEqual(
                'lookup: zone=unit.tests., 10.1.0.1, for tests., answered '
                'unit.tests. NS: NXDOMAIN',
                logs[-1],
            )

            # it's a name in the parent zone
            e, _, _, _ = self.run_with(
                lambda: find_delegation(ZONE, method),
                {**to_tests(), (TLD, ZONE, 'NS'): {'aa': True}},
                RESOLVE,
            )
            self.assertIsInstance(e, NotDelegatedError)
            self.assertEqual(
                'the authoritative servers for tests. have no delegation for '
                'unit.tests., it\'s a name inside tests. rather than a zone of '
                'its own',
                str(e),
            )
            self.assertEqual(TESTS, e.parent)
            self.assertTrue(e.exists)

    def test_alias(self):
        # it's an alias of a name that doesn't exist, NXDOMAIN is about that
        # one, or that the server knows nothing about
        for rcode in (dns.rcode.NXDOMAIN, dns.rcode.NOERROR):
            for method in ('authoritative', 'resolver'):
                e, _, _, _ = self.run_with(
                    lambda: find_delegation(ZONE, method),
                    {
                        **to_tests(),
                        (TLD, ZONE, 'NS'): {
                            'aa': True,
                            'rcode': rcode,
                            'answer': [rrset(ZONE, 'CNAME', 'gone.tests.')],
                        },
                    },
                    RESOLVE,
                )
                self.assertIsInstance(e, NotDelegatedError)
                self.assertTrue(e.exists)
                self.assertEqual(TESTS, e.parent)
                self.assertIn('it\'s a name inside tests.', str(e))

    def test_root(self):
        for method in ('authoritative', 'resolver'):
            e, servers, resolve_mock, _ = self.run_with(
                lambda: find_delegation('.', method)
            )
            self.assertEqual(
                'the root zone has no parent, so it has no delegation', str(e)
            )
            self.assertEqual([], servers.asked)
            resolve_mock.assert_not_called()

    def test_shared(self):
        # the parent's servers serve the zone too and answer for its apex
        found, _, _, _ = self.run_with(
            lambda: find_delegation(ZONE, 'authoritative'),
            {
                **to_tests(),
                (TLD, ZONE, 'NS'): {
                    'aa': True,
                    'answer': [rrset(ZONE, 'NS', 'ns.tests.', NS1)],
                },
            },
        )
        self.assertEqual(
            Delegation(
                TESTS,
                [dns.name.from_text(n) for n in ('ns.tests.', NS1)],
                # from the root's referral
                {dns.name.from_text('ns.tests.'): [TLD]},
                True,
                [dns.name.from_text('ns.tests.')],
                True,
                TLD,
            ),
            found,
        )

    def test_shared_parent_delegation(self):
        # what the parent is delegated to, by both methods
        ns, nsb = (dns.name.from_text(f'{n}.tests.') for n in ('ns', 'nsb'))
        serves = {
            (TLD, ZONE, 'NS'): {
                'aa': True,
                'answer': [rrset(ZONE, 'NS', 'ns.tests.')],
            }
        }
        refers = {
            (ROOT, 'tests.', 'NS'): dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD, '10.8.0.9']}
            )
        }
        answers = {
            ('tests.', 'NS'): ['ns.tests.', 'nsb.tests.'],
            ('ns.tests.', 'A'): [TLD],
            ('.', 'NS'): ['root.'],
            ('root.', 'A'): [ROOT],
        }

        def find(replies, method='resolver', answers=answers):
            with patch('random.shuffle'):
                found, _, _, _ = self.run_with(
                    lambda: find_delegation(ZONE, method),
                    {**serves, **replies},
                    answers,
                )
            self.assertTrue(found.shared)
            self.assertEqual(TLD, found.answered_by)
            return (
                found.parent_nameservers,
                found.glue,
                found.parent_delegated,
            )

        glue = {ns: [TLD, '10.8.0.9']}
        self.assertEqual(([ns], glue, True), find(refers, 'authoritative'))
        # the resolver's as well as the referral's
        self.assertEqual(([ns, nsb], glue, True), find(refers))
        # it can't be found, or the parent's own parent serves it too
        for reply in (
            None,
            {'aa': True, 'answer': [rrset('tests.', 'NS', 'ns.tests.')]},
        ):
            self.assertEqual(
                ([ns, nsb], {}, False), find({(ROOT, 'tests.', 'NS'): reply})
            )
        # a server for the zone above it answers for both
        above = {
            (ROOT, name, 'NS'): {
                'aa': True,
                'answer': [rrset(name, 'NS', 'ns.tests.')],
            }
            for name in ('tests.', ZONE)
        }
        found, _, _, _ = self.run_with(
            lambda: find_delegation(ZONE, 'authoritative'), above
        )
        self.assertEqual(
            ([ns], {}, False, ROOT),
            (
                found.parent_nameservers,
                found.glue,
                found.parent_delegated,
                found.answered_by,
            ),
        )

    def test_shared_top_level(self):
        # the root's servers are known, whatever the resolver says
        answer = {'aa': True, 'answer': [rrset('tests.', 'NS', 'ns.tests.')]}
        answers = {('.', 'NS'): ['root.'], ('root.', 'A'): [ROOT]}
        for method, more in (('authoritative', []), ('resolver', ['root.'])):
            found, _, _, _ = self.run_with(
                lambda: find_delegation('tests.', method),
                {(ROOT, 'tests.', 'NS'): answer},
                answers,
            )
            self.assertTrue(found.parent_delegated)
            self.assertEqual(
                {dns.name.from_text(n) for n, *_ in ROOTS}
                | {dns.name.from_text(n) for n in more},
                {*found.parent_nameservers},
            )
            self.assertEqual(
                [ROOT],
                [
                    a
                    for a in found.glue[dns.name.from_text(ROOTS[0][0])]
                    if a == ROOT
                ],
            )

    def test_unusable_responses(self):
        # one root server fails with authority, the next one's referral
        # doesn't lead to the zone and the others time out
        e, servers, _, logs = self.run_with(
            lambda: find_delegation(ZONE, 'authoritative'),
            {
                (ROOT, 'tests.', 'NS'): {
                    'aa': True,
                    'rcode': dns.rcode.SERVFAIL,
                },
                (ROOT2, 'tests.', 'NS'): dns_referral(
                    'example.', ['ns.example.']
                ),
            },
        )
        self.assertNotIsInstance(e, NotDelegatedError)
        self.assertEqual(
            'no usable response from the servers for . to tests. NS', str(e)
        )
        self.assertEqual(
            [
                'lookup: zone=unit.tests., unusable response from 10.0.0.1, '
                'for ., to tests. NS: authoritative SERVFAIL',
                'lookup: zone=unit.tests., unusable response from 10.0.0.2, '
                'for ., to tests. NS: a referral to example. isn\'t '
                'closer to tests.',
            ],
            logs[:2],
        )
        self.assertEqual(
            [ROOT, ROOT2, 'fd00::1', 'fd00::2'],
            [address for _, address, _, _ in servers.asked],
        )

        # the first fails, the second's referral is used
        found, _, _, _ = self.run_with(
            lambda: find_delegation(ZONE, 'authoritative'),
            {
                **to_tests(address=ROOT2),
                (TLD, ZONE, 'NS'): dns_referral(ZONE, [NS1]),
            },
        )
        self.assertEqual([dns.name.from_text(NS1)], found.nameservers)
        self.assertEqual({}, found.glue)

    def test_too_many_referrals(self):
        name = 'a.dev.tests.'
        dev = '10.5.0.1'
        replies = {
            **to_tests(),
            (TLD, 'dev.tests.', 'NS'): dns_referral(
                'dev.tests.', ['ns.dev.tests.'], {'ns.dev.tests.': [dev]}
            ),
            (dev, name, 'NS'): dns_referral(name, ['ns.tests.']),
        }

        def lookup():
            return find_delegation(name, 'authoritative')

        # the one to the zone itself isn't followed
        with patch('octodns_dnssec_verify.lookup.MAX_REFERRALS', 2):
            found, _, _, _ = self.run_with(lookup, replies)
        self.assertEqual(dns.name.from_text('dev.tests.'), found.parent)
        with patch('octodns_dnssec_verify.lookup.MAX_REFERRALS', 1):
            e, _, _, _ = self.run_with(lookup, replies)
        self.assertEqual('gave up on a.dev.tests. NS after 1 referrals', str(e))

    def test_idna(self):
        # logged decoded, queried encoded
        zone_name = 'xn--dj-kia8a.tests.'
        _, servers, _, logs = self.run_with(
            lambda: find_delegation(zone_name, 'authoritative'),
            {
                **to_tests(),
                (TLD, zone_name, 'NS'): dns_referral(zone_name, ['ns.tests.']),
            },
        )
        self.assertEqual(['tests.', zone_name], [a[2] for a in servers.asked])
        for line in logs:
            self.assertIn('zone=déjà.tests.', line)

    def test_unknown_method(self):
        for func in (
            lambda: find_delegation(ZONE, 'nope'),
            lambda: nameserver_addresses(ZONE, NAME, 'nope'),
        ):
            with self.assertRaises(ValueError) as ctx:
                func()
            self.assertEqual('Unknown lookup method: nope', str(ctx.exception))


class TestActualParent(LookupTestCase):
    '''
    Servers for a zone further up that serve the zone or its parent as well.
    '''

    def assert_agree(self, zone_name, replies, answers):
        # both methods find, or raise, the same, returns it and what the
        # authoritative one asked
        found, servers, _, _ = self.run_with(
            lambda: find_delegation(zone_name, 'authoritative'), replies
        )
        other, _, _, _ = self.run_with(
            lambda: find_delegation(zone_name), replies, answers
        )
        if isinstance(found, NotDelegatedError):
            self.assertIsInstance(other, NotDelegatedError)
            self.assertEqual(
                (str(found), found.parent, found.exists),
                (str(other), other.parent, other.exists),
            )
        else:
            self.assertEqual(found, other)
        return found, [asked[1:] for asked in servers.asked]

    def test_child_on_grandparents_servers(self):
        # tests. and a.dev.tests. are on one server, dev.tests. on another
        name = 'a.dev.tests.'
        dev = '10.5.0.1'
        old = dns.name.from_text('ns1.old.dev.tests.')
        replies = {
            **to_tests(),
            (TLD, name, 'NS'): {
                'aa': True,
                'answer': [rrset(name, 'NS', 'ns.tests.')],
            },
            (TLD, 'dev.tests.', 'NS'): dns_referral(
                'dev.tests.', ['ns.dev.tests.'], {'ns.dev.tests.': [dev]}
            ),
            (dev, name, 'NS'): dns_referral(
                name, [str(old)], {str(old): ['10.5.0.2']}
            ),
        }
        answers = {
            ('dev.tests.', 'NS'): ['ns.dev.tests.'],
            ('ns.dev.tests.', 'A'): [dev],
        }
        found, asked = self.assert_agree(name, replies, answers)
        # the delegation, not the zone's own NS records
        parent = dns.name.from_text('dev.tests.')
        self.assertEqual(
            Delegation(parent, [old], {old: ['10.5.0.2']}, False), found
        )
        self.assertEqual(
            [
                (ROOT, 'tests.', 'NS'),
                (TLD, 'dev.tests.', 'NS'),
                (dev, name, 'NS'),
            ],
            asked,
        )

        # the actual parent has no delegation for it
        for rcode, exists in (
            (dns.rcode.NOERROR, True),
            (dns.rcode.NXDOMAIN, False),
        ):
            replies[(dev, name, 'NS')] = {'aa': True, 'rcode': rcode}
            e, _ = self.assert_agree(name, replies, answers)
            self.assertIsInstance(e, NotDelegatedError)
            self.assertEqual(parent, e.parent)
            self.assertEqual(exists, e.exists)

        # the actual parent's servers don't answer, there's no telling
        del replies[(dev, name, 'NS')]
        e, _, _, _ = self.run_with(
            lambda: find_delegation(name, 'authoritative'), replies
        )
        self.assertNotIsInstance(e, NotDelegatedError)
        self.assertEqual(
            'no usable response from the servers for dev.tests. to '
            'a.dev.tests. NS',
            str(e),
        )

    def test_parent_on_grandparents_servers(self):
        # tests. and co.tests. are on one server, which refers unit.co.tests.
        # straight to its own servers
        name = 'unit.co.tests.'
        co = dns.name.from_text('co.tests.')
        ns1 = dns.name.from_text('ns1.unit.co.tests.')
        other = dns.name.from_text('ns2.tests.')
        replies = {
            **to_tests(),
            (TLD, name, 'NS'): dns_referral(
                name,
                [str(ns1), str(other)],
                # the second is out of co.tests.'s bailiwick, not used
                {str(ns1): ['10.5.0.1'], str(other): ['10.5.0.2']},
            ),
            (TLD, 'co.tests.', 'NS'): {
                'aa': True,
                'answer': [rrset('co.tests.', 'NS', 'ns.tests.')],
            },
        }
        answers = {
            ('co.tests.', 'NS'): ['ns.tests.'],
            ('ns.tests.', 'A'): [TLD],
        }
        found, asked = self.assert_agree(name, replies, answers)
        self.assertEqual(
            Delegation(co, [ns1, other], {ns1: ['10.5.0.1']}, False), found
        )
        # the server that answered for co.tests. is asked again, its
        # nameservers' addresses aren't looked up
        self.assertEqual(
            [
                (ROOT, 'tests.', 'NS'),
                (TLD, 'co.tests.', 'NS'),
                (TLD, name, 'NS'),
            ],
            asked,
        )

        # it isn't delegated, in the actual parent
        replies[(TLD, name, 'NS')] = {'aa': True}
        e, _ = self.assert_agree(name, replies, answers)
        self.assertIsInstance(e, NotDelegatedError)
        self.assertEqual(co, e.parent)
        self.assertIn('it\'s a name inside co.tests. rather than', str(e))

    def stale_zone(self):
        # tests.'s server refers a.tests. to another one, but still has an old
        # b.a.tests. and answers for the names in it from that
        name = 'leaf.c.b.a.tests.'
        a = '10.5.0.1'
        stale = dns_referral(
            'c.b.a.tests.', ['ns.old.tests.'], {'ns.old.tests.': ['10.6.0.1']}
        )
        replies = {
            **to_tests(),
            # asking about the zone itself from the start would lead to the
            # old zone
            **to_tests(name),
            (TLD, 'a.tests.', 'NS'): dns_referral(
                'a.tests.', ['ns.a.tests.'], {'ns.a.tests.': [a]}
            ),
            (TLD, 'b.a.tests.', 'NS'): {
                'aa': True,
                'answer': [rrset('b.a.tests.', 'NS', 'ns.tests.')],
            },
            (TLD, 'c.b.a.tests.', 'NS'): stale,
            (TLD, name, 'NS'): stale,
            # what the old zone refers to is still there too
            ('10.6.0.1', name, 'NS'): dns_referral(name, ['ns.old.tests.']),
        }
        answers = {
            ('a.tests.', 'NS'): ['ns.a.tests.'],
            ('ns.a.tests.', 'A'): [a],
        }
        # each name is asked about at the actual servers only
        expected = [
            (ROOT, 'tests.', 'NS'),
            (TLD, 'a.tests.', 'NS'),
            (a, 'b.a.tests.', 'NS'),
            (a, 'c.b.a.tests.', 'NS'),
            (a, name, 'NS'),
        ]
        return name, a, replies, answers, expected

    def test_stale_zone_not_delegated(self):
        name, a, replies, answers, expected = self.stale_zone()
        for qname in ('b.a.tests.', 'c.b.a.tests.', name):
            replies[(a, qname, 'NS')] = {
                'aa': True,
                'rcode': dns.rcode.NXDOMAIN,
            }
        e, asked = self.assert_agree(name, replies, answers)
        self.assertIsInstance(e, NotDelegatedError)
        self.assertEqual(dns.name.from_text('a.tests.'), e.parent)
        self.assertFalse(e.exists)
        self.assertEqual(expected, asked)

    def test_stale_zone_delegated(self):
        name, a, replies, answers, expected = self.stale_zone()
        ns = dns.name.from_text(f'ns.{name}')
        for qname in ('b.a.tests.', 'c.b.a.tests.'):
            replies[(a, qname, 'NS')] = {'aa': True}
        replies[(a, name, 'NS')] = dns_referral(
            name, [str(ns)], {str(ns): ['10.7.0.1']}
        )
        found, asked = self.assert_agree(name, replies, answers)
        self.assertEqual(
            Delegation(
                dns.name.from_text('a.tests.'), [ns], {ns: ['10.7.0.1']}, False
            ),
            found,
        )
        self.assertEqual(expected, asked)

    def test_inconsistent_referral(self):
        # dev.tests. isn't a zone, until it's asked about a name below it
        name = 'a.dev.tests.'
        e, servers, _, logs = self.run_with(
            lambda: find_delegation(name, 'authoritative'),
            {
                **to_tests(),
                (TLD, 'dev.tests.', 'NS'): {'aa': True},
                (TLD, name, 'NS'): dns_referral(
                    'dev.tests.', ['ns.dev.tests.'], {'ns.dev.tests.': [ROOT2]}
                ),
            },
        )
        self.assertNotIsInstance(e, NotDelegatedError)
        self.assertEqual(
            'no usable response from the servers for tests. to a.dev.tests. NS',
            str(e),
        )
        self.assertIn(
            'lookup: zone=a.dev.tests., unusable response from 10.1.0.1, for '
            'tests., to a.dev.tests. NS: a referral to dev.tests. rather than '
            'a.dev.tests.',
            logs,
        )
        # it isn't followed
        self.assertNotIn(ROOT2, [address for _, address, _, _ in servers.asked])

    def test_not_zones(self):
        # none of the names in between is a zone: there are no NS records for
        # it, it doesn't exist as far as the server is concerned, or it's an
        # alias of something that has some
        name = 'unit.c.b.a.tests.'
        replies = {
            **to_tests(),
            (TLD, name, 'NS'): dns_referral(name, ['ns.tests.']),
            (TLD, 'a.tests.', 'NS'): {'aa': True},
            (TLD, 'b.a.tests.', 'NS'): {
                'aa': True,
                'rcode': dns.rcode.NXDOMAIN,
            },
            (TLD, 'c.b.a.tests.', 'NS'): {
                'aa': True,
                'answer': [
                    rrset('c.b.a.tests.', 'CNAME', 'other.tests.'),
                    rrset('other.tests.', 'NS', 'ns.other.tests.'),
                ],
            },
        }
        found, asked = self.assert_agree(name, replies, RESOLVE)
        self.assertEqual(
            Delegation(TESTS, [dns.name.from_text('ns.tests.')], {}, False),
            found,
        )
        # one query for each, and one for the name itself
        self.assertEqual(
            [
                (ROOT, 'tests.'),
                (TLD, 'a.tests.'),
                (TLD, 'b.a.tests.'),
                (TLD, 'c.b.a.tests.'),
                (TLD, name),
            ],
            [(address, qname) for address, qname, _ in asked],
        )

    def test_several_zones(self):
        # a.tests. is on tests.'s server too, b.a.tests. is delegated from it
        name = 'unit.b.a.tests.'
        b = '10.5.0.1'
        replies = {
            **to_tests(),
            (TLD, name, 'NS'): {
                'aa': True,
                'answer': [rrset(name, 'NS', 'ns.tests.')],
            },
            (TLD, 'a.tests.', 'NS'): {
                'aa': True,
                'answer': [rrset('a.tests.', 'NS', 'ns.tests.')],
            },
            (TLD, 'b.a.tests.', 'NS'): dns_referral(
                'b.a.tests.', ['ns.b.a.tests.'], {'ns.b.a.tests.': [b]}
            ),
            (b, name, 'NS'): {
                'aa': True,
                'answer': [rrset(name, 'NS', 'ns.b.a.tests.')],
            },
        }
        found, _ = self.assert_agree(
            name,
            replies,
            {
                ('b.a.tests.', 'NS'): ['ns.b.a.tests.'],
                ('ns.b.a.tests.', 'A'): [b],
                ('a.tests.', 'NS'): ['ns.tests.'],
                ('ns.tests.', 'A'): [TLD],
            },
        )
        self.assertEqual(dns.name.from_text('b.a.tests.'), found.parent)
        self.assertTrue(found.shared)
        self.assertEqual(
            [dns.name.from_text('ns.b.a.tests.')], found.nameservers
        )

    def test_unanswered(self):
        # it can't be told whether the name in between is a zone, nor then
        # what the parent is
        name = 'a.dev.tests.'
        e, _, _, _ = self.run_with(
            lambda: find_delegation(name, 'authoritative'),
            {
                **to_tests(),
                (TLD, name, 'NS'): dns_referral(name, ['ns.tests.']),
            },
        )
        self.assertNotIsInstance(e, NotDelegatedError)
        self.assertEqual(
            'no usable response from the servers for tests. to dev.tests. NS',
            str(e),
        )

    def test_next_server(self):
        # the zone's first server doesn't answer about the name in between, the
        # next one does and is asked about the zone too
        name = 'a.dev.tests.'
        tld2 = 'fd00::1:2'
        found, servers, _, _ = self.run_with(
            lambda: find_delegation(name, 'authoritative'),
            {
                (ROOT, 'tests.', 'NS'): dns_referral(
                    'tests.', ['ns.tests.'], {'ns.tests.': [TLD, tld2]}
                ),
                (tld2, 'dev.tests.', 'NS'): {'aa': True},
                (tld2, name, 'NS'): dns_referral(name, ['ns.tests.']),
            },
        )
        self.assertEqual(TESTS, found.parent)
        self.assertEqual(
            [TLD, tld2, tld2],
            [address for _, address, _, _ in servers.asked][1:],
        )

    def test_partial_servers(self):
        # both servers serve tests., the first one dev.tests. too, the second
        # one a.dev.tests. instead
        name = 'a.dev.tests.'
        second = 'fd00::1:2'
        replies = {
            (ROOT, 'tests.', 'NS'): dns_referral(
                'tests.', ['ns.tests.'], {'ns.tests.': [TLD, second]}
            ),
            (TLD, 'dev.tests.', 'NS'): {
                'aa': True,
                'answer': [rrset('dev.tests.', 'NS', 'ns.tests.')],
            },
            (second, name, 'NS'): {
                'aa': True,
                'answer': [rrset(name, 'NS', 'ns.a.dev.tests.')],
            },
        }
        answers = {**RESOLVE, ('ns.tests.', 'AAAA'): [second]}
        # the second server isn't known to serve dev.tests., it's never asked
        expected = [
            (TLD, 'dev.tests.', 'NS'),
            (TLD, name, 'NS'),
            (TLD, name, 'NS'),
        ]
        for method in ('authoritative', 'resolver'):
            # the first server never answers about the zone
            e, servers, _, _ = self.run_with(
                lambda: find_delegation(name, method), replies, answers
            )
            self.assertIsInstance(e, DsLookupError)
            self.assertNotIsInstance(e, NotDelegatedError)
            self.assertEqual(
                'no usable response from the servers for dev.tests. to '
                'a.dev.tests. NS',
                str(e),
            )
            self.assertEqual(expected, [a[1:] for a in servers.asked][-3:])
            self.assertNotIn(second, [a[1] for a in servers.asked])

            # it does the second time
            for rcode, exists in (
                (dns.rcode.NOERROR, True),
                (dns.rcode.NXDOMAIN, False),
            ):
                e, servers, _, _ = self.run_with(
                    lambda: find_delegation(name, method),
                    {
                        **replies,
                        (TLD, name, 'NS'): [None, {'aa': True, 'rcode': rcode}],
                    },
                    answers,
                )
                self.assertIsInstance(e, NotDelegatedError)
                self.assertEqual(dns.name.from_text('dev.tests.'), e.parent)
                self.assertEqual(exists, e.exists)
                self.assertEqual(expected, [a[1:] for a in servers.asked][-3:])
                self.assertNotIn(second, [a[1] for a in servers.asked])

    def test_referral_glue(self):
        # the nameserver is in the zone that refers to it, not in the one
        # it's for, its glue is used rather than looking up its address
        name = 'a.dev.tests.'
        dev = '10.5.0.1'
        found, servers, _, _ = self.run_with(
            lambda: find_delegation(name, 'authoritative'),
            {
                **to_tests(),
                (TLD, 'dev.tests.', 'NS'): dns_referral(
                    'dev.tests.',
                    ['ns.other.tests.'],
                    {'ns.other.tests.': [dev]},
                ),
                (dev, name, 'NS'): dns_referral(name, [NS1]),
            },
        )
        self.assertEqual(
            Delegation(
                dns.name.from_text('dev.tests.'),
                [dns.name.from_text(NS1)],
                {},
                False,
            ),
            found,
        )
        self.assertEqual(
            [
                (ROOT, 'tests.', 'NS'),
                (TLD, 'dev.tests.', 'NS'),
                (dev, name, 'NS'),
            ],
            [asked[1:] for asked in servers.asked],
        )

    def test_query_limit(self):
        # the queries for the names in between count against core's limit
        labels = '.'.join('abcdefgh')
        name = f'{labels}.tests.'
        replies = {
            **to_tests(),
            (TLD, name, 'NS'): dns_referral(name, ['ns.tests.']),
        }
        ancestor = name
        while ancestor != 'tests.':
            ancestor = ancestor.split('.', 1)[1]
            replies[(TLD, ancestor, 'NS')] = {'aa': True}
        # one each for tests., the seven names in between and the zone
        with patch('octodns.dnssec.MAX_QUERIES', 9):
            found, servers, _, _ = self.run_with(
                lambda: find_delegation(name, 'authoritative'), replies
            )
        self.assertEqual(TESTS, found.parent)
        self.assertEqual(9, len(servers.asked))
        with patch('octodns.dnssec.MAX_QUERIES', 8):
            e, _, _, _ = self.run_with(
                lambda: find_delegation(name, 'authoritative'), replies
            )
        self.assertEqual(
            'gave up after 8 queries to authoritative servers', str(e)
        )


class TestResolverParentServers(LookupTestCase):
    def test_parent_servers(self):
        name = dns.name.from_text('a.b.tests.')
        found, _, _, logs = self.run_with(
            lambda: _resolver_parent_servers(name),
            answers={
                ('b.tests.', 'NS'): dns.resolver.NoAnswer(),
                ('tests.', 'NS'): ['ns1.tests.', 'ns2.tests.', 'ns3.tests.'],
                ('ns1.tests.', 'A'): ['10.1.0.1'],
                ('ns1.tests.', 'AAAA'): ['fd00::1:1'],
                ('ns2.tests.', 'A'): dns.resolver.NoNameservers(),
            },
        )
        parent, addresses, ns_names = found
        self.assertEqual(
            (TESTS, ['10.1.0.1', 'fd00::1:1']), (parent, addresses)
        )
        self.assertEqual(
            [dns.name.from_text(f'ns{i}.tests.') for i in (1, 2, 3)],
            sorted(ns_names),
        )
        self.assertEqual(
            [
                'lookup: couldn\'t look up all of the addresses of ns2.tests.: '
                'All nameservers failed to answer the query.'
            ],
            logs,
        )

        # a lookup that fails doesn't matter when there are other addresses
        found, _, _, logs = self.run_with(
            lambda: _resolver_parent_servers(NAME),
            answers={**RESOLVE, ('ns.tests.', 'AAAA'): dns.exception.Timeout()},
        )
        self.assertEqual(
            (TESTS, [TLD], [dns.name.from_text('ns.tests.')]), found
        )
        self.assertEqual(1, len(logs))
        self.assertIn('all of the addresses of ns.tests.', logs[0])

        # none of them have addresses
        e, _, _, _ = self.run_with(
            lambda: _resolver_parent_servers(name),
            answers={('tests.', 'NS'): ['ns1.tests.']},
        )
        self.assertEqual(
            'the system\'s resolver found no addresses for the nameservers of '
            'the parent zone tests.',
            str(e),
        )

    def test_alias(self):
        # the resolver follows alias.tests. to other.example., whose
        # nameservers have nothing to do with leaf.alias.tests.
        name = 'leaf.alias.tests.'
        answers = {
            ('alias.tests.', 'CNAME'): ['other.example.'],
            ('other.example.', 'NS'): ['ns.other.example.'],
            ('ns.other.example.', 'A'): ['10.4.0.1'],
            **RESOLVE,
        }
        found, _, _, _ = self.run_with(
            lambda: _resolver_parent_servers(dns.name.from_text(name)),
            answers=answers,
        )
        self.assertEqual(
            (TESTS, [TLD], [dns.name.from_text('ns.tests.')]), found
        )

        # the case of the name in the answer doesn't matter
        found, _, _, _ = self.run_with(
            lambda: _resolver_parent_servers(dns.name.from_text('Leaf.TESTS.')),
            answers=answers,
        )
        self.assertEqual(
            (TESTS, [TLD], [dns.name.from_text('ns.tests.')]), found
        )

    def test_fails(self):
        # the resolver fails, that isn't the same as not finding NS records
        e, servers, _, _ = self.run_with(
            lambda: find_delegation(ZONE),
            answers={('tests.', 'NS'): dns.exception.Timeout()},
        )
        self.assertIsInstance(e, dns.exception.Timeout)
        self.assertEqual([], servers.asked)

        # not even the root has any
        e, _, _, _ = self.run_with(lambda: find_delegation(ZONE))
        self.assertIsInstance(e, dns.name.NoParent)


class TestNameserverAddresses(LookupTestCase):
    ns_name = dns.name.from_text('ns.tests.')

    def test_resolver(self):
        timeout = dns.exception.Timeout()
        failed = dns.resolver.NoNameservers()
        v4 = [TLD]
        v6 = ['fd00::1:1']
        for a, aaaa, expected in (
            (v4, v6, Addresses(v4 + v6, None)),
            # no IPv6
            (v4, dns.resolver.NoAnswer(), Addresses(v4, None)),
            # it doesn't exist
            (None, None, Addresses([], None)),
            # one lookup fails, what the other one found is still there
            (v4, timeout, Addresses(v4, timeout)),
            (timeout, v6, Addresses(v6, timeout)),
            # one says there are none and the other fails, there may be some
            (timeout, None, Addresses([], timeout)),
            (None, timeout, Addresses([], timeout)),
            # both fail, it's the first one's
            (failed, timeout, Addresses([], failed)),
        ):
            found, servers, _, _ = self.run_with(
                lambda: nameserver_addresses(ZONE, self.ns_name),
                answers={('ns.tests.', 'A'): a, ('ns.tests.', 'AAAA'): aaaa},
            )
            self.assertEqual(expected, found)
            self.assertEqual([], servers.asked)

    def test_authoritative(self):
        replies = {
            **to_tests('ns.tests.', 'A'),
            **to_tests('ns.tests.', 'AAAA'),
            (TLD, 'ns.tests.', 'A'): {
                'aa': True,
                'answer': [rrset('ns.tests.', 'A', TLD)],
            },
            (TLD, 'ns.tests.', 'AAAA'): {'aa': True},
        }

        def lookup():
            return nameserver_addresses(ZONE, self.ns_name, 'authoritative')

        found, _, resolve_mock, logs = self.run_with(lookup, replies)
        self.assertEqual(Addresses([TLD], None), found)
        resolve_mock.assert_not_called()
        # core's part of the lookup logs here too
        self.assertEqual(
            'lookup: zone=unit.tests., 10.0.0.1, for ., referred ns.tests. A '
            'to tests.: ns.tests.',
            logs[0],
        )

        # the IPv6 one isn't answered
        del replies[(TLD, 'ns.tests.', 'AAAA')]
        found, _, _, _ = self.run_with(lookup, replies)
        self.assertEqual([TLD], found.addresses)
        self.assertEqual(
            'no usable response from the servers for tests. to ns.tests. AAAA',
            str(found.error),
        )

        # nothing answers
        found, _, _, _ = self.run_with(lookup)
        self.assertEqual([], found.addresses)
        self.assertEqual(
            'no usable response from the servers for . to ns.tests. A',
            str(found.error),
        )


class TestCore(TestCase):
    def test_too_old(self):
        module = 'octodns_dnssec_verify.lookup'
        # None makes importing it fail, patch.dict puts both back
        with patch.dict(sys.modules, {'octodns.dnssec': None}):
            del sys.modules[module]
            with self.assertRaises(ImportError) as ctx:
                import_module(module)
        self.assertIn(
            'octodns-dnssec-verify needs a newer version of octoDNS',
            str(ctx.exception),
        )
