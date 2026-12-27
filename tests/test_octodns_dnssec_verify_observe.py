#
#
#

import errno
from dataclasses import FrozenInstanceError
from importlib.util import find_spec
from unittest import SkipTest, TestCase
from unittest.mock import patch

import dns.exception
import dns.flags
import dns.name
import dns.rcode
import dns.resolver
from helpers import (
    DNSKEY_RRSIG_KSK,
    DNSKEY_RRSIG_ZSK,
    KSK_TEXT,
    SIGNED_SOA,
    SOA_RRSIG_ZSK,
    ZSK_TEXT,
    FakeAuthoritativeServers,
    dns_referral,
    fake_resolve,
    rrset,
    zone_server_replies,
)

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')

from octodns_dnssec_verify.lookup import Delegation, NotDelegatedError
from octodns_dnssec_verify.observe import (
    LAME,
    NO_ANSWER,
    OK,
    UNCHECKED,
    UNREACHABLE,
    ZONE_BUDGET,
    Answer,
    Budget,
    BudgetExhaustedError,
    ServerObservation,
    ZoneObservation,
    observe,
)

ZONE = 'signed.tests.'
# two root servers, the tests. TLD's and a server for example.
ROOTS = (('a.root.', '10.0.0.1', 'fd00::1'), ('b.root.', '10.0.0.2', 'fd00::2'))
ROOT = '10.0.0.1'
TLD = '10.1.0.1'
EXAMPLE = '10.4.0.1'

NS1 = dns.name.from_text('ns1.signed.tests.')
NS2 = dns.name.from_text('ns2.signed.tests.')
NS3 = dns.name.from_text('ns3.signed.tests.')
ELSEWHERE = dns.name.from_text('ns2.elsewhere.example.')
ADDR1 = '10.3.0.1'
ADDR1_6 = 'fd00::3:1'
ADDR2 = '10.3.0.2'

# what finds the tests. TLD's server with the system's resolver
RESOLVE = {('tests.', 'NS'): ['ns.tests.'], ('ns.tests.', 'A'): [TLD]}


def signed_server(address, ns=(NS1, NS2), **kwargs):
    return zone_server_replies(
        address,
        ZONE,
        ns=[str(n) for n in ns],
        soa_rrsigs=(SOA_RRSIG_ZSK,),
        dnskeys=(KSK_TEXT, ZSK_TEXT),
        dnskey_rrsigs=(DNSKEY_RRSIG_KSK, DNSKEY_RRSIG_ZSK),
        **kwargs,
    )


def to_tests(name='tests.', rdtype='NS'):
    # the root refers name to the tests. TLD, a zone's delegation is looked up
    # one label at a time so it's only asked about tests. itself
    return {
        (ROOT, name, rdtype): dns_referral(
            'tests.', ['ns.tests.'], {'ns.tests.': [TLD]}
        )
    }


def delegated(glue):
    # the TLD delegates signed.tests. to the nameservers in glue, a name to
    # its glue addresses
    glue = {str(name): addresses for name, addresses in glue.items()}
    return {
        **to_tests(),
        (TLD, ZONE, 'NS'): dns_referral(ZONE, list(glue), glue),
    }


def addresses(name, v4=None):
    # the TLD answers for a nameserver's addresses itself, it has an IPv4 one
    # or none at all
    name = str(name)
    return {
        **to_tests(name, 'A'),
        **to_tests(name, 'AAAA'),
        (TLD, name, 'A'): {
            'aa': True,
            'answer': [rrset(name, 'A', v4)] if v4 else [],
        },
        (TLD, name, 'AAAA'): {'aa': True},
    }


TWO_GLUED = {
    **delegated({NS1: [ADDR1], NS2: [ADDR2]}),
    **addresses(NS1, ADDR1),
    **addresses(NS2, ADDR2),
}


class Clock(object):
    '''
    Stands in for time.monotonic.
    '''

    def __init__(self):
        self.now = 1000

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class ObserveTestCase(TestCase):
    def setUp(self):
        self.clock = Clock()
        for target, new in (
            # core's own walk and the one here each have the root servers
            ('octodns.dnssec.ROOT_SERVERS', ROOTS),
            ('octodns_dnssec_verify.lookup.ROOT_SERVERS', ROOTS),
            ('octodns_dnssec_verify.observe.monotonic', self.clock),
        ):
            patcher = patch(target, new)
            patcher.start()
            self.addCleanup(patcher.stop)

    def observe(
        self,
        replies,
        method='authoritative',
        answers=None,
        budget=None,
        on_ask=None,
    ):
        # what was seen, the servers, the resolver's mock and the log lines
        servers = FakeAuthoritativeServers(replies, on_ask=on_ask)
        with (
            servers.patch(),
            patch(
                'dns.resolver.resolve', side_effect=fake_resolve(answers or {})
            ) as resolve_mock,
            self.assertLogs('DnssecVerify', level='INFO') as logs,
        ):
            seen = observe(ZONE, method, budget=budget)
        self.assertEqual(ZONE, seen.zone_name)
        self.assertEqual(method, seen.method)
        return seen, servers, resolve_mock, logs.output

    def assert_statuses(self, expected, seen):
        self.assertEqual(
            expected, [(s.name, s.address, s.status) for s in seen.servers]
        )


class TestObserve(ObserveTestCase):
    def test_authoritative(self):
        # ns1 has glue, the other nameserver's address is looked up from the
        # root
        replies = {
            **delegated({NS1: [ADDR1, ADDR1_6], ELSEWHERE: []}),
            **addresses(NS1, ADDR1),
            (ROOT, str(ELSEWHERE), 'A'): dns_referral(
                'example.', ['ns.example.'], {'ns.example.': [EXAMPLE]}
            ),
            (EXAMPLE, str(ELSEWHERE), 'A'): {
                'aa': True,
                'answer': [rrset(str(ELSEWHERE), 'A', ADDR2)],
            },
            # it has no IPv6 one
            (ROOT, str(ELSEWHERE), 'AAAA'): dns_referral(
                'example.', ['ns.example.'], {'ns.example.': [EXAMPLE]}
            ),
            (EXAMPLE, str(ELSEWHERE), 'AAAA'): {'aa': True},
            **signed_server(ADDR1, ns=(NS1, ELSEWHERE)),
            # its UDP response is truncated, it answers over TCP
            **signed_server(ADDR2, ns=(NS1, ELSEWHERE), tc=True),
            # the IPv6 address can't be reached from here
            (ADDR1_6, ZONE, 'SOA'): OSError(
                errno.ENETUNREACH, 'Network is unreachable'
            ),
        }
        seen, servers, resolve_mock, logs = self.observe(replies)
        # the system's resolver isn't used at all
        resolve_mock.assert_not_called()
        self.assertEqual(
            Delegation(
                dns.name.from_text('tests.'),
                # in DNSSEC's name order, by the labels from the right
                [ELSEWHERE, NS1],
                {NS1: [ADDR1, ADDR1_6]},
                False,
            ),
            seen.delegation,
        )
        self.assertIsNone(seen.delegation_error)
        self.assertIsNone(seen.not_delegated)
        self.assertFalse(seen.shared)
        self.assertEqual({}, seen.nameserver_errors)
        self.assertFalse(seen.budget_exhausted)

        soa = Answer(
            rrset(ZONE, 'SOA', SIGNED_SOA), rrset(ZONE, 'RRSIG', SOA_RRSIG_ZSK)
        )
        dnskey = Answer(
            rrset(ZONE, 'DNSKEY', KSK_TEXT, ZSK_TEXT),
            rrset(ZONE, 'RRSIG', DNSKEY_RRSIG_KSK, DNSKEY_RRSIG_ZSK),
        )
        ns = Answer(rrset(ZONE, 'NS', str(NS1), str(ELSEWHERE)))
        self.assertEqual(
            (
                ServerObservation(
                    ELSEWHERE, ADDR2, soa=soa, dnskey=dnskey, ns=ns
                ),
                ServerObservation(NS1, ADDR1, soa=soa, dnskey=dnskey, ns=ns),
                ServerObservation(
                    NS1,
                    ADDR1_6,
                    UNREACHABLE,
                    no_route=True,
                    error='can\'t be reached from here: [Errno 101] Network '
                    'is unreachable',
                ),
            ),
            seen.servers,
        )

        # the zone's nameservers are asked with the DO bit and without
        # recursion, over TCP too
        asked = [
            (protocol, query)
            for (protocol, address, _, _), query in zip(
                servers.asked, servers.queries
            )
            if address in (ADDR1, ADDR2)
        ]
        self.assertEqual(
            ['udp', 'tcp'] * 3 + ['udp'] * 3,
            [protocol for protocol, _ in asked],
        )
        for _, query in asked:
            self.assertFalse(query.flags & dns.flags.RD)
            self.assertTrue(query.ednsflags & dns.flags.DO)
        self.assertIn(
            'INFO:DnssecVerify:observe: zone=signed.tests., ns1.signed.tests. '
            '(10.3.0.1): ok',
            logs,
        )
        self.assertIn(
            'INFO:DnssecVerify:observe: zone=signed.tests., ns1.signed.tests. '
            '(fd00::3:1): unreachable, can\'t be reached from here: [Errno '
            '101] Network is unreachable',
            logs,
        )

    def test_resolver(self):
        # the system's resolver finds the parent's servers and the
        # nameservers' addresses, all of those are then asked directly
        replies = {
            (TLD, ZONE, 'NS'): dns_referral(
                ZONE, [str(NS1), str(ELSEWHERE)], {str(NS1): [ADDR1]}
            ),
            **signed_server(ADDR1, ns=(NS1, ELSEWHERE)),
            **signed_server(ADDR2, ns=(NS1, ELSEWHERE)),
        }
        seen, servers, _, _ = self.observe(
            replies, 'resolver', {**RESOLVE, (str(ELSEWHERE), 'A'): [ADDR2]}
        )
        self.assert_statuses([(ELSEWHERE, ADDR2, OK), (NS1, ADDR1, OK)], seen)
        # the root servers weren't asked
        self.assertEqual(
            {TLD, ADDR1, ADDR2}, {address for _, address, _, _ in servers.asked}
        )

        # a nameserver whose address lookups fail
        seen, _, _, _ = self.observe(
            replies,
            'resolver',
            {**RESOLVE, (str(ELSEWHERE), 'A'): dns.exception.Timeout()},
        )
        self.assertEqual(
            {
                ELSEWHERE: 'couldn\'t look up all of its addresses: no answer, '
                'timed out'
            },
            seen.nameserver_errors,
        )
        self.assert_statuses([(NS1, ADDR1, OK)], seen)

    def test_unknown_method(self):
        with self.assertRaises(ValueError):
            observe(ZONE, 'nope')

    def test_server_problems(self):
        # with the records but without authority, authoritative but SERVFAIL,
        # and answering the SOA query and then nothing
        replies = {
            **delegated({NS1: [ADDR1, ADDR1_6], NS2: [ADDR2]}),
            **signed_server(ADDR1, aa=False),
            **signed_server(ADDR1_6, rcode=dns.rcode.SERVFAIL),
            **{k: v for k, v in signed_server(ADDR2).items() if k[2] == 'SOA'},
        }
        seen, _, _, _ = self.observe(replies)
        self.assertEqual(
            [
                (
                    LAME,
                    'answered the SOA query with NOERROR without authority, '
                    'it doesn\'t serve the zone',
                ),
                (
                    LAME,
                    'answered the SOA query with SERVFAIL, it doesn\'t serve '
                    'the zone',
                ),
                (NO_ANSWER, 'DNSKEY query: no answer, timed out'),
            ],
            [(s.status, s.error) for s in seen.servers],
        )
        # what doesn't come with authority isn't an answer
        self.assertIsNone(seen.servers[0].soa)
        # the one that answered SOA keeps what it answered
        self.assertEqual(
            rrset(ZONE, 'SOA', SIGNED_SOA), seen.servers[2].soa.rrset
        )
        self.assertIsNone(seen.servers[2].dnskey)

    def test_error_without_text(self):
        seen, _, _, _ = self.observe(
            {**delegated({NS1: [ADDR1]}), (ADDR1, ZONE, 'SOA'): EOFError()}
        )
        self.assertEqual(NO_ANSWER, seen.servers[0].status)
        self.assertEqual('SOA query: EOFError', seen.servers[0].error)

    def test_truncated_then_tcp_fails(self):
        # it answered over UDP, so it's reachable, a failing TCP retry makes
        # it a failing server, not one that can't be reached from here
        seen, _, _, _ = self.observe(
            {
                **delegated({NS1: [ADDR1]}),
                **signed_server(
                    ADDR1,
                    tc=True,
                    tcp_error=ConnectionRefusedError(111, 'Connection refused'),
                ),
            }
        )
        self.assertEqual(NO_ANSWER, seen.servers[0].status)
        self.assertEqual(
            'SOA query: its UDP answer was truncated and retrying over TCP '
            'failed: [Errno 111] Connection refused',
            seen.servers[0].error,
        )

    def test_truncated_over_tcp(self):
        # what's left out of a truncated answer isn't taken for not being
        # there, the answers before it are kept
        replies = {
            **delegated({NS1: [ADDR1]}),
            **addresses(NS1, ADDR1),
            **signed_server(ADDR1),
            (ADDR1, ZONE, 'DNSKEY'): {'aa': True, 'tc': True, 'tcp_tc': True},
        }
        seen, _, _, _ = self.observe(replies)
        self.assert_statuses([(NS1, ADDR1, NO_ANSWER)], seen)
        (server,) = seen.servers
        self.assertEqual(
            'DNSKEY query: its answer was truncated over TCP as well as UDP',
            server.error,
        )
        self.assertIsNotNone(server.soa.rrset)
        self.assertIsNone(server.dnskey)

    def test_ancestor_answers(self):
        # one that only serves the zone above says there are no such records,
        # with that zone's SOA record
        def empty(owner):
            return {'aa': True, 'authority': [rrset(owner, 'SOA', SIGNED_SOA)]}

        def observe(owner, rdtypes):
            seen, _, _, _ = self.observe(
                {
                    **delegated({NS1: [ADDR1]}),
                    **addresses(NS1, ADDR1),
                    **signed_server(ADDR1),
                    **{(ADDR1, ZONE, t): empty(owner) for t in rdtypes},
                }
            )
            (server,) = seen.servers
            return server

        for owner in ('tests.', '.'):
            server = observe(owner, ('SOA', 'DNSKEY', 'NS'))
            self.assertEqual(
                (LAME, dns.name.from_text(owner)),
                (server.status, server.ancestor),
            )
            self.assertEqual(
                f'answered the SOA query with authority for {owner}, it '
                'doesn\'t serve the zone',
                server.error,
            )
            self.assertEqual(
                (None, None, None), (server.soa, server.dnskey, server.ns)
            )

        # the zone's own, in any case, is what there is to say that it has no
        # DNSKEY records. One that has nothing to do with it says nothing.
        for owner in ('Signed.TESTS.', 'example.', 'sub.signed.tests.'):
            server = observe(owner, ('DNSKEY',))
            self.assertEqual((OK, None), (server.status, server.ancestor))
            self.assertEqual(Answer(), server.dnskey)

    def test_unreachable_later(self):
        # it has answered, so it can be reached
        for rdtype in ('DNSKEY', 'NS'):
            seen, _, _, _ = self.observe(
                {
                    **delegated({NS1: [ADDR1]}),
                    **signed_server(ADDR1),
                    (ADDR1, ZONE, rdtype): OSError(113, 'No route to host'),
                }
            )
            (server,) = seen.servers
            self.assertEqual(NO_ANSWER, server.status)
            self.assertEqual(
                f'{rdtype} query: [Errno 113] No route to host', server.error
            )
            self.assertIsNotNone(server.soa)

    def test_later_query_fails(self):
        # it answers that its SOA is unsigned and that it has no DNSKEY
        # records, then its NS query times out: what it answered is kept, an
        # answer without records is told from no answer
        replies = {
            **delegated({NS1: [ADDR1]}),
            **zone_server_replies(ADDR1, ZONE, ns=[str(NS1)]),
        }
        del replies[(ADDR1, ZONE, 'NS')]
        seen, _, _, _ = self.observe(replies)
        self.assertEqual(
            (
                ServerObservation(
                    NS1,
                    ADDR1,
                    NO_ANSWER,
                    soa=Answer(rrset(ZONE, 'SOA', SIGNED_SOA)),
                    dnskey=Answer(),
                    ns=None,
                    error='NS query: no answer, timed out',
                ),
            ),
            seen.servers,
        )

    def test_names_case_insensitive(self):
        # the zone's NS records spell its nameservers differently from the
        # parent's delegation, they're the same nameservers, each address is
        # asked once and they're all in the delegation
        ns = ('NS1.SIGNED.TESTS.', 'Ns2.Signed.Tests.')
        seen, _, _, _ = self.observe(
            {
                **TWO_GLUED,
                **signed_server(ADDR1, ns=ns),
                **signed_server(ADDR2, ns=ns),
            }
        )
        self.assertEqual(
            [(ADDR1, True), (ADDR2, True)],
            [(s.address, s.in_parent) for s in seen.servers],
        )

    def test_addresses_beyond_glue(self):
        # the parent's glue only has ns1's IPv4 address, its own AAAA records
        # have an IPv6 one, it's asked too and the one in both only once
        replies = {
            (TLD, ZONE, 'NS'): dns_referral(
                ZONE, [str(NS1)], {str(NS1): [ADDR1]}
            ),
            **signed_server(ADDR1, ns=(NS1,)),
            **signed_server(ADDR1_6, ns=(NS1,)),
        }
        seen, _, _, _ = self.observe(
            replies,
            'resolver',
            {
                **RESOLVE,
                (str(NS1), 'A'): [ADDR1],
                (str(NS1), 'AAAA'): [ADDR1_6],
            },
        )
        self.assert_statuses([(NS1, ADDR1, OK), (NS1, ADDR1_6, OK)], seen)

        # the lookup fails, the glue is still used and the error's noted, there
        # may be addresses that weren't asked
        seen, _, _, _ = self.observe(
            replies,
            'resolver',
            {**RESOLVE, (str(NS1), 'A'): dns.exception.Timeout()},
        )
        self.assert_statuses([(NS1, ADDR1, OK)], seen)
        self.assertEqual(
            {
                NS1: 'couldn\'t look up all of its addresses: no answer, '
                'timed out'
            },
            seen.nameserver_errors,
        )

        # it has none of its own, those in the glue are all there are
        seen, _, _, _ = self.observe(replies, 'resolver', RESOLVE)
        self.assert_statuses([(NS1, ADDR1, OK)], seen)
        self.assertEqual({}, seen.nameserver_errors)

    def test_some_addresses_unknown(self):
        # looking up the IPv6 addresses fails, those that are known are asked
        # and the error's noted, with and without glue
        answers = {
            **RESOLVE,
            (str(NS1), 'A'): [ADDR1],
            (str(NS1), 'AAAA'): dns.exception.Timeout(),
        }
        for glue in ({}, {str(NS1): [ADDR1]}):
            seen, _, _, _ = self.observe(
                {
                    (TLD, ZONE, 'NS'): dns_referral(ZONE, [str(NS1)], glue),
                    **signed_server(ADDR1, ns=(NS1,)),
                },
                'resolver',
                answers,
            )
            self.assert_statuses([(NS1, ADDR1, OK)], seen)
            self.assertEqual(
                {
                    NS1: 'couldn\'t look up all of its addresses: no answer, '
                    'timed out'
                },
                seen.nameserver_errors,
            )

    def test_apex_only_nameserver(self):
        # the zone's own NS records name ns3 too, which the parent doesn't
        # delegate to
        replies = {
            **TWO_GLUED,
            **signed_server(ADDR1, ns=(NS1, NS2, NS3)),
            **signed_server(ADDR2, ns=(NS1, NS2, NS3)),
        }
        # its address lookup fails
        seen, _, _, _ = self.observe(replies)
        self.assertEqual(
            {
                NS3: 'couldn\'t look up all of its addresses: no usable '
                'response from the servers for . to ns3.signed.tests. A'
            },
            seen.nameserver_errors,
        )

        # it has no addresses, its lookups say so
        replies.update(addresses(NS3))
        seen, _, _, _ = self.observe(replies)
        self.assertEqual({NS3: 'it has no addresses'}, seen.nameserver_errors)

        # it has one, it's asked too
        replies.update(addresses(NS3, '10.3.0.3'))
        replies.update(signed_server('10.3.0.3'))
        seen, _, _, _ = self.observe(replies)
        self.assertEqual({}, seen.nameserver_errors)
        self.assertEqual(
            [(NS1, True), (NS2, True), (NS3, False)],
            [(s.name, s.in_parent) for s in seen.servers],
        )
        self.assertEqual(OK, seen.servers[2].status)

    def chained(self, count):
        # the parent delegates to n0, each one's NS records name the one after
        # it and itself
        names = [
            dns.name.from_text(f'n{i:02d}.signed.tests.') for i in range(count)
        ]
        replies = delegated({names[0]: ['10.9.0.0']})
        for i, name in enumerate(names):
            replies.update(addresses(name, f'10.9.0.{i}'))
            replies.update(
                signed_server(f'10.9.0.{i}', ns=names[i : i + 2] + names[:1])
            )
        return names, replies

    def test_nameservers_of_nameservers(self):
        names, replies = self.chained(4)
        seen, servers, _, _ = self.observe(replies)
        self.assertEqual(
            [(name, name == names[0]) for name in names],
            [(s.name, s.in_parent) for s in seen.servers],
        )
        self.assertEqual({OK}, {s.status for s in seen.servers})
        self.assertEqual({}, seen.nameserver_errors)
        # each of them once
        soas = [a for _, a, _, rdtype in servers.asked if rdtype == 'SOA']
        self.assertEqual([f'10.9.0.{i}' for i in range(4)], soas)

    def test_too_many_nameservers(self):
        names, replies = self.chained(6)
        # the last two are both new to the fourth
        replies.update(signed_server('10.9.0.3', ns=names))
        for limit, left in ((6, []), (5, names[5:]), (4, names[4:])):
            with patch('octodns_dnssec_verify.observe.MAX_NAMESERVERS', limit):
                seen, _, _, _ = self.observe(replies)
            self.assertEqual(names[:limit], [s.name for s in seen.servers])
            self.assertEqual(
                {
                    name: f'it wasn\'t asked, the zone has more than {limit} '
                    'nameservers'
                    for name in left
                },
                seen.nameserver_errors,
            )

        # those in the delegation are all asked whatever their number
        with patch('octodns_dnssec_verify.observe.MAX_NAMESERVERS', 1):
            seen, _, _, _ = self.observe(
                {
                    **TWO_GLUED,
                    **signed_server(ADDR1, ns=(NS1, NS2, NS3)),
                    **signed_server(ADDR2),
                }
            )
        self.assertEqual([NS1, NS2], [s.name for s in seen.servers])
        self.assertEqual([NS3], list(seen.nameserver_errors))

    def test_no_ns_records(self):
        # a nameserver that has none of its own
        seen, _, _, _ = self.observe(
            {**delegated({NS1: [ADDR1]}), **signed_server(ADDR1, ns=())}
        )
        self.assert_statuses([(NS1, ADDR1, OK)], seen)
        self.assertEqual(Answer(), seen.servers[0].ns)

    def shared(
        self,
        parents,
        delegated=None,
        glue=None,
        apex=None,
        own=('ns.tests.',),
        replies=None,
        resolve=None,
        method='resolver',
    ):
        # The parent's nameservers, names to addresses, all have the zone with
        # own as its nameservers. The parent is delegated to delegated and has
        # apex in its own NS records, both are all of them if not given.
        names = list(parents)
        every = {
            (address, 'tests.', 'NS'): {
                'aa': True,
                'answer': [rrset('tests.', 'NS', *(apex or names))],
            }
            for addresses in parents.values()
            for address in addresses
        }
        for addresses in parents.values():
            for address in addresses:
                every.update(signed_server(address, ns=own))
        answers = {
            ('.', 'NS'): ['root.'],
            ('root.', 'A'): [ROOT],
            ('tests.', 'NS'): apex or names,
        }
        for name, addresses in parents.items():
            every[(ROOT, name, 'A')] = {
                'aa': True,
                'answer': [
                    rrset(name, 'A', *(a for a in addresses if ':' not in a))
                ],
            }
            every[(ROOT, name, 'AAAA')] = {'aa': True}
            for rdtype, v6 in (('A', False), ('AAAA', True)):
                found = [a for a in addresses if (':' in a) == v6]
                if found:
                    answers[(name, rdtype)] = found
        every[(ROOT, 'tests.', 'NS')] = dns_referral(
            'tests.', delegated or names, glue or {'ns.tests.': [TLD]}
        )
        # dnspython shuffles the records, the first server is to be asked first
        with patch('random.shuffle'):
            seen, servers, _, _ = self.observe(
                {**every, **(replies or {})},
                method,
                {**answers, **(resolve or {})},
            )
        self.assertTrue(seen.shared)
        return seen, [(a, name, r) for _, a, name, r in servers.asked]

    def assert_unseen(self, expected, seen):
        self.assertEqual(
            expected, [name.to_text() for name in seen.parent_errors]
        )
        self.assertTrue(seen.delegation_unseen)

    def refers(self, address):
        # what one of the parent's servers has that doesn't have the zone
        referral = dns_referral(ZONE, ['old.tests.'], {})
        return {(address, ZONE, r): referral for r in ('SOA', 'NS')}

    THREE = {
        'ns.tests.': [TLD],
        'nsb.tests.': ['10.8.0.2'],
        'nsc.tests.': ['10.8.0.3'],
    }

    def test_shared(self):
        # all of the parent's servers serve the zone, they count like its own
        ns, nsb, nsc = (dns.name.from_text(n) for n in self.THREE)
        for method in ('resolver', 'authoritative'):
            seen, _ = self.shared(self.THREE, method=method)
            self.assert_statuses(
                [(ns, TLD, OK), (nsb, '10.8.0.2', OK), (nsc, '10.8.0.3', OK)],
                seen,
            )
            self.assertEqual(
                [(True, False), (False, True), (False, True)],
                [(s.in_parent, s.of_parent) for s in seen.servers],
            )
            self.assertEqual({}, seen.parent_errors)
            self.assertFalse(seen.delegation_unseen)

        # by hand, each thing that isn't known
        known = Delegation(ns, [NS1], {}, True, [NS1], True, ADDR1)
        for delegation, unseen in (
            (known, False),
            (known._replace(shared=False, parent_delegated=False), False),
            (known._replace(parent_nameservers=()), True),
            (known._replace(parent_delegated=False), True),
            # who answered wasn't asked as one of the zone's
            (known._replace(answered_by=ADDR2), True),
        ):
            seen = ZoneObservation(
                ZONE,
                delegation=delegation,
                servers=(ServerObservation(NS1, ADDR1),),
            )
            self.assertEqual(unseen, seen.delegation_unseen, delegation)

    def test_shared_parent_names(self):
        # One that refers the zone elsewhere is only in the parent's own NS
        # records, or only in its delegation. With the resolver that has the
        # former, and neither.
        two = {n: self.THREE[n] for n in ('ns.tests.', 'nsb.tests.')}
        for kwargs in (
            {'delegated': ['ns.tests.'], 'method': 'authoritative'},
            {'delegated': ['ns.tests.']},
            {
                'delegated': ['ns.tests.'],
                'resolve': {('tests.', 'NS'): ['ns.tests.']},
            },
            {'apex': ['ns.tests.'], 'method': 'authoritative'},
            {'apex': ['ns.tests.']},
        ):
            seen, _ = self.shared(
                two, replies=self.refers('10.8.0.2'), **kwargs
            )
            self.assert_unseen(['nsb.tests.'], seen)
            (error,) = seen.parent_errors.values()
            self.assertIn('doesn\'t serve the zone', error)
            self.assertEqual({}, seen.nameserver_errors)
            self.assertEqual([TLD], [s.address for s in seen.servers])

        # the names in another server's are followed too
        seen, _ = self.shared(
            self.THREE,
            delegated=['ns.tests.'],
            apex=['ns.tests.', 'nsb.tests.'],
            replies={
                **self.refers('10.8.0.3'),
                ('10.8.0.2', 'tests.', 'NS'): {
                    'aa': True,
                    'answer': [rrset('tests.', 'NS', 'nsc.tests.')],
                },
            },
        )
        self.assert_unseen(['nsc.tests.'], seen)

        # what the parent is delegated to isn't known, or it can't be told what
        # it has itself
        seen, _ = self.shared(two, replies={(ROOT, 'tests.', 'NS'): None})
        self.assert_unseen([], seen)
        for reply in (
            None,
            {'aa': True},
            {'answer': [rrset('tests.', 'NS', 'ns.tests.')]},
            OSError('nope'),
        ):
            seen, _ = self.shared(
                two, replies={('10.8.0.2', 'tests.', 'NS'): reply}
            )
            self.assert_unseen(['nsb.tests.'], seen)

    def test_shared_parent_addresses(self):
        # Each of them counts: one that only the referral to the parent has,
        # one next to another that serves the zone, whether it refers it
        # elsewhere, refuses or doesn't answer
        other = '10.8.0.9'
        one = {'ns.tests.': [TLD]}
        both = {'ns.tests.': [TLD, other]}
        for kwargs in (
            {'parents': one, 'glue': both},
            {'parents': one, 'glue': both, 'method': 'authoritative'},
            {'parents': both},
        ):
            for replies in (
                self.refers(other),
                {(other, ZONE, 'SOA'): {'rcode': dns.rcode.REFUSED}},
                {(other, ZONE, 'SOA'): None},
            ):
                seen, _ = self.shared(replies=replies, **kwargs)
                self.assert_unseen(['ns.tests.'], seen)
                self.assertEqual(
                    [TLD, other], [s.address for s in seen.servers]
                )
        # they're fine when they serve it
        seen, _ = self.shared(
            one,
            glue=both,
            replies={
                **signed_server(other, ns=('ns.tests.',)),
                (other, 'tests.', 'NS'): {
                    'aa': True,
                    'answer': [rrset('tests.', 'NS', 'ns.tests.')],
                },
            },
        )
        self.assertFalse(seen.delegation_unseen)
        self.assertEqual([TLD, other], [s.address for s in seen.servers])

        # one that this host has no route to is set aside, that doesn't say
        # that it serves the zone
        seen, _ = self.shared(
            {'ns.tests.': [TLD, ADDR1_6]},
            replies={
                (ADDR1_6, ZONE, 'SOA'): OSError(errno.ENETUNREACH, 'nope')
            },
        )
        self.assertEqual([ADDR1_6], [s.address for s in seen.set_aside])
        self.assert_unseen(['ns.tests.'], seen)

        # there may be more, or there are none
        for resolve in (
            {('nsb.tests.', 'AAAA'): dns.exception.Timeout()},
            {('nsb.tests.', 'A'): dns.resolver.NoAnswer()},
        ):
            seen, _ = self.shared(
                {n: self.THREE[n] for n in ('ns.tests.', 'nsb.tests.')},
                resolve=resolve,
            )
            self.assert_unseen(['nsb.tests.'], seen)

        # another server has one that wasn't asked
        for name in ('ns.tests.', 'old.tests.'):
            seen, _ = self.shared(
                one,
                replies={
                    (TLD, 'tests.', 'NS'): {
                        'aa': True,
                        'answer': [rrset('tests.', 'NS', 'ns.tests.', name)],
                        'additional': [rrset(name, 'A', TLD, other)],
                    }
                },
            )
            self.assert_unseen([name], seen)

    def test_shared_in_both(self):
        # a nameserver of the parent that's in the zone's own NS records too
        own = ('ns.tests.', 'nsb.tests.')
        parents = {n: self.THREE[n] for n in own}
        for replies in (
            self.refers('10.8.0.2'),
            {('10.8.0.2', ZONE, 'SOA'): {'rcode': dns.rcode.REFUSED}},
            {('10.8.0.2', ZONE, 'SOA'): None},
        ):
            seen, _ = self.shared(parents, own=own, replies=replies)
            self.assertEqual(2, len(seen.servers))
            self.assertTrue(seen.servers[1].in_parent)
            self.assert_unseen(['nsb.tests.'], seen)

        # it's only in what another one has for the zone, it isn't asked twice
        seen, asked = self.shared(
            self.THREE,
            replies={
                **signed_server('10.8.0.3', ns=own),
                ('10.8.0.2', ZONE, 'SOA'): {'rcode': dns.rcode.REFUSED},
            },
        )
        self.assertEqual(
            [(TLD, OK), ('10.8.0.3', OK), ('10.8.0.2', LAME)],
            [(s.address, s.status) for s in seen.servers],
        )
        self.assert_unseen(['nsb.tests.'], seen)
        self.assertEqual(1, asked.count(('10.8.0.2', ZONE, 'SOA')))

    def test_shared_answered_by_another(self):
        # a server for the zone above the parent has the parent and the zone,
        # it's in neither's NS records
        seen, _, _, _ = self.observe(
            {
                (ROOT, 'tests.', 'NS'): {
                    'aa': True,
                    'answer': [rrset('tests.', 'NS', 'ns.tests.')],
                },
                (ROOT, ZONE, 'NS'): {
                    'aa': True,
                    'answer': [rrset(ZONE, 'NS', 'ns.tests.')],
                },
                (ROOT, 'ns.tests.', 'A'): {
                    'aa': True,
                    'answer': [rrset('ns.tests.', 'A', TLD)],
                },
                (ROOT, 'ns.tests.', 'AAAA'): {'aa': True},
                **signed_server(TLD, ns=('ns.tests.',)),
                (TLD, 'tests.', 'NS'): {
                    'aa': True,
                    'answer': [rrset('tests.', 'NS', 'ns.tests.')],
                },
            }
        )
        self.assertEqual(
            [(TLD, OK)], [(s.address, s.status) for s in seen.servers]
        )
        self.assertEqual({}, seen.parent_errors)
        self.assertEqual(ROOT, seen.delegation.answered_by)
        self.assertTrue(seen.delegation_unseen)

    def test_shared_limit(self):
        # all that are asked count, whatever they answered
        replies = {
            **signed_server('10.8.0.2', ns=('ns.tests.', NS3)),
            **self.refers('10.8.0.3'),
        }
        resolve = {(NS3.to_text(), 'A'): ['10.8.0.4']}
        target = 'octodns_dnssec_verify.observe.MAX_NAMESERVERS'
        for limit, unseen, left in (
            (4, ['nsc.tests.'], []),
            (3, ['nsc.tests.'], [NS3]),
            (2, ['nsc.tests.'], [NS3]),
            (1, ['nsb.tests.', 'nsc.tests.'], []),
        ):
            with patch(target, limit):
                seen, asked = self.shared(
                    self.THREE, replies=replies, resolve=resolve
                )
            self.assert_unseen(unseen, seen)
            self.assertEqual(left, list(seen.nameserver_errors))
            self.assertEqual(
                limit, len({a for a, name, r in asked if r == 'SOA'})
            )
            for name, error in seen.nameserver_errors.items():
                self.assertIn(f'more than {limit} nameservers', error)

    def test_no_route(self):
        # only what says that there's no route to the address counts
        for error, expected in (
            *(
                (OSError(number, 'nope'), True)
                for number in (
                    errno.EADDRNOTAVAIL,
                    errno.EAFNOSUPPORT,
                    errno.EHOSTUNREACH,
                    errno.ENETDOWN,
                    errno.ENETUNREACH,
                )
            ),
            *(
                (OSError(number, 'nope'), False)
                for number in (
                    errno.EACCES,
                    errno.ECONNREFUSED,
                    errno.ETIMEDOUT,
                )
            ),
            (OSError('nope'), False),
            (dns.exception.Timeout(), False),
        ):
            seen, _, _, _ = self.observe(
                {
                    **delegated({NS1: [ADDR1, ADDR1_6]}),
                    **signed_server(ADDR1, ns=(NS1,)),
                    (ADDR1_6, ZONE, 'SOA'): error,
                }
            )
            self.assertEqual(expected, seen.servers[1].no_route, error)
            self.assertEqual(
                'IPv6' if expected else None, seen.unreachable_family
            )

    def test_delegation_failures(self):
        # nothing answers
        seen, _, _, logs = self.observe({})
        self.assertIsNone(seen.delegation)
        self.assertEqual(
            'no usable response from the servers for . to tests. NS',
            str(seen.delegation_error),
        )
        self.assertIsNone(seen.not_delegated)
        self.assertFalse(seen.shared)
        self.assertEqual((), seen.servers)
        self.assertEqual({}, seen.nameserver_errors)
        self.assertEqual(
            'INFO:DnssecVerify:observe: zone=signed.tests., couldn\'t find '
            'the delegation: no usable response from the servers for . to '
            'tests. NS',
            logs[-1],
        )

        # the parent says it doesn't exist
        seen, _, _, logs = self.observe(
            {
                **to_tests(),
                (TLD, ZONE, 'NS'): {'aa': True, 'rcode': dns.rcode.NXDOMAIN},
            }
        )
        self.assertIsNone(seen.delegation)
        self.assertIsInstance(seen.not_delegated, NotDelegatedError)
        self.assertIs(seen.delegation_error, seen.not_delegated)
        self.assertFalse(seen.not_delegated.exists)
        self.assertEqual((), seen.servers)
        self.assertEqual(
            'INFO:DnssecVerify:observe: zone=signed.tests., not delegated: '
            'the authoritative servers for tests. say signed.tests. doesn\'t '
            'exist, it isn\'t delegated in public DNS',
            logs[-1],
        )


class TestBudget(ObserveTestCase):
    ran_out = 'the 10 seconds allowed for the zone ran out'

    def test_budget(self):
        budget = Budget(10)
        self.assertEqual(10, budget.check())
        self.clock.advance(9.5)
        self.assertEqual(0.5, budget.check())
        self.assertFalse(budget.exhausted)
        # it running out isn't what matters, giving up on something is
        self.clock.advance(1)
        self.assertEqual(0, budget.remaining())
        self.assertFalse(budget.exhausted)
        with self.assertRaises(BudgetExhaustedError) as ctx:
            budget.check()
        self.assertEqual(self.ran_out, str(ctx.exception))
        self.assertTrue(budget.exhausted)

    def test_default(self):
        self.assertEqual(ZONE_BUDGET, Budget().seconds)
        # a new one for each zone, however long the one before took
        replies = {**TWO_GLUED, **signed_server(ADDR1), **signed_server(ADDR2)}
        for _ in range(2):
            seen, servers, _, _ = self.observe(replies)
            self.assertFalse(seen.budget_exhausted)
            # the usual timeout applies
            self.assertEqual({3}, set(servers.timeouts))
            self.clock.advance(ZONE_BUDGET + 1)

    def test_before_any_query(self):
        budget = Budget(10)
        self.clock.advance(10)
        seen, servers, resolve_mock, _ = self.observe(TWO_GLUED, budget=budget)
        self.assertEqual([], servers.asked)
        resolve_mock.assert_not_called()
        self.assertIsNone(seen.delegation)
        self.assertIsInstance(seen.delegation_error, BudgetExhaustedError)
        self.assertEqual(self.ran_out, str(seen.delegation_error))
        # it's not known whether it's delegated
        self.assertIsNone(seen.not_delegated)
        self.assertTrue(seen.budget_exhausted)

    def test_during_delegation(self):
        # finding the delegation isn't interrupted, nothing's asked after it:
        # glue addresses are unchecked, and no nameserver's own are known
        budget = Budget(10)
        seen, servers, _, logs = self.observe(
            {
                **delegated({NS1: [ADDR1, ADDR1_6], ELSEWHERE: []}),
                **signed_server(ADDR1),
            },
            budget=budget,
            on_ask=lambda _: self.clock.advance(6),
        )
        self.assertEqual([ROOT, TLD], [a for _, a, _, _ in servers.asked])
        self.assertIsNotNone(seen.delegation)
        self.assertEqual(
            tuple(
                ServerObservation(
                    NS1, address, UNCHECKED, error=f'SOA query: {self.ran_out}'
                )
                for address in (ADDR1, ADDR1_6)
            ),
            seen.servers,
        )
        self.assertEqual(
            {
                name: f'couldn\'t look up all of its addresses: {self.ran_out}'
                for name in (ELSEWHERE, NS1)
            },
            seen.nameserver_errors,
        )
        self.assertTrue(seen.budget_exhausted)
        self.assertEqual(
            'INFO:DnssecVerify:observe: zone=signed.tests., ns1.signed.tests. '
            f'(fd00::3:1): unchecked, SOA query: {self.ran_out}',
            logs[-1],
        )

    def test_mid_zone(self):
        # each query takes a second and the resolver none: one for the
        # delegation, three for ns1's first address and one for its second,
        # then nothing's left for ns2, or ns3 from the zone's own NS records
        budget = Budget(5)
        answers = {**RESOLVE, (str(NS1), 'AAAA'): [ADDR1_6]}
        seen, servers, _, _ = self.observe(
            {
                (TLD, ZONE, 'NS'): dns_referral(
                    ZONE,
                    [str(NS1), str(NS2)],
                    {str(NS1): [ADDR1], str(NS2): [ADDR2]},
                ),
                **signed_server(ADDR1, ns=(NS1, NS2, NS3)),
                **signed_server(ADDR1_6),
                **signed_server(ADDR2),
            },
            'resolver',
            answers,
            budget=budget,
            on_ask=lambda _: self.clock.advance(1),
        )
        self.assert_statuses(
            [
                (NS1, ADDR1, OK),
                (NS1, ADDR1_6, UNCHECKED),
                (NS2, ADDR2, UNCHECKED),
            ],
            seen,
        )
        # what it answered in time is kept
        partial = seen.servers[1]
        self.assertIsNotNone(partial.soa.rrsig)
        self.assertIsNone(partial.dnskey)
        self.assertEqual(
            'DNSKEY query: the 5 seconds allowed for the zone ran out',
            partial.error,
        )
        self.assertIsNone(seen.servers[2].soa)
        self.assertEqual([NS2, NS3], list(seen.nameserver_errors))
        self.assertTrue(seen.budget_exhausted)
        self.assertNotIn(ADDR2, [a for _, a, _, _ in servers.asked])

    def test_timeout_shrinks(self):
        # each query takes 1.25 seconds, the one for the delegation first.
        # ns1 truncates, so it's asked over UDP and then TCP, and what's left
        # limits each query's timeout. It runs out between the two.
        seen, servers, _, _ = self.observe(
            {
                (TLD, ZONE, 'NS'): dns_referral(
                    ZONE, [str(NS1)], {str(NS1): [ADDR1]}
                ),
                **signed_server(ADDR1, tc=True),
            },
            'resolver',
            RESOLVE,
            budget=Budget(5),
            on_ask=lambda _: self.clock.advance(1.25),
        )
        self.assertEqual(
            [
                ('udp', TLD, ZONE, 'NS'),
                ('udp', ADDR1, ZONE, 'SOA'),
                ('tcp', ADDR1, ZONE, 'SOA'),
                ('udp', ADDR1, ZONE, 'DNSKEY'),
            ],
            servers.asked,
        )
        self.assertEqual([3, 3, 2.5, 1.25], servers.timeouts)
        self.assertEqual(UNCHECKED, seen.servers[0].status)
        self.assertIsNotNone(seen.servers[0].soa)

    def test_timeouts(self):
        # a server that doesn't answer within the usual timeout has failed,
        # even when that's the last of the time. One that wasn't given that
        # long hasn't.
        replies = {
            (TLD, ZONE, 'NS'): dns_referral(ZONE, [str(NS1)], {}),
            (ADDR2, ZONE, 'SOA'): dns.exception.Timeout(),
        }
        answers = {**RESOLVE, (str(NS1), 'A'): [ADDR2]}
        for seconds, status, error, exhausted in (
            (6, NO_ANSWER, 'no answer, timed out', False),
            (5, UNCHECKED, 'the 5 seconds allowed for the zone ran out', True),
        ):
            seen, servers, _, _ = self.observe(
                replies,
                'resolver',
                answers,
                budget=Budget(seconds),
                on_ask=self.clock.advance,
            )
            self.assertEqual([3, seconds - 3], servers.timeouts)
            self.assertEqual(status, seen.servers[0].status)
            self.assertEqual(f'SOA query: {error}', seen.servers[0].error)
            self.assertEqual(exhausted, seen.budget_exhausted)


class TestUnreachableFamily(TestCase):
    def seen(self, *servers):
        return ZoneObservation(
            ZONE,
            servers=tuple(
                ServerObservation(
                    name, address, status, no_route=status == UNREACHABLE
                )
                for name, address, status in servers
            ),
        )

    def test_set_aside(self):
        ok = (NS1, ADDR1, OK), (NS2, ADDR2, OK)
        away1, away2 = (
            (NS1, 'fd00::1', UNREACHABLE),
            (NS2, 'fd00::2', UNREACHABLE),
        )
        for servers, family, aside in (
            (ok, None, []),
            ((*ok, away1, away2), 'IPv6', ['fd00::1', 'fd00::2']),
            # the second nameserver has no other address, or it didn't answer
            ((ok[0], away1, away2), 'IPv6', ['fd00::1']),
            (
                (ok[0], (NS2, ADDR2, NO_ANSWER), away1, away2),
                'IPv6',
                ['fd00::1'],
            ),
            # some of that kind can be reached, whether or not they answer
            ((*ok, away1, (NS2, 'fd00::2', OK)), None, []),
            ((*ok, away1, (NS2, 'fd00::2', NO_ANSWER)), None, []),
            # or it isn't known
            ((*ok, away1, (NS2, 'fd00::2', UNCHECKED)), None, []),
            # nothing else answered
            ((away1, away2), None, []),
            (((NS1, ADDR1, NO_ANSWER), away1), None, []),
            # the other way around
            (
                ((NS1, ADDR1, UNREACHABLE), (NS1, 'fd00::1', OK)),
                'IPv4',
                [ADDR1],
            ),
        ):
            seen = self.seen(*servers)
            self.assertEqual(family, seen.unreachable_family, servers)
            self.assertEqual(aside, [s.address for s in seen.set_aside])


class TestTypes(ObserveTestCase):
    def test_by_hand(self):
        # what can be left out, and that their fields can't be set
        server = ServerObservation(NS1, ADDR1)
        self.assertEqual(OK, server.status)
        self.assertTrue(server.in_parent)
        zone = ZoneObservation(ZONE, servers=(server,))
        self.assertEqual({}, zone.nameserver_errors)
        self.assertFalse(zone.shared)
        for thing, name in (
            (server, 'status'),
            (zone, 'servers'),
            (Answer(), 'rrset'),
        ):
            with self.assertRaises(FrozenInstanceError):
                setattr(thing, name, None)

    def test_nameserver_errors_read_only(self):
        for zone in (
            # made by hand, as when the delegation isn't found
            ZoneObservation(ZONE),
            # nothing answers, neither for the delegation
            self.observe({})[0],
            # nor for its nameserver's addresses
            self.observe(delegated({NS1: []}))[0],
        ):
            with self.assertRaises(TypeError):
                zone.nameserver_errors[NS2] = 'changed'
            self.assertNotIn(NS2, zone.nameserver_errors)
