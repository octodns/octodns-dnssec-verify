#
#
#

from collections import Counter
from dataclasses import FrozenInstanceError, replace
from importlib.util import find_spec
from itertools import combinations_with_replacement, product
from unittest import SkipTest, TestCase
from unittest.mock import patch

import dns.exception
import dns.name
from cryptography.hazmat.primitives.asymmetric import ec

# this imports dns.dnssec too, without the warnings that it gives
from helpers import (
    DNSKEY_RRSIG_KSK,
    KSK_TEXT,
    SOA_RRSIG_ZSK,
    ds_for,
    lookalike_keys,
    make_dnskey,
    make_key,
    sign,
)

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')

from observations import (
    ADDR2,
    DAY,
    DSA,
    EXPIRATION,
    GOST_DS,
    INCEPTION,
    KSK_DS,
    NOW,
    NS1,
    NS2,
    WRONG_SHA256,
    WRONG_SHA384,
    ZONE,
    ZSK_DS,
    fixed,
    server,
    signed_server,
)
from oracle import BOGUS, POLICIES
from oracle import SECURE as ORACLE_SECURE
from oracle import look

from octodns_dnssec_verify import verdict as verdict_module
from octodns_dnssec_verify.checks import (
    FAMILY_UNREACHABLE,
    LEFTOVER,
    PROBLEM,
    SHA1_DIGEST,
)
from octodns_dnssec_verify.lookup import Delegation, NotDelegatedError
from octodns_dnssec_verify.observe import (
    LAME,
    NO_ANSWER,
    UNCHECKED,
    UNREACHABLE,
    Answer,
    ZoneObservation,
)
from octodns_dnssec_verify.validate import (
    CHECK_LIMIT,
    DNSKEY_SIGNATURE,
    DS_DIGEST_TYPE,
    DS_UNKNOWN,
    FORBIDDEN_ALGORITHM,
    INSECURE,
    MAX_SIGNATURES,
    NO_DS,
    NO_MATCHING_KEY,
    NO_USABLE_DS,
    NOT_ANSWERED,
    SIGNATURE_UNVERIFIABLE,
    UNKNOWN_DIGEST_TYPE,
    UNSIGNED,
    UNSUPPORTED_ALGORITHM,
    VALIDATES,
    ServerFacts,
    ZoneFacts,
    soa_signatures,
)
from octodns_dnssec_verify.verdict import (
    ALGORITHM_NOT_SIGNED,
    BROKEN,
    DELEGATION_UNKNOWN,
    DS_WITHOUT_DELEGATION,
    EXPIRES_SOON,
    FAILS_ON_ALL,
    FAILS_ON_SOME,
    INCOMPLETE,
    KEYS_NOT_SHARED,
    NO_CANDIDATES,
    NOT_DELEGATED,
    PENDING,
    SECURE,
    SHARED_DELEGATION,
    STRONGEST_FAILS,
    UNDELEGATED,
    UNUSABLE_DS,
    UNVERIFIED,
    evaluate,
)

PARENT = dns.name.from_text('tests.')
NS3 = dns.name.from_text('ns3.signed.tests.')
KSK_SHA1 = ds_for(ZONE, fixed(KSK_TEXT), 1)
SHA1_ALGORITHM_DS = f'1234 5 2 {"ab" * 32}'


def ns2(**kwargs):
    return server(**{'name': NS2, 'address': ADDR2, **kwargs})


def unsigned(**kwargs):
    return server(**{'soa_rrsigs': (), 'dnskey': Answer(), **kwargs})


def failed(status=NO_ANSWER, **kwargs):
    nothing = {'soa': None, 'dnskey': None, 'ns': None, 'error': 'it failed'}
    return ns2(**{'status': status, **nothing, **kwargs})


def too_many(rrsig, start):
    # more signatures than are checked, only the first one checks out
    return (
        rrsig,
        *(
            rrsig.replace(start, f'{start[:-2]}{i:02d}')
            for i in range(MAX_SIGNATURES)
        ),
    )


def signed_often(soa, key, more=0):
    # with as many more signatures by a key as are checked, and then some, all
    # of them good
    more = [
        sign(soa.rrset, key, INCEPTION, EXPIRATION - i)
        for i in range(MAX_SIGNATURES + more)
    ]
    return server(
        soa_rrsigs=(*(r.to_text() for r in soa.rrsig or ()), *more)
    ).soa


def look_up(*servers, parent_ds=(KSK_DS,), now=NOW, candidates=None, **kwargs):
    # both nameservers fine unless given
    observation = ZoneObservation(
        ZONE,
        **{
            'servers': servers or (server(), ns2()),
            'delegation': Delegation(PARENT, [NS1, NS2], {}, False),
            **kwargs,
        },
    )
    return evaluate(observation, parent_ds, now, candidates)


def no_cryptography():
    # stands in for cryptography that can't check any signature
    return patch(
        'dns.dnssec.validate_rrsig',
        side_effect=dns.dnssec.UnsupportedAlgorithm(),
    )


class TestVerdict(TestCase):
    def assert_verdict(self, status, reasons, checks, found):
        verdict = found.verdict
        self.assertEqual((status, reasons), (verdict.status, verdict.reasons))
        self.assertEqual(checks, {f.check for f in verdict.findings})
        # they're what was found, in that order
        self.assertEqual(
            [f for f in found.findings if f in verdict.findings],
            list(verdict.findings),
        )

    def test_secure(self):
        found = look_up()
        self.assert_verdict(SECURE, (), {'chain'}, found)
        self.assertTrue(found.facts.complete)
        self.assertIsNone(found.first_ds)
        with self.assertRaises(FrozenInstanceError):
            found.verdict.status = BROKEN
        # one that every validator disregards is no matter
        found = look_up(parent_ds=(KSK_DS, KSK_SHA1))
        self.assert_verdict(SECURE, (), {'chain'}, found)

    def test_secure_with_reasons(self):
        # validators don't use those algorithms, so it's still secure
        checks = {'chain', 'parent-ds-keys', 'parent-ds-digest'}
        for ds in (SHA1_ALGORITHM_DS, ds_for(ZONE, DSA)):
            found = look_up(parent_ds=(KSK_DS, ds))
            self.assert_verdict(SECURE, (UNUSABLE_DS,), checks, found)
            # that doesn't matter next to something that isn't known
            found = look_up(server(), failed(), parent_ds=(KSK_DS, ds))
            self.assert_verdict(
                UNVERIFIED, (INCOMPLETE,), {'nameservers-answer'}, found
            )

    def test_strongest_fails(self):
        # there are validators that only use that one
        limited = server(soa_rrsigs=too_many(SOA_RRSIG_ZSK, 'XYjGHIp2'))
        for servers, parent_ds in (
            ((), (KSK_DS, WRONG_SHA384)),
            ((), (KSK_DS, GOST_DS, WRONG_SHA384)),
            # whether or not the others are known to validate it
            ((limited, ns2()), (KSK_DS, WRONG_SHA384)),
            ((server(), failed()), (KSK_DS, WRONG_SHA384)),
        ):
            found = look_up(*servers, parent_ds=parent_ds)
            self.assertEqual(
                (BROKEN, (STRONGEST_FAILS,)),
                (found.verdict.status, found.verdict.reasons),
            )
            self.assertEqual(
                {'chain', 'parent-ds-keys'},
                {f.check for f in found.verdict.findings},
            )

    def test_keys_not_shared(self):
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        ds = ds_for(ZONE, ksk)
        first = signed_server((ksk, z1), (ksk,), (z1,))
        second = signed_server((ksk, z2), (ksk,), (z2,), name=NS2)
        checks = {'dnskey-consistent'}
        found = look_up(first, second, parent_ds=(ds,))
        self.assert_verdict(UNVERIFIED, (KEYS_NOT_SHARED,), checks, found)
        found = look_up(first, second, parent_ds=())
        self.assert_verdict(
            PENDING, (KEYS_NOT_SHARED,), {'parent-ds', *checks}, found
        )
        # it's no matter when they differ in keys that aren't used, or when
        # each has the other's
        spare = signed_server((ksk, z1, z2), (ksk,), (z1,), name=NS2)
        other = signed_server((ksk, z1, z2), (ksk,), (z2,), name=NS2)
        for servers in ((first, spare), (spare, other)):
            found = look_up(*servers, parent_ds=(ds,))
            self.assert_verdict(SECURE, (), {'chain'}, found)
            found = look_up(*servers, parent_ds=())
            self.assert_verdict(PENDING, (), {'parent-ds'}, found)

    def test_keys_not_shared_own_unverifiable(self):
        # The first one's signature can't be checked with its own keys, that
        # the other one doesn't have the key isn't told as well
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        validate_rrsig = dns.dnssec.validate_rrsig

        def check(rrset_, rrsig, keys, now):
            if rrsig.key_tag == dns.dnssec.key_id(z1[1]):
                raise dns.dnssec.UnsupportedAlgorithm()
            validate_rrsig(rrset_, rrsig, keys, now=now)

        with patch('dns.dnssec.validate_rrsig', check):
            found = look_up(
                signed_server((ksk, z1, z2), (ksk,), (z1,)),
                signed_server((ksk, z2), (ksk,), (z2,), name=NS2),
                parent_ds=(ds_for(ZONE, ksk),),
            )
        self.assertEqual(
            (UNVERIFIED, (SIGNATURE_UNVERIFIABLE,)),
            (found.verdict.status, found.verdict.reasons),
        )

    def test_keys_not_shared_same_tag(self):
        # what the other one serves in place of the key has its key tag and
        # algorithm, it isn't that key
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        ds = ds_for(ZONE, ksk)
        lookalikes = [(None, key) for key in lookalike_keys(z1, 4)]
        first = signed_server((ksk, z1), (ksk,), (z1,))
        for keys, reasons in (
            ((z2, lookalikes[0]), (KEYS_NOT_SHARED,)),
            # next to it, that's no matter
            ((z1, z2, lookalikes[0]), ()),
            # unless there are so many that resolvers may not try them all
            ((z1, z2, *lookalikes[:2]), (CHECK_LIMIT,)),
        ):
            second = signed_server((ksk, *keys), (ksk,), (z2,), name=NS2)
            # its own is fine with either's keys
            first_ = replace(
                first, dnskey=signed_server((ksk, z1, z2), (ksk,), ()).dnskey
            )
            found = look_up(first_, second, parent_ds=(ds,))
            self.assertEqual(
                (UNVERIFIED if reasons else SECURE, reasons),
                (found.verdict.status, found.verdict.reasons),
            )

    def test_three_key_sets(self):
        # only the first server's SOA record with the keys of the last one
        # isn't fine
        ksk, z1, z2, z3 = make_key(), *(make_key(flags=256) for _ in range(3))
        servers = [
            signed_server((ksk, *keys), (ksk,), (signer,), name=name)
            for name, keys, signer in (
                (NS1, (z1,), z1),
                (NS2, (z1, z2), ksk),
                (NS3, (z3,), ksk),
            )
        ]
        ds = ds_for(ZONE, ksk)
        found = look_up(*servers, parent_ds=(ds,))
        self.assert_verdict(
            UNVERIFIED, (KEYS_NOT_SHARED,), {'dnskey-consistent'}, found
        )
        found = look_up(*servers, parent_ds=(), candidates=(ds,))
        self.assertEqual(
            (PENDING, (KEYS_NOT_SHARED,)),
            (found.verdict.status, found.verdict.reasons),
        )
        self.assertEqual(
            [(KEYS_NOT_SHARED, NS1, NS3)],
            [
                (
                    b.reason,
                    b.server.observation.name,
                    b.keys_from.observation.name,
                )
                for b in found.first_ds.blockers
            ],
        )

    def cached_limit(self):
        # the first server's SOA record has one signature by the key that it
        # serves and as many as are checked by one that only the other serves
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        first = signed_server((ksk, z1), (ksk,), (z1,))
        first = replace(first, soa=signed_often(first.soa, z2))
        second = signed_server((ksk, z1, z2), (ksk,), (z1,), name=NS2)
        return ksk, first, second

    def test_cached_limit(self):
        ksk, first, second = self.cached_limit()
        ds = ds_for(ZONE, ksk)
        found = look_up(first, second, parent_ds=(ds,))
        self.assertEqual(VALIDATES, found.facts.strongest_digest)
        self.assertEqual(
            (UNVERIFIED, (CHECK_LIMIT,)),
            (found.verdict.status, found.verdict.reasons),
        )
        found = look_up(first, second, parent_ds=(), candidates=(ds,))
        self.assertEqual(
            (PENDING, (CHECK_LIMIT,)),
            (found.verdict.status, found.verdict.reasons),
        )
        self.assertEqual(
            [(CHECK_LIMIT, None, NS1, NS2)],
            [
                (
                    b.reason,
                    b.ds,
                    b.server.observation.name,
                    b.keys_from.observation.name,
                )
                for b in found.first_ds.blockers
            ],
        )

    def test_cached_limit_not_signed(self):
        # the same without the signature by the key that it serves, that's
        # another thing in the way
        ksk, z2 = make_key(), make_key(flags=256)
        first = signed_server((ksk,), (ksk,), ())
        soa = server(soa_rrsigs=()).soa
        first = replace(first, soa=signed_often(soa, z2, 1))
        second = signed_server((ksk, z2), (ksk,), (ksk,), name=NS2)
        found = look_up(
            first, second, parent_ds=(), candidates=(ds_for(ZONE, ksk),)
        )
        self.assertEqual(
            (PENDING, {CHECK_LIMIT, 'soa-signature', 'signature-validity'}),
            (found.verdict.status, {*found.verdict.reasons}),
        )
        self.assertEqual(
            [(ALGORITHM_NOT_SIGNED, None), (CHECK_LIMIT, NS2)],
            [
                (b.reason, b.keys_from and b.keys_from.observation.name)
                for b in found.first_ds.blockers
            ],
        )

    def test_key_sets_once(self):
        # a server's signatures are only checked once with the same keys
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        first = signed_server((ksk, z1, z2), (ksk,), (z1,))
        second = signed_server((ksk, z1), (ksk,), (z1,), name=NS2)
        servers = [replace(first, address=f'10.3.1.{i}') for i in range(5)]
        servers += [replace(second, address=f'10.3.2.{i}') for i in range(5)]
        with patch(
            'octodns_dnssec_verify.verdict.soa_signatures', wraps=soa_signatures
        ) as mock:
            found = look_up(*servers, parent_ds=(ds_for(ZONE, ksk),))
        self.assertEqual(SECURE, found.verdict.status)
        self.assertEqual(10, mock.call_count)

    def test_shared_delegation(self):
        # what the parent has for the zone wasn't seen
        shared = {'delegation': Delegation(PARENT, [NS1], {}, True)}
        found = look_up(server(), **shared)
        self.assert_verdict(
            UNVERIFIED, (SHARED_DELEGATION,), {'delegation'}, found
        )
        found = look_up(server(), parent_ds=(), **shared)
        self.assert_verdict(
            PENDING, (SHARED_DELEGATION,), {'parent-ds', 'delegation'}, found
        )

    def test_family_unreachable(self):
        away = {'status': UNREACHABLE, 'no_route': True}
        first = failed(name=NS1, address='fd00::1', **away)
        second = failed(address='fd00::2', **away)
        found = look_up(server(), ns2(), first, second)
        self.assert_verdict(
            SECURE,
            (FAMILY_UNREACHABLE,),
            {'chain', 'nameservers-answer'},
            found,
        )
        # next to anything else
        found = look_up(
            server(),
            ns2(),
            first,
            second,
            parent_ds=(KSK_DS, SHA1_ALGORITHM_DS),
        )
        self.assertEqual(
            (SECURE, (UNUSABLE_DS, FAMILY_UNREACHABLE)),
            (found.verdict.status, found.verdict.reasons),
        )
        third = failed(name=NS3, address='10.3.0.9')
        found = look_up(server(), ns2(), first, second, third)
        self.assertEqual(
            (UNVERIFIED, (INCOMPLETE, FAMILY_UNREACHABLE)),
            (found.verdict.status, found.verdict.reasons),
        )
        found = look_up(
            server(), ns2(), first, second, parent_ds=(), candidates=(KSK_DS,)
        )
        self.assert_verdict(
            PENDING,
            (FAMILY_UNREACHABLE,),
            {'parent-ds', 'nameservers-answer'},
            found,
        )
        self.assertIsNone(found.verdict.closest)
        # it's only told next to it
        self.assertTrue(found.first_ds.go)
        self.assertEqual((FAMILY_UNREACHABLE,), found.first_ds.notes)
        self.assertEqual(
            (), look_up(parent_ds=(), candidates=(KSK_DS,)).first_ds.notes
        )
        # whatever the status is
        not_delegated = NotDelegatedError('nope', PARENT, True)
        plain = (unsigned(), unsigned(name=NS2, address=ADDR2))
        both = (server(), ns2())
        for servers, kwargs, status, reasons in (
            (both, {'parent_ds': None}, UNVERIFIED, (DS_UNKNOWN,)),
            (
                both,
                {'delegation': None, 'delegation_error': Exception('nope')},
                UNVERIFIED,
                (DELEGATION_UNKNOWN,),
            ),
            (both, {'parent_ds': (WRONG_SHA256,)}, BROKEN, (FAILS_ON_ALL,)),
            (
                (server(), plain[1]),
                {'parent_ds': (KSK_DS,)},
                BROKEN,
                (FAILS_ON_SOME,),
            ),
            (
                both,
                {'parent_ds': (KSK_DS, WRONG_SHA384)},
                BROKEN,
                (STRONGEST_FAILS,),
            ),
            (
                both,
                {'parent_ds': (SHA1_ALGORITHM_DS,)},
                INSECURE,
                (NO_USABLE_DS,),
            ),
            (plain, {'parent_ds': ()}, INSECURE, (NO_DS,)),
            (
                both,
                {'delegation': None, 'delegation_error': not_delegated},
                UNDELEGATED,
                (DS_WITHOUT_DELEGATION,),
            ),
        ):
            without = look_up(*servers, **kwargs).verdict
            self.assertEqual(
                (status, reasons), (without.status, without.reasons)
            )
            found = look_up(*servers, first, second, **kwargs).verdict
            self.assertEqual(
                (status, (*reasons, FAMILY_UNREACHABLE)),
                (found.status, found.reasons),
            )
            # there's no such check without a delegation, there are no servers
            # then unless they're made up like here
            linked = {f.check for f in found.findings}
            self.assertEqual(
                status != UNVERIFIED or DS_UNKNOWN in reasons,
                'nameservers-answer' in linked,
            )
            self.assertEqual(
                {f.check for f in without.findings},
                linked - {'nameservers-answer'},
            )
        # a nameserver without another address
        found = look_up(server(), first, second)
        self.assert_verdict(
            UNVERIFIED,
            (INCOMPLETE, FAMILY_UNREACHABLE),
            {'nameservers-answer'},
            found,
        )
        found = look_up(
            server(), first, second, parent_ds=(), candidates=(KSK_DS,)
        )
        self.assertFalse(found.first_ds.go)
        self.assertEqual(
            [(NOT_ANSWERED, 'fd00::2')],
            [
                (b.reason, b.server.observation.address)
                for b in found.first_ds.blockers
                if b.server is not None
            ],
        )

    def test_incomplete(self):
        for servers, kwargs in (
            *(
                ((server(), failed(status)), {})
                for status in (NO_ANSWER, LAME, UNREACHABLE, UNCHECKED)
            ),
            # another address of one that answered, and only NS records missing
            ((server(), ns2(), failed(address='10.3.0.3')), {}),
            ((server(), ns2(ns=None, status=NO_ANSWER)), {}),
            ((), {'nameserver_errors': {NS3: 'it has no addresses'}}),
        ):
            found = look_up(*servers, **kwargs)
            self.assert_verdict(
                UNVERIFIED, (INCOMPLETE,), {'nameservers-answer'}, found
            )
        self.assertEqual(
            (INCOMPLETE,), look_up(budget_exhausted=True).verdict.reasons
        )

    def test_broken(self):
        for servers, parent_ds, reason in (
            ((), (WRONG_SHA256,), FAILS_ON_ALL),
            ((unsigned(),), (KSK_DS,), FAILS_ON_ALL),
            ((server(), unsigned(name=NS2)), (KSK_DS,), FAILS_ON_SOME),
            # one that wasn't checked makes no difference
            ((failed(), unsigned()), (KSK_DS,), FAILS_ON_ALL),
        ):
            found = look_up(*servers, parent_ds=parent_ds)
            self.assertEqual(
                (BROKEN, (reason,)),
                (found.verdict.status, found.verdict.reasons),
            )
            self.assertEqual(
                {PROBLEM}, {f.status for f in found.verdict.findings}
            )
            self.assertIn('chain', {f.check for f in found.verdict.findings})

    def test_undelegated(self):
        for exists, parent_ds, reasons in (
            (True, (), ()),
            (True, None, ()),
            (True, (KSK_DS,), (DS_WITHOUT_DELEGATION,)),
            (False, None, ()),
        ):
            found = look_up(
                parent_ds=parent_ds,
                servers=(),
                delegation=None,
                delegation_error=NotDelegatedError('nope', PARENT, exists),
                candidates=(KSK_DS,),
            )
            self.assert_verdict(
                UNDELEGATED, reasons, {'delegation', 'parent-ds'}, found
            )
            # a name that doesn't exist has no DS, whatever that lookup said
            self.assertEqual(
                exists and parent_ds is None, found.facts.ds is None
            )
            if found.first_ds is not None:
                self.assertIn(
                    NOT_DELEGATED, [b.reason for b in found.first_ds.blockers]
                )

    def test_unverified(self):
        nothing = {
            'servers': (),
            'delegation': None,
            'delegation_error': dns.exception.DNSException('it broke'),
        }
        for servers, kwargs, reasons, checks in (
            ((), nothing, (DELEGATION_UNKNOWN,), {'delegation'}),
            ((), {'parent_ds': None}, (DS_UNKNOWN,), {'parent-ds'}),
            (
                (),
                {'parent_ds': None, **nothing},
                (DELEGATION_UNKNOWN, DS_UNKNOWN),
                {'delegation', 'parent-ds'},
            ),
            ((failed(),), {}, (NOT_ANSWERED,), {'nameservers-answer'}),
            # that there's no DS or none that's used doesn't make up for it
            (
                (failed(),),
                {'parent_ds': ()},
                (NOT_ANSWERED,),
                {'nameservers-answer'},
            ),
            (
                (failed(),),
                {'parent_ds': (SHA1_ALGORITHM_DS,)},
                (NOT_ANSWERED,),
                {'nameservers-answer'},
            ),
        ):
            self.assert_verdict(
                UNVERIFIED, reasons, checks, look_up(*servers, **kwargs)
            )

    def test_unverified_chain(self):
        checks = {'chain', 'parent-ds-keys', 'parent-ds-digest'}
        limited = server(soa_rrsigs=too_many(SOA_RRSIG_ZSK, 'XYjGHIp2'))
        for servers, parent_ds, reasons in (
            ((), (GOST_DS,), (DS_DIGEST_TYPE,)),
            # those that use any digest type do validate it
            ((), (KSK_DS, GOST_DS), (DS_DIGEST_TYPE,)),
            ((limited, ns2()), (KSK_DS,), (CHECK_LIMIT,)),
        ):
            found = look_up(*servers, parent_ds=parent_ds)
            self.assert_verdict(UNVERIFIED, reasons, checks, found)
        with no_cryptography():
            found = look_up()
        self.assert_verdict(
            UNVERIFIED,
            (SIGNATURE_UNVERIFIABLE,),
            {*checks, 'dnskey-signature', 'soa-signature'},
            found,
        )

    def test_insecure(self):
        found = look_up(unsigned(), unsigned(name=NS2), parent_ds=())
        self.assert_verdict(
            INSECURE, (NO_DS,), {'parent-ds', 'nameservers-signed'}, found
        )
        # signed or not
        for servers in ((), (unsigned(),)):
            found = look_up(*servers, parent_ds=(SHA1_ALGORITHM_DS,))
            self.assertEqual(
                (INSECURE, (NO_USABLE_DS,)),
                (found.verdict.status, found.verdict.reasons),
            )
            self.assertIn('chain', {f.check for f in found.verdict.findings})

    def test_pending(self):
        old = SOA_RRSIG_ZSK.replace('20260131', '20260105')
        for servers, now, reasons in (
            ((), NOW, ()),
            # one that's left over isn't in the way
            ((server(soa_rrsigs=(SOA_RRSIG_ZSK, old)),), NOW, ()),
            ((server(), unsigned(name=NS2)), NOW, ('nameservers-signed',)),
            (
                (server(soa_rrsigs=(SOA_RRSIG_ZSK.replace('XY', 'XZ'),)),),
                NOW,
                ('soa-signature', 'signature-validity'),
            ),
            ((), EXPIRATION + 1, ('signature-validity',)),
            ((), EXPIRATION - DAY, ('signature-validity',)),
            ((server(), failed()), NOW, (INCOMPLETE,)),
            (
                (server(soa_rrsigs=too_many(SOA_RRSIG_ZSK, 'XYjGHIp2')),),
                NOW,
                (CHECK_LIMIT,),
            ),
        ):
            found = look_up(*servers, parent_ds=(), now=now)
            self.assertEqual(PENDING, found.verdict.status)
            self.assertEqual(set(reasons), set(found.verdict.reasons))
            checks = {f.check for f in found.verdict.findings}
            self.assertLessEqual(
                {'parent-ds', *reasons} - {INCOMPLETE, CHECK_LIMIT}, checks
            )
        # no DS record works for both the DNSKEY and the SOA records
        k13, z13, z8 = make_key(), make_key(flags=256), make_key(8, flags=256)
        checks = {'parent-ds', 'dnskey-signature', 'soa-signature'}
        observed = signed_server((k13, z8), (k13,), (z8,))
        found = look_up(observed, parent_ds=())
        self.assert_verdict(PENDING, (ALGORITHM_NOT_SIGNED,), checks, found)
        # nor with the keys of another server
        other = signed_server((k13, z13, z8), (k13,), (z13, z8), name=NS2)
        found = look_up(other, parent_ds=())
        self.assert_verdict(PENDING, (), {'parent-ds'}, found)
        z = make_key(flags=256)
        found = look_up(
            signed_server((k13, z, z8), (k13,), (z, z8)), other, parent_ds=()
        )
        self.assert_verdict(PENDING, (ALGORITHM_NOT_SIGNED,), checks, found)
        # each server has one, together they don't, with the same keys
        k13, z13 = make_key(), make_key(flags=256)
        k8, z8 = make_key(8), make_key(8, flags=256)
        keys = (k13, z13, k8, z8)
        found = look_up(
            signed_server(keys, (k13, k8), (z13,)),
            signed_server(keys, (k13, k8), (z8,), name=NS2),
            parent_ds=(),
            candidates=(ds_for(ZONE, k13), ds_for(ZONE, k8)),
        )
        self.assert_verdict(PENDING, (ALGORITHM_NOT_SIGNED,), checks, found)
        self.assertFalse(found.first_ds.go)
        # no key signs the DNSKEY records on both
        a, b, z = make_key(), make_key(), make_key(flags=256)
        found = look_up(
            signed_server((a, b, z), (a,), (z,)),
            signed_server((a, b, z), (b,), (z,), name=NS2),
            parent_ds=(),
        )
        self.assert_verdict(
            PENDING,
            (NO_MATCHING_KEY,),
            {'parent-ds', 'dnskey-consistent', 'dnskey-signature'},
            found,
        )
        # the one that does has another algorithm than the SOA records, whose
        # algorithm has another one on each
        key13, *own = make_key(), make_key(8), make_key(8)
        for shared in (False, True):
            found = look_up(
                *(
                    signed_server(
                        (key13, *own) if shared else (key13, key8),
                        (key13, key8),
                        (key8,),
                        name=name,
                    )
                    for name, key8 in zip((NS1, NS2), own)
                ),
                parent_ds=(),
            )
            for key in (key13, *own):
                first = verdict_module.first_ds(
                    found.facts, (ds_for(ZONE, key),)
                )
                self.assertFalse(first.go)
            self.assertEqual(PENDING, found.verdict.status)
            self.assertTrue(
                {ALGORITHM_NOT_SIGNED, NO_MATCHING_KEY}
                & {*found.verdict.reasons},
                found.verdict.reasons,
            )
        # there's a key and an algorithm, but not for long, and there's
        # another algorithm that isn't expiring
        both = signed_server(keys, (k13,), (z13, z8))
        soa = both.soa.rrset
        both = replace(
            both,
            soa=server(
                soa_rrsigs=(
                    sign(soa, z13, INCEPTION, NOW + DAY),
                    sign(soa, z8, INCEPTION, EXPIRATION),
                )
            ).soa,
        )
        found = look_up(both, parent_ds=(), candidates=(ds_for(ZONE, k13),))
        self.assert_verdict(
            PENDING,
            ('signature-validity',),
            {'parent-ds', 'signature-validity'},
            found,
        )
        self.assertEqual(
            [EXPIRES_SOON], [b.reason for b in found.first_ds.blockers]
        )
        # with the keys of the second server the first one's SOA record only has
        # a signature that expires soon, each has a long one by its own
        a, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        found = look_up(
            *self.cached_expiry(a, z1, z2),
            parent_ds=(),
            candidates=(ds_for(ZONE, a),),
        )
        self.assert_verdict(
            PENDING,
            ('signature-validity',),
            {'parent-ds', 'signature-validity'},
            found,
        )
        self.assertEqual(
            [(EXPIRES_SOON, NS1, NS2)],
            [
                (
                    b.reason,
                    b.server.observation.name,
                    b.keys_from.observation.name,
                )
                for b in found.first_ds.blockers
            ],
        )
        # it's only signed with an algorithm that a DS isn't to be made for
        ksk, zsk = make_key(5), make_key(5, flags=256)
        found = look_up(signed_server((ksk, zsk), (ksk,), (zsk,)), parent_ds=())
        self.assertEqual(PENDING, found.verdict.status)
        self.assertIn('signature-algorithm', found.verdict.reasons)

    def cached_expiry(self, ksk, z1, z2):
        first = signed_server((ksk, z1), (ksk,), (z1,))
        soon = sign(first.soa.rrset, z2, INCEPTION, NOW + DAY)
        first = replace(
            first,
            soa=server(soa_rrsigs=(first.soa.rrsig[0].to_text(), soon)).soa,
        )
        return first, signed_server((ksk, z2), (ksk,), (ksk,), name=NS2)

    def test_pending_unverifiable(self):
        # only the signature by the DS record's algorithm can't be checked
        k13, z13 = make_key(), make_key(flags=256)
        z8 = make_key(8, flags=256)
        observed = signed_server((k13, z13, z8), (k13,), (z13, z8))
        validate_rrsig = dns.dnssec.validate_rrsig

        def check(rrset_, rrsig, keys, now):
            if rrsig.key_tag == dns.dnssec.key_id(z13[1]):
                raise dns.dnssec.UnsupportedAlgorithm()
            validate_rrsig(rrset_, rrsig, keys, now=now)

        with patch('dns.dnssec.validate_rrsig', check):
            found = look_up(observed, parent_ds=())
        self.assert_verdict(
            PENDING,
            (SIGNATURE_UNVERIFIABLE,),
            {'parent-ds', 'dnskey-signature', 'soa-signature'},
            found,
        )

    def test_pending_algorithms(self):
        # Keys of two algorithms sign the DNSKEY records of both servers. For
        # one of these the servers have the same zone signing key, for the
        # other each has its own. Whichever is tried first, what's in the way
        # with one isn't taken for the other.
        for shared, own in ((13, 8), (8, 13)):
            ksks = make_key(shared), make_key(own)
            z = make_key(shared, flags=256)
            servers = []
            for name in (NS1, NS2):
                other = make_key(own, flags=256)
                servers.append(
                    signed_server(
                        (*ksks, z, other), ksks, (z, other), name=name
                    )
                )
            found = look_up(*servers, parent_ds=())
            self.assert_verdict(PENDING, (), {'parent-ds'}, found)
            self.assertIsNone(found.verdict.closest)
            # with something in the way of both
            found = look_up(
                *servers,
                parent_ds=(),
                nameserver_errors={NS3: 'it has no addresses'},
            )
            self.assertEqual((INCOMPLETE,), found.verdict.reasons)
            self.assertEqual(
                ds_for(ZONE, ksks[0]), found.verdict.closest.rdata.to_text()
            )

    def test_pending_many_keys(self):
        # Each server's DNSKEY records are signed by as many keys as are
        # checked. The only one that signs on both isn't left out.
        shared, z = make_key(), make_key(flags=256)
        servers = []
        for name in (NS1, NS2):
            own = [make_key() for _ in range(MAX_SIGNATURES - 1)]
            servers.append(
                signed_server(
                    (shared, z, *own), (shared, *own), (z,), name=name
                )
            )
        found = look_up(*servers, parent_ds=())
        self.assert_verdict(PENDING, (), {'parent-ds'}, found)
        self.assertIsNone(found.verdict.closest)

    def test_pending_work(self):
        # Many servers that have nothing in common, which is the most work
        # there can be: each key that signs is for one candidate
        count = 32
        keys = 8
        servers = []
        for i in range(count):
            zsk = make_key(flags=256)
            ksks = [make_key() for _ in range(keys)]
            servers.append(
                signed_server((*ksks, zsk), ksks, (zsk,), address=f'10.4.0.{i}')
            )
        # and as many addresses that this host has no route to
        aside = [
            failed(
                UNREACHABLE,
                name=server_.name,
                address=f'fd00::{i:x}',
                no_route=True,
            )
            for i, server_ in enumerate(servers)
        ]
        calls = Counter()
        set_aside = ZoneFacts.set_aside.fget

        def counted_aside(facts):
            calls['set_aside'] += 1
            return set_aside(facts)

        def counted(name):
            real = getattr(verdict_module, name)

            def call(*args):
                calls[name] += 1
                return real(*args)

            return patch.object(verdict_module, name, call)

        with (
            counted('soa_signatures'),
            counted('signed_by'),
            counted('_with_keys_of_others'),
            counted('_keys_blockers'),
            # comparing them compares all that they have
            patch.object(ServerFacts, '__eq__', side_effect=AssertionError),
            patch.object(ZoneFacts, 'set_aside', property(counted_aside)),
        ):
            found = look_up(*servers, *aside, parent_ds=())
        self.assertEqual(PENDING, found.verdict.status)
        self.assertIn(KEYS_NOT_SHARED, found.verdict.reasons)
        self.assertEqual(1, calls['_with_keys_of_others'])
        # once for the algorithm that they all have
        self.assertEqual(1, calls['_keys_blockers'])
        pairs = count * (count - 1)
        self.assertEqual(pairs, calls['soa_signatures'])
        # a few for each pair, and for each candidate and server
        candidates = count * keys
        self.assertLess(calls['signed_by'], 4 * pairs + 4 * candidates * count)
        # not for each server
        self.assertLess(calls['set_aside'], 3 * candidates)

    def test_pending_closest(self):
        # Many keys sign the DNSKEY records of two servers, none of both, and
        # one those of the third. Only that one has the algorithm of the
        # signatures over the SOA records, so there's less in its way.
        by_a, by_b = ([make_key() for _ in range(8)] for _ in range(2))
        k15, z15 = make_key(15), make_key(15, flags=256)
        keys = (*by_a, *by_b, k15, z15)
        servers = [
            signed_server(keys, signers, (z15,), name=name)
            for name, signers in ((NS1, by_a), (NS2, by_b), (NS3, (k15,)))
        ]
        ds = ds_for(ZONE, k15)
        found = look_up(*servers, parent_ds=(), candidates=(ds,))
        self.assert_verdict(
            PENDING,
            (NO_MATCHING_KEY,),
            {'parent-ds', 'dnskey-consistent', 'dnskey-signature'},
            found,
        )
        self.assertEqual(ds, found.verdict.closest.rdata.to_text())
        self.assertEqual(
            [DNSKEY_SIGNATURE] * 2, [b.reason for b in found.first_ds.blockers]
        )

        # it's not the same for others, here one signs the DNSKEY records of
        # both and not the SOA records
        k13, k8 = make_key(), make_key(8)
        found = look_up(
            signed_server((k13, k8), (k13, k8), (k8,)),
            signed_server((k13, k8), (k13,), (k8,), name=NS2),
            parent_ds=(),
        )
        self.assertEqual((NO_MATCHING_KEY,), found.verdict.reasons)
        self.assertEqual(
            ds_for(ZONE, k8), found.verdict.closest.rdata.to_text()
        )
        # that some server's aren't signed is something else than that it's by
        # another key
        old = DNSKEY_RRSIG_KSK.replace('0131', '0201')
        found = look_up(server(), ns2(dnskey_rrsigs=(old,)), parent_ds=())
        self.assertIsNotNone(found.verdict.closest)
        self.assertEqual(
            {'dnskey-signature', 'signature-validity'}, {*found.verdict.reasons}
        )
        # without any that signs them there's none
        found = look_up(
            server(
                dnskeys=(KSK_TEXT,),
                dnskey_rrsigs=(SOA_RRSIG_ZSK.replace("SOA", "DNSKEY"),),
            ),
            parent_ds=(),
        )
        self.assertEqual(PENDING, found.verdict.status)
        self.assertTrue(found.verdict.reasons)
        self.assertIsNone(found.verdict.closest)
        self.assertIsNone(look_up().verdict.closest)

    def test_identifiers(self):
        # there's no text for users, every status and reason is an identifier
        for name, value in vars(verdict_module).items():
            if name.isupper() and isinstance(value, str):
                self.assertRegex(value, r'^[a-z0-9]+(-[a-z0-9]+)*$', name)


class TestFirstDs(TestCase):
    def blockers(self, *servers, candidates=(KSK_DS,), parent_ds=(), **kwargs):
        # their reasons, and which candidate and server each is about
        found = look_up(
            *servers, candidates=candidates, parent_ds=parent_ds, **kwargs
        )
        ret = []
        for blocker in found.first_ds.blockers:
            ds = server_ = None
            if blocker.ds is not None:
                ds = found.first_ds.candidates.index(blocker.ds)
            if blocker.server is not None:
                server_ = [s.observation for s in found.facts.servers].index(
                    blocker.server.observation
                )
            ret.append((blocker.reason, ds, server_))
        self.assertEqual(not ret, found.first_ds.go)
        return ret

    def test_go(self):
        self.assertEqual([], self.blockers())
        # one for the ZSK works as well, it signs the DNSKEY records too
        self.assertEqual([], self.blockers(candidates=(KSK_DS, ZSK_DS)))

    def test_not_applicable(self):
        for parent_ds in ((KSK_DS,), (WRONG_SHA256,), (SHA1_ALGORITHM_DS,)):
            found = look_up(parent_ds=parent_ds, candidates=(KSK_DS,))
            self.assertIsNone(found.first_ds)
        self.assertIsNone(look_up(parent_ds=()).first_ds)
        # it isn't known that there's none
        self.assertEqual(
            [(DS_UNKNOWN, None, None)], self.blockers(parent_ds=None)
        )
        with self.assertRaises(dns.exception.DNSException):
            look_up(parent_ds=(), candidates=('nope',))

    def test_zone(self):
        self.assertEqual(
            [(NO_CANDIDATES, None, None)], self.blockers(candidates=())
        )
        self.assertEqual(
            [(DELEGATION_UNKNOWN, None, None), (INCOMPLETE, None, None)],
            self.blockers(
                servers=(),
                delegation=None,
                delegation_error=dns.exception.DNSException('it broke'),
            ),
        )

    def test_unchecked_nameserver(self):
        # whatever it is that keeps a nameserver from being checked, it may
        # serve something the DS would break
        for status in (NO_ANSWER, LAME, UNREACHABLE, UNCHECKED):
            self.assertEqual(
                [(INCOMPLETE, None, None), (NOT_ANSWERED, None, 1)],
                self.blockers(server(), failed(status)),
            )
        for servers, kwargs in (
            ((), {'nameserver_errors': {NS3: 'it has no addresses'}}),
            ((), {'budget_exhausted': True}),
            ((server(), ns2(ns=None, status=NO_ANSWER)), {}),
        ):
            self.assertEqual(
                [(INCOMPLETE, None, None)], self.blockers(*servers, **kwargs)
            )

    def test_candidate(self):
        for candidate, reason in (
            (SHA1_ALGORITHM_DS, FORBIDDEN_ALGORITHM),
            (ds_for(ZONE, DSA), UNSUPPORTED_ALGORITHM),
            (GOST_DS, UNKNOWN_DIGEST_TYPE),
            (KSK_SHA1, SHA1_DIGEST),
        ):
            for candidates in ((candidate,), (candidate, KSK_DS)):
                self.assertEqual(
                    [(reason, 0, None)], self.blockers(candidates=candidates)
                )
        # it's told for each server where one won't do, next to one that does
        for wrong in (WRONG_SHA256, WRONG_SHA384):
            self.assertEqual(
                [(NO_MATCHING_KEY, 1, 0), (NO_MATCHING_KEY, 1, 1)],
                self.blockers(candidates=(KSK_DS, wrong)),
            )

    def test_server(self):
        self.assertEqual(
            [(UNSIGNED, None, 1)], self.blockers(server(), unsigned(name=NS2))
        )
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        first = signed_server((a, b, zsk), (a,), (zsk,))
        second = signed_server((a, b, zsk), (b,), (zsk,), name=NS2)
        candidates = (ds_for(ZONE, a), ds_for(ZONE, b))
        self.assertEqual(
            [(DNSKEY_SIGNATURE, 1, 0), (DNSKEY_SIGNATURE, 0, 1)],
            self.blockers(first, second, candidates=candidates),
        )

    def test_algorithm(self):
        # the SOA record is only signed with another algorithm than the DS
        # record's
        ksk, zsk = make_key(), make_key(8, flags=256)
        candidates = (ds_for(ZONE, ksk),)
        observed = signed_server((ksk, zsk), (ksk,), (zsk,))
        self.assertEqual(
            [(ALGORITHM_NOT_SIGNED, 0, 0)],
            self.blockers(observed, candidates=candidates),
        )
        found = look_up(observed, parent_ds=candidates)
        self.assertEqual(
            (SECURE, ()), (found.verdict.status, found.verdict.reasons)
        )

    def test_keys_not_shared(self):
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        z8 = make_key(8, flags=256)
        ds = ds_for(ZONE, ksk)

        def blockers(first, second, candidates=(ds,)):
            found = look_up(first, second, parent_ds=(), candidates=candidates)
            return [
                (
                    b.reason,
                    b.ds and b.ds.rdata.to_text(),
                    b.server.observation.name,
                    b.keys_from and b.keys_from.observation.name,
                )
                for b in found.first_ds.blockers
            ]

        first = signed_server((ksk, z1), (ksk,), (z1,))
        second = signed_server((ksk, z2), (ksk,), (z2,), name=NS2)
        self.assertEqual(
            [
                (KEYS_NOT_SHARED, None, NS1, NS2),
                (KEYS_NOT_SHARED, None, NS2, NS1),
            ],
            blockers(first, second),
        )
        # whatever the candidates are
        self.assertIn(
            (KEYS_NOT_SHARED, None, NS1, NS2),
            blockers(first, second, (WRONG_SHA256,)),
        )
        spare = signed_server((ksk, z1, z2), (ksk,), (z1,), name=NS2)
        self.assertEqual([], blockers(first, spare))

        # they share one for another algorithm than the DS record's
        first = signed_server((ksk, z1, z8), (ksk,), (z1, z8))
        second = signed_server((ksk, z2, z8), (ksk,), (z2, z8), name=NS2)
        self.assertEqual(
            [(KEYS_NOT_SHARED, ds, NS1, NS2), (KEYS_NOT_SHARED, ds, NS2, NS1)],
            blockers(first, second),
        )
        # its own keys don't do either, that's told once
        first = signed_server((ksk, z8), (ksk,), (z8,))
        self.assertEqual(
            [
                (ALGORITHM_NOT_SIGNED, ds, NS1, None),
                (KEYS_NOT_SHARED, ds, NS2, NS1),
            ],
            blockers(first, second),
        )

        # the signature by the key that both have expires soon, the other one
        # that makes up for it is by a key that only one has
        first = signed_server((ksk, z1, z2), (ksk,), (z1,))
        with patch('observations.EXPIRATION', NOW + DAY):
            soon = signed_server((ksk, z1, z2), (ksk,), (z2,))
        first = replace(
            first,
            soa=Answer(first.soa.rrset, first.soa.rrsig.union(soon.soa.rrsig)),
        )
        second = signed_server((ksk, z2), (ksk,), (z2,), name=NS2)
        self.assertEqual(
            [(EXPIRES_SOON, ds, NS1, NS2)], blockers(first, second)
        )

    def test_shared_delegation(self):
        self.assertEqual(
            [(SHARED_DELEGATION, None, None)],
            self.blockers(
                server(), delegation=Delegation(PARENT, [NS1], {}, True)
            ),
        )

    def test_overlapping_periods(self):
        # the one that expires last does so soon, a shorter one doesn't, and
        # the verdict goes by that as well
        ksk, zsk = make_key(), make_key(flags=256)
        observed = signed_server((ksk, zsk), (ksk,), (zsk,))
        rrset_ = observed.soa.rrset
        rrsigs = [
            sign(rrset_, zsk, NOW - 10 * DAY, NOW + 2 * DAY),
            sign(rrset_, zsk, NOW - DAY, NOW + DAY),
        ]
        observed = replace(observed, soa=server(soa_rrsigs=rrsigs).soa)
        found = look_up(observed, parent_ds=(), candidates=(ds_for(ZONE, ksk),))
        self.assertTrue(found.first_ds.go)
        self.assertEqual(
            (PENDING, ()), (found.verdict.status, found.verdict.reasons)
        )

    def test_limit(self):
        # it's in the way whatever else is
        observed = server(dnskey_rrsigs=too_many(DNSKEY_RRSIG_KSK, 'YARvGZ1d'))
        limit = (CHECK_LIMIT, None, 0)
        for candidates, others in (
            ((KSK_DS,), []),
            ((KSK_DS, KSK_SHA1), [(SHA1_DIGEST, 1, None)]),
            ((KSK_DS, WRONG_SHA256), [(NO_MATCHING_KEY, 1, 0)]),
            ((), [(NO_CANDIDATES, None, None)]),
        ):
            self.assertEqual(
                [*others, limit], self.blockers(observed, candidates=candidates)
            )

    def test_limit_unsigned(self):
        # signing the SOA record wouldn't do away with that
        observed = server(
            dnskey_rrsigs=too_many(DNSKEY_RRSIG_KSK, 'YARvGZ1d'), soa_rrsigs=()
        )
        self.assertEqual(
            [(UNSIGNED, None, 0), (CHECK_LIMIT, None, 0)],
            self.blockers(observed, ns2()),
        )

    def test_expires_soon(self):
        # when all that make up for each other do
        ksk, zsk = make_key(), make_key(flags=256)
        long = signed_server((ksk, zsk), (ksk,), (zsk,))
        with patch('observations.EXPIRATION', NOW + DAY):
            short = signed_server((ksk, zsk), (ksk,), (zsk,))
        both = replace(
            short,
            soa=Answer(short.soa.rrset, short.soa.rrsig.union(long.soa.rrsig)),
        )
        candidates = (ds_for(ZONE, ksk),)
        self.assertEqual([], self.blockers(long, candidates=candidates))
        self.assertEqual(
            [(EXPIRES_SOON, 0, 0)], self.blockers(short, candidates=candidates)
        )
        # the DNSKEY records' still does, then neither
        self.assertEqual(
            [(EXPIRES_SOON, 0, 0)], self.blockers(both, candidates=candidates)
        )
        both = replace(both, dnskey=long.dnskey)
        self.assertEqual([], self.blockers(both, candidates=candidates))

    def test_expired_and_unverifiable(self):
        # the only signature over the SOA record that checks out has expired,
        # and the current one can't be checked
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        observed = signed_server((ksk, z1, z2), (ksk,), (z1, z2), expired=(z1,))
        real = dns.dnssec.validate_rrsig

        def validate_rrsig(rrset_, rrsig, keys, **kwargs):
            # just the current one over the SOA record with exactly that key,
            # key tags aren't unique
            ((rdata,),) = keys.values()
            if (
                rrset_.rdtype == dns.rdatatype.SOA
                and rrsig.expiration > NOW
                and rdata == z2[1]
            ):
                raise dns.dnssec.UnsupportedAlgorithm()
            return real(rrset_, rrsig, keys, **kwargs)

        with patch('dns.dnssec.validate_rrsig', validate_rrsig):
            found = look_up(
                observed, parent_ds=(), candidates=(ds_for(ZONE, ksk),)
            )
            # what that finding says is about the other one's signature that's
            # left over, it's still in the way
            second = signed_server((ksk, z1), (ksk,), (z1,), name=NS2)
            old = signed_server((ksk, z1), (ksk,), (z1,), (z1,))
            second = replace(
                second,
                soa=Answer(
                    second.soa.rrset, second.soa.rrsig.union(old.soa.rrsig)
                ),
            )
            mixed = look_up(observed, second, parent_ds=())
        validity = next(
            f for f in mixed.findings if f.check == 'signature-validity'
        )
        self.assertEqual(LEFTOVER, validity.code)
        self.assertIn('signature-validity', mixed.verdict.reasons)
        self.assertIn(validity, mixed.verdict.findings)
        self.assertEqual(
            [SIGNATURE_UNVERIFIABLE],
            [b.reason for b in found.first_ds.blockers],
        )
        self.assertEqual(
            (PENDING, (SIGNATURE_UNVERIFIABLE, 'signature-validity')),
            (found.verdict.status, found.verdict.reasons),
        )

    def test_not_known(self):
        with no_cryptography():
            self.assertEqual(
                [(SIGNATURE_UNVERIFIABLE, 0, 0)], self.blockers(server())
            )
        for observed, ds in (
            # the one that counts isn't checked, then it is and others aren't
            (
                server(
                    dnskey_rrsigs=too_many(DNSKEY_RRSIG_KSK, 'YARvGZ1d')[::-1]
                ),
                0,
            ),
            (
                server(dnskey_rrsigs=too_many(DNSKEY_RRSIG_KSK, 'YARvGZ1d')),
                None,
            ),
        ):
            self.assertEqual([(CHECK_LIMIT, ds, 0)], self.blockers(observed))


class TestAgainstOracle(TestCase):
    # what two nameservers can serve and DS records there can be, compared
    # with an independent model of validating resolvers, which also sees what
    # the nameservers that weren't checked serve

    @classmethod
    def setUpClass(cls):
        # the same ones each time
        def key(secret, flags=257):
            private = ec.derive_private_key(secret, ec.SECP256R1())
            return private, make_dnskey(private, 13, flags)

        cls.a, cls.b, cls.z = key(50387), key(50388), key(50389, 256)
        private, rdata = key(50390)
        cls.long = private, rdata.replace(key=rdata.key + b'\0')
        cls.z2 = key(50391, 256)
        private, rdata = key(50392)
        cls.revoked = private, rdata.replace(flags=0x0181)
        private, rdata = key(50393)
        cls.no_zone_key = private, rdata.replace(flags=0x0001)
        cls.k8, cls.z8 = make_key(8), make_key(8, flags=256)
        cls.k5, cls.z5 = make_key(5), make_key(5, flags=256)

    def servers(self):
        '''
        By name, what's seen of a server and what there really is, that server
        and others that only it would have led to.
        '''
        a, b, z, k5, z5 = self.a, self.b, self.z, self.k5, self.z5
        z2, k8, z8 = self.z2, self.k8, self.z8
        ret = {
            name: signed_server(*layout)
            for name, layout in {
                'a': ((a, z), (a,), (z,)),
                'ab-by-a': ((a, b, z), (a,), (z,)),
                'ab-by-b': ((a, b, z), (b,), (z,)),
                'ab': ((a, b, z), (a, b), (z,)),
                'soa-expired': ((a, z), (a,), (z,), (z,)),
                'soa-by-5': ((a, z, k5, z5), (a,), (z5,)),
                'both': ((a, z, k5, z5), (a, k5), (z, z5)),
                '5': ((k5, z5), (k5,), (z5,)),
                'long': ((self.long, a, z), (self.long,), (z,)),
                # the same KSK as others and its own ZSK, and one that also
                # serves that one without using it
                'split': ((a, z2), (a,), (z2,)),
                'spare': ((a, z, z2), (a,), (z,)),
                'split-by-a': ((a, z2), (a,), (a,)),
                # both have the same keys and no algorithm in common
                'soa-by-13': ((a, z, k8, z8), (a, k8), (z,)),
                'soa-by-8': ((a, z, k8, z8), (a, k8), (z8,)),
                # signed as it's meant to be, by keys that mustn't be used
                'unusable': (
                    (self.revoked, self.no_zone_key, z),
                    (self.revoked, self.no_zone_key),
                    (z,),
                ),
            }.items()
        }
        # the signature is over other records than those that it's with
        ret['tampered'] = replace(
            ret['a'],
            dnskey=replace(ret['a'].dnskey, rrsig=ret['ab-by-a'].dnskey.rrsig),
        )
        rrset_ = ret['a'].dnskey.rrset
        rrsig = sign(rrset_, a, INCEPTION, EXPIRATION, PARENT)
        ret['signer'] = replace(
            ret['a'],
            dnskey=replace(server(dnskey_rrsigs=(rrsig,)).dnskey, rrset=rrset_),
        )
        with patch('observations.EXPIRATION', NOW + DAY):
            ret['soon'] = signed_server((a, z), (a,), (z,))
        with patch('observations.EXPIRATION', INCEPTION + 2**31):
            ret['period'] = signed_server((a, z), (a,), (z,))
        ret['unsigned'] = unsigned()
        text = ret['a'].soa.rrsig[0].to_text()
        start = text.split()[8][:8]
        ret['many'] = replace(
            ret['a'], soa=server(soa_rrsigs=too_many(text, start)).soa
        )
        # not for long when it's with the keys of split or split-by-a
        soa = ret['a'].soa
        soon = sign(soa.rrset, z2, INCEPTION, NOW + DAY)
        ret['soon-by-z2'] = replace(
            ret['a'], soa=server(soa_rrsigs=(soa.rrsig[0].to_text(), soon)).soa
        )
        # too many when it's with the keys of spare or split
        ret['many-by-z2'] = replace(
            ret['a'], soa=signed_often(ret['a'].soa, z2)
        )
        ret = {name: (observed, (observed,)) for name, observed in ret.items()}
        ret['no-ns'] = (
            replace(ret['a'][0], ns=None, status=NO_ANSWER),
            (ret['a'][0], ret['5'][0]),
        )
        away = failed(UNREACHABLE)
        ret['away'] = away, ()
        ret['away-a'] = away, ret['a'][1]
        ret['away-5'] = away, ret['5'][1]
        return ret

    def ds_sets(self):
        a, b, k5, long, revoked, no_zone_key = (
            {t: ds_for(ZONE, key, t) for t in (1, 2, 4)}
            for key in (
                self.a,
                self.b,
                self.k5,
                self.long,
                self.revoked,
                self.no_zone_key,
            )
        )
        tag, _, _, digest = a[2].split()
        stale = f'12345 13 4 {"ab" * 48}'
        return (
            (a[2],),
            (a[4],),
            (a[1],),
            (b[2],),
            (a[2], b[2]),
            (a[2], b[4]),
            (a[1], b[2]),
            (a[2], stale),
            (k5[2],),
            (a[2], k5[2]),
            (a[2], k5[4]),
            (a[1], k5[2]),
            (long[2],),
            (a[2], GOST_DS),
            (GOST_DS,),
            # right but for the digest, and but for the key tag
            (f'{tag} 13 2 {"ab" * 32}',),
            (f'12345 13 2 {digest}',),
            (revoked[2],),
            (no_zone_key[2],),
            (ds_for(ZONE, self.k8),),
            # one that no validator uses
            (a[2], ds_for(ZONE, DSA)),
        )

    def cases(self, servers):
        '''
        The names of two servers, whether signatures by b can be checked here,
        and what else there is, if anything:

        - missing, a nameserver without known addresses
        - shared, one that only the parent has, which wasn't seen
        - aside, IPv6 addresses that this host has no route to
        '''
        for names in combinations_with_replacement(servers, 2):
            yield names, True, None
            if {'ab-by-b', 'ab'} & {*names}:
                yield names, False, None
            if len({*names}) == 1:
                # whatever else there is, one is enough
                for more in ('missing', 'shared', 'aside'):
                    yield names, True, more

    def test_grid(self):
        cache = {}
        checked = {}
        validate_rrsig = dns.dnssec.validate_rrsig
        b_key = self.b[1]

        def validate(can_check_b):
            # what the package calls, each signature is only checked once
            def ret(rrset_, rrsig, keys, now):
                ((rdata,),) = keys.values()
                if rdata == b_key and not can_check_b:
                    raise dns.dnssec.UnsupportedAlgorithm()
                case = id(rrset_), id(rrsig), id(rdata)
                if case not in checked:
                    try:
                        validate_rrsig(rrset_, rrsig, keys, now=now)
                        checked[case] = None
                    except dns.dnssec.ValidationFailure as e:
                        checked[case] = e
                if checked[case] is not None:
                    raise checked[case]

            return ret

        seen = {}

        def sees(server_, parent_ds, keys_from=None):
            # how each kind of resolver sees a server
            case = id(server_), parent_ds, id(keys_from)
            if case not in seen:
                seen[case] = [
                    look(
                        ZONE, server_, parent_ds, policy, NOW, cache, keys_from
                    )
                    for policy in POLICIES
                ]
            return seen[case]

        def each_secure(servers, parent_ds):
            return {
                result for s in servers for result in sees(s, parent_ds)
            } == {ORACLE_SECURE}

        def all_secure(servers, parent_ds, policies=POLICIES):
            # with their own keys and with those of any of them
            return bool(servers) and all(
                result == ORACLE_SECURE
                for keys_from in (None, *servers)
                for s in servers
                for policy, result in zip(
                    POLICIES, sees(s, parent_ds, keys_from)
                )
                if policy in policies
            )

        servers = self.servers()
        ds_sets = self.ds_sets()
        # one for each key that there is
        own_ds = [
            ds_for(ZONE, getattr(self, name))
            for name in (
                *('a', 'b', 'z', 'z2', 'k5', 'z5', 'k8', 'z8'),
                *('long', 'revoked', 'no_zone_key'),
            )
        ]
        counts = dict.fromkeys(
            (
                SECURE,
                UNUSABLE_DS,
                BROKEN,
                UNVERIFIED,
                PENDING,
                INSECURE,
                'go',
                'by-one',
                KEYS_NOT_SHARED,
                SHARED_DELEGATION,
                FAMILY_UNREACHABLE,
            ),
            0,
        )
        for (names, can_check_b, more), parent_ds in product(
            self.cases(servers), ((), *ds_sets)
        ):
            observed, real = zip(*(servers[name] for name in names))
            real = [server_ for found_ in real for server_ in found_]
            answered = [s for s in observed if s.soa is not None]
            kwargs = {}
            if more == 'missing':
                kwargs['nameserver_errors'] = {NS3: 'it has no addresses'}
                real.append(servers['5'][0])
            elif more == 'shared':
                kwargs['delegation'] = Delegation(PARENT, [NS1], {}, True)
                real.append(servers['unsigned'][0])
            elif more == 'aside':
                # that verdict doesn't cover it
                observed += (
                    failed(
                        UNREACHABLE,
                        name=observed[0].name,
                        address='fd00::1',
                        no_route=True,
                    ),
                )
            # nothing keeps this from being told exactly
            exact = (
                can_check_b
                and more in (None, 'aside')
                and all(s.ns is not None for s in observed[:2])
                and not {'many', 'many-by-z2'} & {*names}
            )
            with patch('dns.dnssec.validate_rrsig', validate(can_check_b)):
                found = look_up(*observed, parent_ds=parent_ds, **kwargs)
                tries = (
                    []
                    if parent_ds
                    else [
                        (ds, verdict_module.first_ds(found.facts, ds))
                        for ds in ds_sets
                    ]
                )
                verdict = found.verdict
                firsts = [
                    verdict_module.first_ds(found.facts, (ds,))
                    for ds in own_ds
                    if verdict.status == PENDING
                ]
                goes = any(first.go for first in firsts)
            case = names, can_check_b, more, parent_ds
            counts[verdict.status] += 1
            # some addresses were left out, that's never any different otherwise
            told = {*verdict.reasons} - {FAMILY_UNREACHABLE}
            left_out = bool(found.facts.set_aside)
            self.assertEqual(
                left_out, FAMILY_UNREACHABLE in verdict.reasons, case
            )
            counts[FAMILY_UNREACHABLE] += left_out
            for reason in {UNUSABLE_DS, KEYS_NOT_SHARED, SHARED_DELEGATION} & {
                *verdict.reasons
            }:
                counts[reason] += 1

            # a secure one is for every resolver everywhere, whatever its
            # reasons
            secure = parent_ds and all_secure(real, parent_ds)
            if verdict.status == SECURE:
                self.assertLessEqual(told, {UNUSABLE_DS}, case)
                if any(ds.split()[1] == '5' for ds in parent_ds):
                    # those that accept RSASHA1 aren't covered when they pass
                    # over the DS record that works for the other one's digest
                    # type: they only use the strongest, or that's SHA-1
                    self.assertEqual({UNUSABLE_DS}, told, case)
                    sha1 = any(
                        ds.split()[1:3] == ['13', '1'] for ds in parent_ds
                    )
                    policies = [
                        (strongest, accepts_sha1)
                        for strongest, accepts_sha1 in POLICIES
                        if not accepts_sha1 or not (strongest or sha1)
                    ]
                    self.assertTrue(all_secure(real, parent_ds, policies), case)
                else:
                    self.assertTrue(secure, case)
            elif secure and GOST_DS not in parent_ds:
                self.assertFalse(exact, case)

            # what sets it apart when it's only with each other's keys that they
            # fail
            if (
                exact
                and parent_ds
                and GOST_DS not in parent_ds
                and each_secure(observed[:2], parent_ds)
            ):
                self.assertEqual(
                    not secure, KEYS_NOT_SHARED in verdict.reasons, case
                )

            # a broken one fails somewhere, whether they use any digest type or
            # only the strongest, those that accept RSASHA1 aside
            fails = any(
                sees(s, parent_ds)[i] == BOGUS
                for s in answered
                for i, (_, accepts_sha1) in enumerate(POLICIES)
                if not accepts_sha1
            )
            if verdict.status == BROKEN:
                self.assertTrue(fails, case)
            elif can_check_b:
                self.assertFalse(fails, case)
            self.assertEqual(
                verdict.status == BROKEN,
                any(f.status == PROBLEM for f in found.findings),
                case,
            )

            for candidates, first in tries:
                works = all(all_secure(real, (ds,)) for ds in candidates)
                if first.go:
                    # each of them does on its own and all together
                    counts['go'] += 1
                    self.assertTrue(works, (case, candidates))
                    self.assertTrue(all_secure(real, candidates), case)
                    self.assertEqual(
                        (PENDING, set()), (verdict.status, told), case
                    )
                elif exact and works and not {'soon', 'soon-by-z2'} & {*names}:
                    # the model's resolvers support every algorithm, for ones
                    # that don't the DS record's has to sign everything
                    expected = {SHA1_DIGEST}
                    if {'soa-by-13', 'soa-by-8'} & {*names}:
                        expected.add(ALGORITHM_NOT_SIGNED)
                    reasons = {b.reason for b in first.blockers}
                    self.assertTrue(reasons, (case, candidates))
                    self.assertLessEqual(reasons, expected, (case, candidates))
            # without anything in the way there's a DS record that can be
            # published, and the other way around
            if verdict.status == PENDING:
                self.assertEqual(goes, not told, case)
                # they're about the one that the least is in the way of, among
                # those for keys that sign something
                if verdict.closest is not None:
                    signs = {
                        ds_for(ZONE, (None, key.rdata))
                        for _, key in verdict_module._ds_keys(found.facts)
                    }
                    count = {
                        ds: len(first.blockers)
                        for ds, first in zip(own_ds, firsts)
                        if ds in signs
                    }
                    self.assertEqual(
                        min(count.values()),
                        count[verdict.closest.rdata.to_text()],
                        case,
                    )
                counts['by-one'] += goes
        # there's something of everything
        for what, count in counts.items():
            self.assertGreater(count, 10, what)
