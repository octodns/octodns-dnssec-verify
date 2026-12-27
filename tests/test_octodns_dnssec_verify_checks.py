#
#
#

from dataclasses import FrozenInstanceError, replace
from importlib.util import find_spec
from itertools import combinations_with_replacement, product
from unittest import SkipTest, TestCase
from unittest.mock import patch

import dns.exception
import dns.name
import dns.rdatatype

# this imports dns.dnssec too, without the warnings that it gives
from helpers import (
    DNSKEY_RRSIG_KSK,
    DNSKEY_RRSIG_ZSK,
    KSK_TEXT,
    SIGNED_SOA,
    SOA_RRSIG_ZSK,
    ZSK_TEXT,
    ds_for,
    make_key,
    rrset,
    sign,
)

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')

from observations import (
    ADDR2,
    DAY,
    DSA,
    DSA_RRSIG,
    DSA_TEXT,
    EXPIRATION,
    GOST_DS,
    INCEPTION,
    KSK_DS,
    KSK_TAG,
    NOW,
    NS1,
    NS2,
    WRONG_SHA256,
    WRONG_SHA384,
    ZONE,
    ZSK_DS,
    ZSK_TAG,
    answer,
    fixed,
    server,
    signed_server,
)

from octodns_dnssec_verify import checks
from octodns_dnssec_verify.checks import (
    ADDRESSES_UNCHECKED,
    ALL_ANSWERED,
    ALL_SIGNED,
    ALL_WORK,
    CANT_TELL,
    CURRENT,
    DIFFERENT,
    DIGEST_MISMATCH,
    DNSKEY_UNSIGNED,
    DS_WITHOUT_DELEGATION,
    EXPIRED,
    EXPIRES_SOON,
    FAILS_STRONGEST,
    FAMILY_UNREACHABLE,
    FOUND,
    INFO,
    KEY_DOESNT_SIGN,
    KEY_MISMATCH,
    KEY_UNUSABLE,
    LEFTOVER,
    LOOKUP_FAILED,
    MATCHES,
    MISMATCH,
    NAMESERVER_ERROR,
    NO_APEX_NS,
    NO_DNSKEY,
    NO_SEP,
    NO_SOA,
    NONE,
    NONE_ANSWERED,
    NONE_SIGNED,
    NONE_USABLE,
    NONE_WORK,
    NOT_CURRENT,
    NOT_DELEGATED,
    NOT_ON_ALL,
    NOT_YET_VALID,
    ONLY_AT_PARENT,
    ONLY_IN_ZONE,
    PASSED,
    PERIOD_TOO_LONG,
    PROBLEM,
    SAME,
    SHA1_DIGEST,
    SHARED,
    SHARED_UNSEEN,
    SIGNATURE_INVALID,
    SIGNATURE_NOT_CURRENT,
    SKIPPED,
    SOA_UNSIGNED,
    SOME_CURRENT,
    SOME_DONT_WORK,
    SOME_FAILED,
    SOME_SIGNED,
    SOME_UNCHECKED,
    SOME_UNDECIDED,
    STATUSES,
    SUITABLE,
    UNSUITABLE,
    UNUSABLE_KEYS,
    WARNING,
    WORKS,
    WORKS_ON_SOME,
    ZONE_SIGNED,
    run_checks,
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
    BAD_PROTOCOL,
    CHECK_LIMIT,
    DNSKEY_SIGNATURE,
    DS_DIGEST_TYPE,
    EMPTY_KEY,
    FAILS,
    FORBIDDEN_ALGORITHM,
    INVALID,
    MAX_SIGNATURES,
    NO_KEY,
    NO_MATCHING_KEY,
    NOT_ANSWERED,
    NOT_CHECKED,
    SUPERSEDED_DIGEST_TYPE,
    UNKNOWN_DIGEST_TYPE,
    UNSUPPORTED_ALGORITHM,
    UNVERIFIABLE,
    VALID,
    VALIDATES,
    validate,
)

NS3 = dns.name.from_text('ns3.elsewhere.example.')
PARENT = dns.name.from_text('tests.')
KSK_SHA1 = ds_for(ZONE, fixed(KSK_TEXT), 1)
OTHER_DS = f'12345 13 2 {"ab" * 32}'
REVOKED_TEXT = '385 3 13 ' + KSK_TEXT.split(' ', 3)[3]
UNSIGNED_SOA = answer('SOA', (SIGNED_SOA,), ())


def ns(*names):
    return Answer(rrset(ZONE, 'NS', *(str(name) for name in names)))


def good(**kwargs):
    return server(**{'ns': ns(NS1, NS2), **kwargs})


def ns2(**kwargs):
    return good(**{'name': NS2, 'address': ADDR2, **kwargs})


def unsigned(**kwargs):
    return good(**{'soa': UNSIGNED_SOA, 'dnskey': Answer(), **kwargs})


def failed(status, **kwargs):
    nothing = {'soa': None, 'dnskey': None, 'ns': None, 'error': 'it failed'}
    return good(**{'status': status, **nothing, **kwargs})


class ChecksTestCase(TestCase):
    def run_checks(self, *servers, parent_ds=(KSK_DS,), now=NOW, **kwargs):
        # both nameservers fine unless given, returns the facts too
        observation = ZoneObservation(
            ZONE,
            **{
                'servers': servers or (good(), ns2()),
                'delegation': Delegation(PARENT, [NS1, NS2], {}, False),
                **kwargs,
            },
        )
        facts = validate(observation, parent_ds, now)
        findings = run_checks(facts)
        order = [STATUSES.index(finding.status) for finding in findings]
        self.assertEqual(sorted(order), order)
        ret = {finding.check: finding for finding in findings}
        self.assertEqual(len(findings), len(ret))
        return ret, facts

    def assert_finding(self, status, code, finding, reasons=None):
        self.assertEqual((status, code), (finding.status, finding.code))
        if reasons is not None:
            self.assertEqual(reasons, [d.reason for d in finding.details])

    def assert_findings(self, expected, found):
        self.assertEqual(
            expected, {id: (f.status, f.code) for id, f in found.items()}
        )

    def cant_check(self, key):
        # stands in for cryptography that can't check signatures by a key
        real = dns.dnssec.validate_rrsig

        def validate_rrsig(rrset_, rrsig, keys, **kwargs):
            ((rdata,),) = keys.values()
            if rdata == key[1]:
                raise dns.dnssec.UnsupportedAlgorithm()
            return real(rrset_, rrsig, keys, **kwargs)

        return patch('dns.dnssec.validate_rrsig', validate_rrsig)

    def no_cryptography(self):
        # stands in for cryptography that can't check any signature
        return patch(
            'dns.dnssec.validate_rrsig',
            side_effect=dns.dnssec.UnsupportedAlgorithm(),
        )


class TestAll(ChecksTestCase):
    def test_fine(self):
        found, _ = self.run_checks()
        self.assert_findings(
            {
                'parent-ds': (PASSED, FOUND),
                'delegation': (PASSED, MATCHES),
                'nameservers-answer': (PASSED, ALL_ANSWERED),
                'nameservers-signed': (PASSED, ALL_SIGNED),
                'chain': (PASSED, VALIDATES),
                'parent-ds-keys': (PASSED, ALL_WORK),
                'parent-ds-digest': (PASSED, SUITABLE),
                'dnskey-signature': (PASSED, VALID),
                'soa-signature': (PASSED, VALID),
                'signature-validity': (PASSED, CURRENT),
                'dnskey-consistent': (PASSED, SAME),
            },
            found,
        )
        with self.assertRaises(FrozenInstanceError):
            found['chain'].status = PROBLEM

    def test_unsigned(self):
        # neither signed nor a DS
        found, _ = self.run_checks(
            unsigned(), unsigned(name=NS2, address=ADDR2), parent_ds=()
        )
        self.assert_findings(
            {
                'parent-ds': (PASSED, NONE),
                'delegation': (PASSED, MATCHES),
                'nameservers-answer': (PASSED, ALL_ANSWERED),
                'nameservers-signed': (INFO, NONE_SIGNED),
            },
            found,
        )

    def test_not_delegated(self):
        for parent_ds, expected in (
            (
                (KSK_DS,),
                {
                    'parent-ds': (PASSED, FOUND),
                    'parent-ds-digest': (PASSED, SUITABLE),
                    'chain': (SKIPPED, NOT_DELEGATED),
                    'delegation': (WARNING, DS_WITHOUT_DELEGATION),
                },
            ),
            (
                (),
                {
                    'parent-ds': (PASSED, NONE),
                    'delegation': (INFO, NOT_DELEGATED),
                },
            ),
        ):
            found, _ = self.run_checks(
                parent_ds=parent_ds,
                servers=(),
                delegation=None,
                delegation_error=NotDelegatedError('nope', PARENT, True),
            )
            self.assert_findings(
                {
                    **expected,
                    'nameservers-answer': (SKIPPED, NOT_DELEGATED),
                    'nameservers-signed': (SKIPPED, NOT_DELEGATED),
                },
                found,
            )

    def test_delegation_unknown(self):
        found, _ = self.run_checks(
            servers=(),
            delegation=None,
            delegation_error=dns.exception.DNSException('it broke'),
        )
        self.assert_findings(
            {
                'parent-ds': (PASSED, FOUND),
                'parent-ds-digest': (PASSED, SUITABLE),
                'delegation': (SKIPPED, LOOKUP_FAILED),
                'chain': (SKIPPED, CANT_TELL),
            },
            found,
        )

    def test_problem_means_it_fails(self):
        # over what servers can do and DS sets, there's a problem exactly when
        # validators fail a server that answered
        a, b, z = make_key(), make_key(), make_key(flags=256)
        k5, z5 = make_key(5), make_key(5, flags=256)
        servers = [
            signed_server(*layout)
            for layout in (
                ((a, z), (a,), (z,)),
                ((a, b, z), (a,), (z,)),
                ((a, b, z), (b,), (z,)),
                ((a, z), (a,), (z,), (z,)),
                ((a, z), (a,), (z,), (a,)),
                ((a, z, z5), (a,), (z5,)),
                ((k5, z5), (k5,), (z5,)),
                ((a, z), (z,), (a,)),
            )
        ] + [unsigned(), failed(NO_ANSWER), failed(NO_ANSWER, soa=UNSIGNED_SOA)]
        parent_dss = (
            (),
            None,
            (ds_for(ZONE, a),),
            (ds_for(ZONE, a), ds_for(ZONE, b, 4)),
            (ds_for(ZONE, k5),),
            (ds_for(ZONE, a, 4), ds_for(ZONE, k5)),
            (OTHER_DS,),
            (GOST_DS,),
            (GOST_DS, OTHER_DS),
            (GOST_DS, ds_for(ZONE, a)),
        )
        problems = 0
        for pair, parent_ds in product(
            combinations_with_replacement(servers, 2), parent_dss
        ):
            found, facts = self.run_checks(*pair, parent_ds=parent_ds)
            problem = {i for i, f in found.items() if f.status == PROBLEM}
            self.assertEqual(
                FAILS in (facts.any_digest, facts.strongest_digest),
                bool(problem),
                problem,
            )
            problems += bool(problem)
        self.assertGreater(problems, 100)

    def test_identifiers(self):
        # there's no text for users, every code and reason is an identifier
        for name, value in vars(checks).items():
            if name.isupper() and isinstance(value, str):
                self.assertRegex(value, r'^[a-z0-9]+(-[a-z0-9]+)*$', name)


class TestParentDs(ChecksTestCase):
    def test_none(self):
        for parent_ds, status, code in (
            ((), INFO, ZONE_SIGNED),
            (None, SKIPPED, LOOKUP_FAILED),
        ):
            found, _ = self.run_checks(parent_ds=parent_ds)
            self.assert_finding(status, code, found['parent-ds'])
            for id in ('chain', 'parent-ds-keys', 'parent-ds-digest'):
                self.assertNotIn(id, found)
            self.assert_finding(PASSED, VALID, found['dnskey-signature'])

    def test_digest(self):
        found, facts = self.run_checks(parent_ds=(KSK_DS, KSK_SHA1, GOST_DS))
        check = found['parent-ds-digest']
        self.assert_finding(
            WARNING, UNSUITABLE, check, [SHA1_DIGEST, UNKNOWN_DIGEST_TYPE]
        )
        self.assertEqual(list(facts.ds[1:]), [d.ds for d in check.details])


class TestParentDsKeys(ChecksTestCase):
    def keys(self, *args, **kwargs):
        found, _ = self.run_checks(*args, **kwargs)
        return found['parent-ds-keys']

    def test_what_is_wrong(self):
        # each says which record it's about, why, and the keys it concerns
        observed = good(dnskeys=(KSK_TEXT, ZSK_TEXT, DSA_TEXT, REVOKED_TEXT))
        for ds, reason, tags in (
            # no key has its key tag, one has but it's of something else
            (OTHER_DS, NO_MATCHING_KEY, []),
            (WRONG_SHA256, DIGEST_MISMATCH, [KSK_TAG]),
            (
                ds_for(ZONE, fixed(REVOKED_TEXT)),
                KEY_UNUSABLE,
                [dns.dnssec.key_id(fixed(REVOKED_TEXT)[1])],
            ),
        ):
            check = self.keys(observed, parent_ds=(ds,))
            self.assert_finding(PROBLEM, NONE_WORK, check, [reason])
            (detail,) = check.details
            self.assertEqual(ds.split()[0], str(detail.ds.rdata.key_tag))
            self.assertEqual(tags, [m.key.key_tag for m in detail.matches])
            self.assertTrue(all(m.server is observed for m in detail.matches))
        for ds, reason in (
            (ds_for(ZONE, DSA), UNSUPPORTED_ALGORITHM),
            (f'1234 5 2 {"ab" * 32}', FORBIDDEN_ALGORITHM),
        ):
            check = self.keys(observed, parent_ds=(ds,))
            self.assert_finding(WARNING, NONE_USABLE, check, [reason])
            # validators may use one whose digest can't be computed here
            check = self.keys(observed, parent_ds=(GOST_DS, ds))
            self.assert_finding(
                SKIPPED, CANT_TELL, check, [UNKNOWN_DIGEST_TYPE, reason]
            )
        check = self.keys(observed, parent_ds=(GOST_DS,))
        self.assert_finding(SKIPPED, CANT_TELL, check, [UNKNOWN_DIGEST_TYPE])

    def test_key_mismatch(self):
        # the digest is right, the key tag or the algorithm isn't
        _, _, _, digest = KSK_DS.split()
        for ds in (f'12345 13 2 {digest}', f'{KSK_TAG} 14 2 {digest}'):
            check = self.keys(parent_ds=(ds,))
            self.assert_finding(PROBLEM, NONE_WORK, check, [KEY_MISMATCH])
            self.assertEqual(
                [KSK_TAG] * 2, [m.key.key_tag for m in check.details[0].matches]
            )

    def test_works_on_some(self):
        # neither server's keys are wrong in themselves, the DS leads nowhere
        # on the second one
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        first = signed_server((a, zsk), (a,), (zsk,))
        ds_a = ds_for(ZONE, a)
        tag = dns.dnssec.key_id(a[1])
        for keys, signers, expired, reason in (
            ((b, zsk), (b,), (), NO_MATCHING_KEY),
            ((a, b, zsk), (b,), (), KEY_DOESNT_SIGN),
            ((a, b, zsk), (a, b), (a,), SIGNATURE_NOT_CURRENT),
        ):
            second = signed_server(keys, signers, (zsk,), expired, name=NS2)
            found, facts = self.run_checks(first, second, parent_ds=(ds_a,))
            check = found['parent-ds-keys']
            self.assert_finding(PROBLEM, SOME_DONT_WORK, check, [WORKS_ON_SOME])
            (detail,) = check.details
            self.assertEqual([first], [m.server for m in detail.matches])
            self.assertEqual([tag], [m.key.key_tag for m in detail.matches])
            self.assertEqual(
                [(facts.servers[1], reason)],
                [(f.server, f.reason) for f in detail.failing],
            )
            self.assert_finding(PROBLEM, FAILS, found['chain'])
            # another one that works there makes up for it, and the second
            # DS record isn't wrong for not working on the first server
            check = self.keys(first, second, parent_ds=(ds_a, ds_for(ZONE, b)))
            self.assert_finding(PASSED, ALL_WORK, check, [WORKS, WORKS])
            self.assertEqual([(), ()], [d.failing for d in check.details])

    def test_fails_on_all(self):
        # each server has why each DS record doesn't work there
        check = self.keys(parent_ds=(WRONG_SHA256, OTHER_DS))
        self.assert_finding(
            PROBLEM, NONE_WORK, check, [DIGEST_MISMATCH, NO_MATCHING_KEY]
        )
        self.assertEqual(
            [[DIGEST_MISMATCH] * 2, [NO_MATCHING_KEY] * 2],
            [[f.reason for f in d.failing] for d in check.details],
        )

    def test_fails_where_unanswered(self):
        # the second one's SOA record is missing, its keys are enough to tell
        # that the DS doesn't work there but not how the server is seen
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        first = signed_server((a, zsk), (a,), (zsk,))
        second = signed_server((b, zsk), (b,), (zsk,), name=NS2, soa=None)
        found, facts = self.run_checks(
            first, second, parent_ds=(ds_for(ZONE, a),)
        )
        self.assertEqual(VALIDATES, facts.any_digest)
        self.assert_finding(
            WARNING, SOME_DONT_WORK, found['parent-ds-keys'], [WORKS_ON_SOME]
        )

    def test_no_sep(self):
        # it does work, the key isn't one that's meant for it
        for parent_ds, reasons in (
            ((ZSK_DS,), [NO_SEP]),
            ((KSK_DS, ZSK_DS), [WORKS, NO_SEP]),
        ):
            found, _ = self.run_checks(parent_ds=parent_ds)
            check = found['parent-ds-keys']
            self.assert_finding(WARNING, NO_SEP, check, reasons)
            self.assertEqual(
                {ZSK_TAG}, {m.key.key_tag for m in check.details[-1].matches}
            )
            self.assert_finding(PASSED, VALIDATES, found['chain'])
        # one that's known not to work matters more
        check = self.keys(parent_ds=(ZSK_DS, OTHER_DS))
        self.assert_finding(
            WARNING, SOME_DONT_WORK, check, [NO_SEP, NO_MATCHING_KEY]
        )

    def test_some_undecided(self):
        # more keys than signatures are checked, each has a DS and signs
        keys = [make_key() for _ in range(MAX_SIGNATURES + 1)]
        observed = signed_server(keys, keys, keys[:1])
        parent_ds = [ds_for(ZONE, key) for key in keys]
        check = self.keys(observed, parent_ds=parent_ds)
        self.assert_finding(SKIPPED, SOME_UNDECIDED, check)
        self.assertEqual(
            [NOT_CHECKED] + [WORKS] * MAX_SIGNATURES,
            sorted(d.reason for d in check.details),
        )
        # one that's known not to work next to them is another matter
        check = self.keys(observed, parent_ds=(*parent_ds, OTHER_DS))
        self.assert_finding(WARNING, SOME_DONT_WORK, check)

        # it works on one server and can't be checked on the other
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        first = signed_server((a, zsk), (a,), (zsk,))
        second = signed_server((b, zsk), (b,), (zsk,), name=NS2)
        with self.cant_check(b):
            check = self.keys(
                first, second, parent_ds=(ds_for(ZONE, a), ds_for(ZONE, b))
            )
            # a's is known not to work there and b's may
            self.assert_finding(
                WARNING, SOME_DONT_WORK, check, [WORKS_ON_SOME, UNVERIFIABLE]
            )
            both = signed_server((a, b, zsk), (a, b), (zsk,))
            check = self.keys(
                both, parent_ds=(ds_for(ZONE, a), ds_for(ZONE, b))
            )
            self.assert_finding(
                SKIPPED, SOME_UNDECIDED, check, [WORKS, UNVERIFIABLE]
            )

    def test_known_to_fail(self):
        # what's known to fail matters more than what isn't known
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        first = signed_server((a, zsk), (a,), (zsk,))
        second = signed_server((b, zsk), (b,), (zsk,), name=NS2)
        ds_a = ds_for(ZONE, a)
        with self.cant_check(a):
            check = self.keys(first, parent_ds=(ds_a,))
            self.assert_finding(SKIPPED, CANT_TELL, check, [UNVERIFIABLE])
            found, _ = self.run_checks(first, second, parent_ds=(ds_a,))
        check = found['parent-ds-keys']
        self.assert_finding(PROBLEM, SOME_DONT_WORK, check, [UNVERIFIABLE])
        self.assertEqual(
            [(NS1, UNVERIFIABLE), (NS2, NO_MATCHING_KEY)],
            [
                (f.server.observation.name, f.reason)
                for f in check.details[0].failing
            ],
        )
        self.assert_finding(PROBLEM, FAILS, found['chain'])
        # next to one that can't be computed
        check = self.keys(parent_ds=(GOST_DS, OTHER_DS))
        self.assert_finding(
            PROBLEM,
            SOME_DONT_WORK,
            check,
            [UNKNOWN_DIGEST_TYPE, NO_MATCHING_KEY],
        )

    def test_keyless(self):
        # one that answers that there are no keys, not one that doesn't answer
        found, facts = self.run_checks(good(), unsigned(name=NS2))
        check = found['parent-ds-keys']
        self.assert_finding(PROBLEM, SOME_DONT_WORK, check, [WORKS_ON_SOME])
        self.assertEqual(
            [(facts.servers[1], NO_DNSKEY)],
            [(f.server, f.reason) for f in check.details[0].failing],
        )
        self.assert_finding(PROBLEM, FAILS, found['chain'])
        check = self.keys(good(), failed(NO_ANSWER, name=NS2))
        self.assert_finding(PASSED, ALL_WORK, check, [WORKS])
        check = self.keys(unsigned())
        self.assert_finding(PROBLEM, NONE_WORK, check, [NO_DNSKEY])

    def test_no_sep_unchecked(self):
        # it's known on the first server that the key doesn't have the flag,
        # whether it signs on the second one isn't, that signature comes last
        keys = [make_key() for _ in range(MAX_SIGNATURES)]
        zsk = make_key(flags=256)
        first = signed_server((zsk,), (zsk,), (zsk,))
        second = signed_server((*keys, zsk), (*keys, zsk), (zsk,), name=NS2)
        check = self.keys(first, second, parent_ds=(ds_for(ZONE, zsk),))
        self.assert_finding(WARNING, NO_SEP, check, [WORKS_ON_SOME])
        self.assertEqual(
            [(NS2, NOT_CHECKED)],
            [
                (f.server.observation.name, f.reason)
                for f in check.details[0].failing
            ],
        )

    def test_doesnt_sign(self):
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        observed = signed_server((a, b, zsk), (a,), (zsk,))
        ds_a, ds_b = ds_for(ZONE, a), ds_for(ZONE, b)
        check = self.keys(observed, parent_ds=(ds_b,))
        self.assert_finding(PROBLEM, NONE_WORK, check, [KEY_DOESNT_SIGN])
        (match,) = check.details[0].matches
        self.assertEqual(b[1], match.key.rdata)
        # there is one by it, it doesn't check out
        check = self.keys(
            good(dnskey_rrsigs=(DNSKEY_RRSIG_KSK.replace('0131', '0201'),))
        )
        self.assert_finding(PROBLEM, NONE_WORK, check, [SIGNATURE_INVALID])
        # it isn't current, whether it checks out or not
        for rrsig, now in (
            (DNSKEY_RRSIG_KSK, EXPIRATION + 1),
            (DNSKEY_RRSIG_KSK.replace('20260131', '20260105'), NOW),
        ):
            check = self.keys(good(dnskey_rrsigs=(rrsig,)), now=now)
            self.assert_finding(
                PROBLEM, NONE_WORK, check, [SIGNATURE_NOT_CURRENT]
            )
        check = self.keys(observed, parent_ds=(ds_a, ds_b))
        self.assert_finding(
            WARNING, SOME_DONT_WORK, check, [WORKS, KEY_DOESNT_SIGN]
        )

    def test_some(self):
        check = self.keys(parent_ds=(KSK_SHA1, KSK_DS, OTHER_DS))
        self.assert_finding(
            WARNING,
            SOME_DONT_WORK,
            check,
            [SUPERSEDED_DIGEST_TYPE, WORKS, NO_MATCHING_KEY],
        )

    def test_strongest_works_somewhere(self):
        # each server needs another one, validators that only use the
        # strongest digest type have none for the second server
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        first = signed_server((a, zsk), (a,), (zsk,))
        second = signed_server((b, zsk), (b,), (zsk,), name=NS2)
        parent_ds = (ds_for(ZONE, a, 4), ds_for(ZONE, b))
        found, facts = self.run_checks(first, second, parent_ds=parent_ds)
        self.assertEqual(VALIDATES, facts.any_digest)
        check = found['parent-ds-keys']
        self.assert_finding(
            PROBLEM, SOME_DONT_WORK, check, [WORKS_ON_SOME, WORKS]
        )
        self.assertEqual(
            [[(facts.servers[1], NO_MATCHING_KEY)], []],
            [[(f.server, f.reason) for f in d.failing] for d in check.details],
        )
        self.assert_finding(PROBLEM, FAILS_STRONGEST, found['chain'])

    def test_works_somewhere(self):
        # mid rollover, each server needs another one and neither's wrong
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        first = signed_server((a, zsk), (a,), (zsk,))
        second = signed_server((a, b, zsk), (b,), (zsk,), name=NS2)
        check = self.keys(
            first, second, parent_ds=(ds_for(ZONE, a), ds_for(ZONE, b))
        )
        self.assert_finding(PASSED, ALL_WORK, check, [WORKS, WORKS])
        # only where it does sign
        self.assertEqual(
            [[first], [second]],
            [[m.server for m in d.matches] for d in check.details],
        )

    def test_cant_tell(self):
        # no server answered with its keys
        for observed in (
            failed(NO_ANSWER),
            failed(NO_ANSWER, soa=UNSIGNED_SOA),
        ):
            self.assert_finding(SKIPPED, CANT_TELL, self.keys(observed), [])

        # signatures that weren't or can't be checked
        bad = tuple(
            DNSKEY_RRSIG_KSK.replace('YARvGZ1d', f'YARvGZ{i:02d}')
            for i in range(MAX_SIGNATURES)
        )
        check = self.keys(good(dnskey_rrsigs=(*bad, DNSKEY_RRSIG_KSK)))
        self.assert_finding(SKIPPED, CANT_TELL, check, [NOT_CHECKED])
        with self.no_cryptography():
            check = self.keys(parent_ds=(KSK_DS, OTHER_DS))
        self.assert_finding(
            SKIPPED, CANT_TELL, check, [UNVERIFIABLE, NO_MATCHING_KEY]
        )


class TestDelegation(ChecksTestCase):
    def test_case(self):
        found, _ = self.run_checks(
            good(ns=ns('NS1.Signed.Tests.', 'ns2.SIGNED.tests.')), ns2()
        )
        self.assert_finding(PASSED, MATCHES, found['delegation'])

    def test_shared(self):
        # all of the parent's servers serve the zone too
        delegation = Delegation(
            PARENT, [NS1, NS2], {}, True, [NS1], True, good().address
        )
        found, _ = self.run_checks(delegation=delegation)
        self.assert_finding(INFO, SHARED, found['delegation'])
        # one isn't known to
        found, _ = self.run_checks(
            delegation=delegation, parent_errors={NS3: 'nope'}
        )
        check = found['delegation']
        self.assert_finding(SKIPPED, SHARED_UNSEEN, check, [NAMESERVER_ERROR])
        self.assertEqual(NS3, check.details[0].name)
        # it isn't known what they are
        found, _ = self.run_checks(
            delegation=Delegation(PARENT, [NS1, NS2], {}, True)
        )
        self.assert_finding(SKIPPED, SHARED_UNSEEN, found['delegation'])

    def test_no_apex_ns(self):
        found, _ = self.run_checks(good(ns=Answer()), ns2(ns=None))
        self.assert_finding(SKIPPED, NO_APEX_NS, found['delegation'])

    def test_none_listed(self):
        # an answer that the zone has no NS records lists none, one that's
        # missing says nothing
        first = good()
        found, _ = self.run_checks(first, ns2(ns=Answer()))
        check = found['delegation']
        self.assert_finding(WARNING, MISMATCH, check, [NOT_ON_ALL] * 2)
        self.assertEqual(
            [(NS1, (first,)), (NS2, (first,))],
            [(d.name, d.listed_by) for d in check.details],
        )
        found, _ = self.run_checks(first, ns2(ns=None))
        self.assert_finding(PASSED, MATCHES, found['delegation'])

    def test_mismatch(self):
        old = dns.name.from_text('old.example.')
        first, second = good(ns=ns(NS1, NS2)), ns2(ns=ns(NS1, NS3))
        found, _ = self.run_checks(
            first,
            second,
            delegation=Delegation(PARENT, [NS1, NS2, old], {}, False),
        )
        check = found['delegation']
        self.assert_finding(WARNING, MISMATCH, check)
        self.assertEqual(
            {
                NS2: (NOT_ON_ALL, (first,)),
                NS3: (ONLY_IN_ZONE, (second,)),
                old: (ONLY_AT_PARENT, ()),
            },
            {d.name: (d.reason, d.listed_by) for d in check.details},
        )


class TestNameservers(ChecksTestCase):
    def answer(self, *args, **kwargs):
        found, _ = self.run_checks(*args, **kwargs)
        return found['nameservers-answer']

    def test_none_answered(self):
        found, _ = self.run_checks(
            failed(NO_ANSWER),
            failed(UNREACHABLE, name=NS2),
            nameserver_errors={NS3: 'it has no addresses'},
        )
        self.assert_finding(
            SKIPPED,
            NONE_ANSWERED,
            found['nameservers-answer'],
            [NO_ANSWER, UNREACHABLE, NAMESERVER_ERROR],
        )
        self.assertNotIn('nameservers-signed', found)
        self.assertNotIn('dnskey-signature', found)
        self.assert_finding(
            SKIPPED, CANT_TELL, found['chain'], [NOT_ANSWERED, NOT_ANSWERED]
        )

    def test_some_failed(self):
        away = failed(UNREACHABLE, address='fd00::1')
        for bad, reason in (
            (failed(LAME, name=NS2), LAME),
            (failed(NO_ANSWER, name=NS2), NO_ANSWER),
            # only its NS query wasn't answered
            (ns2(status=NO_ANSWER, ns=None), NO_ANSWER),
        ):
            check = self.answer(good(), away, bad)
            self.assert_finding(
                WARNING, SOME_FAILED, check, [UNREACHABLE, reason]
            )
            self.assertIs(bad, check.details[1].server)
            self.assertEqual(NS2, check.details[1].name)
        # on its own it isn't that none answered
        check = self.answer(ns2(status=NO_ANSWER, ns=None))
        self.assert_finding(WARNING, SOME_FAILED, check, [NO_ANSWER])
        check = self.answer(nameserver_errors={NS3: 'nope'})
        self.assert_finding(WARNING, SOME_FAILED, check, [NAMESERVER_ERROR])
        self.assertEqual(NS3, check.details[0].name)
        self.assertIsNone(check.details[0].server)

    def test_partial(self):
        # one that answered the SOA query did answer, signed or not, and that
        # isn't being fully checked elsewhere
        for soa in (good().soa, UNSIGNED_SOA):
            for status, code in (
                (NO_ANSWER, SOME_FAILED),
                (UNCHECKED, SOME_UNCHECKED),
            ):
                check = self.answer(failed(status, soa=soa))
                self.assert_finding(WARNING, code, check, [status])
        # only its NS query wasn't made
        partly = ns2(status=UNCHECKED, ns=None)
        check = self.answer(good(), partly)
        self.assert_finding(WARNING, SOME_UNCHECKED, check, [UNCHECKED])
        check = self.answer(good(), partly, ns2(address='10.3.0.3'))
        self.assert_finding(INFO, ADDRESSES_UNCHECKED, check, [UNCHECKED])

    def test_unchecked(self):
        for status in (UNREACHABLE, UNCHECKED):
            # at one of its addresses, then at all of them
            check = self.answer(
                good(), ns2(), failed(status, address='fd00::1')
            )
            self.assert_finding(INFO, ADDRESSES_UNCHECKED, check, [status])
            check = self.answer(good(), failed(status, name=NS2))
            self.assert_finding(WARNING, SOME_UNCHECKED, check, [status])

    def test_family_unreachable(self):
        def away(name, address):
            return failed(
                UNREACHABLE, name=name, address=address, no_route=True
            )

        first, second = away(NS1, 'fd00::1'), away(NS2, 'fd00::2')
        found, facts = self.run_checks(good(), ns2(), first, second)
        self.assert_finding(
            INFO,
            FAMILY_UNREACHABLE,
            found['nameservers-answer'],
            [UNREACHABLE] * 2,
        )
        self.assertEqual(facts.unchecked, facts.set_aside)
        self.assertTrue(facts.complete)
        # there's nothing more to say about them
        self.assert_finding(PASSED, VALIDATES, found['chain'], [])

        # the second one has no other address
        found, facts = self.run_checks(good(), first, second)
        self.assert_finding(
            WARNING,
            SOME_UNCHECKED,
            found['nameservers-answer'],
            [UNREACHABLE] * 2,
        )
        self.assertFalse(facts.complete)
        self.assert_finding(PASSED, VALIDATES, found['chain'], [NOT_ANSWERED])

        # another one's address wasn't checked for something else
        other = failed(UNCHECKED, address='10.3.0.9')
        check = self.answer(good(), ns2(), first, second, other)
        self.assert_finding(
            INFO,
            ADDRESSES_UNCHECKED,
            check,
            [UNREACHABLE, UNREACHABLE, UNCHECKED],
        )

    def test_signed(self):
        # each way not to be
        servers = [
            unsigned(address=f'10.3.1.{i}', **kwargs)
            for i, kwargs in enumerate(
                (
                    {},
                    {'dnskey': answer('DNSKEY', (KSK_TEXT,), ())},
                    {'dnskey': None},
                    {'dnskey': None, 'soa': Answer()},
                )
            )
        ]
        reasons = [NO_DNSKEY, DNSKEY_UNSIGNED, SOA_UNSIGNED, NO_SOA]
        for parent_ds, some, none in (
            ((KSK_DS,), PROBLEM, PROBLEM),
            # validators don't use these
            ((ds_for(ZONE, DSA),), WARNING, WARNING),
            ((GOST_DS,), WARNING, WARNING),
            ((), WARNING, INFO),
            (None, WARNING, INFO),
        ):
            found, _ = self.run_checks(good(), *servers, parent_ds=parent_ds)
            self.assert_finding(
                some, SOME_SIGNED, found['nameservers-signed'], reasons
            )
            found, _ = self.run_checks(*servers, parent_ds=parent_ds)
            self.assert_finding(
                none, NONE_SIGNED, found['nameservers-signed'], reasons
            )


class TestDnskeys(ChecksTestCase):
    def test_consistent(self):
        found, _ = self.run_checks(good())
        self.assertNotIn('dnskey-consistent', found)
        # the order doesn't matter
        found, _ = self.run_checks(good(), ns2(dnskeys=(ZSK_TEXT, KSK_TEXT)))
        self.assert_finding(PASSED, SAME, found['dnskey-consistent'])
        found, facts = self.run_checks(good(), ns2(dnskeys=(KSK_TEXT,)))
        check = found['dnskey-consistent']
        self.assert_finding(WARNING, DIFFERENT, check)
        self.assertEqual(list(facts.servers), [d.server for d in check.details])

    def test_unusable(self):
        odd = ('256 4 13 AQID', '\\# 4 0101030d')
        found, facts = self.run_checks(
            good(dnskeys=(KSK_TEXT, ZSK_TEXT, REVOKED_TEXT, *odd))
        )
        check = found['dnskey-unusable']
        self.assert_finding(
            WARNING, UNUSABLE_KEYS, check, [BAD_PROTOCOL, EMPTY_KEY]
        )
        self.assertEqual(4, check.details[0].key.rdata.protocol)
        self.assertIs(facts.servers[0], check.details[0].server)
        # they're among the records that are signed, that doesn't fit any more
        self.assert_finding(
            PROBLEM, INVALID, found['dnskey-signature'], [INVALID]
        )


class TestChain(ChecksTestCase):
    def test_fails(self):
        found, facts = self.run_checks(good(), ns2(dnskeys=(ZSK_TEXT,)))
        check = found['chain']
        self.assert_finding(PROBLEM, FAILS, check, [NO_MATCHING_KEY])
        self.assertIs(facts.servers[1], check.details[0].server)

    def test_strongest(self):
        found, _ = self.run_checks(good(), parent_ds=(KSK_DS, WRONG_SHA384))
        self.assert_finding(
            PROBLEM, FAILS_STRONGEST, found['chain'], [NO_MATCHING_KEY]
        )
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        found, _ = self.run_checks(
            signed_server((a, b, zsk), (a,), (zsk,)),
            parent_ds=(ds_for(ZONE, a), ds_for(ZONE, b, 4)),
        )
        self.assert_finding(
            PROBLEM, FAILS_STRONGEST, found['chain'], [DNSKEY_SIGNATURE]
        )
        # the signature that there is does check out
        self.assert_finding(PASSED, VALID, found['dnskey-signature'])

    def test_unusable(self):
        ds = f'1234 5 2 {"ab" * 32}'
        found, facts = self.run_checks(parent_ds=(ds,))
        check = found['chain']
        self.assert_finding(WARNING, NONE_USABLE, check, [FORBIDDEN_ALGORITHM])
        self.assertEqual(facts.ds[0], check.details[0].ds)
        found, _ = self.run_checks(good(), parent_ds=(GOST_DS,))
        self.assert_finding(
            SKIPPED, CANT_TELL, found['chain'], [DS_DIGEST_TYPE]
        )

    def test_validates_for_some(self):
        # those that use any digest type validate it, for those that only use
        # the strongest it isn't known
        found, facts = self.run_checks(good(), parent_ds=(KSK_DS, GOST_DS))
        self.assertEqual(VALIDATES, facts.any_digest)
        self.assert_finding(
            SKIPPED, CANT_TELL, found['chain'], [DS_DIGEST_TYPE]
        )
        self.assert_finding(
            SKIPPED,
            SOME_UNDECIDED,
            found['parent-ds-keys'],
            [WORKS, UNKNOWN_DIGEST_TYPE],
        )

    def test_limit(self):
        # the ones that were checked are fine, there are too many others
        bad = tuple(
            SOA_RRSIG_ZSK.replace('XYjGHIp2', f'XYjGHI{i:02d}')
            for i in range(MAX_SIGNATURES)
        )
        found, _ = self.run_checks(good(soa_rrsigs=(SOA_RRSIG_ZSK, *bad)))
        self.assert_finding(SKIPPED, CANT_TELL, found['chain'], [CHECK_LIMIT])
        self.assert_finding(PASSED, VALID, found['soa-signature'])

    def test_unanswered(self):
        # it doesn't change what's found on the others and is still listed
        found, _ = self.run_checks(good(), failed(NO_ANSWER, name=NS2))
        self.assert_finding(PASSED, VALIDATES, found['chain'], [NOT_ANSWERED])


class TestSignatures(ChecksTestCase):
    def test_invalid(self):
        for parent_ds, status in (((KSK_DS,), PROBLEM), ((), WARNING)):
            # one that doesn't check out, one that's by no key it serves
            found, facts = self.run_checks(
                good(),
                ns2(
                    dnskey_rrsigs=(DNSKEY_RRSIG_KSK.replace('0131', '0201'),),
                    soa_rrsigs=(SOA_RRSIG_ZSK.replace('56390', '56391'),),
                ),
                parent_ds=parent_ds,
            )
            check = found['dnskey-signature']
            self.assert_finding(status, INVALID, check, [INVALID])
            self.assertIs(facts.servers[1], check.details[0].server)
            self.assert_finding(
                status, INVALID, found['soa-signature'], [NO_KEY]
            )
            # there are no periods to judge on that one
            self.assert_finding(
                PASSED, SOME_CURRENT, found['signature-validity']
            )

    def test_right_key(self):
        # it takes the one the DS matches, any when it matches none
        only_zsk = good(dnskey_rrsigs=(DNSKEY_RRSIG_ZSK,))
        found, _ = self.run_checks(only_zsk)
        self.assert_finding(
            PROBLEM, INVALID, found['dnskey-signature'], [NO_KEY]
        )
        for parent_ds in ((), None, (OTHER_DS,)):
            found, _ = self.run_checks(only_zsk, parent_ds=parent_ds)
            self.assert_finding(PASSED, VALID, found['dnskey-signature'])

    def test_cant_tell(self):
        with self.no_cryptography():
            found, _ = self.run_checks(good())
        for id in ('dnskey-signature', 'soa-signature'):
            self.assert_finding(SKIPPED, CANT_TELL, found[id], [UNVERIFIABLE])
        self.assert_finding(SKIPPED, CANT_TELL, found['signature-validity'], [])

    def test_not_current(self):
        for now, reason in (
            (EXPIRATION + 1, EXPIRED),
            (INCEPTION - 1, NOT_YET_VALID),
        ):
            for parent_ds, status in (((KSK_DS,), PROBLEM), ((), WARNING)):
                found, facts = self.run_checks(
                    good(), parent_ds=parent_ds, now=now
                )
                check = found['signature-validity']
                self.assert_finding(status, NOT_CURRENT, check)
                self.assertEqual({reason}, {d.reason for d in check.details})
                # without a DS both keys' over the DNSKEY records count
                self.assertEqual(
                    {('DNSKEY', KSK_TAG), ('SOA', ZSK_TAG)}
                    | (set() if parent_ds else {('DNSKEY', ZSK_TAG)}),
                    {
                        (dns.rdatatype.to_text(d.rdtype), d.signature.key_tag)
                        for d in check.details
                    },
                )
                self.assertIs(facts.servers[0], check.details[0].server)
                # they do check out
                self.assert_finding(PASSED, VALID, found['dnskey-signature'])
                self.assert_finding(PASSED, VALID, found['soa-signature'])

    def test_period_too_long(self):
        ksk, zsk = make_key(), make_key(flags=256)
        with patch('observations.EXPIRATION', INCEPTION + 2**31):
            observed = signed_server((ksk, zsk), (ksk,), (zsk,))
        found, _ = self.run_checks(observed, parent_ds=(ds_for(ZONE, ksk),))
        self.assert_finding(
            PROBLEM,
            NOT_CURRENT,
            found['signature-validity'],
            [PERIOD_TOO_LONG] * 2,
        )
        self.assert_finding(PROBLEM, FAILS, found['chain'], [DNSKEY_SIGNATURE])

    def test_expires_soon(self):
        for left, status, code in (
            (3 * DAY, PASSED, CURRENT),
            (3 * DAY - 1, WARNING, EXPIRES_SOON),
            (0, WARNING, EXPIRES_SOON),
        ):
            found, _ = self.run_checks(good(), now=EXPIRATION - left)
            self.assert_finding(
                status, code, found['signature-validity'], [code, code]
            )

    def test_short_period(self):
        # signed as it's asked for, for 2 days, it's only soon in the last
        # quarter
        ksk, zsk = make_key(), make_key(flags=256)
        with (
            patch('observations.INCEPTION', NOW - DAY),
            patch('observations.EXPIRATION', NOW + DAY),
        ):
            observed = signed_server((ksk, zsk), (ksk,), (zsk,))
        for now, status, code in (
            (NOW, PASSED, CURRENT),
            (NOW + DAY // 2, PASSED, CURRENT),
            (NOW + DAY // 2 + 1, WARNING, EXPIRES_SOON),
        ):
            found, _ = self.run_checks(
                observed, parent_ds=(ds_for(ZONE, ksk),), now=now
            )
            self.assert_finding(status, code, found['signature-validity'])

    def test_overlapping_periods(self):
        # the one that expires last does so soon and a shorter one doesn't,
        # whichever comes first
        ksk, zsk = make_key(), make_key(flags=256)
        observed = signed_server((ksk, zsk), (ksk,), ())
        soa = answer('SOA', (SIGNED_SOA,), ()).rrset
        long = sign(soa, zsk, NOW - 10 * DAY, NOW + 2 * DAY)
        short = sign(soa, zsk, NOW - DAY, NOW + DAY)
        for rrsigs, status, code, expiration in (
            ((long, short), PASSED, CURRENT, NOW + DAY),
            ((short, long), PASSED, CURRENT, NOW + DAY),
            ((long,), WARNING, EXPIRES_SOON, NOW + 2 * DAY),
        ):
            found, _ = self.run_checks(
                replace(observed, soa=answer('SOA', (SIGNED_SOA,), rrsigs)),
                parent_ds=(ds_for(ZONE, ksk),),
            )
            check = found['signature-validity']
            self.assert_finding(status, code, check, [CURRENT, code])
            self.assertEqual(expiration, check.details[1].signature.expiration)

    def test_leftover(self):
        # one that has expired next to a current one, and next to one that's
        # about to, which matters more
        old = SOA_RRSIG_ZSK.replace('20260131', '20260105')
        observed = good(soa_rrsigs=(old, SOA_RRSIG_ZSK))
        found, _ = self.run_checks(observed)
        check = found['signature-validity']
        self.assert_finding(WARNING, LEFTOVER, check)
        self.assertEqual(
            {('DNSKEY', CURRENT), ('SOA', CURRENT), ('SOA', EXPIRED)},
            {
                (dns.rdatatype.to_text(d.rdtype), d.reason)
                for d in check.details
            },
        )
        self.assert_finding(PASSED, VALIDATES, found['chain'])
        found, _ = self.run_checks(observed, now=EXPIRATION - DAY)
        check = found['signature-validity']
        self.assert_finding(WARNING, EXPIRES_SOON, check)
        self.assertIn(EXPIRED, [d.reason for d in check.details])

    def test_expired_and_unverifiable(self):
        # one that checks out has expired and a current one can't be checked,
        # that isn't known to fail
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        with self.cant_check(z2):
            found, _ = self.run_checks(
                signed_server((ksk, z1, z2), (ksk,), (z1, z2), expired=(z1,)),
                parent_ds=(ds_for(ZONE, ksk),),
            )
        check = found['signature-validity']
        self.assert_finding(SKIPPED, CANT_TELL, check, [CURRENT, EXPIRED])
        self.assertEqual(
            dns.dnssec.key_id(z1[1]), check.details[1].signature.key_tag
        )
        self.assert_finding(SKIPPED, CANT_TELL, found['chain'])
        self.assert_finding(PASSED, VALID, found['soa-signature'])
        # what's known matters more
        for expiration, code in (
            (NOW + DAY, EXPIRES_SOON),
            (EXPIRATION, LEFTOVER),
        ):
            with patch('observations.EXPIRATION', expiration):
                second = signed_server((ksk, z1), (ksk,), (z1,), name=NS2)
            if code == LEFTOVER:
                old = signed_server((ksk, z1), (ksk,), (z1,), (z1,))
                second = replace(
                    second,
                    soa=Answer(
                        second.soa.rrset, second.soa.rrsig.union(old.soa.rrsig)
                    ),
                )
            with self.cant_check(z2):
                found, _ = self.run_checks(
                    signed_server(
                        (ksk, z1, z2), (ksk,), (z1, z2), expired=(z1,)
                    ),
                    second,
                    parent_ds=(ds_for(ZONE, ksk),),
                )
            self.assert_finding(WARNING, code, found['signature-validity'])
        with self.cant_check(z2):
            found, _ = self.run_checks(
                signed_server(
                    (ksk, z1, z2), (ksk,), (z1, z2), expired=(ksk, z1)
                ),
                parent_ds=(ds_for(ZONE, ksk),),
            )
        self.assert_finding(PROBLEM, NOT_CURRENT, found['signature-validity'])

    def test_algorithm(self):
        ksk, zsk = make_key(5), make_key(5, flags=256)
        observed = signed_server((ksk, zsk), (ksk,), (zsk,))
        for parent_ds, status in (
            ((), WARNING),
            ((ds_for(ZONE, ksk),), WARNING),
            ((KSK_DS,), PROBLEM),
        ):
            found, _ = self.run_checks(observed, parent_ds=parent_ds)
            check = found['signature-algorithm']
            self.assert_finding(
                status, FORBIDDEN_ALGORITHM, check, [FORBIDDEN_ALGORITHM] * 2
            )
            self.assertEqual(
                ['DNSKEY', 'SOA'],
                [dns.rdatatype.to_text(d.rdtype) for d in check.details],
            )
        # only the SOA record, by an algorithm that nothing supports
        dsa = f'SOA {DSA_RRSIG}'
        found, _ = self.run_checks(good(soa_rrsigs=(dsa,)))
        check = found['signature-algorithm']
        self.assert_finding(
            PROBLEM, UNSUPPORTED_ALGORITHM, check, [UNSUPPORTED_ALGORITHM]
        )
        # next to one that they do support it's fine
        found, _ = self.run_checks(good(soa_rrsigs=(dsa, SOA_RRSIG_ZSK)))
        self.assertNotIn('signature-algorithm', found)
