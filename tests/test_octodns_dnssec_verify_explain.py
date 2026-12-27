#
#
#

import ast
import re
from dataclasses import FrozenInstanceError, asdict, replace
from importlib.util import find_spec
from itertools import product
from json import dumps
from pathlib import Path
from string import Formatter
from unittest import SkipTest, TestCase
from unittest.mock import patch

import dns.exception
import dns.name

# this imports dns.dnssec too, without the warnings that it gives
from helpers import SIGNED_SOA, ds_for, make_key, sign

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')

import test_octodns_dnssec_verify_verdict as verdict_tests
from observations import (
    ADDR1,
    ADDR2,
    DAY,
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
    answer,
    server,
    signed_server,
)
from test_octodns_dnssec_verify_verdict import (
    KSK_SHA1,
    NS3,
    PARENT,
    failed,
    look_up,
    unsigned,
)

from octodns_dnssec_verify import checks
from octodns_dnssec_verify import explain as explain_module
from octodns_dnssec_verify import observe, provider, texts, validate, verdict
from octodns_dnssec_verify.explain import (
    Explanation,
    _error,
    _join,
    _untrusted,
    _when,
    explain,
    glossary,
)
from octodns_dnssec_verify.lookup import Delegation, NotDelegatedError
from octodns_dnssec_verify.observe import (
    LAME,
    NO_ANSWER,
    UNCHECKED,
    UNREACHABLE,
)

GOLDEN = Path(__file__).parent / 'explanations'
BOTH = answer('NS', (NS1.to_text(), NS2.to_text()), ())
NO_ROUTE = '[Errno 101] Network is unreachable'
OUT_OF_TIME = 'the 60 seconds allowed for the zone ran out'
OTHER_DS = f'12345 13 2 {"cd" * 32}'


def ns1(**kwargs):
    return server(**{'ns': BOTH, **kwargs})


def ns2(**kwargs):
    return ns1(**{'name': NS2, 'address': ADDR2, **kwargs})


def no_route(name, address):
    return failed(
        UNREACHABLE, name=name, address=address, no_route=True, error=NO_ROUTE
    )


def not_delegated(exists):
    return {
        'servers': (),
        'delegation': None,
        'delegation_error': NotDelegatedError('nope', PARENT, exists),
    }


def lines(explanation):
    # all of it as text, the way that something could show it
    verdict_ = explanation.verdict
    ret = [f'{explanation.zone} {verdict_.title}', f'  {verdict_.summary}']
    ret += [f'  - {line}' for line in verdict_.details]
    for found in explanation.findings:
        ret += ['', f'[{found.title}] {found.summary}']
        ret += [f'  {found.meaning}'] if found.meaning else []
        ret += [f'  - {line}' for line in found.details]
    parts = [verdict_, *explanation.findings]
    first = explanation.first_ds
    if first is not None:
        parts.append(first)
        ret += ['', f'First DS: {"go" if first.go else "no go"}']
        ret += [f'  {first.summary}', f'  {first.meaning}']
        ret += [f'  * {record}' for record in first.records]
        ret += [f'  - {line}' for line in first.details]
        ret += [f'  ({line})' for line in first.notes]
    ret.append('')
    ret += [f'{term.title}: {term.text}' for term in glossary(*parts)]
    return ret


def finding(evaluation, check):
    (ret,) = (f for f in explain(evaluation).findings if f.check == check)
    return ret


class TestGolden(TestCase):
    maxDiff = None

    def assert_golden(self, name, evaluation):
        self.assertEqual(
            (GOLDEN / f'{name}.txt').read_text(),
            '\n'.join(lines(explain(evaluation))) + '\n',
        )

    def test_secure(self):
        self.assert_golden('secure', look_up(ns1(), ns2()))

    def test_secure_no_ipv6(self):
        self.assert_golden(
            'secure-no-ipv6',
            look_up(
                ns1(),
                ns2(),
                no_route(NS1, '2001:db8::1'),
                no_route(NS2, '2001:db8::2'),
            ),
        )

    def test_broken_wrong_ds(self):
        self.assert_golden(
            'broken-wrong-ds',
            look_up(ns1(), ns2(), parent_ds=(WRONG_SHA256, OTHER_DS)),
        )

    def test_broken_strongest(self):
        self.assert_golden(
            'broken-strongest',
            look_up(ns1(), ns2(), parent_ds=(KSK_DS, WRONG_SHA384)),
        )

    def test_pending_go(self):
        self.assert_golden(
            'pending-go',
            look_up(ns1(), ns2(), parent_ds=(), candidates=(KSK_DS,)),
        )

    def test_pending_blocked(self):
        self.assert_golden(
            'pending-blocked',
            look_up(
                ns1(),
                unsigned(name=NS2, address=ADDR2, ns=BOTH),
                failed(address='10.3.0.3', error='no answer, timed out'),
                parent_ds=(),
                candidates=(KSK_DS, KSK_SHA1),
            ),
        )

    def test_pending_go_no_ipv6(self):
        self.assert_golden(
            'pending-go-no-ipv6',
            look_up(
                ns1(),
                ns2(),
                no_route(NS1, '2001:db8::1'),
                no_route(NS2, '2001:db8::2'),
                parent_ds=(),
                candidates=(KSK_DS,),
            ),
        )

    def test_unverified_shared(self):
        delegation = Delegation(
            PARENT, [NS1, NS2], {}, True, [NS1, NS3], False, ADDR1
        )
        self.assert_golden(
            'unverified-shared',
            look_up(
                ns1(),
                ns2(),
                delegation=delegation,
                parent_errors={NS3: 'it doesn\'t serve the zone'},
            ),
        )

    def test_undelegated(self):
        self.assert_golden(
            'undelegated',
            look_up(
                parent_ds=None, candidates=(KSK_DS,), **not_delegated(False)
            ),
        )

    def test_unverified_budget(self):
        late = {'status': UNCHECKED, 'error': OUT_OF_TIME}
        self.assert_golden(
            'unverified-budget',
            look_up(
                failed(name=NS1, address=ADDR1, **late),
                failed(**late),
                budget_exhausted=True,
            ),
        )


def constants(module, *functions):
    # the values of the constants that functions of a module mention
    tree = ast.parse(Path(module.__file__).read_text())
    found = {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
    }
    values = [
        getattr(module, node.id)
        for name in functions
        for node in ast.walk(found[name])
        if isinstance(node, ast.Name) and node.id.isupper()
    ]
    return {value for value in values if isinstance(value, str)}


def finding_codes(module):
    # each check's codes: what's assigned to code, or passed for it
    tree = ast.parse(Path(module.__file__).read_text())
    ret = set()
    ids = {'_check_signature': ('dnskey-signature', 'soa-signature')}
    for function in tree.body:
        if not isinstance(function, ast.FunctionDef):
            continue
        codes = []
        checks_ = set()
        for node in ast.walk(function):
            if isinstance(node, ast.Call) and (
                getattr(node.func, 'id', None) == 'Finding'
            ):
                check, _, code = node.args[:3]
                checks_.update(
                    [check.value]
                    if isinstance(check, ast.Constant)
                    else ids[function.name]
                )
                codes.append(code)
            elif isinstance(node, ast.Assign):
                (target,) = node.targets
                if isinstance(target, ast.Tuple) and (
                    [getattr(e, 'id', None) for e in target.elts]
                    == ['status', 'code']
                ):
                    codes.append(node.value.elts[1])
                elif getattr(target, 'id', None) == 'code':
                    # not what it depends on
                    codes += [node.value.body, node.value.orelse]
        names = {n.id for c in codes for n in ast.walk(c) if hasattr(n, 'id')}
        ret |= {
            (check, getattr(module, name))
            for check in checks_
            for name in names - {'code'}
        }
    return ret


class TestVocabulary(TestCase):
    '''
    Everything that the other modules can say has a text, and there are no
    texts for something that they can't.
    '''

    def test_findings(self):
        codes = finding_codes(checks) | finding_codes(provider)
        self.assertGreater(len(codes), 50)
        self.assertEqual(codes, set(texts.FINDINGS))
        self.assertEqual(set(checks.STATUSES), set(texts.FINDING_STATUSES))

    def test_ds_reasons(self):
        on_servers = set(checks._DS_REASONS)
        self.assertEqual(
            on_servers
            | {
                checks.SHA1_DIGEST,
                checks.WORKS_ON_SOME,
                validate.FORBIDDEN_ALGORITHM,
                validate.SUPERSEDED_DIGEST_TYPE,
                validate.UNKNOWN_DIGEST_TYPE,
                validate.UNSUPPORTED_ALGORITHM,
            },
            set(texts.DS_REASONS),
        )
        self.assertEqual(
            on_servers - {checks.WORKS, checks.NO_SEP}, set(texts.DS_ON_SERVERS)
        )

    def test_other_reasons(self):
        self.assertEqual(
            constants(validate, '_key', '_algorithm_problem'),
            set(texts.KEY_PROBLEMS),
        )
        signature = {
            validate.INVALID,
            validate.NO_KEY,
            validate.NOT_CHECKED,
            validate.UNVERIFIABLE,
        }
        self.assertEqual(
            {
                'chain': constants(validate, '_server_chain')
                - {
                    validate.FAILS,
                    validate.INVALID,
                    validate.UNKNOWN,
                    validate.UNVERIFIABLE,
                    validate.VALIDATES,
                },
                'dnskey-signature': signature,
                'nameservers-signed': constants(checks, '_unsigned_reason'),
                'soa-signature': signature,
            },
            {
                check: set(found)
                for check, found in texts.SERVER_REASONS.items()
            },
        )
        self.assertEqual(
            constants(checks, '_not_current_reason')
            | {
                checks.CURRENT,
                checks.EXPIRES_SOON,
                validate.FORBIDDEN_ALGORITHM,
                validate.UNSUPPORTED_ALGORITHM,
            },
            set(texts.SIGNATURE_REASONS),
        )
        self.assertEqual(
            {
                LAME,
                NO_ANSWER,
                UNCHECKED,
                UNREACHABLE,
                checks.NAMESERVER_ERROR,
                checks.NOT_ON_ALL,
                checks.ONLY_AT_PARENT,
                checks.ONLY_IN_ZONE,
            },
            set(texts.NAMESERVER_REASONS),
        )

    def test_verdicts(self):
        statuses = {
            validate.INSECURE,
            verdict.BROKEN,
            verdict.PENDING,
            verdict.SECURE,
            verdict.UNDELEGATED,
            verdict.UNVERIFIED,
        }
        self.assertEqual(statuses, set(texts.STATUSES))
        self.assertEqual(statuses, {status for status, _ in texts.VERDICTS})
        coverage = constants(verdict, '_coverage_reasons', '_keys_not_shared')
        coverage.remove(validate.VALID)
        # the reasons of each status that can have more than one, chain has the
        # ones that don't fail it
        reasons = {
            verdict.UNVERIFIED: constants(verdict, '_unknown_reasons')
            | coverage
            | constants(validate, '_server_chain')
            & {
                validate.CHECK_LIMIT,
                validate.DS_DIGEST_TYPE,
                validate.SIGNATURE_UNVERIFIABLE,
            },
            verdict.PENDING: coverage
            | set(verdict._DS_NEEDS)
            | constants(verdict, '_pending_reason')
            - {
                # what it goes by, these are something else in the verdict
                validate.DNSKEY_SIGNATURE,
                validate.NOT_ANSWERED,
                validate.UNSIGNED,
                validate.VALID,
                verdict.EXPIRES_SOON,
                verdict.NO_CANDIDATES,
            }
            # and these are the same
            | {validate.CHECK_LIMIT, validate.SIGNATURE_UNVERIFIABLE},
        }
        self.assertLessEqual(
            constants(verdict, '_unverified_reasons') - {validate.UNKNOWN},
            reasons[verdict.UNVERIFIED],
        )
        for status, found in reasons.items():
            for reason in found:
                self.assertIn(reason, texts.VERDICT_REASONS)
                if status != verdict.PENDING:
                    self.assertIn((status, reason), texts.VERDICTS)
        single = constants(verdict, '_status') - statuses
        single -= {validate.FAILS, validate.UNSUPPORTED_ALGORITHM}
        self.assertEqual(
            {(None, reason) for reason in single},
            {
                (None, reason)
                for status, reason in texts.VERDICTS
                if status not in reasons and reason is not None
            },
        )

    def test_blockers(self):
        found = constants(
            verdict,
            '_blockers',
            '_candidate_problem',
            '_keys_blockers',
            '_server_blockers',
            '_signature_blocker',
            'first_ds',
        ) - {
            validate.INVALID,
            validate.NOT_CHECKED,
            validate.UNVERIFIABLE,
            validate.VALID,
        }
        # what's wrong with a candidate itself
        found |= {validate.UNKNOWN_DIGEST_TYPE, *verdict._UNUSABLE_ALGORITHMS}
        self.assertEqual(found, set(texts.BLOCKERS))

    def test_all_constants(self):
        # whatever's added to a module is in some table
        known = {
            *texts.STATUSES,
            *texts.FINDING_STATUSES,
            *texts.VERDICT_REASONS,
            *(reason for _, reason in texts.VERDICTS),
            *(code for _, code in texts.FINDINGS),
            *texts.DS_REASONS,
            *texts.KEY_PROBLEMS,
            *texts.NAMESERVER_REASONS,
            *texts.SIGNATURE_REASONS,
            *texts.PROVIDER_KEY_REASONS,
            *texts.BLOCKERS,
            *(r for found in texts.SERVER_REASONS.values() for r in found),
        }
        # a server that's fine isn't told, and an outcome is told by its reason
        known |= {observe.OK, validate.UNKNOWN}
        for module in (observe, validate, checks, verdict, provider):
            for name, value in vars(module).items():
                if name.isupper() and isinstance(value, str):
                    self.assertIn(value, known, f'{module.__name__}.{name}')

    def templates(self):
        def strings(value):
            if isinstance(value, str):
                yield value
            elif isinstance(value, dict):
                for found in value.values():
                    yield from strings(found)
            elif isinstance(value, tuple):
                for found in value:
                    yield from strings(found)

        for name, value in vars(texts).items():
            if name.isupper() and name not in ('TERMS', 'GLOSSARY'):
                yield from strings(value)

    def test_terms(self):
        used = {
            term
            for template in self.templates()
            for term in re.findall(r'\[\[(.*?)\]\]', template)
        }
        self.assertEqual(used, set(texts.TERMS))
        self.assertEqual(
            {id for _, id in texts.TERMS.values()}, set(texts.GLOSSARY)
        )

    def test_placeholders(self):
        # those that need something that isn't always there
        def fields(template):
            return {field for _, field, _, _ in Formatter().parse(template)}

        always = {None, 'Ds', 'ds', 'ds_algorithm', 'ds_digest_type', 'ds_tag'}
        for reason, template in texts.DS_REASONS.items():
            allowed = set(always)
            if reason not in (checks.NO_DNSKEY, validate.NO_MATCHING_KEY):
                allowed |= {'keys', 'key_algorithm'}
            if reason == checks.KEY_UNUSABLE:
                allowed.add('problem')
            self.assertLessEqual(fields(template), allowed, reason)
        # what's about the whole zone names no DS record or server
        for reason in (
            validate.DS_UNKNOWN,
            verdict.DELEGATION_UNKNOWN,
            verdict.INCOMPLETE,
            verdict.NO_CANDIDATES,
            verdict.NOT_DELEGATED,
            verdict.SHARED_DELEGATION,
        ):
            self.assertEqual({None}, fields(texts.BLOCKERS[reason]) | {None})
        for reason in (
            validate.CHECK_LIMIT,
            validate.NOT_ANSWERED,
            validate.UNSIGNED,
        ):
            self.assertNotIn('ds', fields(texts.BLOCKERS[reason]))

    def test_no_advice(self):
        # when the parent has DS records it's what's wrong with them, not what
        # to do about them
        about_ds = [
            *texts.DS_REASONS.values(),
            *texts.DS_ON_SERVERS.values(),
            *texts.SERVER_REASONS['chain'].values(),
            *texts.VERDICTS.values(),
            *texts.VERDICT_REASONS.values(),
        ]
        for (check, _), (summary, meaning) in texts.FINDINGS.items():
            if check in ('parent-ds-keys', 'parent-ds-digest', 'chain'):
                about_ds.append(summary)
                about_ds += (
                    meaning.values() if isinstance(meaning, dict) else [meaning]
                )
        for text in about_ds:
            self.assertNotRegex(
                text.lower(), r'\b(add|delete|publish|remove|replace)\b'
            )

    def test_fallback(self):
        # it still tells that there's something
        self.assertEqual(
            'There\'s no explanation for this: nope.',
            explain_module._lookup(texts.BLOCKERS, 'nope'),
        )
        evaluation = look_up()
        odd = replace(evaluation.findings[0], code='nope')
        text = explain(replace(evaluation, findings=(odd,))).findings[0]
        self.assertIn('nope', text.summary)
        self.assertEqual('', text.meaning)

    def test_fallback_isnt_used(self):
        # over all that servers can do and DS records there can be
        tests = verdict_tests.TestAgainstOracle
        tests.setUpClass()
        grid = tests()
        servers = [observed for observed, _ in grid.servers().values()]
        ds_sets = grid.ds_sets()
        # one that's fine, one with an algorithm that isn't to be used, and one
        # that isn't signed
        firsts = [grid.servers()[name][0] for name in ('a', '5', 'unsigned')]

        def lookup(table, key):
            return table[key]

        seen = set()
        with patch('octodns_dnssec_verify.explain._lookup', lookup):
            for first, second, parent_ds in product(
                firsts, servers, ((), None, *ds_sets)
            ):
                second = replace(second, name=NS2, address=ADDR2)
                evaluation = look_up(
                    first,
                    second,
                    parent_ds=parent_ds,
                    candidates=ds_sets[len(seen) % len(ds_sets)],
                )
                found = explain(evaluation)
                text = '\n'.join(lines(found))
                self.assertNotRegex(text, r'\[\[|\]\]|[{}]|None|\.\.$')
                seen.update((f.check, f.code) for f in found.findings)
        self.assertGreater(len(seen), 35)


class TestExplain(TestCase):
    def test_data(self):
        # it's nothing but strings, for whatever shows it
        found = explain(look_up(parent_ds=(), candidates=(KSK_DS,)))
        self.assertIsInstance(found, Explanation)
        self.assertIn('"zone": "signed.tests."', dumps(asdict(found)))
        with self.assertRaises(FrozenInstanceError):
            found.verdict.summary = 'something else'
        # the codes are there to go by
        self.assertEqual('pending', found.verdict.status)
        self.assertEqual(
            [f.check for f in look_up(parent_ds=()).findings],
            [f.check for f in found.findings],
        )
        self.assertTrue(found.first_ds.go)
        self.assertIsNone(explain(look_up()).first_ds)

    def test_glossary(self):
        found = explain(look_up())
        some = glossary(found.verdict)
        self.assertEqual(
            ['Signature', 'Validating resolvers'], [term.title for term in some]
        )
        # only once, in order
        both = glossary(found.verdict, *found.findings, found.verdict)
        self.assertEqual(some, both[:2])
        self.assertEqual(len(both), len(set(both)))
        self.assertEqual((), glossary())

    def test_words(self):
        self.assertEqual('a', _join(['a']))
        self.assertEqual('a and b', _join(['a', 'b']))
        self.assertEqual('a, b and c', _join(['a', 'b', 'c']))
        self.assertEqual('2026-01-01T00:00:00Z', _when(INCEPTION))
        # the last time that a signature can have
        self.assertEqual('2106-02-07T06:28:15Z', _when(2**32 - 1))

    def test_ds_on_some(self):
        a, b, zsk = make_key(), make_key(), make_key(flags=256)
        first = signed_server((a, zsk), (a,), (zsk,))
        second = signed_server((b, zsk), (b,), (zsk,), name=NS2, address=ADDR2)
        ds = ds_for(ZONE, a)
        found = finding(
            look_up(first, second, parent_ds=(ds,)), 'parent-ds-keys'
        )
        self.assertEqual('Problem', found.title)
        works, fails = found.details
        self.assertTrue(
            works.startswith(
                f'The DS record {ds} is only known to work on some nameservers'
            )
        )
        self.assertEqual(
            'Nameserver ns2.signed.tests. (10.3.0.2): it doesn\'t work there, '
            'its key isn\'t served.',
            fails,
        )
        # the key there isn't marked for it either
        found = finding(
            look_up(
                signed_server((zsk,), (zsk,), (zsk,)),
                second,
                parent_ds=(ds_for(ZONE, zsk),),
            ),
            'parent-ds-keys',
        )
        self.assertIn('doesn\'t have the SEP flag.', found.details[0])
        self.assertNotIn('SEP flag', works)

    def test_ds_reasons(self):
        # which record is wrong and why
        _, _, _, digest = KSK_DS.split()
        for ds, expected in (
            (WRONG_SHA256, 'the record\'s digest doesn\'t match that key'),
            (OTHER_DS, 'nameservers don\'t serve that key'),
            (
                f'12345 14 2 {digest}',
                'key with key tag 64661 and algorithm 13 (ECDSA P-256), but '
                'the record says key tag 12345 and algorithm 14 (ECDSA P-384)',
            ),
            (ZSK_DS, 'doesn\'t have the SEP flag'),
            (GOST_DS, 'digest type 3 (GOST R 34.11-94)'),
            (f'1 77 2 {digest}', 'algorithm 77, which they don\'t support'),
        ):
            found = finding(look_up(parent_ds=(ds,)), 'parent-ds-keys')
            (line,) = found.details
            self.assertTrue(line.startswith(f'The DS record {ds} '), line)
            self.assertIn(expected, line)

    def test_unusable_key(self):
        key = make_key()
        revoked = key[0], key[1].replace(flags=0x0181)
        observed = signed_server((revoked,), (revoked,), (revoked,))
        found = finding(
            look_up(observed, parent_ds=(ds_for(ZONE, revoked),)),
            'parent-ds-keys',
        )
        self.assertIn(
            'don\'t use that key because it\'s marked as revoked.',
            found.details[0],
        )
        # one that's malformed
        odd = None, key[1].replace(protocol=4)
        found = finding(
            look_up(server(dnskeys=(odd[1].to_text(),))), 'dnskey-unusable'
        )
        (line,) = found.details
        self.assertIn('because its protocol field is wrong.', line)

    def test_signatures(self):
        ksk, zsk = make_key(), make_key(flags=256)
        observed = signed_server((ksk, zsk), (ksk,), (zsk,), expired=(zsk,))
        ds = ds_for(ZONE, ksk)
        found = finding(
            look_up(observed, parent_ds=(ds,)), 'signature-validity'
        )
        self.assertEqual('Problem', found.title)
        self.assertRegex(
            found.details[1],
            r'^Nameserver ns1\.signed\.tests\. \(10\.3\.0\.1\): the signature '
            r'over the SOA record by the key with key tag \d+ expired at '
            r'2026-01-02T00:00:00Z\.$',
        )
        # of several the date is the one that it's fine until, the one that
        # expires last does so soon for how long it's valid
        soa = observed.soa.rrset
        rrsigs = (
            sign(soa, zsk, NOW - 10 * DAY, NOW + 2 * DAY),
            sign(soa, zsk, NOW - DAY, NOW + DAY),
        )
        observed_ = replace(observed, soa=answer('SOA', (SIGNED_SOA,), rrsigs))
        line = finding(
            look_up(observed_, parent_ds=(ds,)), 'signature-validity'
        ).details[1]
        self.assertTrue(line.endswith(f' is valid until {_when(NOW + DAY)}.'))
        # what that means depends on whether it's a problem now
        without = finding(look_up(observed, parent_ds=()), 'signature-validity')
        self.assertEqual('Warning', without.title)
        self.assertIn('nothing fails because of it now', without.meaning)
        self.assertNotIn('nothing fails', found.meaning)
        self.assertEqual(found.summary, without.summary)

    def test_unreachable(self):
        v6 = [no_route(NS1, '2001:db8::1'), no_route(NS2, '2001:db8::2')]
        line = (
            'None of the nameservers\' {} addresses can be reached from this '
            'computer. It may have no {} connection.'
        )
        found = look_up(ns1(), ns2(), *v6, parent_ds=(), candidates=(KSK_DS,))
        self.assertEqual(
            (line.format('IPv6', 'IPv6'),),
            finding(found, 'nameservers-answer').details,
        )
        # they aren't in the way, that they weren't checked is told next to
        # the zone's status and the DS record
        self.assertTrue(found.first_ds.go)
        left_out = (
            'The nameservers\' IPv6 addresses weren\'t checked, because this '
            'computer can\'t reach them.',
        )
        explained = explain(found)
        self.assertEqual(left_out, explained.verdict.details)
        self.assertEqual(left_out, explained.first_ds.notes)
        self.assertEqual((), explained.first_ds.details)
        secure = explain(look_up(ns1(), ns2(), *v6)).verdict
        self.assertEqual(left_out, secure.details)
        self.assertIn('accept it', secure.summary)
        self.assertEqual(
            (),
            explain(
                look_up(ns1(), ns2(), parent_ds=(), candidates=(KSK_DS,))
            ).first_ds.notes,
        )
        # one of them has no other address, that's still said once
        found = look_up(ns1(), *v6, parent_ds=(), candidates=(KSK_DS,))
        first = explain(found).first_ds
        self.assertEqual(
            1, len([d for d in first.details if 'IPv6 addresses' in d])
        )
        self.assertNotIn('2001:db8', '\n'.join(lines(explain(found))))
        # one that can be reached and the others are told as they are
        reached = ns1(address='2001:db8::3')
        found = finding(
            look_up(ns1(), ns2(), reached, *v6), 'nameservers-answer'
        )
        self.assertEqual(
            (
                'Nameservers ns1.signed.tests. (2001:db8::1) and '
                'ns2.signed.tests. (2001:db8::2): can\'t be reached from this '
                f'computer ({NO_ROUTE}).',
            ),
            found.details,
        )
        # something else than having no way to them says nothing about this
        # computer
        refused = [replace(s, no_route=False) for s in v6]
        found = finding(look_up(ns1(), ns2(), *refused), 'nameservers-answer')
        self.assertIn('2001:db8::1', found.details[0])
        # neither of them
        v4 = no_route(NS1, ADDR1)
        found = finding(look_up(v4, *v6), 'nameservers-answer')
        self.assertEqual(
            tuple(line.format(f, f) for f in ('IPv4', 'IPv6')), found.details
        )
        found = finding(look_up(v4, *v6), 'chain')
        self.assertEqual(
            (
                'The nameservers\' IPv4 addresses and the nameservers\' IPv6 '
                'addresses: there aren\'t enough answers to tell.',
            ),
            found.details,
        )

    def test_out_of_time(self):
        late = failed(UNCHECKED, error=OUT_OF_TIME)
        found = finding(
            look_up(ns1(), late, budget_exhausted=True), 'nameservers-answer'
        )
        self.assertIn('weren\'t fully checked', found.summary)
        self.assertEqual(
            'The time for checking the zone ran out.', found.details[-1]
        )

    def test_nameserver_error(self):
        found = finding(
            look_up(
                ns1(), ns2(), nameserver_errors={NS3: 'it has no addresses.'}
            ),
            'nameservers-answer',
        )
        self.assertEqual(
            (
                'Nameserver ns3.signed.tests.: not every address may have '
                'been checked (it has no addresses).',
            ),
            found.details,
        )

    def test_delegation(self):
        found = finding(
            look_up(
                ns1(), ns2(ns=answer('NS', (NS3.to_text(), NS1.to_text()), ()))
            ),
            'delegation',
        )
        self.assertEqual(
            (
                'Nameserver ns2.signed.tests. is in the delegation, but not in '
                'the NS records on every nameserver. It\'s in those on '
                'nameserver ns1.signed.tests. (10.3.0.1).',
                'Nameserver ns3.signed.tests. isn\'t in the delegation, but '
                'it\'s in the zone\'s own NS records on nameserver '
                'ns2.signed.tests. (10.3.0.2).',
            ),
            found.details,
        )
        only = answer('NS', (NS1.to_text(),), ())
        found = finding(look_up(ns1(ns=only)), 'delegation')
        self.assertIn('not in the zone\'s own NS records', found.details[0])
        # why it isn't known, and that there's none
        broke = {
            'servers': (),
            'delegation': None,
            'delegation_error': dns.exception.DNSException('it broke'),
        }
        self.assertEqual(
            ('The error was: it broke.',),
            finding(look_up(**broke), 'delegation').details,
        )
        self.assertEqual(
            (), finding(look_up(**not_delegated(True)), 'delegation').details
        )
        self.assertEqual(
            (
                'The nameservers of tests. say that the zone\'s name doesn\'t '
                'exist.',
            ),
            finding(look_up(**not_delegated(False)), 'delegation').details,
        )

    def test_reasons(self):
        # the first one is the summary when that's about it
        shared = {'delegation': Delegation(PARENT, [NS1], {}, True)}
        found = explain(
            look_up(ns1(), failed(), parent_ds=(KSK_DS,), **shared)
        ).verdict
        self.assertEqual(('incomplete', 'shared-delegation'), found.reasons)
        self.assertIn('not every nameserver could be checked', found.summary)
        (line,) = found.details
        self.assertIn('may list different nameservers', line)
        found = explain(look_up(ns1(), parent_ds=(), **shared)).verdict
        self.assertEqual(1, len(found.details))

    def test_shared_delegation(self):
        delegation = Delegation(
            PARENT, [NS1], {}, True, [NS1, NS3], True, ADDR1
        )
        found = finding(look_up(ns1(), delegation=delegation), 'delegation')
        self.assertIn('no separate delegation', found.summary)
        self.assertEqual((), found.details)
        found = finding(
            look_up(
                ns1(), delegation=delegation, parent_errors={NS3: 'no\nway.'}
            ),
            'delegation',
        )
        self.assertEqual(
            (
                'Nameserver ns3.signed.tests. of the parent zone isn\'t known '
                'to serve the zone at every address, or to list the same '
                'nameservers for the parent zone (no\\010way).',
            ),
            found.details,
        )
        # it's not about one of them
        for other, expected in (
            ({'parent_delegated': False}, 'may have more nameservers'),
            ({'answered_by': ADDR2}, f'came from a server at {ADDR2}'),
        ):
            found = finding(
                look_up(ns1(), delegation=delegation._replace(**other)),
                'delegation',
            )
            (line,) = found.details
            self.assertIn(expected, line)

    def test_closest(self):
        # what's in the way is told of one DS record, others may have more
        k1, k2, z = make_key(), make_key(), make_key(flags=256)
        z8 = make_key(8, flags=256)
        second = {'name': NS2, 'address': ADDR2}
        keys = (k1, k2, z, z8)
        for servers, expected in (
            (
                (
                    signed_server(keys, (k1,), (z,)),
                    signed_server(keys, (k2,), (z,), **second),
                ),
                'still needs that key to sign the zone\'s DNSKEY records',
            ),
            (
                (
                    signed_server(keys, (k1,), (z8,)),
                    signed_server(keys, (k1,), (z8,), **second),
                ),
                'to be signed with algorithm 13 (ECDSA P-256) on every',
            ),
        ):
            found = look_up(*servers, parent_ds=())
            tag = found.verdict.closest.rdata.key_tag
            (line,) = explain(found).verdict.details
            self.assertTrue(
                line.startswith(
                    f'The closest DS record, for the key with key tag {tag}, '
                ),
                line,
            )
            self.assertIn(expected, line)

    def test_keys_not_shared(self):
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        ds = ds_for(ZONE, ksk)

        def blockers(first, *others):
            return explain(
                look_up(first, *others, parent_ds=(), candidates=(ds,))
            ).first_ds.details

        second = {'name': NS2, 'address': ADDR2}
        first = signed_server((ksk, z1), (ksk,), (z1,))
        other = signed_server((ksk, z2), (ksk,), (z2,), **second)
        # the two addresses are told together
        details = blockers(first, replace(first, address='10.3.0.9'), other)
        self.assertEqual(2, len(details))
        self.assertTrue(
            details[0].startswith(
                'Nameserver ns1.signed.tests. (10.3.0.1, 10.3.0.9): the '
                'zone\'s SOA record has no signature that\'s known to be good '
                'with the keys on nameserver ns2.signed.tests. (10.3.0.2).'
            )
        )
        # only for the algorithm of the DS record
        z8 = make_key(8, flags=256)
        details = blockers(
            signed_server((ksk, z1, z8), (ksk,), (z1, z8)),
            signed_server((ksk, z2, z8), (ksk,), (z2, z8), **second),
        )
        self.assertTrue(
            details[0].endswith(
                'It takes one with algorithm 13 (ECDSA P-256) for the DS '
                f'record {ds}.'
            )
        )
        # the only one that both have the key for expires soon
        first = signed_server((ksk, z1, z2), (ksk,), (z1,))
        soa = first.soa.rrset
        first = replace(
            first,
            soa=answer(
                'SOA',
                (SIGNED_SOA,),
                (
                    sign(soa, z1, INCEPTION, NOW + 9 * DAY),
                    sign(soa, z2, INCEPTION, NOW + DAY),
                ),
            ),
        )
        (line,) = blockers(first, other)
        self.assertIn('expires soon', line)
        self.assertIn(
            'keep the keys from nameserver ns2.signed.tests. (10.3.0.2)', line
        )


class TestUntrusted(TestCase):
    def assert_safe(self, evaluation, *expected):
        text = '\n'.join(lines(explain(evaluation)))
        for line in text.split('\n'):
            self.assertTrue(line.isprintable(), repr(line))
        for part in expected:
            self.assertIn(part, text)

    def test_untrusted(self):
        for text, expected in (
            ('plain [[ds]] {text}', 'plain [[ds]] {text}'),
            ('[Errno 1] a\nb \u2028', '[Errno 1] a\\010b \\u2028'),
            ('\x1b[31mred\x85\x7f\0', '\\027[31mred\\133\\127\\000'),
            # changes the direction of what follows, and isn't shown
            ('\u202e \u200b', '\\u202e \\u200b'),
            ('\U000e0001', '\\U000e0001'),
        ):
            self.assertEqual(expected, _untrusted(text))
            self.assertEqual(expected, _untrusted(expected))

    def test_error(self):
        self.assertEqual('timed out', _error('timed out.'))
        self.assertEqual('the reason isn\'t known', _error(None))
        self.assertEqual('a' * 300, _error('a' * 300))
        self.assertEqual(f'{"a" * 300}...', _error('a' * 301))

    def test_names(self):
        for labels, expected in (
            # what texts have for terms and for what's filled in
            ((b'[[ds]]', b'evil', b''), '[[ds]].evil.'),
            ((b'{Servers}', b'evil', b''), '{Servers}.evil.'),
            ((b'a\nfake: ok', b''), 'a\\010fake:\\032ok.'),
            ((b'\x1b[31mred', b''), '\\027[31mred.'),
            ((b'\x85\xe2\x80\xa8', b''), '\\133\\226\\128\\168.'),
            # as long as they get
            ((*[b'\n' * 63] * 3, b'\n' * 61, b''), '\\010' * 63 + '.'),
        ):
            name = dns.name.Name(labels)
            for evaluation in (
                look_up(ns1(name=name), failed(name=name)),
                look_up(ns1(), nameserver_errors={name: 'nope'}),
                look_up(
                    ns1(), delegation=Delegation(PARENT, [name], {}, False)
                ),
                look_up(
                    ns1(name=name),
                    unsigned(name=name),
                    parent_ds=(),
                    candidates=(KSK_DS,),
                ),
            ):
                self.assert_safe(evaluation, expected)

    def test_errors(self):
        error = 'a\r\n\x1b]0;title\x07 [[ds]] {x}'
        expected = 'a\\013\\010\\027]0;title\\007 [[ds]] {x}'
        for evaluation in (
            look_up(ns1(), failed(LAME, error=error)),
            look_up(ns1(), nameserver_errors={NS3: error}),
            look_up(
                servers=(),
                delegation=None,
                delegation_error=dns.exception.DNSException(error),
            ),
        ):
            self.assert_safe(evaluation, expected)
