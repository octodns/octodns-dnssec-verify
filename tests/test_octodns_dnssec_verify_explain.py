#
#
#

import ast
import errno
import re
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, asdict, replace
from importlib.util import find_spec
from itertools import product
from json import dumps
from os import environ
from pathlib import Path
from string import Formatter
from tempfile import TemporaryDirectory
from unittest import SkipTest, TestCase
from unittest.mock import patch

import dns.dnssectypes
import dns.exception
import dns.name
import dns.rdata
import dns.rdatatype

# this imports dns.dnssec too, without the warnings that it gives
from helpers import (
    DNSKEY_RRSIG_KSK,
    KSK_TEXT,
    SIGNED_SOA,
    SOA_RRSIG_ZSK,
    ZSK_TEXT,
    ds_for,
    lookalike_keys,
    make_key,
    sign,
)

if find_spec('octodns.dnssec') is None:
    # script/coverage still fails without it, nothing here can go unnoticed
    raise SkipTest('needs a version of octoDNS with octodns.dnssec')

import test_octodns_dnssec_verify_observe as observe_tests
import test_octodns_dnssec_verify_provider as provider_tests
import test_octodns_dnssec_verify_verdict as verdict_tests
from observations import (
    ADDR1,
    ADDR2,
    DAY,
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

from octodns.provider.base import BaseProvider

from octodns_dnssec_verify import checks
from octodns_dnssec_verify import explain as explain_module
from octodns_dnssec_verify import observe, provider, texts, validate, verdict
from octodns_dnssec_verify.explain import (
    Explanation,
    _error,
    _join,
    _when,
    escaped,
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
from octodns_dnssec_verify.render import Result
from octodns_dnssec_verify.render import text as render_text

GOLDEN = Path(__file__).parent / 'explanations'
TEXTS = Path(__file__).parent / 'texts.txt'
BOTH = answer('NS', (NS1.to_text(), NS2.to_text()), ())
NO_ROUTE = f'[Errno {errno.ENETUNREACH}] Network is unreachable'
OUT_OF_TIME = 'the 60 seconds allowed for the zone ran out'
OTHER_DS = f'12345 13 2 {"cd" * 32}'
#: What texts say of every nameserver that isn't that something's so for all of
#: them, everything else has to go by what's known.
NO_CLAIMS = (
    'every nameserver that\'s in one of them has to serve the zone',
    'known to be signed correctly on every nameserver',
    'needs every nameserver to have',
    'needs that key to sign the zone\'s dnskey records on every nameserver',
    'not every address may have been checked',
    'not every nameserver could be fully checked',
    'not every nameserver is known to serve',
    'not every nameserver was fully checked at every address',
    'not in the ns records on every nameserver',
    'not in the ns records at every address',
    'not every address is known to serve',
    'the dnskey records aren\'t the same at every address',
    'answered, but not at every address',
    'answered at every address',
)


def without_no_claims(text):
    for words in NO_CLAIMS:
        text = text.replace(words, '')
    return text


def ns1(**kwargs):
    return server(**{'ns': BOTH, **kwargs})


def ns2(**kwargs):
    return ns1(**{'name': NS2, 'address': ADDR2, **kwargs})


def wrong_soa(of):
    # its signature is for one with another serial
    odd = SIGNED_SOA.replace(' 1 ', ' 2 ', 1)
    assert odd != SIGNED_SOA
    return of(soa=answer('SOA', (odd,), (SOA_RRSIG_ZSK,)))


#: What observe says of a nameserver whose addresses it couldn't look up.
NO_LOOKUP = 'couldn\'t look up all of its addresses: no answer, timed out'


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
    # all of it as text, the way that the command shows it
    result = Result(explanation.zone, explanation)
    return ''.join(render_text([result])).splitlines()


def finding(evaluation, check):
    (ret,) = (f for f in explain(evaluation).findings if f.check == check)
    return ret


class TestGolden(TestCase):
    maxDiff = None

    def assert_golden(self, name, evaluation):
        path = GOLDEN / f'{name}.txt'
        text = '\n'.join(lines(explain(evaluation))) + '\n'
        if environ.get('UPDATE_GOLDEN') == '1':
            path.write_text(text)
        self.assertEqual(path.read_text(), text)

    def test_files(self):
        # there are none that no test looks at
        source = Path(__file__).read_text()
        names = set(re.findall(r'assert_golden\(\s*\'([a-z0-9-]+)\'', source))
        found = {path.stem for path in GOLDEN.iterdir()}
        if environ.get('UPDATE_GOLDEN') == '1':
            # the others may only be written after this
            found |= names
        self.assertEqual(names, found)

    def test_update(self):
        # only when that's asked for
        with TemporaryDirectory() as directory:
            path = Path(directory) / 'secure.txt'
            path.write_text('something else')
            for value in ('', '0'):
                with (
                    patch.dict(environ, {'UPDATE_GOLDEN': value}),
                    patch(f'{__name__}.GOLDEN', Path(directory)),
                    self.assertRaises(AssertionError),
                ):
                    self.assert_golden('secure', look_up(ns1(), ns2()))
                self.assertEqual('something else', path.read_text())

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

    def test_broken_no_ipv6(self):
        self.assert_golden(
            'broken-no-ipv6',
            look_up(
                ns1(),
                ns2(),
                no_route(NS1, '2001:db8::1'),
                no_route(NS2, '2001:db8::2'),
                parent_ds=(OTHER_DS,),
            ),
        )

    def test_broken_partly_seen(self):
        # one server says that the DS record is for a key that it hasn't, the
        # other one didn't get to say
        self.assert_golden(
            'broken-partly-seen',
            look_up(
                ns1(),
                failed(NO_ANSWER, name=NS2, address=ADDR2, error='timed out'),
                parent_ds=(OTHER_DS,),
            ),
        )

    def test_unverified_wrong_ds_partly_seen(self):
        # one DS record works where the others don't, and nothing is known of
        # the second server
        self.assert_golden(
            'unverified-wrong-ds-partly-seen',
            look_up(
                ns1(),
                failed(NO_ANSWER, name=NS2, address=ADDR2, error='timed out'),
                parent_ds=(KSK_DS, OTHER_DS, WRONG_SHA256),
            ),
        )

    def test_insecure(self):
        self.assert_golden(
            'insecure',
            look_up(
                unsigned(ns=BOTH),
                unsigned(name=NS2, address=ADDR2, ns=BOTH),
                parent_ds=(),
                candidates=(),
            ),
        )

    def test_insecure_no_ipv6(self):
        self.assert_golden(
            'insecure-no-ipv6',
            look_up(
                unsigned(ns=BOTH),
                unsigned(name=NS2, address=ADDR2, ns=BOTH),
                no_route(NS1, '2001:db8::1'),
                no_route(NS2, '2001:db8::2'),
                parent_ds=(),
            ),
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
        self.assert_golden(
            'unverified-shared',
            look_up(
                ns1(),
                ns2(),
                delegation=Delegation(PARENT, [NS1, NS2], {}, True),
            ),
        )

    def test_undelegated(self):
        self.assert_golden(
            'undelegated',
            look_up(
                parent_ds=None, candidates=(KSK_DS,), **not_delegated(False)
            ),
        )

    def test_none_answered(self):
        # not even those that were asked, others weren't or may not have been
        silent = failed(name=NS1, address=ADDR1, error='no answer, timed out')
        refused = failed(
            LAME, name=NS1, address=ADDR1, error='it answered with REFUSED'
        )
        self.assert_golden(
            'none-answered-no-address',
            look_up(silent, nameserver_errors={NS2: NO_LOOKUP}),
        )
        self.assert_golden(
            'none-answered-out-of-time',
            look_up(
                silent,
                failed(UNCHECKED, error=OUT_OF_TIME),
                budget_exhausted=True,
            ),
        )
        self.assert_golden(
            'none-answered-shared',
            look_up(silent, delegation=Delegation(PARENT, [NS1], {}, True)),
        )
        self.assert_golden(
            'none-answered-refused',
            look_up(refused, nameserver_errors={NS2: NO_LOOKUP}),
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
    # each check's codes and the statuses that they come with, from what's
    # passed to Finding or assigned to status and code before that
    tree = ast.parse(Path(module.__file__).read_text())
    ret = {}
    ids = {'_check_signature': ('dnskey-signature', 'soa-signature')}

    def named(node, assigned):
        # the constants that an expression can be
        if isinstance(node, ast.IfExp):
            return named(node.body, assigned) | named(node.orelse, assigned)
        if isinstance(node, ast.Call):
            assert node.func.id == '_severity'
            return {checks.PROBLEM, checks.WARNING}
        if node.id.isupper():
            return {getattr(module, node.id)}
        return {v for n in assigned[node.id] for v in named(n, assigned)}

    for function in tree.body:
        if not isinstance(function, ast.FunctionDef):
            continue
        found = []
        assigned = {'status': [], 'code': []}
        checks_ = set()
        for node in ast.walk(function):
            if isinstance(node, ast.Call) and (
                getattr(node.func, 'id', None) == 'Finding'
            ):
                check, status, code = node.args[:3]
                checks_.update(
                    [check.value]
                    if isinstance(check, ast.Constant)
                    else ids[function.name]
                )
                if getattr(code, 'id', None) != 'code':
                    found.append((status, code))
                elif getattr(status, 'id', None) != 'status':
                    found += [(status, c) for c in assigned['code']]
            elif isinstance(node, ast.Assign):
                (target,) = node.targets
                if isinstance(target, ast.Tuple) and (
                    [getattr(e, 'id', None) for e in target.elts]
                    == ['status', 'code']
                ):
                    found.append(node.value.elts)
                elif getattr(target, 'id', None) in assigned:
                    assigned[target.id].append(node.value)
        # the last one has them apart, its status is the same for its codes
        if assigned['code'] and assigned['status']:
            found += product(assigned['status'], assigned['code'])
        for check, (status, code) in product(checks_, found):
            for name in named(code, assigned):
                ret.setdefault((check, name), set()).update(
                    named(status, assigned)
                )
    return ret


def rendered(template):
    # what's left of a text without anything to fill in, to look for in others
    return re.sub(
        r'\[\[(\w+)\]\]', lambda match: texts.TERMS[match[1]][0], template
    ).lower()


def map_texts(value, change, path):
    # the same with each text in it changed, not what they go by
    if isinstance(value, str):
        return change(path, value)
    if isinstance(value, dict):
        return {
            key: map_texts(found, change, f'{path}[{key}]')
            for key, found in value.items()
        }
    if isinstance(value, tuple):
        if path.startswith('TERMS['):
            return map_texts(value[0], change, path), value[1]
        if path.startswith('BY_SCOPE[') and len(value) == 2:
            return value[0], map_texts(value[1], change, path)
        return tuple(
            map_texts(found, change, f'{path}[{i}]')
            for i, found in enumerate(value)
        )
    return value


#: Only parts of others, or what they start with.
PARTS = {
    'ACCEPT_CHECKED',
    'MAY_CHECK',
    'REJECT_BY_DS',
    'REJECT_CHECKED',
    'REJECT_THERE',
}


def change_texts(change):
    return {
        name: map_texts(value, change, name)
        for name, value in vars(texts).items()
        if re.fullmatch('[A-Z][A-Z0-9_]+', name) and name not in PARTS
        # the ones that are only imported are what the tables go by
        and (isinstance(value, (dict, tuple)) or is_text(name))
    }


def is_text(name, source=None):
    # whether it's one of the module's own, not one that it imports
    names = set()
    for node in ast.parse(source or Path(texts.__file__).read_text()).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in getattr(node, 'targets', None) or [node.target]:
                if not isinstance(target, ast.Name):
                    raise AssertionError(
                        f'line {node.lineno} of the texts, '
                        f'{ast.unparse(target)}: put that in the table itself'
                    )
                names.add(target.id)
    return name in names


def pending_reasons():
    return (
        constants(verdict, '_coverage_reasons', '_keys_not_shared')
        - {validate.VALID}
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
        | {validate.CHECK_LIMIT, validate.SIGNATURE_UNVERIFIABLE}
    )


class MarkedTexts(object):
    # has a number in each text, to tell which ones are in some output
    def __init__(self):
        self.paths = []
        self.seen = set()

    def mark(self, path, text):
        self.paths.append(path)
        return f'{text}\u27e6{len(self.paths) - 1}\u27e7'

    def see(self, text):
        for i in re.findall(r'\u27e6(\d+)\u27e7', text):
            self.seen.add(self.paths[int(i)])

    @property
    def unseen(self):
        return {*self.paths} - self.seen


@contextmanager
def marked_texts():
    marked = MarkedTexts()
    with patch.multiple(texts, **change_texts(marked.mark)):
        yield marked


#: What only the command says, its tests have all of these.
OF_COMMAND = {
    'CONFIG_NAMELESS',
    'FIRST_DS_TITLES[False]',
    'FIRST_DS_TITLES[True]',
    'FROM_PARENT',
    'FROM_PROVIDER',
    'INVALID_RECORD',
    'LISTED_INVALID',
    'LISTED_NAMELESS',
    'LISTED_NOT_TEXT',
    'NAMELESS',
    'NOT_EXPANDED',
    'NOT_FOUND',
    'NO_ZONES',
    'SOURCE_NOT_FOUND',
    'ZONES_CHECKED',
    'ZONE_NOT_CHECKED',
}


def all_texts():
    ret = []
    change_texts(lambda path, text: ret.append((path, text)))
    return ret


class TestVocabulary(TestCase):
    '''
    Everything that the other modules can say has a text, and there are no
    texts for something that they can't.
    '''

    def test_findings(self):
        codes = {**finding_codes(checks), **finding_codes(provider)}
        self.assertGreater(len(codes), 50)
        self.assertEqual(set(codes), set(texts.FINDINGS))
        for key, (_, meaning) in texts.FINDINGS.items():
            if isinstance(meaning, dict):
                # UNKNOWN is another one of those for a warning
                self.assertEqual(
                    codes[key], {*meaning} - {validate.UNKNOWN}, key
                )
            else:
                self.assertEqual(1, len(codes[key]), key)
        # those that depend on whether resolvers use a DS record
        self.assertEqual(
            {
                ('dnskey-signature', validate.INVALID),
                ('nameservers-signed', checks.NONE_SIGNED),
                ('nameservers-signed', checks.SOME_SIGNED),
                ('signature-validity', checks.NOT_CURRENT),
                ('soa-signature', validate.INVALID),
            },
            {
                key
                for key, (_, meaning) in texts.FINDINGS.items()
                if isinstance(meaning, dict) and validate.UNKNOWN in meaning
            },
        )
        self.assertEqual(set(checks.STATUSES), set(texts.FINDING_STATUSES))

    def test_numbers(self):
        # all that there are but for the ones that no zone is signed with
        algorithms = dns.dnssectypes.Algorithm
        self.assertEqual(
            {int(a) for a in algorithms if a < 17}
            - {algorithms.DH, algorithms.ECC},
            set(texts.ALGORITHMS),
        )
        self.assertEqual(
            {int(digest) for digest in dns.dnssectypes.DSDigest} - {0},
            set(texts.DIGEST_TYPES),
        )

    def test_ds_reasons(self):
        self.assertEqual(
            {
                checks.SHA1_DIGEST,
                validate.FORBIDDEN_ALGORITHM,
                validate.SUPERSEDED_DIGEST_TYPE,
                validate.UNKNOWN_DIGEST_TYPE,
                validate.UNSUPPORTED_ALGORITHM,
            },
            set(texts.DS_REASONS),
        )
        self.assertEqual(set(checks._DS_REASONS), set(texts.DS_ON_SERVERS))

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
        # what the details of these have is among those
        statuses = {checks.PASSED, checks.SKIPPED, checks.WARNING, checks.INFO}
        self.assertEqual(
            {validate.INVALID, validate.NO_KEY},
            constants(checks, '_check_signature')
            - {*statuses, checks.CANT_TELL, validate.VALID},
        )
        self.assertEqual(
            {validate.FORBIDDEN_ALGORITHM, validate.UNSUPPORTED_ALGORITHM},
            constants(checks, 'check_signature_algorithm') - statuses,
        )
        self.assertEqual(
            {checks.NOT_ON_ALL, checks.ONLY_AT_PARENT, checks.ONLY_IN_ZONE},
            constants(checks, 'check_delegation')
            - statuses
            - {code for check, code in texts.FINDINGS if check == 'delegation'},
        )
        self.assertEqual(
            {validate.DNSKEY_SIGNATURE, validate.NO_MATCHING_KEY},
            set(texts.STRONGEST_REASONS),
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
            verdict.PENDING: pending_reasons(),
        }
        self.assertLessEqual(
            constants(verdict, '_unverified_reasons') - {validate.UNKNOWN},
            reasons[verdict.UNVERIFIED],
        )
        self.assertLessEqual(
            constants(verdict, '_pending_reasons') - {validate.VALID}
            | {'signature-validity'},
            reasons[verdict.PENDING],
        )
        # those that any status can have, and the ones that are only ever
        # told by the summary aren't in there
        notes = constants(verdict, '_notes')
        self.assertEqual({checks.FAMILY_UNREACHABLE}, notes)
        self.assertEqual(
            set().union(*reasons.values()) | notes, set(texts.VERDICT_REASONS)
        )
        self.assertEqual(
            reasons[verdict.UNVERIFIED],
            {
                reason
                for status, reason in texts.VERDICTS
                if status == verdict.UNVERIFIED
            },
        )
        self.assertEqual(
            {None},
            {
                reason
                for status, reason in texts.VERDICTS
                if status == verdict.PENDING
            },
        )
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
            *texts.DS_ON_SERVERS,
            *texts.KEY_PROBLEMS,
            *texts.NAMESERVER_REASONS,
            *texts.SIGNATURE_REASONS,
            *texts.PROVIDER_BLOCKERS,
            *texts.PROVIDER_KEY_REASONS,
            *texts.BLOCKERS,
            *(r for found in texts.SERVER_REASONS.values() for r in found),
        }
        # a server that's fine isn't told, and an outcome is told by its reason
        known |= {observe.OK, validate.UNKNOWN}
        # nor is one that sums up what a DS record is on several
        known.add(checks.WORKS_ON_SOME)
        for module in (observe, validate, checks, verdict, provider):
            for name, value in vars(module).items():
                if name.isupper() and isinstance(value, str):
                    self.assertIn(value, known, f'{module.__name__}.{name}')

    def test_texts(self):
        # all of them the way that they are in one file, whatever is changed in
        # any of them shows in there
        text = ''.join(f'{path}\n    {t!r}\n' for path, t in all_texts())
        if environ.get('UPDATE_GOLDEN') == '1':
            TEXTS.write_text(text)
        self.assertEqual(TEXTS.read_text(), text)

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

    DS_STATES = (
        'DS_FAILS',
        'DS_KNOWN_ON_SOME',
        'DS_MAY_WORK',
        'DS_NO_KEY',
        'DS_WORKS',
        'DS_WORKS_ON_SOME',
        'DS_WRONG',
    )

    def ds_states(self):
        # some have another one for addresses
        found = [getattr(texts, name) for name in self.DS_STATES]
        return [
            text
            for value in found
            for text in (value.values() if isinstance(value, dict) else [value])
        ]

    def test_placeholders(self):
        # those that need something that isn't always there
        def fields(template):
            return {field for _, field, _, _ in Formatter().parse(template)}

        always = {None, 'Ds', 'ds', 'ds_algorithm', 'ds_digest_type', 'ds_tag'}
        states = self.ds_states()
        self.assertEqual(len(self.DS_STATES) + 2, len(states))
        for template in (*texts.DS_REASONS.values(), *states):
            self.assertLessEqual(fields(template), always)
        for reason, template in texts.DS_ON_SERVERS.items():
            # each has where that's so
            self.assertIn('servers', fields(template))
            allowed = {*always, 'servers'}
            if reason not in (
                checks.DIGEST_MISMATCH,
                checks.NO_DNSKEY,
                validate.NO_MATCHING_KEY,
            ):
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
            *self.ds_states(),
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

    def test_words_in_words(self):
        # explain fills these in until there are none left, so none can have
        # itself in it, not even through others
        def inside(name, outer=()):
            if name in outer:
                raise AssertionError(' > '.join((*outer, name)))
            words = texts.EITHER.get(name) or texts.BY_SCOPE[name][1]
            for inner in re.findall(
                r'<<(\w+)>>', ' '.join(filter(None, words))
            ):
                inside(inner, (*outer, name))

        for name in (*texts.EITHER, *texts.BY_SCOPE):
            inside(name)
        # and that's found
        for changes, expected in (
            ({'use_13': ('', '<<use_13>>')}, 'use_13 > use_13'),
            (
                {'use_13': ('', '<<no_check>>'), 'no_check': ('<<use_13>>',)},
                'use_13 > no_check > use_13',
            ),
        ):
            with (
                patch.dict(texts.EITHER, changes),
                self.assertRaisesRegex(AssertionError, expected),
            ):
                inside('use_13')

    def test_scope(self):
        # what's said of every nameserver is said of ones that are known, but
        # for what makes no claim
        each, others, no_claims = set(), set(), set()
        by_scope = {w for _, words in texts.BY_SCOPE.values() for w in words}
        for template in self.templates():
            if '{which}' in template:
                continue
            each |= set(
                re.findall(r'<<(?:\w+ )?(?:every|any) (\w+)>>', template)
            )
            others |= set(re.findall(r'<<(\w+)>>', template))
            text = rendered(re.sub('<<.*?>>', '', template))
            no_claims |= {words for words in NO_CLAIMS if words in text}
            if template not in by_scope:
                self.assertNotRegex(
                    without_no_claims(text),
                    r'(every|any|all) (\w+ )?(nameserver|address)',
                )
        self.assertEqual(set(texts.SCOPES), each)
        self.assertEqual({*texts.BY_SCOPE, *texts.EITHER}, others)
        self.assertEqual(set(NO_CLAIMS), no_claims)
        for _, words in texts.BY_SCOPE.values():
            self.assertEqual(len(texts.EACH), len(words))
        self.assertEqual(len(texts.EACH), len(texts.ON))
        for name, words in texts.EITHER.items():
            self.assertEqual(
                {
                    'keys_only_ask': 3,
                    'provider_shows': 3,
                    'signature_valid': 4,
                }.get(name, 2),
                len(words),
            )
        # what resolvers might do is no more than a guess
        for template in self.templates():
            self.assertNotRegex(
                template,
                r'(?i)\b(may|might|could|can) (still )?(accept|take)\b',
            )
        # there's one word for these
        for template in (*self.templates(), *map(str, texts.GLOSSARY.values())):
            self.assertNotRegex(
                template, r'kinds? of \[?\[?digest|checked here'
            )


class TestClaims(TestCase):
    '''
    Over all that servers can do and DS records there can be: there's always an
    explanation, and it says no more than what's known.
    '''

    @classmethod
    def setUpClass(cls):
        tests = verdict_tests.TestAgainstOracle
        tests.setUpClass()
        grid = tests()
        cls.servers = {
            k: observed for k, (observed, _) in grid.servers().items()
        }
        cls.ds_sets = grid.ds_sets()

    def evaluations(self):
        # one that's fine, one with an algorithm that isn't to be used, one
        # that isn't signed and one that isn't known
        for i, (first, second, parent_ds) in enumerate(
            product(
                ('a', '5', 'unsigned', 'away'),
                self.servers,
                ((), None, *self.ds_sets),
            )
        ):
            servers = [
                replace(self.servers[first], name=NS1, address=ADDR1),
                replace(self.servers[second], name=NS2, address=ADDR2),
            ]
            kwargs = {}
            # whatever else there is, in turn
            if i % 7 == 1:
                kwargs['nameserver_errors'] = {NS3: 'it has no addresses'}
            elif i % 7 == 3:
                kwargs['delegation'] = Delegation(PARENT, [NS1], {}, True)
            elif i % 7 == 5:
                servers += [no_route(NS1, 'fd00::1'), no_route(NS2, 'fd00::2')]
            elif i % 7 == 6:
                # the same nameserver at two addresses
                servers[1] = replace(servers[1], name=NS1)
            yield look_up(
                *servers,
                parent_ds=parent_ds,
                candidates=self.ds_sets[i % len(self.ds_sets)],
                **kwargs,
            )
        # what the servers of the grid don't have
        old = ns1(
            soa_rrsigs=(
                SOA_RRSIG_ZSK,
                SOA_RRSIG_ZSK.replace('20260131000000', '20260102000000'),
            )
        )
        odd = None, make_key()[1].replace(protocol=4)
        lame = failed(LAME, error='it answered with REFUSED')
        late = {'status': UNCHECKED, 'error': OUT_OF_TIME}
        unsupported = SOA_RRSIG_ZSK.replace('13', '17', 1)
        for args, kwargs in (
            ((), {}),
            ((ns1(), ns2()), {'parent_ds': (KSK_DS, ZSK_DS)}),
            ((ns1(), ns2(), no_route(NS1, 'fd00::1')), {}),
            ((ns1(), ns2()), {'parent_ds': (KSK_DS.replace(' 13 ', ' 77 '),)}),
            ((old,), {}),
            ((ns1(soa_rrsigs=(unsupported,)),), {}),
            ((ns1(soa_rrsigs=(unsupported,)),), {'parent_ds': ()}),
            ((ns1(ns=answer('NS', (), ())),), {}),
            ((ns1(), ns2(address='10.3.0.9'), ns2(**late, ns=None)), {}),
            ((ns1(), ns2(**late, ns=None)), {'budget_exhausted': True}),
            ((failed(**late),), {'budget_exhausted': True}),
            ((lame,), {}),
            ((ns1(), lame), {}),
            ((lame,), {'nameserver_errors': {NS3: 'timed out'}}),
            ((failed(),), {}),
            ((failed(),), {'budget_exhausted': True}),
            ((failed(), failed(**late)), {}),
            ((failed(),), {'nameserver_errors': {NS3: 'timed out'}}),
            ((no_route(NS1, ADDR1), no_route(NS1, 'fd00::1')), {}),
            ((), {'servers': (), 'nameserver_errors': {NS1: 'timed out'}}),
            ((server(dnskeys=(KSK_TEXT, ZSK_TEXT, odd[1].to_text())),), {}),
            ((ns1(dnskey_rrsigs=()),), {}),
            ((), not_delegated(True)),
            ((), not_delegated(False)),
            (
                (),
                {**not_delegated(True), 'delegation_error': Exception('nope')},
            ),
        ):
            for ds in (kwargs.get('parent_ds', (KSK_DS,)), None):
                yield look_up(
                    *args,
                    **{**kwargs, 'parent_ds': ds, 'candidates': (KSK_DS,)},
                )
        # it isn't known whether the same key signs on the second one, that
        # signature comes last
        keys = [make_key() for _ in range(validate.MAX_SIGNATURES)]
        a, z = make_key(), make_key(flags=256)
        yield look_up(
            signed_server((a, z), (a,), (z,)),
            signed_server(
                (*keys, a, z), (*keys, a), (z,), name=NS2, address=ADDR2
            ),
            parent_ds=(ds_for(ZONE, a),),
        )
        with verdict_tests.no_cryptography():
            for ds in ((KSK_DS,), ()):
                yield look_up(ns1(), ns2(), parent_ds=ds, candidates=(KSK_DS,))
                yield look_up(ns1(), failed(), parent_ds=ds, candidates=())
        # two addresses of one nameserver differ
        b = make_key()
        same = {'address': ADDR2, 'ns': BOTH}
        first = signed_server((a, z), (a,), (z,), ns=BOTH)
        for second in (
            signed_server((b, z), (b,), (z,), **same),
            signed_server((a, b), (a,), (b,), **same),
            signed_server((a, z), (a,), (z,), ns=answer('NS', (), ())),
            unsigned(name=NS1, address=ADDR2, ns=BOTH),
        ):
            for parent_ds in ((ds_for(ZONE, a), ds_for(ZONE, b)), (), None):
                yield look_up(
                    first,
                    second,
                    parent_ds=parent_ds,
                    candidates=(ds_for(ZONE, a),),
                )
        # there's no DS record to look at
        for servers in (
            (ns1(), ns2()),
            (ns1(), wrong_soa(ns2)),
            (wrong_soa(ns1), wrong_soa(ns2)),
            (unsigned(), unsigned(name=NS2)),
            (ns1(), unsigned(name=NS2)),
            (failed(), failed(name=NS2)),
            (ns1(), failed(name=NS2)),
        ):
            for now, parent_ds, kwargs in product(
                (NOW, EXPIRATION - DAY, EXPIRATION + DAY),
                ((), None),
                ({}, {'delegation': Delegation(PARENT, [NS1], {}, True)}),
            ):
                yield look_up(
                    *servers,
                    now=now,
                    parent_ds=parent_ds,
                    candidates=(),
                    **kwargs,
                )

        yield from self.more_evaluations()

    def more_evaluations(self):
        # what only few zones have
        a, b, z = make_key(), make_key(), make_key(flags=256)
        y, z8 = make_key(flags=256), make_key(8, flags=256)
        ds = ds_for(ZONE, a)
        keys = [make_key() for _ in range(validate.MAX_SIGNATURES)]
        second = {'name': NS2, 'address': ADDR2}
        first = signed_server((*keys, a, z), (a,), (z,))
        limited = (*keys, a, b, z), (a, *keys, b), (z,)
        last = (*keys, a, z), (*keys, a), (z,)
        fine = signed_server((a, z), (a,), (z,), **second)
        empty_text = '\\# 4 0101030d'
        empty = None, dns.rdata.from_text('IN', 'DNSKEY', empty_text)
        soa = first.soa.rrset
        many = [sign(soa, z, INCEPTION, EXPIRATION - i) for i in range(9)]
        wrong = answer('SOA', (SIGNED_SOA.replace(' 1 ', ' 2 ', 1),), many)
        other = answer('NS', (NS1.to_text(), NS3.to_text()), ())
        shared = {'delegation': Delegation(PARENT, [NS1], {}, True)}
        expiring = signed_server((a, z, y), (a,), (z,))
        expiring = replace(
            expiring,
            soa=answer(
                'SOA',
                (SIGNED_SOA,),
                (
                    sign(expiring.soa.rrset, z, INCEPTION, NOW + 9 * DAY),
                    sign(expiring.soa.rrset, y, INCEPTION, NOW + DAY),
                ),
            ),
        )
        for servers, kwargs in (
            ((first, signed_server(*last, address=ADDR2)), {}),
            (
                (first, signed_server(*limited, **second)),
                {'parent_ds': (ds, ds_for(ZONE, b))},
            ),
            ((replace(first, soa=answer('SOA', (SIGNED_SOA,), many)),), {}),
            ((replace(first, soa=wrong),), {}),
            (
                (ns1(),),
                {
                    'parent_ds': [
                        f'1 {algorithm} 2 {"cd" * 32}'
                        for algorithm in texts.ALGORITHMS
                    ]
                },
            ),
            ((signed_server(*last), fine), {'parent_ds': (ds, GOST_DS)}),
            ((ns1(soa_rrsigs=()),), {}),
            ((ns1(soa_rrsigs=()),), {'parent_ds': ()}),
            ((ns1(soa=answer('SOA', (), ())),), {}),
            ((ns1(ns=other), ns2(ns=other)), {}),
            ((ns1(),), {'nameserver_errors': {NS1: 'timed out'}}),
            ((ns1(),), {'now': INCEPTION - DAY}),
            ((ns1(),), {'now': INCEPTION - DAY, 'parent_ds': ()}),
            # one nameserver with other keys at another address, and one that
            # can't be reached
            (
                (
                    first,
                    signed_server((b, y), (b,), (y,), address=ADDR2),
                    no_route(NS1, '2001:db8::1'),
                ),
                {'parent_ds': (ds, ds_for(ZONE, b))},
            ),
            ((ns1(), ns2()), {'parent_ds': (), 'candidates': (KSK_DS, ZSK_DS)}),
            ((ns1(),), {'parent_ds': (), 'candidates': (KSK_DS,), **shared}),
            (
                (server(dnskeys=(KSK_TEXT, ZSK_TEXT, empty_text)),),
                {'parent_ds': (ds_for(ZONE, empty),)},
            ),
            (
                (
                    signed_server((a, z, z8), (a,), (z, z8)),
                    signed_server((a, y, z8), (a,), (y, z8), **second),
                ),
                {'parent_ds': (), 'candidates': (ds,)},
            ),
            (
                (expiring, signed_server((a, y), (a,), (y,), **second)),
                {'parent_ds': (), 'candidates': (ds,)},
            ),
        ):
            yield look_up(*servers, **{'parent_ds': (ds,), **kwargs})
        with verdict_tests.no_cryptography():
            yield look_up(ns1(), parent_ds=(), candidates=())
            yield look_up(ns1(), ns2(), parent_ds=(KSK_DS, GOST_DS))
        # only the signature over the SOA record can't be
        validate_rrsig = dns.dnssec.validate_rrsig

        def check(rrset_, *args, **kwargs):
            if rrset_.rdtype == dns.rdatatype.SOA:
                raise dns.dnssec.UnsupportedAlgorithm()
            validate_rrsig(rrset_, *args, **kwargs)

        with patch('dns.dnssec.validate_rrsig', check):
            for candidates in ((), (KSK_DS,)):
                yield look_up(ns1(), parent_ds=(), candidates=candidates)

    def provider_evaluations(self):
        # with what DNS providers report
        ksk, target = provider_tests.KSK, provider_tests.target
        gost = {'ds': [f'{KSK_TAG} 13 3 {"ab" * 32}']}
        for targets in (
            (target(ksk, provider_tests.ZSK),),
            (target(ksk, {'dnskey': make_key()[1].to_text()}),),
            (target(gost),),
            (target(provider_tests.ZSK),),
            (target({**ksk, 'state': 'retired'}),),
            (target(error='nope'),),
            (target(), target(error='nope')),
            (target(),),
            (target(ksk, signing=False),),
            (target(ksk, signing=None),),
            (target(ksk, in_progress=True),),
            (target(ksk, ds_withdrawal_requested=True),),
        ):
            yield provider.add_provider(
                look_up(parent_ds=(), candidates=()),
                provider_tests.keys_of(*targets),
            )
        with patch.object(
            BaseProvider, 'dnssec_ds_blocker', staticmethod(lambda _: 'odd')
        ):
            yield provider.add_provider(
                look_up(parent_ds=(), candidates=()),
                provider_tests.keys_of(target(ksk)),
            )
        # there's nothing to say of a first DS record without any keys
        yield replace(look_up(parent_ds=()), first_ds=None)

    def test_other_digest_type_agrees(self):
        # everything that says that resolvers reject the zone where it depends
        # on which DS records they use says the same of the others
        says = 'so this doesn\'t cover resolvers that support that type.'
        seen = set()
        for evaluation in self.evaluations():
            explained = explain(evaluation)
            told = {
                (f.check, says in f.meaning)
                for f in explained.findings
                if (f.check, f.code)
                in {
                    ('chain', validate.FAILS),
                    ('dnskey-signature', validate.INVALID),
                    ('signature-validity', checks.NOT_CURRENT),
                }
                and 'treat the zone as bogus' in f.meaning
            }
            if verdict.FAILS_ON_ALL in evaluation.verdict.reasons or (
                verdict.FAILS_ON_SOME in evaluation.verdict.reasons
            ):
                told.add(('verdict', says in explained.verdict.summary))
            self.assertLessEqual(len({value for _, value in told}), 1, told)
            seen |= told
        self.assertEqual(
            {
                *product(
                    (
                        'chain',
                        'dnskey-signature',
                        'signature-validity',
                        'verdict',
                    ),
                    (False, True),
                )
            },
            seen,
        )

    def test_all_used(self):
        # each text there is shows up somewhere, or can't for a reason
        with marked_texts() as marked:
            for evaluation in (
                *self.evaluations(),
                *self.provider_evaluations(),
            ):
                explained = explain(evaluation)
                parts = [explained.verdict, *explained.findings]
                parts += filter(None, [explained.first_ds])
                marked.see(f'{explained}{glossary(*parts)}')
        self.maxDiff = None
        self.assertEqual(
            sorted({*self.UNUSED, *OF_COMMAND}), sorted(marked.unseen)
        )
        for path, why in self.UNUSED.items():
            self.assertTrue(isinstance(why, str) and why.strip(), path)

    def test_is_text(self):
        source = "from x import A\nB = 'b'\nC: str = 'c'\nD = E = 'd'\n"
        for name, expected in zip('ABCDEF', (False, *[True] * 4, False)):
            self.assertEqual(expected, is_text(name, source), name)
        with self.assertRaises(AssertionError) as raised:
            is_text('B', f"{source}B['x'] = 'y'\n")
        self.assertIn("line 5 of the texts, B['x']", str(raised.exception))

    #: The texts that nothing in evaluations has, and why.
    UNUSED = {
        # only the ones that can't be checked are told
        'DIGEST_TYPES[1]': 'it can be computed',
        'DIGEST_TYPES[2]': 'it can be computed',
        'DIGEST_TYPES[4]': 'it can be computed',
        # A DS record for such a key isn't used either, that's what's told.
        # With one that's used, for a key with the same key tag, it's looked
        # up, but what's told is that the algorithm is another one.
        'KEY_PROBLEMS[forbidden-algorithm]': 'that text doesn\'t have it',
        'KEY_PROBLEMS[unsupported-algorithm]': 'that text doesn\'t have it',
        'MISSING': 'nothing is, that\'s what the tests above are for',
        'VERDICT_REASONS[delegation-unknown]': 'it comes first, that has a '
        'summary',
    }

    def test_claims(self):
        def lookup(table, key):
            return table[key]

        seen = set()
        self.each = set()
        self.flat = set()
        self.none = set()
        with patch('octodns_dnssec_verify.explain._lookup', lookup):
            for evaluation in self.evaluations():
                found = explain(evaluation)
                text = '\n'.join(lines(found))
                self.assertNotRegex(
                    text, r'\[\[|\]\]|[{}]|\bNone\b(?! of)|\.\.$'
                )
                self.assertEqual(text, text.replace('  - \n', ''))
                seen.update((f.check, f.code) for f in found.findings)
                with self.subTest(text=text):
                    self.assert_claims(evaluation, found)
                    self.assert_chain(evaluation, found)
                    self.assert_ds(evaluation, found)
        # there's something of everything
        self.assertEqual({pattern for pattern, *_ in self.FLAT}, self.flat)
        self.assertEqual(set(self.NONE), self.none)
        self.assertEqual(
            {
                *product(texts.SCOPES.keys() - {'asked'}, range(4)),
                ('asked', 0),
                ('asked', 2),
            },
            self.each,
        )
        # everything that a check can find is in there
        self.assertEqual(
            {key for key in texts.FINDINGS if key[0] != 'dnskey-provider'}, seen
        )

    def scope(self, facts, name):
        # 0 when it's known of all nameservers, 1 when it's all but for the
        # addresses that this computer can't reach, 3 when one is so at some
        # addresses and may not be at others, else 2
        if name == 'asked':
            observation = facts.observation
            return 2 * bool(
                observation.shared
                or observation.nameserver_errors
                or observation.budget_exhausted
                or UNCHECKED in {s.status for s in observation.servers}
            )
        known = {
            'checked': lambda s: s.signed is not None,
            'keys': lambda s: s.observation.dnskey is not None,
            'ns': lambda s: s.observation.ns is not None,
            'signed': lambda s: s.signed,
            'unsigned': lambda s: s.signed is False,
        }[name]
        observation = facts.observation
        names = {s.observation.name for s in facts.servers if known(s)}
        ok = {s.name for s in observation.servers if s.status == observe.OK}
        if any(
            s.observation.name in names
            for s in facts.servers
            if not known(s)
            and not (s.observation.no_route and s.observation.name in ok)
        ):
            return 3
        if (
            not facts.servers
            or observation.shared
            or observation.nameserver_errors
            or observation.budget_exhausted
        ):
            return 2
        # nor is it when one may list others
        missing = [
            s
            for s in facts.servers
            if not known(s) or s.signed is None or s.observation.ns is None
        ]
        if not missing:
            return 0
        fine = {s.observation.name for s in facts.servers if s not in missing}
        if all(
            s.observation.no_route and s.observation.name in fine
            for s in missing
        ):
            return 1
        return 2

    def assert_claims(self, evaluation, found):
        facts = evaluation.facts
        checked = [s for s in facts.servers if s.signed is not None]
        both = [
            {s.any_digest.outcome, s.strongest_digest.outcome} for s in checked
        ]
        fails = [s.any_digest.outcome == validate.FAILS for s in checked]
        signed = [s.signed for s in checked]
        problems = {ds.problem for ds in facts.ds or ()}
        unknown = facts.ds is None or (
            None not in problems and validate.UNKNOWN_DIGEST_TYPE in problems
        )
        accept, reject = (
            rendered(claim).split(' <<')[0]
            for claim in (texts.ACCEPT_CHECKED, texts.REJECT_CHECKED)
        )
        no_check = [
            rendered(words)[: words.index('has no ')]
            for words in texts.EITHER['no_check']
        ]
        old = validate.FORBIDDEN_ALGORITHM in problems
        keys_differ = self.same_name(
            facts, lambda s: s.signed and frozenset(s.keys)
        ) and self.same_name(
            replace(facts, servers=[s for s in facts.servers if s.signed]),
            lambda s: frozenset(s.keys),
        )
        unsigned_ = [s for s in facts.servers if s.signed is False]
        validates = all(outcomes == {validate.VALIDATES} for outcomes in both)
        everywhere = facts.complete and not facts.observation.shared
        none_used = not unknown and None not in problems
        no_keys = not any(
            s.observation.dnskey and s.observation.dnskey.rrset
            for s in facts.servers
        )
        outside = self.outside(facts)
        claims = {
            f'{accept} from every ': checked and validates,
            f'{reject} from every ': checked and all(fails),
            'treat the zone as bogus when they ask': any(fails)
            or facts.strongest_digest == validate.FAILS,
            f'. {no_check[0]}': none_used and not old,
            no_check[1]: none_used and old,
            rendered(texts.MAY_CHECK): unknown,
            'accept it from every ': everywhere and validates,
            'ready for it on every ': everywhere and all(signed),
            'ready for it at every ': everywhere and all(signed),
            'the zone is signed on every ': all(signed),
            'the zone is signed at every ': all(signed),
            # these are of all of them, without any left out
            'the zone is signed, but': self.scope(facts, 'signed') == 0,
            'the zone isn\'t signed,': self.scope(facts, 'unsigned') == 0,
            'the zone isn\'t signed.': self.scope(facts, 'unsigned') == 0,
            'the zone doesn\'t work for': self.scope(facts, 'checked') == 0
            and all(fails),
            'and then the zone doesn\'t either': self.scope(facts, 'asked')
            == 0,
            'get from all of them, the zone doesn\'t work': self.scope(
                facts, 'asked'
            )
            == 0,
            'answered at every address': {
                s.observation.status for s in facts.servers
            }
            == {observe.OK},
            # and these are of at least one
            'at least one nameserver serves the zone signed': any(signed),
            'at least one address serves the zone signed': any(signed)
            and self.scope(facts, 'signed') == 3,
            'at least one doesn\'t': any(signed) and not all(signed),
            # what else it depends on
            'is meant to be': all(
                s.observation.dnskey is not None
                and not s.observation.dnskey.rrset
                for s in unsigned_
            ),
            'doesn\'t cover resolvers that support that type': any(fails)
            and validate.UNKNOWN_DIGEST_TYPE in problems,
            'ask your dns provider whether it can': facts.ds == (),
            'use one with sha-256': facts.ds is not None,
            'once it signs the zone.': no_keys and everywhere,
            'so there\'s no ds record to publish yet': no_keys and everywhere,
            'if one is published before the zone is signed': no_keys
            and everywhere,
            'to check, and it isn\'t known': no_keys and not everywhere,
            'your dns provider shows it.': not no_keys,
            # and what's known of signatures that aren't valid now
            'would depend on has expired': outside == {checks.EXPIRED},
            'would depend on isn\'t valid yet': outside
            == {checks.NOT_YET_VALID},
            'would depend on isn\'t valid now': bool(outside),
            # one of these with nothing known to be wrong
            'that depends on the ds record that would': any(signed)
            and self.any_ds_works(facts),
            # whether it's of nameservers or their addresses
            'the dnskey records aren\'t the same on every': not keys_differ,
            'the dnskey records aren\'t the same at every address of': (
                keys_differ
            ),
            'only ask one nameserver,': not keys_differ,
            'only ask one address of': keys_differ,
            'not every nameserver is known to serve': not keys_differ,
            'not every address is known to serve': keys_differ,
            'at least one nameserver doesn\'t serve the zone': (
                self.scope(facts, 'signed') != 3
                or not self.same_name(facts, lambda s: s.signed)
            ),
            'at least one address doesn\'t serve the zone': self.same_name(
                facts, lambda s: s.signed
            ),
        }
        first = found.first_ds
        if first and not evaluation.first_ds.candidates:
            # it's never left at that when no DS record would do
            self.assertTrue(
                self.any_ds_works(facts)
                or 'depends on the DS record that' not in first.meaning
            )
        for part, based_on in (
            (found.verdict, None),
            *zip(found.findings, evaluation.findings),
            *([(first, None)] if first else []),
        ):
            meaning = getattr(part, 'meaning', '')
            said = ' '.join((part.summary, meaning, *part.details)).lower()
            for claim, holds in claims.items():
                if claim in f' {said}':
                    self.assertTrue(holds, (claim, said))
            if 'listed here.' in said:
                for detail in based_on.details:
                    if unknown:
                        # it's what would make them fail
                        self.assertIn(detail.reason, self.WOULD_FAIL)
                    else:
                        self.assertEqual(
                            validate.FAILS,
                            detail.server.any_digest.outcome,
                            said,
                        )
            if getattr(part, 'code', None) == checks.SOME_DONT_WORK:
                # what it starts with is in the lines
                self.assertEqual(
                    'doesn\'t work on at least one' in part.summary,
                    any(
                        words in line
                        for line in part.details
                        for words in (
                            'doesn\'t work',
                            'not on all of them',
                            'not for all of them',
                            'is wrong.',
                            # on one, it isn't known of others
                            'isn\'t served by',
                            'No keys are served by',
                            'but that key',
                            'but resolvers don\'t use that key',
                            'but the record',
                        )
                    ),
                    said,
                )
            # whichever of these there are, it's the one that goes with what's
            # known
            self.assert_each(
                facts, self.SCOPES.get(getattr(part, 'check', None)), said
            )
            self.assert_none(facts, said)

    #: What a server fails for once there's a DS record that resolvers use.
    WOULD_FAIL = {
        validate.INVALID,
        validate.NO_KEY,
        validate.FORBIDDEN_ALGORITHM,
        validate.UNSUPPORTED_ALGORITHM,
        checks.DNSKEY_UNSIGNED,
        checks.NO_DNSKEY,
        checks.NO_SOA,
        checks.SOA_UNSIGNED,
    }

    def outside(self, facts):
        # when the signatures are valid that would be good otherwise, of the
        # records that have none that is now
        ret = set()
        for server_ in facts.servers:
            for signatures in (
                server_.dnskey_signatures,
                server_.soa_signatures,
            ):
                if not server_.signed:
                    continue
                good = [s for s in signatures if s.result == validate.VALID]
                if any(s.current for s in good):
                    continue
                ret |= {
                    (
                        checks.PERIOD_TOO_LONG
                        if s.expiration - s.inception >= 1 << 31
                        else (
                            checks.EXPIRED
                            if s.expiration < facts.now
                            else checks.NOT_YET_VALID
                        )
                    )
                    for s in good
                }
        return ret

    def same_name(self, facts, value):
        # whether two addresses of one nameserver differ in it, of the ones
        # that it's known of
        return any(
            a.observation.name == b.observation.name and value(a) != value(b)
            for a, b in product(facts.servers, repeat=2)
            if None not in (a.signed, b.signed)
        )

    def any_ds_works(self, facts):
        # whether there's a key that a DS record can be made for that nothing
        # is wrong with on the servers, by trying it
        for server_ in facts.servers:
            for key in server_.keys:
                ds = ds_for(ZONE, (None, key.rdata))
                trial = verdict.first_ds(replace(facts, ds=()), (ds,))
                if {b.reason for b in trial.blockers} <= {
                    verdict.SHARED_DELEGATION
                }:
                    return True
        return False

    #: Who a claim is about, by the words for it.
    WHO = {
        'that was asked': 'asked',
        'that answered enough to tell': 'checked',
        'that answered the query for the zone\'s keys': 'keys',
        'that returned ns records': 'ns',
        'that was seen serving the zone signed': 'signed',
    }

    def assert_each(self, facts, name, said):
        name = name or 'checked'
        said = without_no_claims(said)
        for match in re.finditer(
            r'\b(?:every|any) (nameserver|address)\b', said
        ):
            rest = said[match.end() :]
            who = next((w for w in self.WHO if rest.startswith(f' {w}')), None)
            by_address = match[1] == 'address'
            if who is not None:
                self.assertEqual(name, self.WHO[who], said)
                scope = 3 if by_address else 2
            elif by_address:
                self.assertTrue(rest.startswith(' that was checked'), said)
                scope = 1
            else:
                self.assertFalse(rest.startswith(' that'), said)
                scope = 0
            self.assertEqual(scope, self.scope(facts, name), said)
            self.each.add((name, scope))

    #: What's said of none, and when that's so.
    NONE = {
        r'none of the zone\'s nameservers gave a usable answer\.': (
            lambda self, facts: self.scope(facts, 'asked') == 0
            and not self.any_lame(facts)
        ),
        r'none of the zone\'s nameservers gave a usable answer for': (
            lambda self, facts: self.scope(facts, 'asked') == 0
            and self.any_lame(facts)
        ),
        r'none of the nameservers that were asked gave a usable answer\.': (
            lambda self, facts: self.scope(facts, 'asked') == 2
            and not self.any_lame(facts)
        ),
        r'none of the nameservers that were asked gave a usable answer for': (
            lambda self, facts: self.scope(facts, 'asked') == 2
            and self.any_lame(facts)
        ),
        r'none of the nameservers that are known for the zone could': (
            lambda self, facts: not facts.servers
        ),
        r'none of the ipv4 addresses that are known': lambda self, facts: all(
            s.observation.no_route
            for s in facts.servers
            if ':' not in s.observation.address
        ),
        r'none of the ipv6 addresses that are known': lambda self, facts: all(
            s.observation.no_route
            for s in facts.servers
            if ':' in s.observation.address
        ),
        r'no nameserver was seen serving the zone signed': (
            lambda self, facts: not any(s.signed for s in facts.servers)
            and self.scope(facts, 'unsigned') >= 2
        ),
        r'no nameserver returned any ns records': lambda self, facts: not any(
            s.observation.ns is not None and s.observation.ns.rrset
            for s in facts.servers
        ),
        r'no nameservers were checked': lambda self, facts: not facts.servers,
        r'no nameserver answered enough': lambda self, facts: not any(
            s.signed is not None for s in facts.servers
        ),
    }

    def any_lame(self, facts):
        return LAME in {s.observation.status for s in facts.servers}

    def assert_none(self, facts, said):
        for match in re.finditer(
            r'\bnone of the |\bno nameservers?\b(?! for)', said
        ):
            rest = said[match.start() :]
            (pattern,) = [p for p in self.NONE if re.match(p, rest)] or [rest]
            self.assertTrue(self.NONE[pattern](self, facts), said)
            self.none.add(pattern)

    #: Which servers the findings of a check are about, all that were checked
    #: for the others.
    SCOPES = {
        'delegation': 'ns',
        'dnskey-consistent': 'signed',
        'dnskey-signature': 'signed',
        'nameservers-answer': 'asked',
        'parent-ds-keys': 'keys',
        'signature-validity': 'signed',
        'soa-signature': 'signed',
    }

    def assert_chain(self, evaluation, found):
        # each server has what it is there and nothing else, what isn't known
        # isn't told as a failure
        details = [f.details for f in found.findings if f.check == 'chain']
        facts = evaluation.facts
        if not details or facts.any_digest == validate.INSECURE:
            return
        aside = {id(s) for s in facts.set_aside}
        for server_ in facts.servers:
            any_, strongest = server_.any_digest, server_.strongest_digest
            address = server_.observation.address
            told = [line for line in details[0] if address in line]
            if strongest.outcome == validate.VALIDATES or id(server_) in aside:
                self.assertEqual([], told)
                continue
            if any_.outcome == validate.FAILS:
                expected = texts.SERVER_REASONS['chain'][any_.reason]
            elif strongest.outcome == validate.FAILS:
                expected = texts.STRONGEST_REASONS[strongest.reason]
            else:
                expected = texts.SERVER_REASONS['chain'][strongest.reason]
            if server_.observation.no_route:
                continue
            (line,) = told
            self.assertTrue(
                line.lower().endswith(rendered(expected)[len('{servers}') :]),
                (line, expected),
            )

    def assert_ds(self, evaluation, found):
        # where a DS record doesn't work or may not is told with that one
        facts = evaluation.facts
        texts_ = [f for f in found.findings if f.check == 'parent-ds-keys']
        for finding_, text in zip(
            (f for f in evaluation.findings if f.check == 'parent-ds-keys'),
            texts_,
        ):
            # one line for each
            self.assertEqual(len(finding_.details), len(text.details))
            for detail, line in zip(finding_.details, text.details):
                self.assertTrue(
                    line.startswith(
                        f'The DS record {detail.ds.rdata.to_text()} '
                    )
                )
                if detail.ds.problem is None:
                    self.assert_ds_line(facts, detail.ds, line)
                else:
                    # it isn't used, wherever that is
                    self.assertNotIn(' on nameserver', line)
                    self.assertNotIn('known whether', line)

    def ds_on(self, ds, found):
        # what a DS record is on one server, whatever others there are
        if found.observation.dnskey is None:
            return 'unknown'
        keys = [m.key for m in ds.matches if m.server is found.observation]
        keys = [key for key in keys if key.problem is None]
        if not keys:
            return 'fails'
        return {validate.VALID: 'works', validate.INVALID: 'fails'}.get(
            validate.signed_by(found.dnskey_signatures, keys), 'unknown'
        )

    #: What a sentence says of the servers in it.
    ON_SERVERS = (
        ('unknown', r'known whether|too many|can\'t be checked'),
        ('fails', r'n\'t |No keys|is wrong|but the record says'),
        ('works', r', which signs the zone\'s DNSKEY records on '),
    )
    #: What the first one says of the record, when all servers are one of these,
    #: and whether there can't be others.
    FLAT = (
        (r' works on every nameserver\.', {'works'}, True),
        (r' works (on|at) every ', {'works'}, False),
        (
            r' works (on|for) at least one .* but not \1 all of them',
            {'works', 'fails'},
            False,
        ),
        (r' only known to work (on|at) some', {'works', 'unknown'}, False),
        (r' may work\.', {'unknown', 'fails'}, False),
        (r' is wrong\.', {'fails'}, True),
        (r' work on any nameserver\.', {'fails'}, True),
        (r' work (on|at) any ', {'fails'}, False),
    )

    def assert_ds_line(self, facts, ds, line):
        aside = {id(s) for s in facts.set_aside}
        first, rest = re.match(
            r'(The DS record .*?\.)(?: (.*))?$', line
        ).groups()
        # the names of nameservers have dots too
        sentences = re.split(r'(?<=[a-z)]\.) (?=[A-Z])', rest)
        sentences = [s for s in sentences if 'nameserver' in s]
        seen = set()
        for found in facts.servers:
            observed = found.observation
            if observed.no_route:
                continue
            address = rf'[( ]{re.escape(observed.address)}[,)]'
            where = [s for s in sentences if re.search(address, s)]
            if id(found) in aside:
                self.assertEqual([], where)
                continue
            # it's told once, as what it is there
            self.assertEqual(1, len(where), (address, line))
            said = next(
                name
                for name, pattern in self.ON_SERVERS
                if re.search(pattern, where[0])
            )
            expected = self.ds_on(ds, found)
            self.assertEqual(expected, said, (address, line))
            if observed.dnskey is not None:
                seen.add(expected)
        for name in facts.observation.nameserver_errors:
            (where,) = (
                s for s in sentences if name.to_text() in s and 'It isn' in s
            )
            self.assertIn('known whether it works', where)
        pattern, states, all_known = next(
            f for f in self.FLAT if re.search(f[0], first)
        )
        self.flat.add(pattern)
        # of the ones whose keys were seen
        self.assertLessEqual(seen, states, line)
        if 'may' in pattern:
            self.assertIn('unknown', seen, line)
        elif len(states) == 2:
            self.assertEqual(states, seen & states, line)
        if seen in ({'works'}, {'fails'}):
            # said of all nameservers only when there can't be others
            self.assertEqual(all_known, self.scope(facts, 'keys') == 0, line)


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
        (works,) = found.details
        self.assertTrue(
            works.startswith(
                f'The DS record {ds} works on at least one nameserver, but not '
                'on all of them. It matches the key'
            )
        )
        self.assertTrue(
            works.endswith(
                'Its key isn\'t served by nameserver ns2.signed.tests. '
                '(10.3.0.2).'
            )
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

    def test_ds_not_seen(self):
        # two providers sign the zone, the one with the key for the second DS
        # record didn't answer
        a, z, b = make_key(), make_key(flags=256), make_key()
        ds = ds_for(ZONE, a), ds_for(ZONE, b)
        first = signed_server((a, z), (a,), (z,))
        away = failed(NO_ANSWER, name=NS2, address=ADDR2)
        unknown = (
            'It isn\'t known whether it works on nameserver ns2.signed.tests. '
            '(10.3.0.2), because its keys weren\'t seen.'
        )
        works, line = finding(
            look_up(first, away, parent_ds=ds), 'parent-ds-keys'
        ).details
        self.assertIn('which signs the zone\'s DNSKEY records on', works)
        self.assertTrue(works.endswith(unknown))
        self.assertIn('works on every nameserver that answered the', works)
        self.assertIn('doesn\'t work on any nameserver that answered the', line)
        self.assertNotIn('is wrong', line)
        self.assertTrue(line.endswith(unknown))
        # where it doesn't work is told although that's all that's known
        (line,) = finding(
            look_up(first, away, parent_ds=ds[1:]), 'parent-ds-keys'
        ).details
        self.assertTrue(
            line.endswith(
                'Its key isn\'t served by nameserver ns1.signed.tests. '
                f'(10.3.0.1). {unknown}'
            )
        )
        # nor is it when there may be other addresses
        (line,) = finding(
            look_up(
                first,
                parent_ds=ds[1:],
                nameserver_errors={NS3: 'timed out', NS1: 'timed out'},
            ),
            'parent-ds-keys',
        ).details
        self.assertIn(
            'works on nameservers ns3.signed.tests. and ns1.signed.tests., '
            'because not all of the keys there were seen.',
            line,
        )
        # none of them were for these
        (line,) = finding(
            look_up(first, away, parent_ds=ds[1:], nameserver_errors={NS3: ''}),
            'parent-ds-keys',
        ).details
        self.assertIn('because their keys weren\'t seen.', line)

    def test_ds_next_to_one_that_works(self):
        # another DS record that works on the first server doesn't make up for
        # where this one doesn't
        _, line = finding(
            look_up(
                ns1(),
                failed(NO_ANSWER, name=NS2, address=ADDR2),
                parent_ds=(KSK_DS, OTHER_DS),
            ),
            'parent-ds-keys',
        ).details
        self.assertIn(
            'Its key isn\'t served by nameserver ns1.signed.tests. '
            '(10.3.0.1). It isn\'t known whether it works on nameserver '
            'ns2.signed.tests. (10.3.0.2), ',
            line,
        )

    def test_ds_wrong(self):
        # another server can have another key with that tag
        for second, wrong in (
            (failed(NO_ANSWER, name=NS2, address=ADDR2), False),
            (ns2(), True),
        ):
            (line,) = finding(
                look_up(ns1(), second, parent_ds=(WRONG_SHA256,)),
                'parent-ds-keys',
            ).details
            self.assertEqual(wrong, ' is wrong.' in line, line)
            self.assertEqual(wrong, 'known whether' not in line, line)
            self.assertIn(
                'A key with that key tag and algorithm is served by nameserver',
                line,
            )
            self.assertIn('ns1.signed.tests. (10.3.0.1)', line)

    def test_ds_differs(self):
        # what's said of all is so on all
        a, z = make_key(), make_key(flags=256)
        keys = [make_key() for _ in range(validate.MAX_SIGNATURES)]
        limited = signed_server((*keys, a, z), (*keys, a), (z,))
        other = signed_server((z,), (z,), (z,), name=NS2, address=ADDR2)
        for servers, ds, expected in (
            # another digest on the first one, no such key on the second one
            ((ns1(), other), WRONG_SHA256, 'doesn\'t work on any nameserver.'),
            # too many signatures on the first one
            ((limited, other), ds_for(ZONE, a), 'may work.'),
        ):
            (line,) = finding(
                look_up(*servers, parent_ds=(ds,)), 'parent-ds-keys'
            ).details
            self.assertTrue(
                line.startswith(f'The DS record {ds} {expected}'), line
            )
            self.assertTrue(
                line.endswith(
                    'Its key isn\'t served by nameserver ns2.signed.tests. '
                    '(10.3.0.2).'
                ),
                line,
            )

    def test_ds_on_each(self):
        # two that fail the same way on the same server both say so
        found = finding(
            look_up(ns1(), ns2(dnskey_rrsigs=()), parent_ds=(KSK_DS, ZSK_DS)),
            'parent-ds-keys',
        )
        self.assertEqual(2, len(found.details))
        for line in found.details:
            self.assertIn('but that key doesn\'t sign', line)
            self.assertIn('on nameserver ns2.signed.tests.', line)

    def test_addresses_differ(self):
        # what a nameserver does at one of its addresses isn't said of all of it
        a, z, b = make_key(), make_key(flags=256), make_key()
        keys = [make_key() for _ in range(validate.MAX_SIGNATURES)]
        ds = ds_for(ZONE, a)
        first = signed_server((a, z), (a,), (z,), ns=BOTH)
        same = {'address': ADDR2, 'ns': BOTH}
        for second, expected in (
            (
                signed_server((b, z), (b,), (z,), **same),
                'works for at least one address, but not for all of them.',
            ),
            (
                signed_server((*keys, a, z), (*keys, a), (z,), **same),
                'is only known to work at some addresses.',
            ),
            (
                failed(name=NS1),
                'works at every address that answered the query for the '
                'zone\'s keys.',
            ),
        ):
            for name in (NS1, NS2):
                (line,) = finding(
                    look_up(first, replace(second, name=name), parent_ds=(ds,)),
                    'parent-ds-keys',
                ).details
                self.assertEqual(
                    name == NS1,
                    line.startswith(f'The DS record {ds} {expected}'),
                )
        for name, summary in (
            (
                NS1,
                'At least one address serves the zone signed, and at least one '
                'doesn\'t.',
            ),
            (
                NS2,
                'At least one nameserver serves the zone signed, and at least '
                'one doesn\'t.',
            ),
        ):
            found = look_up(first, unsigned(name=name, **same))
            self.assertEqual(
                summary, finding(found, 'nameservers-signed').summary
            )

    def test_exact(self):
        # what the rest of the tests only look at a part of
        a, b = make_key(), make_key()
        first = signed_server((a,), (a,), (a,), ns=BOTH)
        second = signed_server(
            (b,), (b,), (b,), name=NS2, address=ADDR2, ns=BOTH
        )
        for evaluation, check, summary, meaning in (
            (
                look_up(
                    ns1(),
                    ns2(),
                    failed(UNREACHABLE, name=NS1, address='10.3.0.9'),
                ),
                'nameservers-answer',
                'Every nameserver answered, but not at every address.',
                'What\'s served at the other addresses isn\'t fully known.',
            ),
            (
                look_up(first, second, parent_ds=(ds_for(ZONE, a),)),
                'dnskey-consistent',
                'The DNSKEY records aren\'t the same on every nameserver.',
                'That\'s normal for a short time after the zone\'s keys '
                'change. If it lasts, some nameservers may not get updates, or '
                'more than one DNS provider may sign the zone.',
            ),
            (
                look_up(ns1(), parent_ds=(KSK_DS, OTHER_DS)),
                'parent-ds-keys',
                'The parent zone has a DS record that doesn\'t work on at '
                'least one nameserver whose keys were seen.',
                'Resolvers only need one that works, so this isn\'t known to '
                'make anything fail.',
            ),
            (
                look_up(failed(LAME)),
                'nameservers-answer',
                'None of the zone\'s nameservers gave a usable answer for the zone.',
                'At least one can be reached, but says that it doesn\'t serve '
                'the zone or can\'t. If that\'s what resolvers get from all of '
                'them, the zone doesn\'t work.',
            ),
            (
                look_up(now=EXPIRATION + DAY),
                'signature-validity',
                'At least one nameserver has records without a signature '
                'that\'s valid now by a key that resolvers accept for this.',
                'Validating resolvers treat the zone as bogus when they ask '
                'one of the nameservers listed here where that\'s so. Make sure '
                'that this computer\'s clock is right first. DNS providers normally renew signatures '
                'before they expire, so if it is, contact yours.',
            ),
        ):
            found = finding(evaluation, check)
            self.assertEqual((summary, meaning), (found.summary, found.meaning))

    def test_too_many(self):
        # signatures or keys, it's the same limit
        a, z = make_key(), make_key(flags=256)
        same_tag = [(None, key) for key in lookalike_keys(a, 4)]
        observed = signed_server((a, z, *same_tag), (a,), (z,))
        found = look_up(observed, parent_ds=(ds_for(ZONE, a),))
        self.assertEqual(('check-limit',), found.verdict.reasons)
        said = 'too many keys with the same key tag, to check them all'
        self.assertIn(said, explain(found).verdict.summary)
        self.assertIn(said, finding(found, 'chain').details[0])

    def test_wrong_on_several(self):
        # with other keys on each of them it's still said once
        key = make_key()
        others = [(None, k) for k in lookalike_keys(key, 1)]
        ds = ds_for(ZONE, make_key())
        tag = dns.dnssec.key_id(key[1])
        ds = f'{tag} {" ".join(ds.split()[1:])}'
        (line,) = finding(
            look_up(
                signed_server((key,), (key,), (key,)),
                signed_server((key, *others), (key,), (key,), name=NS2),
                parent_ds=(ds,),
            ),
            'parent-ds-keys',
        ).details
        self.assertEqual(1, line.count('A key with that key tag'), line)

    def test_undecided(self):
        # one works everywhere, whether the other is known not to somewhere is
        # up to the lines below it
        a, b, z = make_key(), make_key(), make_key(flags=256)
        keys = [make_key() for _ in range(validate.MAX_SIGNATURES)]
        first = signed_server((*keys, a, z), (a,), (z,))
        limited = signed_server(
            (*keys, a, b, z), (a, *keys, b), (z,), name=NS2, address=ADDR2
        )
        for servers, meaning in (
            ((first, limited), 'At least one works on a nameserver.'),
            (
                (limited,),
                'At least one works on a nameserver, and none is known not to.',
            ),
        ):
            found = finding(
                look_up(*servers, parent_ds=(ds_for(ZONE, a), ds_for(ZONE, b))),
                'parent-ds-keys',
            )
            self.assertEqual('some-undecided', found.code)
            self.assertEqual(
                'It isn\'t known whether every DS record in the parent zone '
                'works.',
                found.summary,
            )
            self.assertEqual(meaning, found.meaning)

    def test_other_digest_type(self):
        # what resolvers that support that one do isn't known, nor said
        says = (
            'The parent zone also has a DS record with a digest type that '
            'can\'t be checked on this computer, so this doesn\'t cover '
            'resolvers that support that type.'
        )
        both = (ns1(), ns2())
        other = GOST_DS.replace('64661', '55555')
        late = {'now': EXPIRATION + DAY}
        for servers, parent_ds, more, expected in (
            ((ns1(),), (OTHER_DS, GOST_DS), {}, True),
            ((ns1(), unsigned(name=NS2)), (OTHER_DS, GOST_DS), {}, True),
            ((ns1(),), (OTHER_DS,), {}, False),
            # it makes no difference to that one
            ((unsigned(),), (KSK_DS, GOST_DS), {}, False),
            # nor to these, but it isn't said that it does
            (both, (KSK_DS, GOST_DS), late, True),
            (both, (OTHER_DS, other), {}, True),
        ):
            found = look_up(*servers, parent_ds=parent_ds, **more)
            self.assertEqual('broken', found.verdict.status)
            explained = explain(found)
            for text in (
                explained.verdict.summary,
                finding(found, 'chain').meaning,
            ):
                self.assertEqual(expected, says in text, text)
            for part in explained.findings:
                if part.check not in (
                    'chain',
                    'dnskey-signature',
                    'signature-validity',
                ):
                    self.assertNotIn(says, part.meaning)
        # the one with the digest type that can't be checked is for a key whose
        # signature is fine, the other one's has expired
        a, b, z = make_key(), make_key(), make_key(flags=256)
        observed = signed_server((a, b, z), (a, b), (z,), expired=(a,))
        gost = GOST_DS.replace('64661', ds_for(ZONE, b).split()[0])
        found = look_up(observed, parent_ds=(ds_for(ZONE, a), gost))
        self.assertIn(says, explain(found).verdict.summary)
        self.assertIn(says, finding(found, 'chain').meaning)

    def test_nothing_checked_again(self):
        # what's in the way without a DS record is what the verdict has
        a, b, z = make_key(), make_key(), make_key(flags=256)
        for servers, expected in (
            ((wrong_soa(ns1), wrong_soa(ns2)), 'SOA record isn\'t known to be'),
            # one has another key too, the same ones sign on both
            (
                (
                    signed_server((a, z), (a,), (z,), ns=BOTH),
                    signed_server(
                        (a, b, z), (a,), (z,), name=NS2, address=ADDR2, ns=BOTH
                    ),
                ),
                'No DS record was given to check.',
            ),
        ):
            evaluation = look_up(*servers, parent_ds=(), candidates=())
            self.assertEqual('pending', evaluation.verdict.status)
            with patch(
                'dns.dnssec.validate_rrsig', side_effect=AssertionError
            ) as check:
                found = explain(evaluation).first_ds
            check.assert_not_called()
            self.assertIn(expected, str(found.details))

    def test_told_once(self):
        # that the check has a limit is in the way of any DS record already
        a, z = make_key(), make_key(flags=256)
        same_tag = [(None, key) for key in lookalike_keys(a, 4)]
        found = look_up(
            signed_server((a, z, *same_tag), (a,), (z,)),
            parent_ds=(),
            candidates=(),
        )
        self.assertIn('check-limit', found.verdict.reasons)
        details = explain(found).first_ds.details
        self.assertEqual(
            1, len([d for d in details if 'too many signatures' in d]), details
        )

    def test_only_at_parent(self):
        # one of the addresses didn't return any
        only = answer('NS', (NS1.to_text(),), ())
        for second, expected in (
            (ns2(ns=only), 'on any nameserver.'),
            (
                ns1(address=ADDR2, ns=None, status='no-answer'),
                'at any address that returned NS records.',
            ),
        ):
            (line,) = finding(
                look_up(ns1(ns=only), second), 'delegation'
            ).details
            self.assertEqual(
                'Nameserver ns2.signed.tests. is in the delegation, but not in '
                f'the zone\'s own NS records {expected}',
                line,
            )

    def test_unused(self):
        # there's one that nothing uses, that's no reason to say that one
        # doesn't work somewhere
        unused = (
            'The parent zone has a DS record that up-to-date resolvers don\'t '
            'use.'
        )
        for parent_ds, says in (
            ((KSK_DS, KSK_SHA1), True),
            ((KSK_DS, KSK_SHA1, OTHER_DS), False),
        ):
            found = finding(look_up(parent_ds=parent_ds), 'parent-ds-keys')
            self.assertEqual('some-dont-work', found.code)
            self.assertEqual(says, unused == found.summary, found.summary)

    def test_one_nameserver(self):
        # what differs between its addresses isn't between nameservers
        a, b, z = make_key(), make_key(), make_key(flags=256)
        first = signed_server((a, z), (a,), (z,), ns=BOTH)
        ds = ds_for(ZONE, a), ds_for(ZONE, b)
        for name, word in ((NS1, 'address'), (NS2, 'nameserver')):
            kwargs = {'name': name, 'address': ADDR2}
            y = make_key(flags=256)
            other = signed_server((b, y), (b,), (y,), ns=BOTH, **kwargs)
            found = look_up(first, other, parent_ds=ds)
            self.assertIn('keys-not-shared', found.verdict.reasons)
            by_address = word == 'address'
            self.assertEqual(
                by_address,
                'only ask one address of a nameserver, they accept the zone. '
                in explain(found).verdict.summary,
            )
            self.assertEqual(
                'The DNSKEY records aren\'t the same '
                + (
                    'at every address of the nameservers.'
                    if by_address
                    else 'on every nameserver.'
                ),
                finding(found, 'dnskey-consistent').summary,
            )
            details = explain(look_up(first, other, parent_ds=())).verdict
            self.assertIn(f'Not every {word} is known', str(details.details))
            details = explain(
                look_up(first, unsigned(ns=BOTH, **kwargs), parent_ds=())
            ).verdict.details
            self.assertIn(
                f'At least one {word} doesn\'t serve the zone signed.', details
            )
            only = answer('NS', (NS1.to_text(),), ())
            found = finding(
                look_up(first, ns1(ns=only, **kwargs)), 'delegation'
            )
            self.assertIn(
                'at every address of' if by_address else 'on every nameserver',
                found.details[0],
            )

    def test_listed(self):
        # not when others are listed too
        listed = 'one of the nameservers listed here.'
        for servers, says in (
            ((ns1(), ns2()), True),
            ((ns1(), failed()), False),
        ):
            found = look_up(*servers, parent_ds=(OTHER_DS,))
            self.assertEqual(says, listed in finding(found, 'chain').meaning)
        found = look_up(now=EXPIRATION + DAY)
        self.assertNotIn(listed, finding(found, 'signature-validity').meaning)

    def test_partly_signed(self):
        meant = 'is meant to be'
        missing = 'A record or signature that a signed zone has is missing.'
        for servers, says in (
            ((unsigned(),), True),
            ((ns1(soa_rrsigs=()),), False),
            ((unsigned(), ns2(dnskey_rrsigs=())), False),
        ):
            found = look_up(*servers, parent_ds=())
            for text in (
                explain(found).verdict.summary,
                finding(found, 'nameservers-signed').meaning,
            ):
                self.assertEqual(says, meant in text, text)
                self.assertEqual(not says, missing in text, text)

    def test_advice(self):
        # not while the parent may have DS records
        provider = 'Ask your DNS provider whether it can sign with algorithm 13'
        instead = 'Use one with SHA-256'
        unsupported = SOA_RRSIG_ZSK.replace('13', '17', 1)
        for parent_ds, says in ((None, False), ((), True)):
            found = look_up(
                ns1(soa_rrsigs=(unsupported,)),
                parent_ds=parent_ds,
                candidates=(KSK_SHA1, GOST_DS),
            )
            text = finding(found, 'signature-algorithm').meaning
            self.assertIn('don\'t protect the zone.', text)
            self.assertEqual(says, provider in text)
            self.assertEqual(
                2 * says,
                sum(instead in d for d in explain(found).first_ds.details),
            )
        # and this is about ones that are there
        found = look_up(
            ns1(soa_rrsigs=(unsupported,)),
            parent_ds=(KSK_DS.replace(' 13 ', ' 77 '),),
        )
        text = finding(found, 'signature-algorithm').meaning
        self.assertNotIn(provider, text)

    def test_unreachable_only(self):
        # one that has no other address is named
        found = look_up(
            ns1(), no_route(NS1, '2001:db8::1'), no_route(NS2, '2001:db8::2')
        )
        for check in ('nameservers-answer', 'chain'):
            text = '\n'.join(finding(found, check).details)
            self.assertIn('ns2.signed.tests. (2001:db8::2)', text)
            self.assertNotIn('2001:db8::1', text)

    def test_zone_doesnt_work(self):
        # it's about the ones that were checked, whether or not they're signed
        for servers, expected in (
            (
                (ns1(), unsigned(name=NS2, ns=BOTH)),
                'so the zone doesn\'t work for people',
            ),
            ((ns1(), failed()), 'so the zone doesn\'t work there for people'),
        ):
            found = look_up(*servers, parent_ds=(OTHER_DS,))
            self.assertEqual((verdict.FAILS_ON_ALL,), found.verdict.reasons)
            self.assertIn(expected, explain(found).verdict.summary)

    def test_no_candidates(self):
        shared = {'delegation': Delegation(PARENT, [NS1], {}, True)}
        given = 'No DS record was given to check. Your DNS provider shows it.'
        nothing = 'Nothing else was found in the way. '
        compare = 'Compare the NS records that the parent zone has for the zone'
        depends = 'That depends on the DS record that would be published.'
        sorted_out = 'If one is published before this is sorted out'
        for parent_ds, candidates, kwargs, meaning in (
            ((), (), {}, depends),
            (None, (), {}, depends),
            ((), (KSK_DS,), shared, nothing + compare),
            ((), (), shared, compare),
            (None, (KSK_DS,), shared, compare),
            (None, (), shared, compare),
            (None, (KSK_DS,), {}, sorted_out),
            ((), (OTHER_DS,), shared, sorted_out),
        ):
            found = explain(
                look_up(
                    ns1(), parent_ds=parent_ds, candidates=candidates, **kwargs
                )
            ).first_ds
            self.assertFalse(found.go)
            self.assertTrue(found.meaning.startswith(meaning), found.meaning)
            self.assertEqual(not candidates, given in found.details)
        # also with an address that this computer has no route to
        for servers, where in (
            ((unsigned(),), ''),
            (
                (unsigned(), no_route(NS1, 'fd00::1')),
                ' at any address that was checked',
            ),
        ):
            found = explain(
                look_up(*servers, parent_ds=(), candidates=())
            ).first_ds
            self.assertIn(
                'Your DNS provider shows the DS record once it signs the zone.',
                found.details,
            )
            self.assertEqual(
                f'The zone isn\'t signed{where}, so there\'s no DS record to '
                'publish yet.',
                found.summary,
            )
            self.assertNotIn('sorted out', found.meaning)
        # there's more to it when it isn't known of all, or there are keys
        unknown = (
            'No DS record was given to check, and it isn\'t known whether the '
            'zone is signed.'
        )
        for servers, detail in (
            ((unsigned(ns=BOTH), failed()), unknown),
            # it has keys, whether or not everything is signed
            ((ns1(soa_rrsigs=()), ns2(soa_rrsigs=())), given),
            ((unsigned(ns=BOTH), ns2()), given),
            # it didn't answer which keys it has
            ((server(soa_rrsigs=(), dnskey=None, ns=BOTH),), unknown),
        ):
            found = explain(
                look_up(*servers, parent_ds=(), candidates=())
            ).first_ds
            self.assertNotIn('to publish yet', found.summary)
            self.assertIn('sorted out', found.meaning)
            self.assertIn(detail, found.details)
            self.assertNotIn('once it signs', ' '.join(found.details))
        # there's one, it isn't said that there's none
        found = explain(
            look_up(unsigned(), parent_ds=(), candidates=(KSK_DS,))
        ).first_ds
        self.assertIn('isn\'t known to be ready', found.summary)
        # nothing's known of whether it is
        found = explain(look_up(failed(), parent_ds=(), candidates=())).first_ds
        self.assertIn(unknown, found.details)

    def test_no_candidate_would_do(self):
        # there's no DS record to look at and none that would work, whatever
        # else keeps it from being a go
        shared = {'delegation': Delegation(PARENT, [NS1], {}, True)}
        late = {'now': EXPIRATION + DAY}
        a, b, z = make_key(), make_key(), make_key(flags=256)
        soa = (
            'The zone\'s SOA record isn\'t known to be signed correctly on '
            'every nameserver.'
        )
        for servers, kwargs, expected in (
            (
                (ns1(), ns2()),
                late,
                'A signature that a DS record would depend on has expired.',
            ),
            (
                # there's nothing wrong with the ones on the first one
                (
                    signed_server((a, z), (a,), (z,), ns=BOTH),
                    signed_server(
                        (a, z),
                        (a,),
                        (z,),
                        expired=(a, z),
                        name=NS2,
                        address=ADDR2,
                        ns=BOTH,
                    ),
                ),
                {},
                'A signature that a DS record would depend on has expired.',
            ),
            ((wrong_soa(ns1), wrong_soa(ns2)), {}, soa),
            (
                # what that leaves out isn't in the way
                (
                    wrong_soa(ns1),
                    wrong_soa(ns2),
                    no_route(NS1, 'fd00::1'),
                    no_route(NS2, 'fd00::2'),
                ),
                {},
                soa,
            ),
            (
                (ns1(), ns2()),
                {'now': INCEPTION - DAY},
                'A signature that a DS record would depend on isn\'t valid yet.',
            ),
            (
                (ns1(), ns2()),
                {'now': EXPIRATION - DAY},
                'Not every signature that a DS record would depend on is known '
                'to be valid now and for a while.',
            ),
            (
                (
                    signed_server((a, b, z), (a,), (z,)),
                    signed_server(
                        (a, b, z), (b,), (z,), name=NS2, address=ADDR2
                    ),
                ),
                {},
                'still needs that key to sign the zone\'s DNSKEY records on',
            ),
        ):
            for parent_ds, more in product(((), None), ({}, shared)):
                found = look_up(
                    *servers,
                    parent_ds=parent_ds,
                    candidates=(),
                    **kwargs,
                    **more,
                )
                text = explain(found).first_ds
                self.assertEqual(
                    'The zone isn\'t known to be ready for a DS record in the '
                    'parent zone yet.',
                    text.summary,
                )
                self.assertIn('sorted out', text.meaning)
                self.assertIn(expected, ' '.join(text.details))
                # scripts have it too
                self.assertTrue(
                    {*text.reasons}
                    & pending_reasons() - explain_module._OF_ZONE
                )

    def test_algorithm_not_signed(self):
        # with another algorithm it is
        ksk, z8 = make_key(), make_key(8, flags=256)
        ds = ds_for(ZONE, ksk)
        found = look_up(
            signed_server((ksk, z8), (ksk,), (z8,)),
            parent_ds=(),
            candidates=(ds,),
        )
        self.assertEqual(
            (
                'Nameserver ns1.signed.tests. (10.3.0.1): the zone\'s SOA '
                'record has no signature with algorithm 13 (ECDSA P-256), the '
                f'one of the DS record {ds}, that\'s correct and valid now. '
                'Resolvers that only support that algorithm would reject the '
                'zone.',
            ),
            explain(found).first_ds.details,
        )

    def test_same_blocker_twice(self):
        found = look_up(
            ns1(), unsigned(name=NS2), parent_ds=(), candidates=(OTHER_DS,)
        )
        first = found.first_ds
        twice = replace(first, blockers=first.blockers * 2)
        self.assertEqual(
            explain(found), explain(replace(found, first_ds=twice))
        )

    def test_strongest(self):
        # that no DS record matches is only so for all of them on the first
        k1, k2, k3 = make_key(), make_key(), make_key()
        z = make_key(flags=256)
        second = {'name': NS2, 'address': ADDR2}
        found = look_up(
            signed_server((k3, z), (k3,), (z,)),
            signed_server((k1, z), (k1,), (z,), **second),
            parent_ds=(ds_for(ZONE, k1), ds_for(ZONE, k2, 4)),
        )
        text = finding(found, 'chain')
        self.assertEqual('fails', text.code)
        self.assertEqual(
            (
                'Nameserver ns1.signed.tests. (10.3.0.1): no usable key '
                'matches a DS record that resolvers use.',
                'Nameserver ns2.signed.tests. (10.3.0.2): no usable key '
                'matches a DS record of the strongest digest type.',
            ),
            text.details,
        )
        # the key is served, it just doesn't sign
        found = look_up(
            signed_server((k1, k2, z), (k1,), (z,)),
            parent_ds=(ds_for(ZONE, k1), ds_for(ZONE, k2, 4)),
        )
        (line,) = finding(found, 'chain').details
        self.assertIn('a DS record of the strongest digest type matches', line)

    def test_expires_soon(self):
        # when nothing uses the DS record nobody rejects anything
        found = finding(
            look_up(now=EXPIRATION - 60, parent_ds=()), 'signature-validity'
        )
        self.assertIn('expire soon', found.summary)
        self.assertIn('before the time that\'s listed', found.meaning)
        self.assertIn('resolvers that use a DS record', found.meaning)
        self.assertNotIn('tomorrow', found.meaning)

    def test_ds_use_unknown(self):
        # whether anything fails because of it depends on the DS record
        no_check = 'nothing fails because of it now'
        old = 'nothing fails for people who use those'
        may_check = 'isn\'t known whether the parent zone has a DS record that'
        expired = {'now': EXPIRATION + DAY}
        for servers, kwargs, check in (
            ((unsigned(),), {}, 'nameservers-signed'),
            ((ns1(), unsigned()), {}, 'nameservers-signed'),
            ((ns1(dnskey_rrsigs=(SOA_RRSIG_ZSK,)),), {}, 'dnskey-signature'),
            ((ns1(soa_rrsigs=(DNSKEY_RRSIG_KSK,)),), {}, 'soa-signature'),
            ((ns1(),), expired, 'signature-validity'),
        ):
            for ds in (None, (GOST_DS,)):
                found = finding(
                    look_up(*servers, parent_ds=ds, **kwargs), check
                )
                self.assertIn(may_check, found.meaning)
                self.assertNotIn(no_check, found.meaning)
                self.assertNotIn('is meant to be', found.meaning)
            unused = KSK_DS.replace(' 13 ', ' 5 ')
            found = finding(
                look_up(*servers, parent_ds=(unused,), **kwargs), check
            )
            self.assertIn(old, found.meaning)
            self.assertNotIn(no_check, found.meaning)
            # the up-to-date ones and the others alike
            unused = KSK_DS.replace(' 13 ', ' 77 ')
            found = finding(
                look_up(*servers, parent_ds=(unused,), **kwargs), check
            )
            self.assertIn(no_check, found.meaning)
            found = finding(look_up(*servers, **kwargs), check)
            self.assertIn('treat the zone as bogus', found.meaning)
        self.assertIn(
            'is meant to be',
            finding(
                look_up(unsigned(), parent_ds=()), 'nameservers-signed'
            ).meaning,
        )

    def test_some_signed(self):
        # of the others it isn't known, or they don't
        found = explain(
            look_up(ns1(), unsigned(name=NS2, address=ADDR2), parent_ds=())
        )
        self.assertTrue(
            found.verdict.summary.startswith(
                'At least one nameserver serves the zone signed, but'
            )
        )
        found = explain(look_up(unsigned(), failed(), parent_ds=())).verdict
        self.assertEqual('insecure', found.status)
        self.assertIn('No nameserver was seen serving', found.summary)
        # with one signature missing there are others
        found = finding(look_up(ns1(soa_rrsigs=())), 'nameservers-signed')
        self.assertIn('A record or signature that they need', found.meaning)
        self.assertIn('the SOA record has no signature', found.details[0])

    def test_ds_reasons(self):
        # which record is wrong and why
        _, _, _, digest = KSK_DS.split()
        for ds, expected in (
            (WRONG_SHA256, 'the record\'s digest doesn\'t match that key'),
            (
                OTHER_DS,
                'Its key isn\'t served by nameservers ns1.signed.tests.',
            ),
            (
                f'12345 14 2 {digest}',
                '(10.3.0.2), but the record says key tag 12345 and algorithm '
                '14 (ECDSA P-384)',
            ),
            (ZSK_DS, 'doesn\'t have the SEP flag'),
            (GOST_DS, 'digest type 3 (GOST R 34.11-94)'),
            (
                f'1 77 2 {digest}',
                'algorithm 77, which they aren\'t expected to support',
            ),
        ):
            found = finding(look_up(parent_ds=(ds,)), 'parent-ds-keys')
            line = found.details[0]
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
            'None of the {} addresses that are known for the nameservers can '
            'be reached from this computer. It may have no {} connection.'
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
        # one of them has no other address, only that one is in the way
        found = look_up(ns1(), *v6, parent_ds=(), candidates=(KSK_DS,))
        first = explain(found).first_ds
        self.assertEqual(
            1, len([d for d in first.details if '(2001:db8::2)' in d])
        )
        self.assertNotIn('2001:db8::1', '\n'.join(lines(explain(found))))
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
            tuple(line.format(f, f) for f in ('IPv4', 'IPv6')),
            found.details[-2:],
        )
        found = finding(look_up(v4, *v6), 'chain')
        self.assertEqual(
            (
                'Nameservers ns1.signed.tests. (10.3.0.1, 2001:db8::1) and '
                'ns2.signed.tests. (2001:db8::2): there aren\'t enough answers '
                'to tell.',
            ),
            found.details,
        )

    def test_out_of_time(self):
        late = failed(UNCHECKED, error=OUT_OF_TIME)
        found = finding(
            look_up(ns1(), late, budget_exhausted=True), 'nameservers-answer'
        )
        self.assertIn('wasn\'t fully checked', found.summary)
        self.assertEqual(
            'The time for checking the zone ran out.', found.details[-1]
        )

    def test_none_answered(self):
        network = 'some networks block that'
        late = {'status': UNCHECKED, 'error': OUT_OF_TIME}
        lame = failed(LAME, error='it answered with REFUSED')
        errors = {'nameserver_errors': {NS1: 'timed out'}}
        for servers, kwargs, summary in (
            (
                (failed(),),
                {},
                'None of the zone\'s nameservers gave a usable answer.',
            ),
            (
                (lame, failed()),
                {},
                'None of the zone\'s nameservers gave a usable answer for the zone.',
            ),
            ((failed(**late),), {'budget_exhausted': True}, None),
            ((), {'servers': (), **errors}, 'be asked, because none of their'),
            (
                (),
                {'servers': (), 'budget_exhausted': True},
                'be asked, because none of their',
            ),
        ):
            found = finding(look_up(*servers, **kwargs), 'nameservers-answer')
            self.assertEqual('none-answered', found.code)
            self.assertIn(summary or 'wasn\'t finished', found.summary)
            self.assertEqual(
                servers == (failed(),), network in found.meaning, summary
            )
            # once
            self.assertEqual(
                kwargs.get('budget_exhausted', False),
                'time for checking the zone ran out'
                in ' '.join((found.meaning, *found.details)).lower(),
            )

    def test_some_failed(self):
        # it's only said of those that were asked
        failed_ = 'didn\'t answer as it should'
        for kwargs, says in (
            ({'nameserver_errors': {NS3: 'timed out'}}, False),
            ({'servers': (ns1(), failed(LAME))}, True),
            ({'servers': (ns1(), failed(NO_ANSWER))}, True),
        ):
            found = finding(look_up(**kwargs), 'nameservers-answer')
            self.assertEqual('some-failed', found.code)
            self.assertEqual(says, failed_ in found.summary)
        # one that answered before the time ran out was asked
        found = look_up(
            ns1(status=UNCHECKED, ns=None, error=OUT_OF_TIME),
            budget_exhausted=True,
        )
        text = finding(found, 'nameservers-answer')
        self.assertIn('wasn\'t fully checked', text.summary)

    def test_nameserver_error(self):
        found = finding(
            look_up(
                ns1(), ns2(), nameserver_errors={NS3: 'it has no addresses.'}
            ),
            'nameservers-answer',
        )
        self.assertEqual(
            (
                'Nameserver ns3.signed.tests. wasn\'t checked (it has no '
                'addresses).',
            ),
            found.details,
        )
        # one of them may have been
        found = finding(
            look_up(ns1(), ns2(), nameserver_errors={NS1: 'timed out'}),
            'nameservers-answer',
        )
        self.assertEqual(
            (
                'Nameserver ns1.signed.tests.: not every address may have '
                'been checked (timed out).',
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
        self.assertEqual(
            'On at least one nameserver, the zone\'s own NS records don\'t '
            'list the same nameservers as the delegation.',
            found.summary,
        )
        only = answer('NS', (NS1.to_text(),), ())
        found = finding(look_up(ns1(ns=only)), 'delegation')
        self.assertEqual(
            (
                'Nameserver ns2.signed.tests. is in the delegation, but not in '
                'the zone\'s own NS records on any nameserver.',
            ),
            found.details,
        )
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
        self.assertIn(
            'not every nameserver could be fully checked', found.summary
        )
        (line,) = found.details
        self.assertIn(
            'the parent zone lists for the zone couldn\'t be seen', line
        )
        found = explain(look_up(ns1(), parent_ds=(), **shared)).verdict
        self.assertEqual(2, len(found.details))
        # that's all there is to say of its first DS record
        self.assertIn('didn\'t get the zone\'s keys', found.details[1])

    def test_shared_delegation(self):
        delegation = Delegation(PARENT, [NS1], {}, True)
        found = look_up(
            ns1(), delegation=delegation, parent_ds=(), candidates=(KSK_DS,)
        )
        text = finding(found, 'delegation')
        self.assertEqual('info', text.status)
        self.assertIn('couldn\'t be seen', text.summary)
        self.assertIn('isn\'t a sign of a problem', text.meaning)
        self.assertEqual((), text.details)
        # it's the same in all of them
        explained = explain(found)
        self.assertIn('not a sign of a problem', explained.verdict.details[0])
        self.assertEqual(explained.verdict.details, explained.first_ds.details)
        self.assertFalse(explained.first_ds.go)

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
                'every nameserver to have a signature over the zone\'s SOA '
                'record with algorithm 13 (ECDSA P-256), ',
            ),
        ):
            found = look_up(*servers, parent_ds=())
            tag = found.verdict.closest.rdata.key_tag
            line, _ = explain(found).verdict.details
            self.assertTrue(
                line.startswith(
                    f'The closest DS record, for the key with key tag {tag}, '
                ),
                line,
            )
            self.assertIn(expected, line)

    def test_blocker_with_own_and_other_keys(self):
        # the same is in the way with the server's own keys and with those of
        # another one
        ksk, z1, z2 = make_key(), make_key(flags=256), make_key(flags=256)
        ds = ds_for(ZONE, ksk)
        second = {'name': NS2, 'address': ADDR2}
        with patch('observations.EXPIRATION', NOW + DAY):
            first = signed_server((ksk, z1, z2), (ksk,), ())
        soa = first.soa.rrset
        rrsigs = (
            sign(soa, z1, INCEPTION, NOW + 9 * DAY),
            sign(soa, z2, INCEPTION, NOW + DAY),
        )
        soon = replace(first, soa=answer('SOA', (SIGNED_SOA,), rrsigs))
        many = [sign(soa, z1, INCEPTION, EXPIRATION - i) for i in range(9)]
        limited = replace(
            signed_server((ksk, z1), (ksk,), ()),
            soa=answer('SOA', (SIGNED_SOA,), many),
        )
        for first, other, text in (
            (soon, signed_server((ksk, z2), (ksk,), (z2,), **second), 'soon'),
            (
                limited,
                signed_server((ksk, z1, z2), (ksk,), (z1,), **second),
                'too many',
            ),
        ):
            found = explain(
                look_up(first, other, parent_ds=(), candidates=(ds,))
            ).first_ds
            own, with_others = [d for d in found.details if text in d]
            self.assertNotIn('keep the keys', own)
            self.assertIn('keep the keys from nameserver ns2.', with_others)

    def test_first_ds(self):
        # several are published one after the other
        found = explain(
            look_up(ns1(), ns2(), parent_ds=(), candidates=(KSK_DS, ZSK_DS))
        ).first_ds
        self.assertTrue(found.go)
        self.assertIn('Once one is published', found.meaning)
        # there's nothing to sort out when the delegation can't be seen
        shared = {'delegation': Delegation(PARENT, [NS1], {}, True)}
        for servers, expected in (
            ((ns1(),), 'at your registrar'),
            ((ns1(), failed()), 'sorted out'),
        ):
            found = explain(
                look_up(*servers, parent_ds=(), candidates=(KSK_DS,), **shared)
            ).first_ds
            self.assertFalse(found.go)
            self.assertIn(expected, found.meaning)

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


class TestObserved(observe_tests.ObserveTestCase):
    # with the reasons that observe gives, nothing's claimed beyond those

    def details(self, replies, *args):
        seen, _, _, _ = self.observe(replies, *args)
        return finding(
            verdict.evaluate(seen, (), NOW), 'nameservers-answer'
        ).details

    def test_nameserver_limit(self):
        # the last one has an address, nobody looked for it
        names, replies = observe_tests.TestObserve.chained(self, 33)
        self.assertEqual(
            (
                f'Nameserver {names[-1]} wasn\'t checked (it wasn\'t asked, the '
                'zone has more than 32 nameservers).',
            ),
            self.details(replies),
        )

    def test_nameserver_addresses(self):
        replies = {
            **observe_tests.TWO_GLUED,
            **observe_tests.signed_server(ADDR1, ns=(NS1, NS2, NS3)),
            **observe_tests.signed_server(ADDR2, ns=(NS1, NS2, NS3)),
        }
        self.assertEqual(
            (
                'Nameserver ns3.signed.tests. wasn\'t checked (couldn\'t look '
                'up all of its addresses: no usable response from the servers '
                'for . to ns3.signed.tests. A).',
            ),
            self.details(replies),
        )
        replies.update(observe_tests.addresses(NS3))
        self.assertEqual(
            (
                'Nameserver ns3.signed.tests. wasn\'t checked (it has no '
                'addresses).',
            ),
            self.details(replies),
        )

    def test_truncated(self):
        # it can be reached, its answers just can't be used
        _, replies = observe_tests.TestObserve.chained(self, 1)
        replies[('10.9.0.0', ZONE, 'SOA')] = {
            'aa': True,
            'tc': True,
            'tcp_tc': True,
        }
        seen, _, _, _ = self.observe(replies)
        found = finding(verdict.evaluate(seen, (), NOW), 'nameservers-answer')
        self.assertEqual(
            'None of the zone\'s nameservers gave a usable answer.',
            found.summary,
        )
        self.assertIn(
            'or this computer can\'t reach them, or their answers couldn\'t be '
            'used.',
            found.meaning,
        )
        self.assertEqual(
            (
                'Nameserver n00.signed.tests. (10.9.0.0): at least one query '
                'got no usable answer (SOA query: its answer was truncated '
                'over TCP as well as UDP).',
            ),
            found.details,
        )
        # without any answer at all there's nothing that couldn't be used
        replies[('10.9.0.0', ZONE, 'SOA')] = ConnectionRefusedError('no')
        seen, _, _, _ = self.observe(replies)
        found = finding(verdict.evaluate(seen, (), NOW), 'nameservers-answer')
        self.assertIn('or this computer can\'t reach them. ', found.meaning)

    def test_unusable_answer(self):
        # it did answer, just not with anything that can be used
        names, replies = observe_tests.TestObserve.chained(self, 1)
        address = '10.9.0.0'
        for error in (dns.exception.FormError(), dns.exception.Timeout()):
            replies[(address, ZONE, 'SOA')] = error
            seen, _, _, _ = self.observe(replies)
            found = finding(
                verdict.evaluate(seen, (), NOW), 'nameservers-answer'
            )
            self.assertEqual(
                'None of the zone\'s nameservers gave a usable answer.',
                found.summary,
            )
            self.assertIn('got no usable answer (SOA query: ', found.details[0])


class TestUntrusted(TestCase):
    def assert_safe(self, evaluation, *expected):
        text = '\n'.join(lines(explain(evaluation)))
        for line in text.split('\n'):
            self.assertTrue(line.isprintable(), repr(line))
        for part in expected:
            self.assertIn(part, text)

    def testescaped(self):
        for text, expected in (
            ('plain [[ds]] {text}', 'plain [[ds]] {text}'),
            ('[Errno 1] a\nb \u2028', '[Errno 1] a\\010b \\u2028'),
            # not to be taken for one that's escaped
            ('\\027[31m', '\\\\027[31m'),
            ('\x1b[31mred\x85\x7f\0', '\\027[31mred\\133\\127\\000'),
            # changes the direction of what follows, and isn't shown
            ('\u202e \u200b', '\\u202e \\u200b'),
            ('\U000e0001', '\\U000e0001'),
        ):
            self.assertEqual(expected, escaped(text))

    def test_error(self):
        self.assertEqual('timed out', _error('timed out.'))
        self.assertEqual('it broke: here', _error('it broke:\n  here\n'))
        self.assertEqual('the reason isn\'t known', _error(' \n'))
        self.assertEqual('the reason isn\'t known', _error(None))
        self.assertEqual('a' * 300, _error('a' * 300))
        self.assertEqual(f'{"a" * 300}...', _error('a' * 301))

    def test_everywhere(self):
        # whatever's shown as text is escaped where it's put in, names and DS
        # records don't rely on what makes their text
        raw = 'x\x1b[31m\n'
        name = raw + '.'
        observed = ns1(name=name, address=raw)
        other = failed(LAME, name=name, address=raw, error=raw)
        evaluations = []
        for servers, kwargs in (
            ((observed, other), {}),
            ((observed, other), {'parent_ds': ()}),
            ((ns1(ns=None), other), {'nameserver_errors': {NS3: raw}}),
            ((), not_delegated(False)),
            (
                (),
                {
                    'servers': (),
                    'delegation': None,
                    'delegation_error': Exception(raw),
                },
            ),
        ):
            evaluations.append(
                look_up(*servers, candidates=(KSK_DS,), **kwargs)
            )
        mismatch = look_up(
            ns1(), ns2(), delegation=Delegation(PARENT, [NS3], {}, False)
        )
        evaluations.append(mismatch)
        ds = 'dns.rdtypes.dsbase.DSBase.to_text'
        with (
            patch(ds, lambda *args, **kwargs: raw),
            patch('dns.name.Name.__str__', lambda _: raw),
        ):
            for evaluation in evaluations:
                facts = evaluation.facts
                self.assert_safe(
                    replace(
                        evaluation,
                        facts=replace(
                            facts,
                            observation=replace(
                                facts.observation, zone_name=name
                            ),
                        ),
                    ),
                    'x\\027[31m',
                )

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
        expected = 'a \\027]0;title\\007 [[ds]] {x}'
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
