#
# The words that explain has for what the other modules find. A [[term]] stands
# for one of the TERMS, {these} are filled in by explain. <<These>> are for what
# depends on which servers something is known of, see SCOPES and BY_SCOPE, or on
# something else about the zone, see EITHER.
#

from .checks import (
    ADDRESSES_UNCHECKED,
    ALL_ANSWERED,
    ALL_SIGNED,
    ALL_WORK,
    CANT_TELL,
    CURRENT,
    DIFFERENT,
    DIGEST_MISMATCH,
    DNSKEY_UNSIGNED,
    EXPIRED,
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
    SUITABLE,
    UNSUITABLE,
    UNUSABLE_KEYS,
    WARNING,
    WORKS,
    ZONE_SIGNED,
)
from .observe import LAME, NO_ANSWER, UNCHECKED, UNREACHABLE
from .provider import (
    CANT_COMPARE,
    IN_PROGRESS,
    KEYS_NOT_IN_USE,
    KEYS_NOT_REPORTED,
    KEYS_WITHOUT_DS,
    NOT_READY,
    NOT_REPORTED,
    NOT_SERVED,
    NOT_SIGNING,
    PROVIDER_FAILED,
    SEVERAL_SIGNERS,
    SIGNING_UNKNOWN,
    WITHDRAWING,
)
from .validate import (
    BAD_PROTOCOL,
    CHECK_LIMIT,
    DNSKEY_SIGNATURE,
    DS_DIGEST_TYPE,
    DS_UNKNOWN,
    EMPTY_KEY,
    FAILS,
    FORBIDDEN_ALGORITHM,
    INSECURE,
    INVALID,
    NO_DS,
    NO_KEY,
    NO_MATCHING_KEY,
    NO_USABLE_DS,
    NOT_ANSWERED,
    NOT_CHECKED,
    NOT_ZONE_KEY,
    REVOKED,
    SIGNATURE_UNVERIFIABLE,
    SOA_SIGNATURE,
    SUPERSEDED_DIGEST_TYPE,
    UNKNOWN,
    UNKNOWN_DIGEST_TYPE,
    UNSIGNED,
    UNSUPPORTED_ALGORITHM,
    UNVERIFIABLE,
    VALID,
    VALIDATES,
)
from .verdict import (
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
)

#: The words that a term is shown with and which of the GLOSSARY it is.
TERMS = {
    'algorithm': ('algorithm', 'algorithm'),
    'bogus': ('bogus', 'bogus'),
    'chain': ('chain of trust', 'chain'),
    'delegation': ('delegation', 'delegation'),
    'digest': ('digest', 'digest'),
    'dnskey': ('DNSKEY record', 'dnskey'),
    'dnskeys': ('DNSKEY records', 'dnskey'),
    'ds': ('DS record', 'ds'),
    'dss': ('DS records', 'ds'),
    'ns': ('NS records', 'ns'),
    'parent': ('parent zone', 'parent'),
    'sep': ('SEP flag', 'sep'),
    'signature': ('signature', 'signature'),
    'signatures': ('signatures', 'signature'),
    'signed': ('signed', 'signature'),
    'soa': ('SOA record', 'soa'),
    'tag': ('key tag', 'tag'),
    'validating': ('validating resolvers', 'validating'),
}

#: What the terms mean, a title and a few sentences.
GLOSSARY = {
    'algorithm': (
        'Algorithm',
        'The method that a key signs with, given as a number. Algorithms 8 '
        'and 13 are common.',
    ),
    'bogus': (
        'Bogus',
        'What a validating resolver calls a zone whose signatures don\'t '
        'check out. It returns an error instead of the zone\'s answers, so '
        'the zone doesn\'t work for anyone who uses that resolver.',
    ),
    'chain': (
        'Chain of trust',
        'How a resolver gets from the parent zone to your records: the DS '
        'record vouches for one of your zone\'s keys, that key signs your '
        'zone\'s DNSKEY records, and those keys sign everything else.',
    ),
    'delegation': (
        'Delegation',
        'The NS records in the parent zone that say which nameservers serve '
        'your zone. You usually set them through your registrar.',
    ),
    'digest': (
        'Digest',
        'A fingerprint of a key. A DS record holds the digest of the key '
        'that it\'s for, and its digest type says how it\'s computed.',
    ),
    'dnskey': (
        'DNSKEY record',
        'One of your zone\'s public keys. Your zone\'s nameservers serve it, '
        'and resolvers check signatures with it.',
    ),
    'ds': (
        'DS record',
        'A record in the parent zone that tells resolvers that your zone is '
        'signed and which of its keys to trust. You usually set it through '
        'your registrar.',
    ),
    'ns': (
        'NS records',
        'The records that name a zone\'s nameservers. The parent zone has '
        'some for your zone, and your zone has its own. They\'re meant to be '
        'the same.',
    ),
    'parent': (
        'Parent zone',
        'The zone one level up from yours. For example, the parent zone of '
        'example.com. is com.',
    ),
    'sep': (
        'SEP flag',
        'A mark (Secure Entry Point) on the keys that DS records are meant '
        'to be for. Keys with it usually have the flags 257, others have '
        '256.',
    ),
    'signature': (
        'Signature',
        'An RRSIG record. It lets resolvers check that an answer comes from '
        'whoever holds the zone\'s keys and that it wasn\'t changed on the '
        'way. It\'s valid for a limited time, and your DNS provider renews '
        'it.',
    ),
    'soa': (
        'SOA record',
        'A record that every zone has. It\'s checked in place of all of the '
        'zone\'s records: if its signature works, the others most likely do '
        'too.',
    ),
    'tag': (
        'Key tag',
        'A number that\'s computed from a key and used to refer to it.',
    ),
    'validating': (
        'Validating resolvers',
        'DNS resolvers that check DNSSEC signatures. Many internet providers '
        'and public DNS services run them. What\'s said of them here is for '
        'up-to-date ones, which don\'t use algorithms with SHA-1.',
    ),
}

#: The names of the algorithms and digest types that are likely to show up.
ALGORITHMS = {
    1: 'RSA/MD5',
    3: 'DSA/SHA-1',
    5: 'RSA/SHA-1',
    6: 'DSA-NSEC3-SHA1',
    7: 'RSASHA1-NSEC3-SHA1',
    8: 'RSA/SHA-256',
    10: 'RSA/SHA-512',
    12: 'GOST R 34.10-2001',
    13: 'ECDSA P-256',
    14: 'ECDSA P-384',
    15: 'Ed25519',
    16: 'Ed448',
}
DIGEST_TYPES = {1: 'SHA-1', 2: 'SHA-256', 3: 'GOST R 34.11-94', 4: 'SHA-384'}

#: What the status of a verdict and of a finding is called.
STATUSES = {
    BROKEN: 'Broken',
    INSECURE: 'Not protected',
    PENDING: 'Not protected yet',
    SECURE: 'Secure',
    UNDELEGATED: 'Not delegated',
    UNVERIFIED: 'Not verified',
}
FINDING_STATUSES = {
    INFO: 'Note',
    PASSED: 'OK',
    PROBLEM: 'Problem',
    SKIPPED: 'Not known',
    WARNING: 'Warning',
}

#: What's said of all nameservers is only so for the ones that it's known of.
#: <<on every checked>>, <<from any checked>> or <<every asked>> in a text
#: stands for one of these, by whether that's all of the zone's nameservers, all
#: of them but for addresses that this computer can't reach, not all of them, or
#: not even all addresses of the ones that it's so for. explain works that out,
#: so that a text can't claim more.
EACH = (
    '{which} nameserver',
    '{which} address that was checked',
    '{which} nameserver {those}',
    '{which} address {those}',
)
#: What <<on ...>> starts with for each of them, others stay as they are.
ON = ('on', 'at', 'on', 'at')
#: The ones that it's known of, when that's not all of them.
SCOPES = {
    # got a query, whatever came of it
    'asked': 'that was asked',
    # gave what it takes to tell whether they serve the zone signed
    'checked': 'that answered enough to tell',
    # answered the one for DNSKEY records, whether or not they have any
    'keys': 'that answered the query for the zone\'s keys',
    # answered the one for NS records
    'ns': 'that returned NS records',
    # have all that a signed zone has, whether or not it's right. The checks of
    # signatures and keys only look at these.
    'signed': 'that was seen serving the zone [[signed]]',
}
#: Other words that depend on it in the same way, each with whose they are:
#: ``unsigned`` are the ones that were checked and aren't in ``signed``.
BY_SCOPE = {
    'zone_is_signed': (
        'signed',
        (
            'The zone is [[signed]]',
            'The zone is [[signed]] at every address that was checked',
            'At least one nameserver serves the zone [[signed]]',
            'At least one address serves the zone [[signed]]',
        ),
    ),
    'zone_isnt_signed': (
        'unsigned',
        (
            'The zone isn\'t [[signed]]',
            'The zone isn\'t [[signed]] at any address that was checked',
            'No nameserver was seen serving the zone [[signed]]',
            'No nameserver was seen serving the zone [[signed]]',
        ),
    ),
    'some_signed': (
        'signed',
        (
            # some aren't, so it's never all of them
            None,
            None,
            'At least one nameserver serves the zone [[signed]], and at least '
            'one doesn\'t',
            'At least one address serves the zone [[signed]], and at least one '
            'doesn\'t',
        ),
    ),
    'zone_doesnt_work': (
        'checked',
        (
            'the zone doesn\'t work',
            'the zone doesn\'t work there',
            'the zone doesn\'t work there',
            'the zone doesn\'t work there',
        ),
    ),
    'none_answered': (
        'asked',
        (
            'None of the zone\'s nameservers gave a usable answer',
            None,
            'None of the nameservers that were asked gave a usable answer',
            None,
        ),
    ),
    'they_dont_work': (
        'asked',
        (
            'Either they don\'t work, and then the zone doesn\'t either, or '
            'this computer can\'t reach them<<or_unusable>>.',
            None,
            'Either they don\'t work, or this computer can\'t reach '
            'them<<or_unusable>>. '
            'There can be others that do work.',
            None,
        ),
    ),
    'none_serves': (
        'asked',
        (
            'If that\'s what resolvers get from all of them, the zone '
            'doesn\'t work.',
            None,
            'There can be others that do serve it.',
            None,
        ),
    ),
}
#: Words that depend on something else about the zone, the first when it isn't
#: so and the second when it is. Which is which is in explain's _either and
#: where it makes a _Writer.
EITHER = {
    # These are by whether two addresses of the same nameserver differ in it,
    # it can't be said of nameservers then: their keys, NS records, and whether
    # they serve the zone signed.
    'keys_not_shared': (
        'Not every nameserver is known to serve the keys that the others sign '
        'with. Resolvers may keep the keys from one nameserver and use them '
        'for answers from another.',
        'Not every address is known to serve the keys that the others sign '
        'with. Resolvers may keep the keys from one address and use them for '
        'answers from another.',
    ),
    'keys_only_ask': (
        'When [[validating]] only ask one nameserver, they accept the zone '
        '<<from every checked>>',
        'When [[validating]] only ask one address of a nameserver, they accept '
        'the zone',
        # some addresses are left out
        'When [[validating]] only ask one address of a nameserver, they accept '
        'the zone <<from every checked>>',
    ),
    'keys_served': (
        'The [[dnskeys]] aren\'t the same <<on every signed>>.',
        'The [[dnskeys]] aren\'t the same at every address of the nameservers.',
    ),
    'not_on_all': (
        'not in the NS records on every nameserver',
        'not in the NS records at every address of the nameservers',
    ),
    'one_unsigned': (
        'At least one nameserver doesn\'t serve the zone [[signed]].',
        'At least one address doesn\'t serve the zone [[signed]].',
    ),
    # there's a DS record that only resolvers that aren't up to date use
    'no_check': (
        'Resolvers don\'t check this as long as the [[parent]] has no [[ds]] '
        'that they use, so nothing fails because of it now.',
        'Up-to-date resolvers don\'t check this as long as the [[parent]] has '
        'no [[ds]] that they use, so nothing fails for people who use those.',
    ),
    # there are no DNSKEY records on any server that isn't signed
    'as_meant': (
        'A record or [[signature]] that a [[signed]] zone has is missing.',
        'That\'s how a zone without DNSSEC is meant to be.',
    ),
    # the details have only servers where it's so
    'listed': (
        'one of the nameservers listed here where that\'s so',
        'one of the nameservers listed here',
    ),
    # no DS record is known not to work on some server
    'none_fails': ('', ', and none is known not to'),
    # there's a DS record of another digest type, what that means for the ones
    # that use it isn't known
    'digest_unchecked': (
        '',
        ' The [[parent]] also has a [[ds]] with a [[digest]] type that can\'t '
        'be checked on this computer, so this doesn\'t cover resolvers that '
        'support that type.',
    ),
    # the parent is known to have no DS records
    'use_13': (
        '',
        ' Ask your DNS provider whether it can sign with algorithm 13 (ECDSA '
        'P-256).',
    ),
    'use_sha256': ('', ' Use one with SHA-256 (digest type 2) instead.'),
    # The first when no server is known to serve DNSKEY records and one that it
    # isn't known of may, the second when none does, the third when one does.
    'provider_shows': (
        'No [[ds]] was given to check, and it isn\'t known whether the zone is '
        '[[signed]].',
        'Your DNS provider shows the [[ds]] once it signs the zone.',
        'No [[ds]] was given to check. Your DNS provider shows it.',
    ),
    # for records without a signature that's valid now: whether the ones that
    # they have expired, aren't valid yet, or some are something else. The first
    # is for when there are none, or that isn't known.
    'signature_valid': (
        'Not every [[signature]] that a [[ds]] would depend on is known to be '
        'valid now and for a while.',
        'A [[signature]] that a [[ds]] would depend on has expired.',
        'A [[signature]] that a [[ds]] would depend on isn\'t valid yet.',
        'A [[signature]] that a [[ds]] would depend on isn\'t valid now.',
    ),
    # one didn't answer or not with something usable, which one isn't known
    'or_unusable': ('', ', or their answers couldn\'t be used'),
    # that the delegation can't be seen is all that's in the way
    'nothing_else': ('', 'Nothing else was found in the way. '),
}

#: What resolvers do with what a server answers, where the sentence before it is
#: so.
REJECT_THERE = (
    '[[validating]] treat the zone as [[bogus]] when they ask <<listed>>.'
)
#: Where that depends on which DS records they use.
REJECT_BY_DS = f'{REJECT_THERE}<<digest_unchecked>>'
ACCEPT_CHECKED = '[[validating]] accept the zone <<from every checked>>'
REJECT_CHECKED = (
    '[[validating]] reject the zone\'s answers <<from every checked>>'
)

#: In the details of a zone that isn't protected yet when no provider reports a
#: DS record for it.
NO_FIRST_DS = (
    'Which [[ds]] the zone needs, and whether it\'s ready for that, isn\'t '
    'known, because octoDNS didn\'t get the zone\'s keys from your DNS '
    'provider. The provider may show the [[ds]] itself.'
)

#: What a verdict says, by its status and its first reason. Without one for that
#: reason it's the one for None, and all of its reasons are in the details.
VERDICTS = {
    (UNDELEGATED, None): 'The [[parent]] has no [[ns]] for the zone, so '
    'resolvers can\'t find its nameservers.',
    (UNDELEGATED, DS_WITHOUT_DELEGATION): 'The [[parent]] has a [[ds]] for '
    'the zone but no [[ns]], so resolvers can\'t find its nameservers.',
    (BROKEN, FAILS_ON_ALL): f'{REJECT_CHECKED}, so <<zone_doesnt_work>> for '
    'people who use those resolvers.<<digest_unchecked>>',
    (BROKEN, FAILS_ON_SOME): '[[validating]] reject the zone\'s answers from '
    'at least one of its nameservers, so the zone can fail some of the time '
    'for people who use those resolvers.<<digest_unchecked>>',
    (BROKEN, STRONGEST_FAILS): 'Some [[validating]] only use the [[dss]] with '
    'the strongest [[digest]] type. They reject the zone\'s answers from at '
    'least one of its nameservers, so the zone can fail for people who use '
    'those resolvers.',
    (UNVERIFIED, DELEGATION_UNKNOWN): 'The zone\'s [[delegation]] couldn\'t '
    'be looked up, so its nameservers weren\'t checked.',
    (UNVERIFIED, DS_UNKNOWN): 'The zone\'s [[dss]] couldn\'t be looked up in '
    'the [[parent]], so it isn\'t known whether resolvers check the zone\'s '
    '[[signatures]].',
    (UNVERIFIED, NOT_ANSWERED): 'There aren\'t enough answers from the '
    'zone\'s nameservers to tell how it\'s set up.',
    (UNVERIFIED, DS_DIGEST_TYPE): 'The [[parent]] has a [[ds]] with a '
    '[[digest]] type that can\'t be checked on this computer, so it isn\'t '
    'known whether all [[validating]] accept the zone.',
    (UNVERIFIED, SIGNATURE_UNVERIFIABLE): 'Some of the zone\'s '
    '[[signatures]] can\'t be checked on this computer, so it isn\'t known '
    'whether [[validating]] accept the zone.',
    (UNVERIFIED, CHECK_LIMIT): 'At least one nameserver has too many '
    '[[signatures]], or too many keys with the same [[tag]], to check them all. '
    'Resolvers have limits too, so it isn\'t '
    'known whether they all accept the zone.',
    (SECURE, None): 'The zone is [[signed]], and [[validating]] accept it '
    '<<from every checked>>.',
    (
        SECURE,
        UNUSABLE_DS,
    ): 'The zone is [[signed]], and [[validating]] accept it '
    '<<from every checked>>. The [[parent]] also has a [[ds]] that up-to-date '
    'resolvers don\'t use.',
    (UNVERIFIED, INCOMPLETE): f'{ACCEPT_CHECKED}, but not every nameserver '
    'could be fully checked.',
    (UNVERIFIED, SHARED_DELEGATION): f'{ACCEPT_CHECKED}. Nameservers of the '
    '[[parent]] serve this zone too, so it couldn\'t be seen whether the '
    '[[parent]] lists others for the zone. That\'s a limit of this check, not a sign '
    'of a problem.',
    (
        UNVERIFIED,
        KEYS_NOT_SHARED,
    ): '<<keys_only_ask>>. They may reject it when they get '
    'answers from more than one.',
    (PENDING, None): '<<zone_is_signed>>, but the [[parent]] has no [[ds]] for '
    'the zone, so resolvers don\'t check the [[signatures]].',
    (INSECURE, NO_DS): '<<zone_isnt_signed>>, and the [[parent]] has no [[ds]] '
    'for the zone, so resolvers accept its answers without checking them. '
    '<<as_meant>>',
    (INSECURE, NO_USABLE_DS): 'Up-to-date resolvers don\'t use any [[ds]] '
    'that the [[parent]] has, so they accept the zone\'s answers without '
    'checking them.',
}

_SHARED = (
    'Nameservers of the [[parent]] serve this zone too, so which nameservers '
    'the [[parent]] lists for the zone couldn\'t be seen. That\'s a limit of this '
    'check, not a sign of a problem.'
)
_FAMILY_LEFT_OUT = (
    'The nameservers\' {family} addresses weren\'t checked, because this '
    'computer can\'t reach them.'
)
# there can be another one with more in its way otherwise
_CLOSEST = (
    'The closest [[ds]], for the key with [[tag]] {closest_tag}, still needs '
)

#: What a verdict's reason is about, for those that its text above doesn't have.
VERDICT_REASONS = {
    ALGORITHM_NOT_SIGNED: _CLOSEST + 'every nameserver to have a [[signature]] '
    'over the zone\'s [[soa]] with [[algorithm]] {closest_algorithm}, by a key '
    'that all of them serve, that\'s correct and valid now. Some resolvers may '
    'only support that algorithm.',
    CHECK_LIMIT: 'There are too many [[signatures]], or too many keys with the '
    'same [[tag]], to check them all.',
    DELEGATION_UNKNOWN: 'The zone\'s [[delegation]] couldn\'t be looked up.',
    DNSKEY_SIGNATURE: 'The zone\'s [[dnskeys]] aren\'t known to be '
    '[[signed]] correctly on every nameserver.',
    DS_DIGEST_TYPE: 'A [[ds]] has a [[digest]] type that can\'t be checked on '
    'this computer.',
    DS_UNKNOWN: 'The zone\'s [[dss]] couldn\'t be looked up in the '
    '[[parent]].',
    FAMILY_UNREACHABLE: _FAMILY_LEFT_OUT,
    INCOMPLETE: 'Not every nameserver was fully checked at every address. '
    'It isn\'t known whether all of them serve the zone the same way.',
    KEYS_NOT_SHARED: '<<keys_not_shared>>',
    NO_MATCHING_KEY: _CLOSEST + 'that key to sign the zone\'s [[dnskeys]] on '
    'every nameserver.',
    NOT_ANSWERED: 'No nameserver answered enough to tell how the zone is set '
    'up.',
    SHARED_DELEGATION: _SHARED,
    SIGNATURE_UNVERIFIABLE: 'Some [[signatures]] can\'t be checked on this '
    'computer.',
    SOA_SIGNATURE: 'The zone\'s [[soa]] isn\'t known to be [[signed]] '
    'correctly on every nameserver.',
    'nameservers-signed': '<<one_unsigned>>',
    'signature-algorithm': 'Some records are only [[signed]] with an '
    '[[algorithm]] that up-to-date resolvers don\'t use.',
    'signature-validity': '<<signature_valid>>',
}

#: When it isn't known whether resolvers look at this at all.
MAY_CHECK = (
    'It isn\'t known whether the [[parent]] has a [[ds]] that resolvers use. '
    'Those that use one check this and reject the zone\'s answers when they '
    'ask <<listed>>.'
)


def _by_check(problem, more):
    # what it means depends on whether resolvers use a DS record, UNKNOWN is
    # for when that isn't known, whatever the status
    return {
        PROBLEM: f'{problem} {more}',
        WARNING: f'<<no_check>> {more}',
        UNKNOWN: f'{MAY_CHECK} {more}',
    }


_MIXED_SIGNING = (
    'This can happen when more than one DNS provider serves the zone and not '
    'all of them sign it, or while signing is being turned on or off.'
)

#: What a finding says, by its check and code: what was found, and what that
#: means. The latter can differ by the finding's status, or be the one for
#: UNKNOWN when it isn't known whether resolvers use a DS record.
FINDINGS = {
    ('parent-ds', FOUND): ('The [[parent]] has {count} for the zone.', ''),
    ('parent-ds', LOOKUP_FAILED): (
        'The zone\'s [[dss]] couldn\'t be looked up in the [[parent]].',
        'Without them it isn\'t known whether resolvers expect the zone to be '
        '[[signed]]. Try again later.',
    ),
    ('parent-ds', NONE): ('The [[parent]] has no [[ds]] for the zone.', ''),
    ('parent-ds', ZONE_SIGNED): (
        '<<zone_is_signed>>, but the [[parent]] has no [[ds]] for the ' 'zone.',
        'Resolvers only check a zone\'s [[signatures]] when the [[parent]] '
        'has a [[ds]] for it.',
    ),
    ('parent-ds-digest', SUITABLE): (
        'Every [[ds]] in the [[parent]] has a [[digest]] type that '
        'resolvers support.',
        '',
    ),
    ('parent-ds-digest', UNSUITABLE): (
        'The [[parent]] has a [[ds]] with a [[digest]] type that not all '
        'resolvers support.',
        'The types that all [[validating]] are expected to support are '
        'SHA-256 (digest type 2) and SHA-384 (digest type 4).',
    ),
    ('parent-ds-keys', ALL_WORK): (
        'Every [[ds]] in the [[parent]] matches a key that signs the zone\'s '
        '[[dnskeys]].',
        '',
    ),
    ('parent-ds-keys', CANT_TELL): (
        'It isn\'t known whether any [[ds]] in the [[parent]] works.',
        '',
    ),
    ('parent-ds-keys', NO_SEP): (
        'The [[parent]] has a [[ds]] for a key that isn\'t marked for that.',
        'Resolvers don\'t mind, so this alone doesn\'t make anything fail. '
        'The [[sep]] marks the keys that DS records are meant to be for. DNS '
        'providers may change keys without it more often and without notice, '
        'and a [[ds]] stops working when its key is gone.',
    ),
    ('parent-ds-keys', NONE_USABLE): (
        'Up-to-date resolvers don\'t use any [[ds]] that the [[parent]] has.',
        'They treat the zone as if there were none, and accept its answers '
        'without checking them.',
    ),
    ('parent-ds-keys', NONE_WORK): (
        'No [[ds]] in the [[parent]] works <<on any keys>>.',
        'A [[ds]] has to match a key that the zone\'s nameservers serve, and '
        'that key has to sign the zone\'s [[dnskeys]].',
    ),
    ('parent-ds-keys', SOME_DONT_WORK): (
        'The [[parent]] has a [[ds]] that doesn\'t work on at least one '
        'nameserver whose keys were seen.',
        {
            PROBLEM: 'There\'s a nameserver where no [[ds]] with the strongest '
            '[[digest]] type works. Some [[validating]] only use those, and '
            'treat the zone as [[bogus]] when they ask there.',
            WARNING: 'Resolvers only need one that works, so this isn\'t '
            'known to make anything fail.',
        },
    ),
    ('parent-ds-keys', SOME_UNDECIDED): (
        'It isn\'t known whether every [[ds]] in the [[parent]] works.',
        'At least one works on a nameserver<<none_fails>>.',
    ),
    ('delegation', DS_WITHOUT_DELEGATION): (
        'The [[parent]] has a [[ds]] for the zone but no [[ns]].',
        'A [[ds]] only means something next to a [[delegation]], so it has no '
        'effect here.',
    ),
    ('delegation', LOOKUP_FAILED): (
        'The zone\'s [[delegation]] couldn\'t be looked up.',
        'Without it the zone\'s nameservers aren\'t known, so they weren\'t '
        'checked. Try again later.',
    ),
    ('delegation', MATCHES): (
        '<<on every ns>>, the zone\'s own [[ns]] list the same nameservers as '
        'the [[delegation]].',
        '',
    ),
    ('delegation', MISMATCH): (
        'On at least one nameserver, the zone\'s own [[ns]] don\'t '
        'list the same nameservers as the [[delegation]].',
        'Resolvers can use either, so every nameserver that\'s in one of them '
        'has to serve the zone. To make them match, change the nameservers at '
        'your registrar or the NS records in your zone, whichever is out of '
        'date.',
    ),
    ('delegation', NO_APEX_NS): (
        'No nameserver returned any [[ns]] for the zone.',
        'There\'s nothing to compare the [[delegation]] with.',
    ),
    ('delegation', NOT_DELEGATED): (
        'The [[parent]] has no [[ns]] for the zone.',
        'Resolvers find a zone\'s nameservers through these. If you want the '
        'zone to work, set its nameservers at your registrar.',
    ),
    ('delegation', SHARED): (
        'Nameservers of the [[parent]] serve this zone too, so the '
        '[[delegation]] couldn\'t be seen.',
        'They answer with the zone\'s own [[ns]] instead. That\'s common when a '
        'zone is on the same nameservers as its [[parent]], and it isn\'t a '
        'sign of a problem. It limits this check: if the [[parent]] lists '
        'other nameservers for the zone, those weren\'t checked.',
    ),
    ('nameservers-answer', ADDRESSES_UNCHECKED): (
        '<<every asked>> answered, but not at every address.',
        'What\'s served at the other addresses isn\'t fully known.',
    ),
    ('nameservers-answer', ALL_ANSWERED): (
        '<<every asked>> answered at every address.',
        '',
    ),
    ('nameservers-answer', FAMILY_UNREACHABLE): (
        '<<every asked>> answered, but some of their '
        'addresses can\'t be reached from this computer.',
        'They aren\'t part of the result. To check them as well, use a '
        'computer that can reach them.',
    ),
    ('nameservers-answer', NONE_ANSWERED): (
        '<<none_answered>>.',
        '<<they_dont_work>> The check sends DNS queries straight to '
        'each nameserver, on port 53 over UDP and TCP, and some networks '
        'block that.',
    ),
    ('nameservers-answer', NOT_DELEGATED): (
        'No nameservers were checked, because the [[parent]] has none for the '
        'zone.',
        '',
    ),
    ('nameservers-answer', SOME_FAILED): (
        'At least one of the zone\'s nameservers didn\'t answer as it should.',
        'Resolvers that get no answer from it have to try another one, which '
        'makes the zone slower.',
    ),
    ('nameservers-answer', SOME_UNCHECKED): (
        'At least one of the zone\'s nameservers wasn\'t fully checked.',
        'Not everything that it serves is known.',
    ),
    ('nameservers-signed', ALL_SIGNED): (
        'The zone is [[signed]] <<on every checked>>.',
        '',
    ),
    ('nameservers-signed', NONE_SIGNED): (
        '<<zone_isnt_signed>>.',
        {
            PROBLEM: 'The [[ds]] in the [[parent]] tells [[validating]] to '
            'expect a [[signed]] zone. A record or [[signature]] that they '
            'need is missing on each one listed here, so they treat the zone '
            'as [[bogus]] when they ask there.',
            WARNING: '<<no_check>>',
            INFO: '<<as_meant>>',
            UNKNOWN: MAY_CHECK,
        },
    ),
    ('nameservers-signed', NOT_DELEGATED): (
        'Whether the zone is [[signed]] wasn\'t checked, because the '
        '[[parent]] has no nameservers for the zone.',
        '',
    ),
    ('nameservers-signed', SOME_SIGNED): (
        '<<some_signed>>.',
        _by_check(REJECT_THERE, _MIXED_SIGNING),
    ),
    ('chain', CANT_TELL): (
        'It isn\'t known whether the [[chain]] from the [[parent]] to the '
        'zone works for all resolvers.',
        '',
    ),
    ('chain', FAILS): (
        'The [[chain]] from the [[parent]] to the zone is broken on at least '
        'one nameserver.',
        REJECT_BY_DS,
    ),
    ('chain', FAILS_STRONGEST): (
        'The [[chain]] from the [[parent]] to the zone is broken for some '
        'resolvers.',
        'When there are [[dss]] with different [[digest]] types, some '
        'resolvers only use those of the strongest type. There\'s a '
        'nameserver where none of those works, and such resolvers treat the '
        'zone as [[bogus]] when they ask there.',
    ),
    ('chain', NONE_USABLE): (
        'There\'s no [[chain]] from the [[parent]] to the zone.',
        'Up-to-date resolvers don\'t use any [[ds]] that\'s there, so they '
        'accept the zone\'s answers without checking them.',
    ),
    ('chain', NOT_DELEGATED): (
        'The [[chain]] wasn\'t checked, because the [[parent]] has no '
        'nameservers for the zone.',
        '',
    ),
    ('chain', VALIDATES): (
        'The [[chain]] from the [[parent]] to the zone works '
        '<<on every checked>>.',
        '',
    ),
    ('dnskey-signature', CANT_TELL): (
        'It isn\'t known whether the zone\'s [[dnskeys]] are [[signed]] '
        'correctly <<on every signed>>.',
        '',
    ),
    ('dnskey-signature', INVALID): (
        'At least one nameserver has no correct [[signature]] over the '
        'zone\'s [[dnskeys]] by a key that resolvers accept for this.',
        _by_check(
            REJECT_BY_DS,
            'If the zone\'s keys just changed, this can pass by itself. If it '
            'doesn\'t, contact your DNS provider.',
        ),
    ),
    ('dnskey-signature', VALID): (
        'The zone\'s [[dnskeys]] have a correct [[signature]] '
        '<<on every signed>>.',
        '',
    ),
    ('soa-signature', CANT_TELL): (
        'It isn\'t known whether the zone\'s [[soa]] is [[signed]] correctly '
        '<<on every signed>>.',
        '',
    ),
    ('soa-signature', INVALID): (
        'At least one nameserver has no correct [[signature]] over the '
        'zone\'s [[soa]] by a key that resolvers accept for this.',
        _by_check(
            REJECT_THERE,
            'The rest of the zone may have the same problem. If it doesn\'t '
            'pass by itself, contact your DNS provider.',
        ),
    ),
    ('soa-signature', VALID): (
        'The zone\'s [[soa]] has a correct [[signature]] '
        '<<on every signed>>.',
        '',
    ),
    ('signature-algorithm', FORBIDDEN_ALGORITHM): (
        'Some records are only [[signed]] with an [[algorithm]] that '
        'up-to-date resolvers don\'t use, and at least one of those uses '
        'SHA-1, which isn\'t safe any more.',
        {
            PROBLEM: 'The [[ds]] in the [[parent]] tells them to expect '
            f'another one. {REJECT_THERE}',
            WARNING: 'Such [[signatures]] don\'t protect the zone.<<use_13>>',
        },
    ),
    ('signature-algorithm', UNSUPPORTED_ALGORITHM): (
        'Some records are only [[signed]] with an [[algorithm]] that '
        'resolvers aren\'t expected to support.',
        {
            PROBLEM: 'The [[ds]] in the [[parent]] tells them to expect '
            f'another one. {REJECT_THERE}',
            WARNING: 'Such [[signatures]] don\'t protect the zone.<<use_13>>',
        },
    ),
    ('signature-validity', CANT_TELL): (
        'It isn\'t known whether every record that was checked has a '
        '[[signature]] that\'s valid now.',
        '',
    ),
    ('signature-validity', CURRENT): (
        '<<on every signed>>, the [[signatures]] that were checked are valid '
        'now.',
        '',
    ),
    ('signature-validity', EXPIRES_SOON): (
        'Some of the [[signatures]] that were checked expire soon.',
        'DNS providers normally renew them well before that. Check again '
        'before the time that\'s listed, and contact your DNS provider if '
        'they aren\'t renewed. Once one expires and that nameserver has no '
        'other valid one for the same records, resolvers that use a [[ds]] '
        'for the zone reject what it answers.',
    ),
    ('signature-validity', LEFTOVER): (
        'The zone has [[signatures]] that aren\'t valid now next to ones that '
        'are.',
        'Resolvers only need one that\'s valid, so this alone does no harm.',
    ),
    ('signature-validity', NOT_CURRENT): (
        'At least one nameserver has records without a [[signature]] that\'s '
        'valid now by a key that resolvers accept for this.',
        _by_check(
            REJECT_BY_DS,
            'Make sure that this computer\'s clock is right first. DNS '
            'providers normally renew signatures before they expire, so if it '
            'is, contact yours.',
        ),
    ),
    ('signature-validity', SOME_CURRENT): (
        'The [[signatures]] that are known to be correct are valid now.',
        'There are records without one that\'s known to be, see the other '
        'results.',
    ),
    ('dnskey-provider', CANT_TELL): (
        'The served [[dnskeys]] weren\'t compared with the keys that your DNS '
        'provider has, because those couldn\'t be looked up.',
        '',
    ),
    ('dnskey-provider', DIFFERENT): (
        'At least one nameserver doesn\'t have the same keys as your DNS '
        'provider.',
        'That\'s normal for a short time after signing is turned on or the '
        'zone\'s keys change. If it lasts, some nameservers may belong to '
        'another DNS provider or not get updates.',
    ),
    ('dnskey-provider', CANT_COMPARE): (
        'It isn\'t known whether the nameservers serve the same [[dnskeys]] as '
        'your DNS provider has.',
        'For at least one key it only reports a [[ds]] with a [[digest]] type '
        'that can\'t be checked on this computer.',
    ),
    ('dnskey-provider', KEYS_NOT_REPORTED): (
        'The served [[dnskeys]] weren\'t compared with the keys that your DNS '
        'provider has, because it doesn\'t report them to octoDNS.',
        'Some providers don\'t. The other checks don\'t need it.',
    ),
    ('dnskey-provider', SAME): (
        '<<on every keys>>, the keys are the same as at your DNS provider, as '
        'far as that reports them.',
        '',
    ),
    ('dnskey-consistent', DIFFERENT): (
        '<<keys_served>>',
        'That\'s normal for a short time after the zone\'s keys change. If '
        'it lasts, some nameservers may not get updates, or more than one DNS '
        'provider may sign the zone.',
    ),
    ('dnskey-consistent', SAME): (
        'The [[dnskeys]] are the same <<on every signed>>.',
        '',
    ),
    ('dnskey-unusable', UNUSABLE_KEYS): (
        'At least one nameserver serves a [[dnskey]] that\'s malformed.',
        'Resolvers ignore it, so it does no harm unless something depends on '
        'that key. It\'s a mistake that your DNS provider can fix.',
    ),
}
#: For ``some-dont-work`` when none is known not to work, there's only one that
#: isn't used.
SOME_UNUSED = (
    'The [[parent]] has a [[ds]] that up-to-date resolvers don\'t use.'
)
#: For ``nameservers-answer`` when none answered: when there was no address to
#: ask, when the time ran out for all of them, and when at least one did answer
#: but not for the zone.
NO_ADDRESSES = (
    'None of the nameservers that are known for the zone could be asked, '
    'because none of their addresses are known.',
    'Whether they work isn\'t known. Try again later.',
)
NOT_FINISHED = (
    'Checking the zone\'s nameservers wasn\'t finished.',
    'The time for checking the zone ran out first, so what they serve isn\'t '
    'known. Try again later.',
)
NONE_SERVES = (
    '<<none_answered>> for the zone.',
    'At least one can be reached, but says that it doesn\'t serve the zone or '
    'can\'t. <<none_serves>>',
)
TIME_RAN_OUT = 'The time for checking the zone ran out.'
DELEGATION_ERROR = 'The error was: {error}.'
NAME_DOESNT_EXIST = (
    'The nameservers of {parent} say that the zone\'s name doesn\'t exist.'
)
#: When all of the nameservers' IPv4 or IPv6 addresses are.
NO_ROUTE_TO_FAMILY = (
    'None of the {family} addresses that are known for the nameservers can be '
    'reached from this computer. It may have no {family} connection.'
)

#: What's up with a DS record wherever it is.
DS_REASONS = {
    FORBIDDEN_ALGORITHM: '{Ds} isn\'t used by up-to-date resolvers. It\'s for '
    'a key with [[algorithm]] {ds_algorithm}, which uses SHA-1 and isn\'t '
    'safe any more.',
    SHA1_DIGEST: '{Ds} has a SHA-1 [[digest]], which isn\'t safe any more.',
    SUPERSEDED_DIGEST_TYPE: '{Ds} isn\'t used by up-to-date resolvers. It has '
    'a SHA-1 [[digest]], and they ignore those next to a [[ds]] with a '
    'stronger one.',
    UNKNOWN_DIGEST_TYPE: '{Ds} can\'t be checked on this computer. It has '
    '[[digest]] type {ds_digest_type}, which some resolvers may use.',
    UNSUPPORTED_ALGORITHM: '{Ds} isn\'t used by up-to-date resolvers. It\'s '
    'for a key with [[algorithm]] {ds_algorithm}, which they aren\'t expected '
    'to support.',
}

#: What the others are going by all servers whose keys were seen, before where
#: that's so. What's so on all of them says whether there may be more.
DS_WORKS = '{Ds} works <<on every keys>>.'
#: On some, and is known not to on others. By whether it differs between the
#: addresses of one nameserver.
DS_WORKS_ON_SOME = {
    False: '{Ds} works on at least one nameserver, but not on all of them.',
    # the same nameserver can be among both
    True: '{Ds} works for at least one address, but not for all of them.',
}
#: On some, and may on the others, the same way.
DS_KNOWN_ON_SOME = {
    False: '{Ds} is only known to work on some nameservers.',
    True: '{Ds} is only known to work at some addresses.',
}
#: On none that it's known of, but it may.
DS_MAY_WORK = '{Ds} may work.'
DS_FAILS = '{Ds} doesn\'t work <<on any keys>>.'
#: Only when that's known of all nameservers.
DS_WRONG = '{Ds} is wrong.'
DS_NO_KEY = (
    f'{DS_FAILS} It\'s for a key with [[tag]] {{ds_tag}} and [[algorithm]] '
    '{ds_algorithm}, which may be an old one, or one at another DNS provider.'
)

#: What a DS record is on each of the {servers} whose keys were seen, {keys}
#: are theirs.
DS_ON_SERVERS = {
    DIGEST_MISMATCH: 'A key with that [[tag]] and [[algorithm]] is served by '
    '{servers}, but the record\'s [[digest]] doesn\'t match that key.',
    KEY_DOESNT_SIGN: 'It matches the key with [[tag]] {keys}, but that key '
    'doesn\'t sign the zone\'s [[dnskeys]] on {servers}.',
    KEY_MISMATCH: 'Its [[digest]] is that of the key with [[tag]] {keys} and '
    '[[algorithm]] {key_algorithm} on {servers}, but the record says [[tag]] '
    '{ds_tag} and [[algorithm]] {ds_algorithm}.',
    KEY_UNUSABLE: 'It matches the key with [[tag]] {keys} on {servers}, but '
    'resolvers don\'t use that key because {problem}.',
    NO_DNSKEY: 'No keys are served by {servers}.',
    NO_MATCHING_KEY: 'Its key isn\'t served by {servers}.',
    NO_SEP: 'It matches the key with [[tag]] {keys}, which signs the zone\'s '
    '[[dnskeys]] on {servers}. That key doesn\'t have the [[sep]].',
    NOT_CHECKED: 'It matches the key with [[tag]] {keys}, but there are too '
    'many [[signatures]], or keys with that [[tag]], to check whether that key '
    'signs the zone\'s [[dnskeys]] on {servers}.',
    SIGNATURE_INVALID: 'It matches the key with [[tag]] {keys}, but that '
    'key\'s [[signature]] over the zone\'s [[dnskeys]] is wrong on {servers}.',
    SIGNATURE_NOT_CURRENT: 'It matches the key with [[tag]] {keys}, but that '
    'key\'s [[signature]] over the zone\'s [[dnskeys]] isn\'t valid now on '
    '{servers}.',
    UNVERIFIABLE: 'It matches the key with [[tag]] {keys} on {servers}, but '
    'that key\'s [[signature]] can\'t be checked on this computer.',
    WORKS: 'It matches the key with [[tag]] {keys}, which signs the zone\'s '
    '[[dnskeys]] on {servers}.',
}
#: The same for the ones whose keys weren't seen, or not at every address.
DS_UNSEEN = 'It isn\'t known whether it works on {servers}, because {why}.'
KEY_UNSEEN = 'its keys weren\'t seen'
KEYS_UNSEEN = 'their keys weren\'t seen'
KEYS_NOT_ALL_SEEN = 'not all of the keys there were seen'

#: Why resolvers don't use a key.
KEY_PROBLEMS = {
    BAD_PROTOCOL: 'its protocol field is wrong',
    EMPTY_KEY: 'it\'s empty',
    FORBIDDEN_ALGORITHM: 'its [[algorithm]] uses SHA-1, which isn\'t safe any '
    'more',
    NOT_ZONE_KEY: 'it isn\'t marked as a key for signing zones',
    REVOKED: 'it\'s marked as revoked',
    UNSUPPORTED_ALGORITHM: 'they aren\'t expected to support its '
    '[[algorithm]]',
}
KEY_UNUSED = (
    '{Servers}: resolvers don\'t use the key with [[tag]] {keys} because '
    '{problem}.'
)
#: A key that only one side has.
PROVIDER_KEY_REASONS = {
    NOT_REPORTED: '{Servers}: the key with [[tag]] {keys} is served, but your '
    'DNS provider doesn\'t report it.',
    NOT_SERVED: '{Servers}: the key with [[tag]] {keys} isn\'t served, but '
    '{provider} reports it.',
    UNKNOWN_DIGEST_TYPE: '{Servers}: a key with [[tag]] {keys} is served, but '
    'it isn\'t known whether it\'s the one that {provider} reports.',
}
#: A provider, by its name in the config, whose keys aren't known.
PROVIDER_ERROR = 'Looking up the keys at {provider} failed ({error}).'
PROVIDER_NOT_REPORTING = '{provider} didn\'t report any keys for the zone.'
KEYS_SERVED = '{Servers}: keys with [[tag]] {keys}.'

_TOO_MANY = (
    'there are too many [[signatures]], or too many keys with the same [[tag]], '
    'to check them all'
)
_SIGNATURE = {
    INVALID: '{Servers}: no [[signature]] by a key that resolvers accept for '
    'this is correct.',
    NO_KEY: '{Servers}: there\'s no [[signature]] by a key that resolvers '
    'accept for this.',
    NOT_CHECKED: f'{{Servers}}: {_TOO_MANY}.',
    UNVERIFIABLE: '{Servers}: a [[signature]] can\'t be checked on this '
    'computer.',
}
_UNSIGNED = (
    'the zone isn\'t fully [[signed]] there: a [[dnskey]], the [[soa]] or one '
    'of their [[signatures]] is missing'
)
#: What's up with servers, by check and reason.
SERVER_REASONS = {
    'chain': {
        CHECK_LIMIT: f'{{Servers}}: {_TOO_MANY}.',
        DNSKEY_SIGNATURE: '{Servers}: a [[ds]] matches a key, but no key that '
        'one matches has a [[signature]] over the zone\'s [[dnskeys]] that\'s '
        'correct and valid now.',
        DS_DIGEST_TYPE: '{Servers}: there\'s a [[ds]] with a [[digest]] type '
        'that can\'t be checked on this computer.',
        NO_MATCHING_KEY: '{Servers}: no usable key matches a [[ds]] that '
        'resolvers use.',
        NOT_ANSWERED: '{Servers}: there aren\'t enough answers to tell.',
        SIGNATURE_UNVERIFIABLE: '{Servers}: a [[signature]] can\'t be '
        'checked on this computer.',
        SOA_SIGNATURE: '{Servers}: the zone\'s [[soa]] has no [[signature]] '
        'by a usable key that\'s correct and valid now.',
        UNSIGNED: f'{{Servers}}: {_UNSIGNED}.',
    },
    'dnskey-signature': _SIGNATURE,
    'nameservers-signed': {
        DNSKEY_UNSIGNED: '{Servers}: the [[dnskeys]] have no [[signature]].',
        NO_DNSKEY: '{Servers}: there are no [[dnskeys]].',
        NO_SOA: '{Servers}: there\'s no [[soa]].',
        SOA_UNSIGNED: '{Servers}: the [[soa]] has no [[signature]].',
    },
    'soa-signature': _SIGNATURE,
}
#: For ``chain``, on servers that are only known to fail with the DS records of
#: the strongest digest type. The other reasons don't depend on those.
STRONGEST_REASONS = {
    DNSKEY_SIGNATURE: '{Servers}: a [[ds]] of the strongest [[digest]] type '
    'matches a key, but no key that one matches has a [[signature]] over the '
    'zone\'s [[dnskeys]] that\'s correct and valid now.',
    NO_MATCHING_KEY: '{Servers}: no usable key matches a [[ds]] of the '
    'strongest [[digest]] type.',
}

#: What's up with nameservers.
NAMESERVER_REASONS = {
    LAME: '{Servers}: didn\'t answer for the zone ({error}).',
    NAMESERVER_ERROR: 'Nameserver {name}: not every address may have been '
    'checked ({error}).',
    NO_ANSWER: '{Servers}: at least one query got no usable answer '
    '({error}).',
    NOT_ON_ALL: 'Nameserver {name} is in the [[delegation]], but '
    '<<not_on_all>>. It\'s in those on {servers}.',
    ONLY_AT_PARENT: 'Nameserver {name} is in the [[delegation]], but not in '
    'the zone\'s own NS records <<on any ns>>.',
    ONLY_IN_ZONE: 'Nameserver {name} isn\'t in the [[delegation]], but it\'s '
    'in the zone\'s own NS records on {servers}.',
    UNCHECKED: '{Servers}: not fully checked ({error}).',
    UNREACHABLE: '{Servers}: can\'t be reached from this computer ({error}).',
}

#: For NAMESERVER_ERROR when none of its addresses were asked. Only the error
#: says why: there are none, they couldn't be looked up, or there are too many
#: nameservers and nothing was looked up.
NAMESERVER_NOT_CHECKED = 'Nameserver {name} wasn\'t checked ({error}).'

_SIGNATURE_BY = (
    '{Servers}: the [[signature]] over the {rdtype} by the key with [[tag]] '
    '{keys} '
)
#: What's up with a signature.
SIGNATURE_REASONS = {
    CURRENT: _SIGNATURE_BY + 'is valid until {expiration}.',
    EXPIRED: _SIGNATURE_BY + 'expired at {expiration}.',
    EXPIRES_SOON: _SIGNATURE_BY + 'expires at {expiration}.',
    FORBIDDEN_ALGORITHM: _SIGNATURE_BY + 'is made with algorithm '
    '{algorithm}.',
    NOT_YET_VALID: _SIGNATURE_BY + 'is only valid from {inception}.',
    PERIOD_TOO_LONG: _SIGNATURE_BY + 'is never valid, because the time from '
    '{inception} to {expiration} is too long.',
    UNSUPPORTED_ALGORITHM: _SIGNATURE_BY + 'is made with algorithm '
    '{algorithm}.',
}

#: Whether DS records can be published as a zone's first, what that means.
FIRST_DS_GO = (
    'You can publish {these} in the [[parent]], usually through your '
    'registrar. The zone is ready for it <<on every checked>>.',
    'Once {ones} published, [[validating]] check the zone\'s '
    '[[signatures]] and refuse forged answers. From then on the zone has to '
    'stay [[signed]], or it stops working for people who use those resolvers.',
)
FIRST_DS_BLOCKED = (
    'The zone isn\'t known to be ready for a [[ds]] in the [[parent]] yet.',
    'If one is published before this is sorted out, the zone may stop working '
    'for people who use [[validating]].',
)
#: When there's no DS record because the zone isn't signed.
FIRST_DS_UNSIGNED = (
    '<<zone_isnt_signed>>, so there\'s no [[ds]] to publish yet.',
    'If one is published before the zone is [[signed]], the zone may stop '
    'working for people who use [[validating]].',
)
#: When what's in the way is that the delegation can't be seen, which isn't
#: something to sort out, and at most that DS records aren't known.
FIRST_DS_SHARED = (
    'This check can\'t confirm that the zone is ready for a [[ds]] in the '
    '[[parent]].',
    '<<nothing_else>>Compare the [[ns]] that the [[parent]] has for the zone, '
    'usually set at your registrar, with the zone\'s own. Nameservers that '
    'only the [[parent]] has weren\'t checked.',
)
#: When the zone is signed and nothing's known to be in the way, but there was
#: no DS record to look at.
FIRST_DS_NOT_GIVEN = (
    'It isn\'t known whether the zone is ready for a [[ds]] in the [[parent]].',
    'That depends on the [[ds]] that would be published.',
)

#: What's in the way of a first DS record.
BLOCKERS = {
    ALGORITHM_NOT_SIGNED: '{Servers}: the zone\'s [[soa]] has no '
    '[[signature]] with [[algorithm]] {ds_algorithm}, the one of {ds}, that\'s '
    'correct and valid now. Resolvers that only support that algorithm would '
    'reject the zone.',
    CHECK_LIMIT: f'{{Servers}}: {_TOO_MANY}.',
    DELEGATION_UNKNOWN: 'The zone\'s [[delegation]] couldn\'t be looked up, '
    'so its nameservers weren\'t checked.',
    DNSKEY_SIGNATURE: '{Servers}: {ds} matches a key, but that key has no '
    '[[signature]] over the zone\'s [[dnskeys]] that\'s correct and valid '
    'now.',
    DS_UNKNOWN: 'It isn\'t known whether the [[parent]] already has a '
    '[[ds]], because the lookup failed.',
    EXPIRES_SOON: '{Servers}: a [[signature]] that {ds} depends on expires '
    'soon. Wait until your DNS provider renews it.',
    FORBIDDEN_ALGORITHM: '{Ds} is for a key with [[algorithm]] '
    '{ds_algorithm}. That uses SHA-1, which isn\'t safe any more, and '
    'up-to-date resolvers don\'t use it.',
    INCOMPLETE: 'Not every nameserver was fully checked at every address. If '
    'one of the others doesn\'t serve the zone [[signed]] with the same keys, '
    'a [[ds]] can break the zone there.',
    KEYS_NOT_SHARED: '{Servers}: the zone\'s [[soa]] has no [[signature]] '
    'that\'s known to be good with the keys on {keys_from}. Resolvers may '
    'keep the keys from there and use them for answers from here.',
    NO_CANDIDATES: '<<provider_shows>>',
    NO_MATCHING_KEY: '{Servers}: no usable key matches {ds}.',
    NOT_ANSWERED: '{Servers}: there aren\'t enough answers to tell whether a '
    '[[ds]] works there.',
    NOT_DELEGATED: 'The [[parent]] has no [[ns]] for the zone. A [[ds]] has '
    'no effect without them.',
    SHA1_DIGEST: '{Ds} has a SHA-1 [[digest]], which isn\'t safe any '
    'more.<<use_sha256>>',
    SHARED_DELEGATION: _SHARED,
    SIGNATURE_UNVERIFIABLE: '{Servers}: a [[signature]] that {ds} depends on '
    'can\'t be checked on this computer.',
    UNKNOWN_DIGEST_TYPE: '{Ds} has [[digest]] type {ds_digest_type}, which '
    'can\'t be checked on this computer.<<use_sha256>>',
    UNSIGNED: f'{{Servers}}: {_UNSIGNED}. With a [[ds]], [[validating]] that '
    'ask there reject the zone.',
    UNSUPPORTED_ALGORITHM: '{Ds} is for a key with [[algorithm]] '
    '{ds_algorithm}, which resolvers aren\'t expected to support.',
}
#: Added when it's about using the keys that other servers serve.
WITH_KEYS_FROM = (
    'That\'s for resolvers that keep the keys from {keys_from} and use them '
    'for answers from here.'
)
#: Added to KEYS_NOT_SHARED when it's only so for the algorithm of a DS record.
FOR_ALGORITHM = 'It takes one with [[algorithm]] {ds_algorithm} for {ds}.'

#: What's filled in or put around that.
AND = 'and'
NAMESERVER = 'nameserver'
NAMESERVERS = 'nameservers'
DS_RECORD = 'the DS record {record}'
#: By whether there's only one.
DS_COUNT = {False: '{count} DS records', True: '{count} DS record'}
THESE = {False: 'these DS records', True: 'this DS record'}
ONES = {False: 'one is', True: 'it\'s'}
ERROR_UNKNOWN = 'the reason isn\'t known'
#: For something that has no text, which tests see to that there isn't.
MISSING = 'There\'s no explanation for this: {key}.'

#: What a provider has in the way of it, by the provider's name in the config.
PROVIDER_BLOCKERS = {
    IN_PROGRESS: 'Your DNS provider {provider} isn\'t ready for a [[ds]], it\'s '
    'still changing how it signs the zone.',
    KEYS_NOT_IN_USE: 'Your DNS provider {provider} reports no key that\'s ready '
    'for a [[ds]]. The key has to be in use for signing at every provider that '
    'has it.',
    KEYS_WITHOUT_DS: 'Your DNS provider {provider} reports no key that '
    'octoDNS has a [[ds]] for.',
    PROVIDER_FAILED: 'It isn\'t known whether your DNS provider {provider} is '
    'ready for a [[ds]], because looking that up failed ({error}).',
    NOT_READY: 'Your DNS provider {provider} isn\'t ready for a [[ds]].',
    NOT_SIGNING: 'Your DNS provider {provider} isn\'t ready for a [[ds]], it '
    'doesn\'t sign the zone.',
    SIGNING_UNKNOWN: 'It isn\'t known whether your DNS provider {provider} is '
    'ready for a [[ds]], because it doesn\'t tell whether it signs the zone.',
    SEVERAL_SIGNERS: 'More than one DNS provider can sign the zone '
    '({provider}). octoDNS doesn\'t coordinate keys between providers, so it '
    'gives no [[ds]] for that.',
    WITHDRAWING: 'Your DNS provider {provider} isn\'t ready for a [[ds]], it '
    'has asked the [[parent]] to withdraw the zone\'s [[dss]].',
}
#: The heading of a first DS record's part, by whether it's a go.
FIRST_DS_TITLES = {False: 'First DS: no go', True: 'First DS: go'}
#: The status of a zone that something went wrong with.
ZONE_NOT_CHECKED = 'Not checked'
#: What went wrong when a zone that's named isn't there, and it could be one of a
#: dynamic zone that can't be expanded.
NOT_FOUND = (
    'Requested zone "{zone}" not found in config. It may be one that a dynamic '
    'zone stands for, {dynamic} or a later one, and {dynamic} couldn\'t be '
    'expanded: {error}'
)
#: The same for the source zone of an alias zone.
SOURCE_NOT_FOUND = (
    'Source zone "{zone}" of the alias zone not found in config. It may be one '
    'that a dynamic zone stands for, {dynamic} or a later one, and {dynamic} '
    'couldn\'t be expanded: {error}'
)
#: What went wrong for a zone whose name can't be one.
CONFIG_NAMELESS = 'The config has a zone without a name'
LISTED_NAMELESS = 'The source {source} lists a zone without a name'
LISTED_INVALID = 'The source {source} lists {name}, that\'s no name of a zone'
LISTED_NOT_TEXT = (
    'The source {source} lists {value}, that isn\'t text, so it\'s no name of a '
    'zone'
)
#: What's shown in place of the name of one without any.
NAMELESS = '""'
#: What went wrong for a dynamic zone after one like that.
NOT_EXPANDED = (
    'Not expanded, because the dynamic zone {dynamic} comes before it and '
    'couldn\'t be: {error}'
)
#: What went wrong when a DS record can't be read, and where that one is from.
INVALID_RECORD = (
    'the {type} record "{record}" from {origin} isn\'t valid: {error}'
)
FROM_PARENT = 'the parent zone'
FROM_PROVIDER = 'your DNS provider ({provider})'
#: After all zones, how many have which status.
ZONES_CHECKED = 'Zones: {found}.'
NO_ZONES = (
    'There are no zones to check. None in the config have dnssec.enabled set '
    'to true. To check others, name them.'
)
