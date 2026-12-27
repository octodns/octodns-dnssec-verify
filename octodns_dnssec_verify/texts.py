#
# The words that explain has for what the other modules find. A [[term]] stands
# for one of the TERMS, {these} are filled in by explain.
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
    SUITABLE,
    UNSUITABLE,
    UNUSABLE_KEYS,
    WARNING,
    WORKS,
    WORKS_ON_SOME,
    ZONE_SIGNED,
)
from .observe import LAME, NO_ANSWER, UNCHECKED, UNREACHABLE
from .provider import KEYS_NOT_REPORTED, NOT_REPORTED, NOT_SERVED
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
    'digests': ('digests', 'digest'),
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
        'The zone one level up from yours, for example com. for '
        'example.com.',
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
        'and public DNS services run them.',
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

#: What a verdict says, by its status and its first reason. Without one for that
#: reason it's the one for None, and all of its reasons are in the details.
VERDICTS = {
    (UNDELEGATED, None): 'The [[parent]] has no [[ns]] for the zone, so '
    'resolvers can\'t find its nameservers.',
    (UNDELEGATED, DS_WITHOUT_DELEGATION): 'The [[parent]] has a [[ds]] for '
    'the zone but no [[ns]], so resolvers can\'t find its nameservers.',
    (BROKEN, FAILS_ON_ALL): '[[validating]] reject the zone\'s answers from '
    'every nameserver that answered, so the zone doesn\'t work for people who '
    'use those resolvers.',
    (BROKEN, FAILS_ON_SOME): '[[validating]] reject the zone\'s answers from '
    'some of its nameservers, so the zone fails some of the time for people '
    'who use those resolvers.',
    (BROKEN, STRONGEST_FAILS): 'Some [[validating]] only use the strongest '
    'kind of [[ds]]. They reject the zone\'s answers from at least one of its '
    'nameservers, so the zone fails for people who use those resolvers.',
    (UNVERIFIED, DELEGATION_UNKNOWN): 'The zone\'s [[delegation]] couldn\'t '
    'be looked up, so its nameservers weren\'t checked.',
    (UNVERIFIED, DS_UNKNOWN): 'The zone\'s [[dss]] couldn\'t be looked up in '
    'the [[parent]], so it isn\'t known whether resolvers check the zone\'s '
    '[[signatures]].',
    (UNVERIFIED, NOT_ANSWERED): 'There aren\'t enough answers from the '
    'zone\'s nameservers to tell how it\'s set up.',
    (UNVERIFIED, DS_DIGEST_TYPE): 'The [[parent]] has a [[ds]] with a kind '
    'of [[digest]] that can\'t be checked here, so it isn\'t known whether '
    'all [[validating]] accept the zone.',
    (UNVERIFIED, SIGNATURE_UNVERIFIABLE): 'Some of the zone\'s '
    '[[signatures]] can\'t be checked on this computer, so it isn\'t known '
    'whether [[validating]] accept the zone.',
    (UNVERIFIED, CHECK_LIMIT): 'The zone has too many [[signatures]] to '
    'check them all. Resolvers have limits too, so it isn\'t known whether '
    'they all accept the zone.',
    (SECURE, None): 'The zone is [[signed]], and [[validating]] accept it '
    'from all of its nameservers.',
    (SECURE, UNUSABLE_DS): 'The zone is [[signed]], and [[validating]] accept '
    'it from all of its nameservers. The [[parent]] also has a [[ds]] that '
    'up-to-date resolvers don\'t use.',
    (UNVERIFIED, INCOMPLETE): '[[validating]] accept the zone from every '
    'nameserver that answered, but not every nameserver could be checked.',
    (
        UNVERIFIED,
        SHARED_DELEGATION,
    ): '[[validating]] accept the zone from every '
    'nameserver that was checked, but the [[parent]] may list others.',
    (UNVERIFIED, KEYS_NOT_SHARED): '[[validating]] accept the zone from each '
    'nameserver on its own, but may reject it when they get answers from more '
    'than one of them.',
    (PENDING, None): 'The zone is [[signed]], but the [[parent]] has no '
    '[[ds]] for it, so resolvers don\'t check the [[signatures]].',
    (INSECURE, NO_DS): 'The zone isn\'t [[signed]], so resolvers accept its '
    'answers without checking them. It works like any zone without DNSSEC.',
    (INSECURE, NO_USABLE_DS): 'Up-to-date resolvers don\'t use any [[ds]] '
    'that the [[parent]] has, so they accept the zone\'s answers without '
    'checking them.',
}

_SHARED = (
    'Some nameservers of the [[parent]] serve this zone too, and it isn\'t '
    'known whether all of them do. Any others may list different nameservers '
    'for it, which weren\'t checked.'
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
    ALGORITHM_NOT_SIGNED: _CLOSEST + 'the zone\'s [[soa]] to be [[signed]] '
    'with [[algorithm]] {closest_algorithm} on every nameserver, by a key '
    'that all of them serve. Some resolvers only support that one.',
    CHECK_LIMIT: 'There are too many [[signatures]] to check them all.',
    DELEGATION_UNKNOWN: 'The zone\'s [[delegation]] couldn\'t be looked up.',
    DNSKEY_SIGNATURE: 'The zone\'s [[dnskeys]] aren\'t known to be '
    '[[signed]] correctly on every nameserver.',
    DS_DIGEST_TYPE: 'A [[ds]] has a kind of [[digest]] that can\'t be checked '
    'here.',
    DS_UNKNOWN: 'The zone\'s [[dss]] couldn\'t be looked up in the '
    '[[parent]].',
    FAMILY_UNREACHABLE: _FAMILY_LEFT_OUT,
    INCOMPLETE: 'Not every nameserver was fully checked at every address. '
    'What the others serve isn\'t known.',
    KEYS_NOT_SHARED: 'Not every nameserver serves the keys that the others '
    'sign with. Resolvers may keep the keys from one nameserver and use them '
    'for answers from another.',
    NO_MATCHING_KEY: _CLOSEST + 'that key to sign the zone\'s [[dnskeys]] on '
    'every nameserver.',
    NOT_ANSWERED: 'No nameserver answered enough to tell how the zone is set '
    'up.',
    SHARED_DELEGATION: _SHARED,
    SIGNATURE_UNVERIFIABLE: 'Some [[signatures]] can\'t be checked on this '
    'computer.',
    SOA_SIGNATURE: 'The zone\'s [[soa]] isn\'t known to be [[signed]] '
    'correctly on every nameserver.',
    'nameservers-signed': 'Not every nameserver serves the zone [[signed]].',
    'signature-algorithm': 'Some records are only [[signed]] with an '
    '[[algorithm]] that up-to-date resolvers don\'t use.',
    'signature-validity': 'Not every record is known to have a [[signature]] '
    'that\'s valid now and for a while.',
}

_BOGUS = '[[validating]] that ask there treat the zone as [[bogus]].'
_NO_CHECK = (
    'Resolvers don\'t check this as long as the [[parent]] has no [[ds]] that '
    'they use, so nothing fails because of it now.'
)

#: What a finding says, by its check and code: what was found, and what that
#: means, which can differ by the finding's status.
FINDINGS = {
    ('parent-ds', FOUND): ('The [[parent]] has {count} for the zone.', ''),
    ('parent-ds', LOOKUP_FAILED): (
        'The zone\'s [[dss]] couldn\'t be looked up in the [[parent]].',
        'Without them it isn\'t known whether resolvers expect the zone to be '
        '[[signed]]. Try again later.',
    ),
    ('parent-ds', NONE): ('The [[parent]] has no [[ds]] for the zone.', ''),
    ('parent-ds', ZONE_SIGNED): (
        'The zone is [[signed]], but the [[parent]] has no [[ds]] for it.',
        'Resolvers only check a zone\'s [[signatures]] when the [[parent]] '
        'has a [[ds]] for it.',
    ),
    ('parent-ds-digest', SUITABLE): (
        'Every [[ds]] in the [[parent]] has a kind of [[digest]] that '
        'resolvers support.',
        '',
    ),
    ('parent-ds-digest', UNSUITABLE): (
        'The [[parent]] has a [[ds]] with a kind of [[digest]] that isn\'t '
        'suitable any more.',
        'The kinds that all [[validating]] are expected to use are SHA-256 '
        '(digest type 2) and SHA-384 (digest type 4).',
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
        'No [[ds]] in the [[parent]] works.',
        'A [[ds]] has to match a key that the zone\'s nameservers serve, and '
        'that key has to sign the zone\'s [[dnskeys]].',
    ),
    ('parent-ds-keys', SOME_DONT_WORK): (
        'The [[parent]] has a [[ds]] that doesn\'t work, or not on every '
        'nameserver.',
        {
            PROBLEM: 'There\'s a nameserver where no [[ds]] with the strongest '
            'kind of [[digest]] works. Some [[validating]] only use those, and '
            'treat the zone as [[bogus]] when they ask there.',
            WARNING: 'Resolvers only need one that works, so this isn\'t '
            'known to make anything fail.',
        },
    ),
    ('parent-ds-keys', SOME_UNDECIDED): (
        'It isn\'t known whether every [[ds]] in the [[parent]] works on '
        'every nameserver.',
        'At least one works, and none is known to be wrong.',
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
        'The [[delegation]] and the zone\'s own [[ns]] have the same '
        'nameservers.',
        '',
    ),
    ('delegation', MISMATCH): (
        'The [[delegation]] and the zone\'s own [[ns]] have different '
        'nameservers.',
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
        'All nameservers of the [[parent]] that were found serve this zone '
        'too, so no separate [[delegation]] was seen.',
        'They answer with the zone\'s own [[ns]] instead.',
    ),
    ('delegation', SHARED_UNSEEN): (
        'Some nameservers of the [[parent]] serve this zone too, so the '
        '[[delegation]] couldn\'t be seen.',
        'Those answer with the zone\'s own [[ns]] instead. Any others may list '
        'different nameservers for the zone, which weren\'t checked.',
    ),
    ('nameservers-answer', ADDRESSES_UNCHECKED): (
        'Every nameserver answered, but not at every address.',
        'What\'s served at the other addresses isn\'t known.',
    ),
    ('nameservers-answer', ALL_ANSWERED): (
        'Every nameserver answered at every address.',
        '',
    ),
    ('nameservers-answer', FAMILY_UNREACHABLE): (
        'Every nameserver answered, but some of their addresses can\'t be '
        'reached from this computer.',
        'They aren\'t part of the result. To check them as well, use a '
        'computer that can reach them.',
    ),
    ('nameservers-answer', NONE_ANSWERED): (
        'None of the zone\'s nameservers answered.',
        'Either they don\'t work, and then the zone doesn\'t either, or this '
        'computer can\'t reach them. The check sends DNS queries straight to '
        'each nameserver, on port 53 over UDP and TCP, and some networks '
        'block that.',
    ),
    ('nameservers-answer', NOT_DELEGATED): (
        'No nameservers were checked, because the [[parent]] has none for the '
        'zone.',
        '',
    ),
    ('nameservers-answer', SOME_FAILED): (
        'Some of the zone\'s nameservers didn\'t answer as they should.',
        'Resolvers that ask one of these have to try another one, which makes '
        'the zone slower.',
    ),
    ('nameservers-answer', SOME_UNCHECKED): (
        'Some of the zone\'s nameservers weren\'t fully checked.',
        'What they serve isn\'t known.',
    ),
    ('nameservers-signed', ALL_SIGNED): (
        'Every nameserver that answered serves the zone [[signed]].',
        '',
    ),
    ('nameservers-signed', NONE_SIGNED): (
        'No nameserver that answered serves the zone [[signed]].',
        {
            PROBLEM: 'The [[ds]] in the [[parent]] tells [[validating]] to '
            'expect [[signatures]]. They don\'t find any, so they treat the '
            'zone as [[bogus]].',
            WARNING: _NO_CHECK,
            INFO: 'That\'s how a zone without DNSSEC is meant to be.',
        },
    ),
    ('nameservers-signed', NOT_DELEGATED): (
        'Whether the zone is [[signed]] wasn\'t checked, because the '
        '[[parent]] has no nameservers for it.',
        '',
    ),
    ('nameservers-signed', SOME_SIGNED): (
        'Some nameservers serve the zone [[signed]] and others don\'t.',
        {
            PROBLEM: _BOGUS + ' This happens when more than one DNS provider '
            'serves the zone and not all of them sign it, or while signing is '
            'being turned on or off.',
            WARNING: _NO_CHECK + ' This happens when more than one DNS '
            'provider serves the zone and not all of them sign it, or while '
            'signing is being turned on or off.',
        },
    ),
    ('chain', CANT_TELL): (
        'It isn\'t known whether the [[chain]] from the [[parent]] to the '
        'zone works for all resolvers.',
        '',
    ),
    ('chain', FAILS): (
        'The [[chain]] from the [[parent]] to the zone is broken.',
        _BOGUS,
    ),
    ('chain', FAILS_STRONGEST): (
        'The [[chain]] from the [[parent]] to the zone is broken for some '
        'resolvers.',
        'When there are [[dss]] with different kinds of [[digests]], some '
        'resolvers only use those of the strongest kind. There\'s a '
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
        'The [[chain]] from the [[parent]] to the zone works.',
        '',
    ),
    ('dnskey-signature', CANT_TELL): (
        'It isn\'t known whether the zone\'s [[dnskeys]] are [[signed]] '
        'correctly.',
        '',
    ),
    ('dnskey-signature', INVALID): (
        'The zone\'s [[dnskeys]] aren\'t [[signed]] correctly.',
        {
            PROBLEM: _BOGUS + ' If the zone\'s keys just changed, this can '
            'pass by itself. If it doesn\'t, contact your DNS provider.',
            WARNING: _NO_CHECK + ' If it doesn\'t pass by itself, contact '
            'your DNS provider.',
        },
    ),
    ('dnskey-signature', VALID): (
        'The zone\'s [[dnskeys]] are [[signed]] correctly.',
        '',
    ),
    ('soa-signature', CANT_TELL): (
        'It isn\'t known whether the zone\'s [[soa]] is [[signed]] correctly.',
        '',
    ),
    ('soa-signature', INVALID): (
        'The zone\'s [[soa]] isn\'t [[signed]] correctly.',
        {
            PROBLEM: 'The rest of the zone likely isn\'t either. '
            + _BOGUS
            + ' If it doesn\'t pass by itself, contact your DNS provider.',
            WARNING: 'The rest of the zone likely isn\'t either. '
            + _NO_CHECK
            + ' If it doesn\'t pass by itself, contact your DNS provider.',
        },
    ),
    ('soa-signature', VALID): (
        'The zone\'s [[soa]] is [[signed]] correctly.',
        '',
    ),
    ('signature-algorithm', FORBIDDEN_ALGORITHM): (
        'Some records are only [[signed]] with an [[algorithm]] that uses '
        'SHA-1, which isn\'t safe any more.',
        {
            PROBLEM: 'Up-to-date [[validating]] don\'t use such '
            '[[signatures]]. The [[ds]] in the [[parent]] tells them to '
            'expect others, so they treat the zone as [[bogus]].',
            WARNING: 'Up-to-date [[validating]] don\'t use such '
            '[[signatures]], so they don\'t protect the zone. Ask your DNS '
            'provider whether it can sign with algorithm 13 (ECDSA P-256).',
        },
    ),
    ('signature-algorithm', UNSUPPORTED_ALGORITHM): (
        'Some records are only [[signed]] with an [[algorithm]] that '
        'resolvers don\'t support.',
        {
            PROBLEM: 'The [[ds]] in the [[parent]] tells [[validating]] to '
            'expect others, so they treat the zone as [[bogus]].',
            WARNING: 'Such [[signatures]] don\'t protect the zone. Ask your '
            'DNS provider whether it can sign with algorithm 13 (ECDSA '
            'P-256).',
        },
    ),
    ('signature-validity', CANT_TELL): (
        'It isn\'t known whether every record has a [[signature]] that\'s '
        'valid now.',
        '',
    ),
    ('signature-validity', CURRENT): (
        'The zone\'s [[signatures]] are valid now.',
        '',
    ),
    ('signature-validity', EXPIRES_SOON): (
        'Some of the zone\'s [[signatures]] expire soon.',
        'DNS providers normally renew them well before that. Check again '
        'tomorrow, and if they aren\'t renewed by then, contact your DNS '
        'provider. When the [[parent]] has a [[ds]] for the zone, '
        '[[validating]] reject the zone once they expire.',
    ),
    ('signature-validity', LEFTOVER): (
        'The zone has [[signatures]] that aren\'t valid now next to ones that '
        'are.',
        'Resolvers only need one that\'s valid, so this does no harm.',
    ),
    ('signature-validity', NOT_CURRENT): (
        'Some records have no [[signature]] that\'s valid now.',
        {
            PROBLEM: _BOGUS + ' DNS providers normally renew signatures '
            'before they expire. Contact yours, and make sure that this '
            'computer\'s clock is right.',
            WARNING: _NO_CHECK + ' DNS providers normally renew signatures '
            'before they expire. Contact yours, and make sure that this '
            'computer\'s clock is right.',
        },
    ),
    ('signature-validity', SOME_CURRENT): (
        'The [[signatures]] that are correct are valid now.',
        'There are records without a correct one, see the other results.',
    ),
    ('dnskey-provider', CANT_TELL): (
        'The served [[dnskeys]] weren\'t compared with the keys that your DNS '
        'provider has, because those couldn\'t be looked up.',
        '',
    ),
    ('dnskey-provider', DIFFERENT): (
        'The nameservers and your DNS provider don\'t have the same keys.',
        'That\'s normal for a short time after signing is turned on or the '
        'zone\'s keys change. If it lasts, some nameservers may belong to '
        'another DNS provider or not get updates.',
    ),
    ('dnskey-provider', KEYS_NOT_REPORTED): (
        'The served [[dnskeys]] weren\'t compared with the keys that your DNS '
        'provider has, because it doesn\'t report them to octoDNS.',
        'Some providers don\'t. The other checks don\'t need it.',
    ),
    ('dnskey-provider', SAME): (
        'The nameservers serve the keys that your DNS provider reports.',
        '',
    ),
    ('dnskey-consistent', DIFFERENT): (
        'The nameservers serve different [[dnskeys]].',
        'That\'s normal for a short time after the zone\'s keys change. If '
        'it lasts, some nameservers don\'t get updates, or more than one DNS '
        'provider signs the zone.',
    ),
    ('dnskey-consistent', SAME): (
        'The nameservers serve the same [[dnskeys]].',
        '',
    ),
    ('dnskey-unusable', UNUSABLE_KEYS): (
        'The zone has a [[dnskey]] that\'s malformed.',
        'Resolvers ignore it, so it does no harm by itself. It\'s a mistake '
        'that your DNS provider can fix.',
    ),
}
#: For ``nameservers-answer`` when that's because no nameserver was asked.
NOT_ASKED = (
    'None of the zone\'s nameservers were asked.',
    'The time for checking the zone ran out first. Try again later.',
)
TIME_RAN_OUT = 'The time for checking the zone ran out.'
DELEGATION_ERROR = 'The error was: {error}.'
NAME_DOESNT_EXIST = (
    'The nameservers of {parent} say that the zone\'s name ' 'doesn\'t exist.'
)
#: When all of the nameservers' IPv4 or IPv6 addresses are.
NO_ROUTE_TO_FAMILY = (
    'None of the nameservers\' {family} addresses can be reached from this '
    'computer. It may have no {family} connection.'
)
#: When the delegation is shared, a nameserver of the parent's that may have
#: another one.
PARENT_NAMESERVER = (
    'Nameserver {name} of the [[parent]] isn\'t known to serve the zone at '
    'every address, or to list the same nameservers for the [[parent]] '
    '({error}).'
)
#: When it is, but not that these are all of them.
PARENT_DELEGATION = (
    'The [[ns]] for the [[parent]] itself couldn\'t be looked up one level '
    'above it, so it may have more nameservers than were found.'
)
#: When the server that answered isn't one of them.
ANSWERED_BY = (
    'The [[ns]] came from a server at {address}, which isn\'t one of the '
    'nameservers that were checked. It may serve something else.'
)

#: What a DS record is, going by the keys that are served.
DS_REASONS = {
    DIGEST_MISMATCH: '{Ds} is wrong. A key with that [[tag]] and '
    '[[algorithm]] is served, but the record\'s [[digest]] doesn\'t match '
    'that key.',
    FORBIDDEN_ALGORITHM: '{Ds} isn\'t used by up-to-date resolvers. It\'s for '
    'a key with [[algorithm]] {ds_algorithm}, which uses SHA-1 and isn\'t '
    'safe any more.',
    KEY_DOESNT_SIGN: '{Ds} doesn\'t work. It matches the key with [[tag]] '
    '{keys}, but that key doesn\'t sign the zone\'s [[dnskeys]].',
    KEY_MISMATCH: '{Ds} is wrong. Its [[digest]] is that of the key with '
    '[[tag]] {keys} and [[algorithm]] {key_algorithm}, but the record says '
    '[[tag]] {ds_tag} and [[algorithm]] {ds_algorithm}.',
    KEY_UNUSABLE: '{Ds} doesn\'t work. It matches the key with [[tag]] '
    '{keys}, but resolvers don\'t use that key because {problem}.',
    NO_DNSKEY: '{Ds} doesn\'t work. The nameservers don\'t serve any keys '
    'that it could match.',
    NO_MATCHING_KEY: '{Ds} is wrong. It\'s for a key with [[tag]] {ds_tag} '
    'and [[algorithm]] {ds_algorithm}, and the zone\'s nameservers don\'t '
    'serve that key. It may be for an old key, or for one at another DNS '
    'provider.',
    NO_SEP: '{Ds} works. It matches the key with [[tag]] {keys}, which '
    'doesn\'t have the [[sep]].',
    NOT_CHECKED: '{Ds} may work. It matches the key with [[tag]] {keys}, but '
    'there are too many [[signatures]] to check whether that key signs the '
    'zone\'s [[dnskeys]].',
    SHA1_DIGEST: '{Ds} has a SHA-1 [[digest]], which isn\'t safe any more.',
    SIGNATURE_INVALID: '{Ds} doesn\'t work. It matches the key with [[tag]] '
    '{keys}, but that key\'s [[signature]] over the zone\'s [[dnskeys]] is '
    'wrong.',
    SIGNATURE_NOT_CURRENT: '{Ds} doesn\'t work. It matches the key with '
    '[[tag]] {keys}, but that key\'s [[signature]] over the zone\'s '
    '[[dnskeys]] isn\'t valid now.',
    SUPERSEDED_DIGEST_TYPE: '{Ds} isn\'t used. It has a SHA-1 [[digest]], '
    'and resolvers ignore those next to a [[ds]] with a stronger one.',
    UNKNOWN_DIGEST_TYPE: '{Ds} can\'t be checked here. It has [[digest]] type '
    '{ds_digest_type}, which some resolvers may still use.',
    UNSUPPORTED_ALGORITHM: '{Ds} isn\'t used by resolvers. It\'s for a key '
    'with [[algorithm]] {ds_algorithm}, which they don\'t support.',
    UNVERIFIABLE: '{Ds} may work. It matches the key with [[tag]] {keys}, '
    'but that key\'s [[signature]] can\'t be checked on this computer.',
    WORKS: '{Ds} works. It matches the key with [[tag]] {keys}.',
    WORKS_ON_SOME: '{Ds} is only known to work on some nameservers, those '
    'that serve the key with [[tag]] {keys} and sign with it.',
}
WITHOUT_SEP = 'That key doesn\'t have the [[sep]].'

#: What it is on servers where no other DS record is known to work either.
DS_ON_SERVERS = {
    DIGEST_MISMATCH: '{Servers}: it\'s wrong there, a key with its [[tag]] '
    'and [[algorithm]] is served, but its [[digest]] doesn\'t match that key.',
    KEY_DOESNT_SIGN: '{Servers}: it doesn\'t work there, its key doesn\'t '
    'sign the zone\'s [[dnskeys]].',
    KEY_MISMATCH: '{Servers}: it\'s wrong there, the key with its [[digest]] '
    'has another [[tag]] or [[algorithm]].',
    KEY_UNUSABLE: '{Servers}: it doesn\'t work there, resolvers don\'t use '
    'the key that it matches.',
    NO_DNSKEY: '{Servers}: it doesn\'t work there, no keys are served.',
    NO_MATCHING_KEY: '{Servers}: it doesn\'t work there, its key isn\'t '
    'served.',
    NOT_CHECKED: '{Servers}: it isn\'t known whether it works there, there '
    'are too many [[signatures]] to check.',
    SIGNATURE_INVALID: '{Servers}: it doesn\'t work there, its key\'s '
    '[[signature]] over the zone\'s [[dnskeys]] is wrong.',
    SIGNATURE_NOT_CURRENT: '{Servers}: it doesn\'t work there, its key\'s '
    '[[signature]] over the zone\'s [[dnskeys]] isn\'t valid now.',
    UNVERIFIABLE: '{Servers}: it isn\'t known whether it works there, its '
    'key\'s [[signature]] can\'t be checked on this computer.',
}

#: Why resolvers don't use a key.
KEY_PROBLEMS = {
    BAD_PROTOCOL: 'its protocol field is wrong',
    EMPTY_KEY: 'it\'s empty',
    FORBIDDEN_ALGORITHM: 'its [[algorithm]] uses SHA-1, which isn\'t safe any '
    'more',
    NOT_ZONE_KEY: 'it isn\'t marked as a key for signing zones',
    REVOKED: 'it\'s marked as revoked',
    UNSUPPORTED_ALGORITHM: 'they don\'t support its [[algorithm]]',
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
}
#: A provider, by its name in the config, whose keys aren't known.
PROVIDER_ERROR = 'Looking up the keys at {provider} failed ({error}).'
PROVIDER_NOT_REPORTING = '{provider} didn\'t report any keys for the zone.'
KEYS_SERVED = '{Servers}: keys with [[tag]] {keys}.'

_SIGNATURE = {
    INVALID: '{Servers}: no [[signature]] is correct.',
    NO_KEY: '{Servers}: there\'s no [[signature]] by a key that resolvers '
    'accept for this.',
    NOT_CHECKED: '{Servers}: there are too many [[signatures]] to check.',
    UNVERIFIABLE: '{Servers}: the [[signature]] can\'t be checked on this '
    'computer.',
}
#: What's up with servers, by check and reason.
SERVER_REASONS = {
    'chain': {
        CHECK_LIMIT: '{Servers}: there are too many [[signatures]] to check '
        'them all.',
        DNSKEY_SIGNATURE: '{Servers}: a [[ds]] matches a key, but that key '
        'has no [[signature]] over the zone\'s [[dnskeys]] that\'s correct '
        'and valid now.',
        DS_DIGEST_TYPE: '{Servers}: there\'s a [[ds]] with a kind of '
        '[[digest]] that can\'t be checked here.',
        NO_MATCHING_KEY: '{Servers}: no usable key matches a [[ds]] in the '
        '[[parent]].',
        NOT_ANSWERED: '{Servers}: there aren\'t enough answers to tell.',
        SIGNATURE_UNVERIFIABLE: '{Servers}: a [[signature]] can\'t be '
        'checked on this computer.',
        SOA_SIGNATURE: '{Servers}: the zone\'s [[soa]] has no [[signature]] '
        'that\'s correct and valid now.',
        UNSIGNED: '{Servers}: the zone isn\'t [[signed]].',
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

#: What's up with nameservers.
NAMESERVER_REASONS = {
    LAME: '{Servers}: not set up to serve the zone ({error}).',
    NAMESERVER_ERROR: 'Nameserver {name}: not every address may have been '
    'checked ({error}).',
    NO_ANSWER: '{Servers}: at least one query wasn\'t answered ({error}).',
    NOT_ON_ALL: 'Nameserver {name} is in the [[delegation]], but not in the '
    'NS records on every nameserver. It\'s in those on {servers}.',
    ONLY_AT_PARENT: 'Nameserver {name} is in the [[delegation]], but not in '
    'the zone\'s own NS records.',
    ONLY_IN_ZONE: 'Nameserver {name} isn\'t in the [[delegation]], but it\'s '
    'in the zone\'s own NS records on {servers}.',
    UNCHECKED: '{Servers}: not fully checked ({error}).',
    UNREACHABLE: '{Servers}: can\'t be reached from this computer ({error}).',
}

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
    'registrar. Every nameserver is ready for it.',
    'Once it\'s published, [[validating]] check the zone\'s [[signatures]] '
    'and refuse forged answers. From then on the zone has to stay '
    '[[signed]], or it stops working for people who use those resolvers.',
)
FIRST_DS_BLOCKED = (
    'The zone isn\'t ready for a [[ds]] in the [[parent]] yet.',
    'If one is published before this is sorted out, the zone may stop working '
    'for people who use [[validating]].',
)

#: What's in the way of a first DS record.
BLOCKERS = {
    ALGORITHM_NOT_SIGNED: '{Servers}: the zone\'s [[soa]] isn\'t [[signed]] '
    'with [[algorithm]] {ds_algorithm}, which is the one of {ds}. Resolvers '
    'that only support that one reject the zone.',
    CHECK_LIMIT: '{Servers}: there are too many [[signatures]] to check '
    'them all.',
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
    'a [[ds]] breaks the zone there.',
    KEYS_NOT_SHARED: '{Servers}: the zone\'s [[soa]] has no [[signature]] '
    'that\'s known to be good with the keys on {keys_from}. Resolvers may '
    'keep the keys from there and use them for answers from here.',
    NO_CANDIDATES: 'There\'s no [[ds]] to publish yet. Your DNS provider has '
    'one once it signs the zone and is done with any changes to that.',
    NO_MATCHING_KEY: '{Servers}: no usable key matches {ds}.',
    NOT_ANSWERED: '{Servers}: there aren\'t enough answers to tell whether a '
    '[[ds]] works there.',
    NOT_DELEGATED: 'The [[parent]] has no [[ns]] for the zone. A [[ds]] has '
    'no effect without them.',
    SHA1_DIGEST: '{Ds} has a SHA-1 [[digest]], which isn\'t safe any more. '
    'Use one with SHA-256 (digest type 2) instead.',
    SHARED_DELEGATION: _SHARED,
    SIGNATURE_UNVERIFIABLE: '{Servers}: a [[signature]] that {ds} depends on '
    'can\'t be checked on this computer.',
    UNKNOWN_DIGEST_TYPE: '{Ds} has [[digest]] type {ds_digest_type}, which '
    'can\'t be checked here. Use one with SHA-256 (digest type 2) instead.',
    UNSIGNED: '{Servers}: the zone isn\'t [[signed]] there. With a [[ds]], '
    '[[validating]] that ask there reject it.',
    UNSUPPORTED_ALGORITHM: '{Ds} is for a key with [[algorithm]] '
    '{ds_algorithm}, which resolvers don\'t support.',
}
#: Added when it's about using the keys that other servers serve.
WITH_KEYS_FROM = (
    'That\'s for resolvers that keep the keys from {keys_from} and use them '
    'for answers from here.'
)
#: Added to KEYS_NOT_SHARED when it's only so for the algorithm of a DS record.
FOR_ALGORITHM = 'It takes one with [[algorithm]] {ds_algorithm} for {ds}.'
