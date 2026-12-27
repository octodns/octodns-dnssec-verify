#
# Finds a zone's delegation at its parent and its nameservers' addresses
#
# This is the only module that uses octoDNS core's private API. Each use is
# marked with "core private:".
#

from collections import namedtuple
from itertools import chain
from logging import getLogger

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver

from octodns.idna import idna_decode

try:
    # core private: _IterativeLookup
    # Other modules import core's constants from here, for the error below
    from octodns.dnssec import (
        EDNS_PAYLOAD,
        MAX_REFERRALS,
        METHODS,
        QUERY_TIMEOUT,
        ROOT_SERVERS,
        DsLookupError,
        _IterativeLookup,
    )
except ImportError as e:
    raise ImportError(
        'octodns-dnssec-verify needs a newer version of octoDNS, the one '
        'that\'s installed doesn\'t have the DNSSEC lookups it uses: '
        f'{e}'
    ) from e

__all__ = (
    'EDNS_PAYLOAD',
    'QUERY_TIMEOUT',
    'Addresses',
    'Delegation',
    'NotDelegatedError',
    'find_delegation',
    'nameserver_addresses',
)

log = getLogger('DnssecVerify')


class NotDelegatedError(DsLookupError):
    '''
    The authoritative servers for the zone that would be a name's parent
    answered that the name isn't delegated: there are no NS records for it
    there, e.g. because it's an alias, or it doesn't exist at all.
    '''

    def __init__(self, message, parent, exists):
        super().__init__(message)
        #: The zone whose servers answered, a :class:`dns.name.Name`.
        self.parent = parent
        #: False when they said the name doesn't exist (NXDOMAIN).
        self.exists = exists


class Delegation(
    namedtuple('Delegation', ('parent', 'nameservers', 'glue', 'shared'))
):
    '''
    A zone's delegation, as its parent's servers gave it.

    - **parent**: The parent zone, the closest one enclosing the zone, whose
      servers answered, a :class:`dns.name.Name`.
    - **nameservers**: The names of the nameservers it delegates to, a sorted
      list of :class:`dns.name.Name`.
    - **glue**: The addresses of the nameservers the referral had usable glue
      for, a dict of :class:`dns.name.Name` to a list of str.
    - **shared**: True when the parent's servers serve the zone as well and
      answered from its apex, so that the parent's side of the delegation
      can't be seen on its own.
    '''

    __slots__ = ()


class Addresses(namedtuple('Addresses', ('addresses', 'error'))):
    '''
    What looking up a nameserver's addresses found.

    - **addresses**: The addresses found, IPv4 before IPv6, a list of str.
    - **error**: The :class:`dns.exception.DNSException` that kept the IPv4 or
      the IPv6 addresses from being looked up, so that there may be more of
      them, the one for IPv4 when both failed. None when neither did, then an
      empty **addresses** means it has none.
    '''

    __slots__ = ()


class _DelegationLookup(_IterativeLookup):
    '''
    Adds finding a zone's delegation to core's iterative lookup, which on its
    own follows referrals past it, to the zone's own servers.
    '''

    # core private: overrides _log, called by the methods it inherits
    def _log(self, msg, *args):
        log.info('lookup: zone=%s, ' + msg, self.decoded_zone_name, *args)

    def addresses(self, ns_name, rdtype):
        '''
        A nameserver's addresses of one type, looked up from the root servers.
        '''
        # core private: _lookup_addresses, depth 1 as it's for a nameserver
        return self._lookup_addresses(ns_name, rdtype, 1)

    def delegation(self, name, start=None):
        '''
        Find a zone's delegation, the nameservers its parent's servers refer
        it to.

        :param name: The zone's name, not the root's.
        :type name: dns.name.Name
        :param start: Where to start instead of the root servers, a zone and
                      its servers' addresses.
        :type start: tuple(dns.name.Name, list[str]) or None

        :return: The delegation.
        :rtype: Delegation

        :raises NotDelegatedError: When the authoritative servers say
                 ``name`` isn't delegated.
        :raises dns.exception.DNSException: When no delegation can be found.
        '''
        zone, response, ns_names = self._from_parent(name, start)
        if ns_names is not None:
            glue = {}
            for rrset in response.additional:
                if (
                    rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA)
                    and rrset.name in ns_names
                    and rrset.name.is_subdomain(zone)
                ):
                    glue.setdefault(rrset.name, []).extend(
                        rdata.address for rdata in rrset
                    )
            return Delegation(zone, ns_names, glue, False)
        rrset = _answer(response, name, dns.rdatatype.NS)
        if rrset:
            # the parent's servers serve the zone too and answered from its
            # apex
            return Delegation(
                zone, sorted(rdata.target for rdata in rrset), {}, True
            )
        # with an alias NXDOMAIN is about its target, the name itself exists,
        # see RFC 2308 section 2.1
        if response.rcode() == dns.rcode.NXDOMAIN and not _answer(
            response, name, dns.rdatatype.CNAME
        ):
            raise NotDelegatedError(
                f'the authoritative servers for {zone} say {name} doesn\'t '
                'exist, it isn\'t delegated in public DNS',
                zone,
                False,
            )
        raise NotDelegatedError(
            f'the authoritative servers for {zone} have no delegation '
            f'for {name}, it\'s a name inside {zone} rather than a zone '
            'of its own',
            zone,
            True,
        )

    def _from_parent(self, name, start):
        '''
        Ask the servers for ``name``'s parent zone for its NS records.

        A server that's authoritative for several zones on the way to
        ``name`` answers from the closest one, or refers to the cut below it,
        without a sign of the zones it skipped. So when there are names
        between the zone it's known to serve and ``name``, each is asked
        about, from the top, to find the ones that are zones. That's one query
        for each, and one more for ``name`` when there's a closer zone.

        :return: The parent zone, its servers' response and, when that's the
                 referral to ``name``, its nameserver names, None when it's an
                 authoritative response.
        '''
        if start is None:
            start = (
                dns.name.root,
                [server[1] for server in ROOT_SERVERS]
                + [server[2] for server in ROOT_SERVERS],
            )
        first, servers = start
        first, servers, response, ns_names = self._walk(
            name, first, iter(servers)
        )
        zone = first
        for n in range(len(first) + 1, len(name)):
            ancestor = name.split(n)[1]
            zone, servers, answer, cut_ns_names = self._walk(
                ancestor, zone, servers
            )
            if cut_ns_names is not None:
                # core private: _addresses
                servers = self._addresses(cut_ns_names, zone, answer, 0)
                zone = ancestor
            elif _answer(answer, ancestor, dns.rdatatype.NS):
                # the same servers serve it
                zone = ancestor
        if zone != first:
            zone, _, response, ns_names = self._walk(name, zone, servers)
        return zone, response, ns_names

    def _walk(self, name, zone, servers):
        '''
        Follow referrals from ``zone``'s servers to the referral to ``name``
        itself, or to an authoritative response to an NS query for it if that
        comes first. It's core's ``query``, which can't start elsewhere or
        stop at the referral.

        :param servers: An iterator of the zone's servers' addresses.

        :return: The last zone it was referred to, an iterator of its servers'
                 addresses, starting with the one that answered, its response
                 and, for the referral to ``name``, its nameserver names, None
                 for an authoritative response.
        '''
        query = dns.message.make_query(
            name, dns.rdatatype.NS, use_edns=0, payload=EDNS_PAYLOAD
        )
        query.flags &= ~dns.flags.RD
        for _ in range(MAX_REFERRALS):
            referral = None
            # core private: _responses
            for address, response in self._responses(query, servers):
                aa = response.flags & dns.flags.AA
                rcode = response.rcode()
                if aa and rcode in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                    self._log(
                        '%s, for %s, answered %s NS: %s',
                        address,
                        zone,
                        name,
                        dns.rcode.to_text(rcode),
                    )
                    return zone, chain([address], servers), response, None
                if aa:
                    why = f'authoritative {dns.rcode.to_text(rcode)}'
                else:
                    # core private: _referral
                    referral, why = self._referral(
                        name, dns.rdatatype.NS, zone, response
                    )
                if referral:
                    break
                self._log(
                    'unusable response from %s, for %s, to %s NS: %s',
                    address,
                    zone,
                    name,
                    why,
                )
            if referral is None:
                raise DsLookupError(
                    f'no usable response from the servers for {zone} to '
                    f'{name} NS'
                )
            cut, ns_names = referral
            self._log(
                '%s, for %s, referred %s NS to %s: %s',
                address,
                zone,
                name,
                cut,
                ', '.join(n.to_text() for n in ns_names),
            )
            if cut == name:
                return zone, chain([address], servers), response, ns_names
            # core private: _addresses
            servers = self._addresses(ns_names, zone, response, 0)
            zone = cut
        raise DsLookupError(
            f'gave up on {name} NS after {MAX_REFERRALS} referrals'
        )


def _answer(response, name, rdtype):
    # the records a response answers with for the name itself
    return response.get_rrset(response.answer, name, dns.rdataclass.IN, rdtype)


def _check_method(method):
    if method not in METHODS:
        raise ValueError(f'Unknown lookup method: {method}')


def nameserver_addresses(zone_name, ns_name, method='resolver'):
    '''
    Look up a nameserver's IPv4 and IPv6 addresses.

    :param zone_name: The (IDNA encoded) name of the zone it's a nameserver
                      of, for logging.
    :type zone_name: str
    :param ns_name: The nameserver's name.
    :type ns_name: dns.name.Name
    :param method: ``resolver`` to use the system's resolver or
                   ``authoritative`` to follow referrals from the root
                   servers.
    :type method: str

    :return: The addresses and, when a lookup failed, why. Failing doesn't
             raise.
    :rtype: Addresses

    :raises ValueError: When ``method`` isn't a known lookup method.
    '''
    _check_method(method)
    lookup = _DelegationLookup(idna_decode(zone_name))
    addresses = []
    error = None
    for rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
        try:
            if method == 'resolver':
                answer = dns.resolver.resolve(ns_name.to_text(), rdtype)
                addresses.extend(rdata.address for rdata in answer)
            else:
                addresses.extend(lookup.addresses(ns_name, rdtype))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            continue
        except dns.exception.DNSException as e:
            if error is None:
                error = e
    return Addresses(addresses, error)


def _resolver_parent_servers(name):
    '''
    Find the zone's parent zone and its servers' addresses with the
    system's resolver, the closest ancestor of ``name`` that has NS records of
    its own, not those of the target of an alias.
    '''
    parent = name.parent()
    while True:
        try:
            answer = dns.resolver.resolve(parent.to_text(), 'NS')
            if answer.rrset.name == parent:
                break
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            pass
        # past the root this raises dns.name.NoParent, a DNSException
        parent = parent.parent()
    addresses = []
    for rdata in answer:
        found = nameserver_addresses(name.to_text(), rdata.target)
        addresses.extend(found.addresses)
        if found.error is not None:
            log.info(
                'lookup: couldn\'t look up all of the addresses of %s: %s',
                rdata.target,
                found.error,
            )
    if not addresses:
        raise dns.exception.DNSException(
            'the system\'s resolver found no addresses for the nameservers '
            f'of the parent zone {parent}'
        )
    return parent, addresses


def find_delegation(zone_name, method='resolver'):
    '''
    Find a zone's delegation by asking its parent's authoritative servers
    directly, without recursion.

    Servers for a zone further up may serve the zone, or its parent, as well,
    that doesn't make them the parent's. Each name between the closest zone
    known and the zone is checked for being a zone, so what's returned or
    raised is about the zone's actual parent.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str
    :param method: How to find the parent's servers, ``resolver`` to use the
                   system's resolver or ``authoritative`` to follow referrals
                   from the root servers without it.
    :type method: str

    :return: The delegation.
    :rtype: Delegation

    :raises NotDelegatedError: When the authoritative servers say the zone
                               isn't delegated.
    :raises dns.exception.DNSException: When the delegation can't be found,
                                        the root zone has none.
    :raises ValueError: When ``method`` isn't a known lookup method.
    '''
    _check_method(method)
    name = dns.name.from_text(zone_name)
    if name == dns.name.root:
        raise dns.exception.DNSException(
            'the root zone has no parent, so it has no delegation'
        )
    start = _resolver_parent_servers(name) if method == 'resolver' else None
    return _DelegationLookup(idna_decode(zone_name)).delegation(
        name, start=start
    )
