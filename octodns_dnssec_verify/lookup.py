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
    'glue_addresses',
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
    namedtuple(
        'Delegation',
        (
            'parent',
            'nameservers',
            'glue',
            'shared',
            'parent_nameservers',
            'parent_delegated',
            'answered_by',
        ),
        defaults=((), False, None),
    )
):
    '''
    A zone's delegation, as its parent's servers gave it.

    - **parent**: The parent zone, the closest one enclosing the zone, whose
      servers answered, a :class:`dns.name.Name`.
    - **nameservers**: The names of the nameservers it delegates to, a sorted
      list of :class:`dns.name.Name`.
    - **glue**: The addresses of the nameservers the referral had usable glue
      for, a dict of :class:`dns.name.Name` to a list of str. When it's
      **shared** those of the parent's nameservers, from the referral to the
      parent.
    - **shared**: True when the parent's servers serve the zone as well and
      answered from its apex, so that the parent's side of the delegation
      can't be seen on its own.
    - **parent_nameservers**: When it's **shared**, the names of the parent's
      nameservers that were come across, a sorted list of
      :class:`dns.name.Name`. Any of them that doesn't serve the zone may have
      another delegation for it. The parent's own NS records may have more.
      Empty otherwise.
    - **parent_delegated**: Whether those include all that the parent itself is
      delegated to, going by the referral from one server for the zone above
      it. False when it isn't **shared**.
    - **answered_by**: When it's **shared**, the address of the server that
      answered. It may not be one of the parent's nameservers, but one for a
      zone further up that also serves this one.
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
    own follows referrals past it, to the zone's own servers, and past zones
    that a server doesn't mention.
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

        A server that's authoritative for several zones on the way to
        ``name`` answers from the closest one, or refers to the cut below it,
        without a sign of the zones it skipped. So rather than following
        referrals for ``name`` itself, each of its ancestors below the
        starting zone is asked about, from the top, at the servers of the
        closest zone found so far. When a server answers that it serves an
        ancestor as well, only that server is known to, so it's the only one
        asked from there on, up to twice, until there's a referral. That's one
        query for each name when the first server asked answers.

        :param name: The zone's name, not the root's.
        :type name: dns.name.Name
        :param start: Where to start instead of the root servers, a zone above
                      ``name``, its servers' addresses and what it's delegated
                      to if known, see :func:`_root_delegation`.
        :type start: tuple(dns.name.Name, list[str], tuple or None) or None

        :return: The delegation.
        :rtype: Delegation

        :raises NotDelegatedError: When the authoritative servers say
                 ``name`` isn't delegated.
        :raises dns.exception.DNSException: When no delegation can be found.
        '''
        if start is None:
            start = (
                dns.name.root,
                [server[1] for server in ROOT_SERVERS]
                + [server[2] for server in ROOT_SERVERS],
                _root_delegation(),
            )
        # what the closest zone is delegated to, None when that wasn't seen
        zone, servers, delegated = start
        zone_ns_names = []
        servers = iter(servers)
        referrals = 0
        for n in range(len(zone) + 1, len(name)):
            ancestor = name.split(n)[1]
            servers, response, ns_names = self._ask(ancestor, zone, servers)
            if ns_names is not None:
                if referrals >= MAX_REFERRALS:
                    raise DsLookupError(
                        f'gave up on {name} NS after {MAX_REFERRALS} referrals'
                    )
                referrals += 1
                # core private: _addresses
                servers = self._addresses(ns_names, zone, response, 0)
                delegated = ns_names, glue_addresses(response, ns_names, zone)
                zone = ancestor
            elif rrset := _answer(response, ancestor, dns.rdatatype.NS):
                # The server that answered serves it too. The others may not,
                # so they aren't asked about names in it, this one is asked
                # again when it doesn't answer.
                servers = iter([next(servers)] * 2)
                zone = ancestor
                delegated = None
                zone_ns_names = [rdata.target for rdata in rrset]
            # Otherwise it isn't a zone. That goes for NXDOMAIN too, without
            # concluding that there's nothing below it: some servers wrongly
            # answer that for a name that only has names below it. When
            # there really is nothing the answer for name says so as well.
        servers, response, ns_names = self._ask(name, zone, servers)
        if ns_names is not None:
            glue = glue_addresses(response, ns_names, zone)
            return Delegation(zone, ns_names, glue, False)
        rrset = _answer(response, name, dns.rdatatype.NS)
        if rrset:
            # the parent's servers serve the zone too and answered from its
            # apex
            ns_names, glue = delegated or (zone_ns_names, {})
            return Delegation(
                zone,
                sorted(rdata.target for rdata in rrset),
                glue,
                True,
                sorted(ns_names),
                delegated is not None,
                next(servers),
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

    def _ask(self, name, zone, servers):
        '''
        Ask ``zone``'s servers for ``name``'s NS records, until one refers to
        ``name`` itself or answers with authority. A referral to anywhere else
        isn't usable, it would skip names that haven't been found to be zones.

        :param servers: An iterator of the addresses of servers known to
                        serve ``zone``, one is asked again when it's repeated.

        :return: An iterator of the address of the server that answered and
                 those not asked yet, its response and, when that's the
                 referral to ``name``, its nameserver names, None when it's an
                 authoritative response. All of them serve ``zone``, only the
                 first is known to serve ``name`` when it answered with NS
                 records for it.
        '''
        query = dns.message.make_query(
            name, dns.rdatatype.NS, use_edns=0, payload=EDNS_PAYLOAD
        )
        query.flags &= ~dns.flags.RD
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
                return chain([address], servers), response, None
            if aa:
                why = f'authoritative {dns.rcode.to_text(rcode)}'
            else:
                # core private: _referral
                referral, why = self._referral(
                    name, dns.rdatatype.NS, zone, response
                )
                if referral:
                    cut, ns_names = referral
                    if cut == name:
                        self._log(
                            '%s, for %s, referred %s NS to %s: %s',
                            address,
                            zone,
                            name,
                            cut,
                            ', '.join(n.to_text() for n in ns_names),
                        )
                        return chain([address], servers), response, ns_names
                    why = f'a referral to {cut} rather than {name}'
            self._log(
                'unusable response from %s, for %s, to %s NS: %s',
                address,
                zone,
                name,
                why,
            )
        raise DsLookupError(
            f'no usable response from the servers for {zone} to {name} NS'
        )


def _answer(response, name, rdtype):
    # the records a response answers with for the name itself
    return response.get_rrset(response.answer, name, dns.rdataclass.IN, rdtype)


def glue_addresses(response, ns_names, bailiwick):
    '''
    The addresses that a response has next to the names of nameservers.

    :param response: The response, e.g. a referral.
    :type response: dns.message.Message
    :param ns_names: The nameservers' names.
    :type ns_names: collection of dns.name.Name
    :param bailiwick: The zone whose servers it's from, only names in it count.
    :type bailiwick: dns.name.Name

    :rtype: dict[dns.name.Name, list[str]]
    '''
    ret = {}
    for rrset in response.additional:
        if (
            rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA)
            and rrset.name in ns_names
            and rrset.name.is_subdomain(bailiwick)
        ):
            ret.setdefault(rrset.name, []).extend(
                rdata.address for rdata in rrset
            )
    return ret


def _root_delegation():
    # the names of the root's nameservers and a dict of their addresses, like
    # what a referral has for other zones
    glue = {
        dns.name.from_text(name): list(addresses)
        for name, *addresses in ROOT_SERVERS
    }
    return list(glue), glue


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
    Find the zone's parent zone and its servers' addresses and names with the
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
    return parent, addresses, [rdata.target for rdata in answer]


def _resolver_delegation(zone):
    # what a zone is delegated to, the way that _root_delegation has it, None
    # when that can't be seen
    if zone == dns.name.root:
        return _root_delegation()
    try:
        parent, addresses, _ = _resolver_parent_servers(zone)
        delegation = _DelegationLookup(zone.to_text()).delegation(
            zone, start=(parent, addresses, None)
        )
    except dns.exception.DNSException as e:
        log.info('lookup: couldn\'t find the delegation of %s: %s', zone, e)
        return None
    if delegation.shared:
        return None
    return delegation.nameservers, delegation.glue


def find_delegation(zone_name, method='resolver'):
    '''
    Find a zone's delegation by asking its parent's authoritative servers
    directly, without recursion.

    Servers for a zone further up may serve the zone, or its parent, as well,
    that doesn't make them the parent's. So each name between the zone the
    lookup starts from and this one is checked for being a zone, from the top,
    and what's returned or raised is what the servers for the closest one
    said. When one of them can't be checked the lookup fails.

    That's as seen by the servers asked: when a zone's servers also serve the
    zone below it, their copy is taken to be the one in use. With
    ``resolver`` the lookup starts from the closest ancestor the system's
    resolver has NS records for, and relies on it for that.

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
    lookup = _DelegationLookup(idna_decode(zone_name))
    if method == 'authoritative':
        return lookup.delegation(name)
    parent, addresses, ns_names = _resolver_parent_servers(name)
    delegation = lookup.delegation(name, start=(parent, addresses, None))
    if not delegation.shared or delegation.parent != parent:
        return delegation
    # the resolver has the parent's own NS records, the ones that it's
    # delegated to may be others
    delegated = _resolver_delegation(parent)
    if delegated is None:
        return delegation._replace(parent_nameservers=sorted(ns_names))
    names, glue = delegated
    return delegation._replace(
        glue=glue,
        parent_nameservers=sorted({*ns_names, *names}),
        parent_delegated=True,
    )
