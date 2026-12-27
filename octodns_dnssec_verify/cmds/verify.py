'''
Check the DNSSEC state of zones in live DNS and explain it. This only looks, it
never changes anything.
'''

from argparse import ArgumentTypeError, RawDescriptionHelpFormatter
from logging import WARNING, getLogger
from os import devnull, dup2
from sys import stdout
from time import time

import dns.exception
import dns.rdata
import dns.rdataclass
import dns.rdatatype

from octodns.cmds.args import ArgumentParser
from octodns.dnssec import parent_ds
from octodns.manager import Manager, ManagerException

from .. import texts
from ..explain import escaped, explain
from ..observe import ZONE_BUDGET, Budget, observe
from ..provider import add_provider, provider_keys
from ..render import FORMATS, Result
from ..verdict import BROKEN, evaluate

log = getLogger('DnssecVerify')

PROG = 'octodns-dnssec-verify'
EPILOG = '''\
exit status:
  0  no zone is broken and all of them could be checked
  1  at least one zone is broken
  2  no zone is broken, but at least one couldn't be checked, or the arguments
     or the config are invalid

Zones that aren't signed, aren't protected yet, aren't delegated, or can't be
fully verified don't change the exit status.
'''


class ZoneError(Exception):
    '''
    A zone can't be checked.
    '''


def _error(e):
    # some of dnspython's have several lines
    message = ' '.join(str(e).split())
    name = e.__class__.__name__
    if isinstance(e, (ZoneError, ManagerException, dns.exception.DNSException)):
        return message or name
    # they're not meant for users, some only make sense with their name
    return f'{name}: {message}' if message else name


def _check_ds(records, source):
    for record in records or ():
        try:
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, record)
        except (dns.exception.DNSException, ValueError) as e:
            raise ZoneError(
                texts.INVALID_DS.format(
                    record=record, source=source, error=_error(e)
                )
            ) from e


def _parent_ds(zone_name, method, observation):
    # None when they can't be looked up, that's part of what's found
    try:
        return parent_ds(zone_name, method)
    except dns.exception.DNSException as e:
        if observation.not_delegated is None:
            log.warning(
                'parent_ds: zone=%s, the lookup failed: %s',
                zone_name,
                escaped(_error(e)),
            )
        return None


def check_zone(zone_name, details, method, timeout):
    '''
    Look at a zone in live DNS and work out all there is to know about it.

    :param zone_name: The zone's (IDNA encoded) name.
    :type zone_name: str
    :param details: The zone's entry in what
                    :meth:`octodns.manager.Manager.dnssec_details` returns.
    :type details: dict
    :param method: How to find the delegation, the nameservers' addresses and
                   the parent's DS records, ``resolver`` or ``authoritative``.
    :type method: str
    :param timeout: The seconds that asking its nameservers can take.
    :type timeout: int or float

    :rtype: ~octodns_dnssec_verify.explain.Explanation

    :raises ZoneError: When a DS record can't be read.
    '''
    provider = provider_keys(details)
    candidates = None if provider is None else provider.candidates
    _check_ds(candidates, texts.FROM_PROVIDER)
    observation = observe(zone_name, method, Budget(timeout))
    found = _parent_ds(zone_name, method, observation)
    _check_ds(found, texts.FROM_PARENT)
    evaluation = evaluate(observation, found, time(), candidates)
    return explain(add_provider(evaluation, provider))


def _all_details(manager, zones):
    # each zone's name, and a function and its argument to get a dict with only
    # its details. Zones that are named are looked up one by one, so that one
    # that fails doesn't keep the others from being checked.
    if zones:
        for zone in dict.fromkeys(zones):
            yield zone, manager.dnssec_details, [zone]
    else:
        for zone, details in manager.dnssec_details().items():
            yield zone, dict, {zone: details}


def check_zones(manager, zones, method, timeout):
    '''
    Check zones one after the other. Whatever goes wrong with one is its
    result.

    :param manager: Has the config that the zones are in.
    :type manager: octodns.manager.Manager
    :param zones: The names of the zones to check, all that have
                  ``dnssec.enabled`` set to true when empty.
    :type zones: list[str]
    :param method: See :func:`check_zone`.
    :type method: str
    :param timeout: See :func:`check_zone`.
    :type timeout: int or float

    :rtype: iterator of ~octodns_dnssec_verify.render.Result
    '''
    seen = set()
    for zone, get, arg in _all_details(manager, zones):
        try:
            ((zone, found),) = get(arg).items()
            # it can be named in more than one way
            if zone in seen:
                continue
            seen.add(zone)
            result = Result(zone, check_zone(zone, found, method, timeout))
        except Exception as e:
            log.debug('check_zones: zone=%s, failed', zone, exc_info=True)
            result = Result(zone, error=_error(e))
        yield result


def seconds(value):
    # argparse has the function's name in its message for what isn't a number
    ret = float(value)
    if not 0 < ret < float('inf'):
        raise ArgumentTypeError(f'must be more than 0: {value}')
    return ret


def _parser():
    parser = ArgumentParser(
        prog=PROG,
        description=__doc__,
        epilog=EPILOG,
        formatter_class=RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        '--config-file',
        required=True,
        help='The Manager configuration file to use',
    )
    parser.add_argument(
        '--method',
        choices=['resolver', 'authoritative'],
        default='resolver',
        help='How to find each zone\'s delegation, DS records and '
        'nameservers\' addresses: ask the system\'s resolver, or ask the '
        'authoritative servers starting at the root. The zone\'s nameservers '
        'are always asked directly (default: %(default)s)',
    )
    parser.add_argument(
        '--timeout',
        type=seconds,
        default=ZONE_BUDGET,
        metavar='SECONDS',
        help='How long asking each zone\'s nameservers can take. What isn\'t '
        'done by then is reported as not checked (default: %(default)s)',
    )
    parser.add_argument(
        '--output-format',
        choices=sorted(FORMATS, reverse=True),
        default='text',
        help='Output format (default: %(default)s)',
    )
    parser.add_argument(
        '--brief',
        action='store_true',
        default=False,
        help='Only show each zone\'s status',
    )
    parser.add_argument(
        '--problems-only',
        action='store_true',
        default=False,
        help='Only show problems, warnings and what couldn\'t be checked, and '
        'the zones that have any',
    )
    parser.add_argument(
        'zone',
        nargs='*',
        default=[],
        help='Zones to check, by their names in the config with the trailing '
        'dot. All zones with dnssec.enabled set to true if none are given',
    )
    return parser


def _write(parts):
    # all output goes through here
    for part in parts:
        try:
            stdout.write(part)
            stdout.flush()
        except OSError:
            # Python tries what's left again when it exits, and has an exit
            # status of its own for when that fails too
            with open(devnull, 'w') as fh:
                dup2(fh.fileno(), stdout.fileno())
            raise


def main():
    '''
    The ``octodns-dnssec-verify`` command.

    :return: The exit status.
    :rtype: int
    '''
    parser = _parser()
    results = []

    def checked(found):
        for result in found:
            results.append(result)
            yield result

    try:
        # this also sets up logging, which can fail. It exits by itself when
        # there's something wrong with the arguments.
        args = parser.parse_args(WARNING)
        manager = Manager(args.config_file)
        found = check_zones(manager, args.zone, args.method, args.timeout)
        _write(
            FORMATS[args.output_format](
                checked(found), args.brief, args.problems_only
            )
        )
    except Exception as e:
        # Python's own exit status for this is the one for a broken zone
        log.debug('main: failed', exc_info=True)
        parser.exit(2, f'{PROG}: error: {escaped(_error(e))}\n')

    if any(
        result.explanation is not None
        and result.explanation.verdict.status == BROKEN
        for result in results
    ):
        return 1
    return 2 if any(result.error is not None for result in results) else 0
