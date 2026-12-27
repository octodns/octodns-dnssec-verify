'''
Check the DNSSEC state of zones in live DNS and explain it. This only looks, it
never changes anything.
'''

from argparse import ArgumentTypeError, RawDescriptionHelpFormatter
from logging import WARNING, Formatter, Logger, getLogger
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
from ..explain import escaped, escaped_name, explain
from ..observe import ZONE_BUDGET, Budget, observe
from ..provider import InvalidRecordError, add_provider, provider_keys
from ..render import FORMATS, Result
from ..verdict import BROKEN, evaluate
from ..zones import ZoneError, zone_details

log = getLogger('DnssecVerify')

PROG = 'octodns-dnssec-verify'
EPILOG = '''\
exit status:
  0  no zone is broken and none failed to be checked
  1  at least one zone is broken
  2  no zone was found to be broken, but at least one couldn't be checked, the
     arguments or the config are invalid, or the output couldn't be written

Zones that aren't signed, aren't protected yet, aren't delegated, or can't be
fully verified don't change the exit status.
'''


def _error(e):
    # some of dnspython's have several lines
    message = ' '.join(str(e).split())
    name = e.__class__.__name__
    if isinstance(e, (ManagerException, dns.exception.DNSException)):
        return message or name
    # they're not meant for users, some only make sense with their name
    return f'{name}: {message}' if message else name


# what a record has from where it was logged, not from what's logged
_OF_CALLER = {
    'filename',
    'funcName',
    'levelname',
    'module',
    'pathname',
    'processName',
    'taskName',
    'threadName',
}
_CALL_HANDLERS = Logger.callHandlers


def _text(value):
    try:
        return str(value)
    except Exception as e:
        return f'{value.__class__.__name__} ({e.__class__.__name__})'


def _escape_record(record):
    try:
        message = record.getMessage()
    except Exception:
        # what's logged doesn't fit its format
        message = f'{_text(record.msg)} {_text(record.args)}'
    record.msg, record.args = message, None
    if record.exc_info:
        # formatters use this when it's there
        record.exc_text = Formatter().formatException(record.exc_info)
        record.exc_info = None
    for name, value in list(vars(record).items()):
        # providers have their id from the config in the logger's name, and
        # anything can be in what's passed as extra
        if name in _OF_CALLER:
            value = value and escaped_name(value)
        elif value is not None and type(value) not in (bool, float, int):
            value = escaped(_text(value))
        setattr(record, name, value)
    # what the ones without any have
    record.args = ()


def _call_handlers(logger, record):
    _escape_record(record)
    _CALL_HANDLERS(logger, record)


def _escape_logs():
    # Core and providers log what APIs say as it is. Every record goes through
    # this once it's complete and before any handler sees it, whatever the
    # handlers and formatters are, also with --logging-config. So they get
    # records without anything that could do something to a terminal or pass for
    # another line. Tracebacks quote it too.
    Logger.callHandlers = _call_handlers


def _invalid_record(rdtype, record, origin, e, **values):
    return ZoneError(
        texts.INVALID_RECORD.replace('{origin}', origin),
        type=dns.rdatatype.to_text(rdtype),
        record=record,
        error=_error(e),
        **values,
    )


def _provider_keys(details):
    try:
        return provider_keys(details)
    except InvalidRecordError as e:
        raise _invalid_record(
            e.rdtype,
            e.record,
            texts.FROM_PROVIDER,
            e.__cause__,
            provider=e.provider,
        ) from e


def _check_parent_ds(records):
    for record in records or ():
        try:
            dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, record)
        except (dns.exception.DNSException, ValueError) as e:
            raise _invalid_record(
                dns.rdatatype.DS, record, texts.FROM_PARENT, e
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
                _error(e),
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

    :raises ZoneError: When a DS record or a provider's key can't be read.
    '''
    provider = _provider_keys(details)
    candidates = None if provider is None else provider.candidates
    observation = observe(zone_name, method, Budget(timeout))
    found = _parent_ds(zone_name, method, observation)
    _check_parent_ds(found)
    evaluation = evaluate(observation, found, time(), candidates)
    return explain(add_provider(evaluation, provider))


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
    for zone, details, error in zone_details(manager, zones):
        try:
            if error is not None:
                raise error
            result = Result(zone, check_zone(zone, details, method, timeout))
        except Exception as e:
            log.debug('check_zones: zone=%s, failed', zone, exc_info=True)
            result = Result(
                zone,
                error=(
                    e.text if isinstance(e, ZoneError) else escaped(_error(e))
                ),
            )
        yield result


def seconds(value):
    # argparse has the function's name in its message for what isn't a number
    ret = float(value)
    if not 0 < ret < float('inf'):
        raise ArgumentTypeError(f'must be more than 0: {value}')
    return ret


class _Parser(ArgumentParser):
    def error(self, message):
        # it quotes the arguments
        super().error(escaped(message))


def _parser():
    parser = _Parser(
        prog=PROG,
        description=__doc__,
        epilog=EPILOG,
        formatter_class=RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        '--config-file', required=True, help='The octoDNS config file'
    )
    parser.add_argument(
        '--method',
        choices=['resolver', 'authoritative'],
        default='resolver',
        help='How to find the parent zone\'s nameservers, and each zone\'s DS '
        'records and nameservers\' addresses: ask the system\'s resolver, '
        'whose answers can be cached, or ask the authoritative servers '
        'starting at the root. The delegation is always read from the parent '
        'zone\'s nameservers, and the zone\'s records from its own (default: '
        '%(default)s)',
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
        help='Output format, json can\'t be used with --log-stream-stdout '
        '(default: %(default)s)',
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
        help='Only show zones that have problems, warnings or something that '
        'couldn\'t be checked, and only those findings',
    )
    parser.add_argument(
        'zone',
        nargs='*',
        default=[],
        help='Zones to check, by their names in the config with the trailing '
        'dot. All zones with dnssec.enabled set to true if none are given',
    )
    return parser


class _OutputError(Exception):
    '''
    The output can't be written.
    '''


def _write(parts):
    # All output goes through here. It's escaped, but not everything that's
    # printable can be printed everywhere.
    encoding = stdout.encoding or 'utf-8'
    for part in parts:
        part = part.encode(encoding, 'backslashreplace').decode(encoding)
        try:
            stdout.write(part)
            stdout.flush()
        except OSError as e:
            # Python tries what's left again when it exits, and has an exit
            # status of its own for when that fails too
            with open(devnull, 'w') as fh:
                dup2(fh.fileno(), stdout.fileno())
            raise _OutputError from e


def _status(results):
    if any(
        result.explanation is not None
        and result.explanation.verdict.status == BROKEN
        for result in results
    ):
        return 1
    return 2 if any(result.error is not None for result in results) else 0


def main():
    '''
    The ``octodns-dnssec-verify`` command.

    :return: The exit status.
    :rtype: int
    '''
    _escape_logs()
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
        if args.output_format == 'json' and args.log_stream_stdout:
            parser.error(
                '--log-stream-stdout can\'t be used with --output-format json, '
                'it puts log lines into the JSON'
            )
        manager = Manager(args.config_file)
        found = check_zones(manager, args.zone, args.method, args.timeout)
        _write(
            FORMATS[args.output_format](
                checked(found), args.brief, args.problems_only
            )
        )
    except Exception as e:
        # Python's own exit status for this is the one for a broken zone, it's
        # that when one was found before this
        log.debug('main: failed', exc_info=True)
        message = f'{PROG}: error: {escaped(_error(e.__cause__ or e))}\n'
        if isinstance(e, _OutputError) and isinstance(
            e.__cause__, BrokenPipeError
        ):
            # nobody reads the output any more, that's no error
            message = None
        parser.exit(_status(results) or 2, message)

    return _status(results)
