#
# Turns explanations of zones into output, as text or JSON. It only puts
# together what explain has escaped already, and has no words of its own.
#

from collections import Counter
from dataclasses import dataclass
from json import dumps

from . import texts
from .checks import (
    ADDRESSES_UNCHECKED,
    FAMILY_UNREACHABLE,
    PROBLEM,
    SKIPPED,
    WARNING,
)
from .explain import Explanation, escaped, glossary
from .verdict import BROKEN, UNDELEGATED, UNVERIFIED

# what's left with only problems
_ZONE_STATUSES = {BROKEN, UNDELEGATED, UNVERIFIED}
_FINDING_STATUSES = {PROBLEM, SKIPPED, WARNING}
# only notes, but about something that couldn't be checked
_FINDING_CODES = {ADDRESSES_UNCHECKED, FAMILY_UNREACHABLE}


@dataclass(frozen=True)
class Result:
    '''
    What came of checking a zone.
    '''

    #: The zone's name, or what was given for one. It's escaped here, with its
    #: backslashes, so that no two are the same after that.
    zone: str
    #: None when it couldn't be checked.
    explanation: Explanation | None = None
    #: Why it couldn't be, None when it was. It's escaped here.
    error: str | None = None


def _findings(explanation, problems_only):
    return [
        finding
        for finding in explanation.findings
        if not problems_only
        or finding.status in _FINDING_STATUSES
        or finding.code in _FINDING_CODES
    ]


def _shown(result, problems_only):
    explanation = result.explanation
    return (
        not problems_only
        or explanation is None
        or explanation.verdict.status in _ZONE_STATUSES
        or bool(_findings(explanation, True))
    )


def _parts(result, brief, problems_only):
    # the parts of an explanation that are shown, what the glossary is for
    explanation = result.explanation
    if explanation is None:
        return []
    if brief:
        return [explanation.verdict]
    parts = [explanation.verdict, *_findings(explanation, problems_only)]
    if explanation.first_ds is not None:
        parts.append(explanation.first_ds)
    return parts


def _title(result):
    if result.explanation is None:
        return texts.ZONE_NOT_CHECKED
    return result.explanation.verdict.title


def _heading(result):
    return f'{escaped(result.zone) or texts.NAMELESS} {_title(result)}'


def _zone_lines(result, problems_only):
    yield _heading(result)
    explanation = result.explanation
    if explanation is None:
        yield f'  {escaped(result.error)}'
        return
    yield f'  {explanation.verdict.summary}'
    for line in explanation.verdict.details:
        yield f'  - {line}'
    for finding in _findings(explanation, problems_only):
        yield ''
        yield f'[{finding.title}] {finding.summary}'
        if finding.meaning:
            yield f'  {finding.meaning}'
        for line in finding.details:
            yield f'  - {line}'
    first_ds = explanation.first_ds
    if first_ds is not None:
        yield ''
        yield texts.FIRST_DS_TITLES[first_ds.go]
        yield f'  {first_ds.summary}'
        yield f'  {first_ds.meaning}'
        for record in first_ds.records:
            yield f'  * {record}'
        for line in first_ds.details:
            yield f'  - {line}'
        for line in first_ds.notes:
            yield f'  ({line})'


def _text(lines):
    return ''.join(f'{line}\n' for line in lines)


def text(results, brief=False, problems_only=False):
    '''
    Render zones as text, each one as soon as it's there. The words that they
    use are explained once at the end.

    :param results: What came of checking the zones.
    :type results: iterable of Result
    :param brief: Only have a line with each zone's status.
    :type brief: bool
    :param problems_only: Leave out findings that are fine or only notes, but
                          for notes on addresses that weren't checked, and
                          zones that have no others and whose status isn't
                          ``broken``, ``undelegated`` or ``unverified``. Zones
                          that couldn't be checked are always there.
    :type problems_only: bool

    :return: The text, a part at a time.
    :rtype: iterator of str
    '''
    counts = Counter()
    parts = []
    for result in results:
        counts[_title(result)] += 1
        if not _shown(result, problems_only):
            continue
        if brief:
            yield _text([_heading(result)])
            continue
        yield _text([*_zone_lines(result, problems_only), ''])
        parts += _parts(result, brief, problems_only)
    if not counts:
        yield _text([texts.NO_ZONES])
    if brief or not counts:
        return
    terms = glossary(*parts)
    if terms:
        yield _text([*(f'{term.title}: {term.text}' for term in terms), ''])
    found = ', '.join(f'{n} {title.lower()}' for title, n in counts.items())
    yield _text([texts.ZONES_CHECKED.format(found=found)])


def _verdict_json(verdict):
    return {
        'status': verdict.status,
        'reasons': list(verdict.reasons),
        'title': verdict.title,
        'summary': verdict.summary,
        'details': list(verdict.details),
    }


def _finding_json(finding):
    return {
        'check': finding.check,
        'status': finding.status,
        'code': finding.code,
        'title': finding.title,
        'summary': finding.summary,
        'meaning': finding.meaning,
        'details': list(finding.details),
    }


def _first_ds_json(first_ds):
    return {
        'go': first_ds.go,
        'reasons': list(first_ds.reasons),
        'summary': first_ds.summary,
        'meaning': first_ds.meaning,
        'records': list(first_ds.records),
        'details': list(first_ds.details),
        'notes': list(first_ds.notes),
    }


def _zone_json(result, brief, problems_only):
    explanation = result.explanation
    ret = {
        'error': None if result.error is None else escaped(result.error),
        'verdict': explanation and _verdict_json(explanation.verdict),
    }
    if brief:
        return ret
    first_ds = explanation and explanation.first_ds
    return {
        **ret,
        'findings': [
            _finding_json(finding)
            for finding in (
                _findings(explanation, problems_only) if explanation else ()
            )
        ],
        'first_ds': first_ds and _first_ds_json(first_ds),
    }


def json(results, brief=False, problems_only=False):
    '''
    Render zones as one JSON object, see the README for what's in it. Its
    strings are the ones that :func:`text` has.

    :param results: What came of checking the zones.
    :type results: iterable of Result
    :param brief: Only have each zone's error and verdict.
    :type brief: bool
    :param problems_only: See :func:`text`.
    :type problems_only: bool

    :return: The JSON, all in one part.
    :rtype: iterator of str
    '''
    shown = [result for result in results if _shown(result, problems_only)]
    parts = [p for r in shown for p in _parts(r, brief, problems_only)]
    data = {
        'zones': {
            escaped(result.zone): _zone_json(result, brief, problems_only)
            for result in shown
        },
        'glossary': {term.title: term.text for term in glossary(*parts)},
    }
    yield dumps(data, indent=2) + '\n'


#: The output formats.
FORMATS = {'json': json, 'text': text}
