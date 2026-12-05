import bisect
import datetime
import re
from decimal import Decimal
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

from .findings import Finding, show
from .numbers import parse_number


class LoadError(Exception):
    pass


class FileResult(NamedTuple):
    findings: List[Finding]
    rows: int
    scientific: int
    model_version: Optional[str]
    score_date: Optional[str]
    score_day: Optional[datetime.date]
    header_ok: bool
    cves: List[str]


# FIRST "Get the Data" page, read 2026-12-01.
VERSIONS = [("v2022.01.01", datetime.date(2022, 2, 4)),
            ("v2023.03.01", datetime.date(2023, 3, 7)),
            ("v2025.03.14", datetime.date(2025, 3, 17)),
            ("v2026.06.15", datetime.date(2026, 6, 15))]
COMMENT = r'#model_version:(v[0-9]{4}\.[0-9]{2}\.[0-9]{2}),score_date:(([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:Z|\+0000))'
TOL = Decimal('0.00002')


def plural(n: int, word: str) -> str:
    return '%s %s%s' % (n, word, '' if n == 1 else 's')


def check_file(data: bytes) -> FileResult:
    if not data:
        raise LoadError('file is empty')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise LoadError('file is not UTF-8')
    lines = text.split('\n')
    if lines[-1] == '':
        lines.pop()
    cr = [i for i, line in enumerate(lines, 1) if line.endswith('\r')]
    lines = [line[:-1] if line.endswith('\r') else line for line in lines]
    h = 0
    while h < len(lines) and lines[h].startswith('#'):
        h += 1
    if h == len(lines):
        raise LoadError('no column header line')
    findings = []  # type: List[Finding]
    version = None  # type: Optional[str]
    stamp = None  # type: Optional[str]
    day = None  # type: Optional[datetime.date]
    if h:
        match = re.fullmatch(COMMENT, lines[0])
        if not match:
            findings.append(Finding(1, 'header', 'warning', 'comment line %s does not match #model_version:vYYYY.MM.DD,score_date:YYYY-MM-DDTHH:MM:SS(Z or +0000)' % show(lines[0])))
        else:
            version = match.group(1)
            candidate = match.group(2)
            try:
                day = datetime.datetime(*(int(match.group(i)) for i in range(3, 9))).date()
                stamp = candidate
            except ValueError:
                findings.append(Finding(1, 'header', 'warning', 'score_date %s is not a real calendar date and time' % candidate))
            starts = dict(VERSIONS)
            if version not in starts:
                findings.append(Finding(1, 'header', 'info', 'model_version %s is not in the version list read on 2026-12-01' % version))
            elif day is not None:
                if day < starts[version]:
                    findings.append(Finding(1, 'header', 'warning', 'score_date %s is before %s started publishing (%s)' % (day, version, starts[version])))
                else:
                    expected, start = [(v, d) for v, d in VERSIONS if d <= day][-1]
                    if expected != version:
                        findings.append(Finding(1, 'header', 'warning', 'model_version %s on %s: expected %s for score dates from %s' % (version, day, expected, start)))
        for i in range(2, h + 1):
            findings.append(Finding(i, 'header', 'warning', 'extra comment line ignored (only one is expected)'))
    header = lines[h]
    header_ok = header in ('cve,epss,percentile', 'cve,epss')
    columns = 3 if header == 'cve,epss,percentile' else 2
    if not header_ok:
        findings.append(Finding(h + 1, 'header', 'error', 'column header %s is neither "cve,epss,percentile" nor "cve,epss"' % show(header)))
    elif columns == 3 and not h:
        findings.append(Finding(h + 1, 'header', 'warning', 'no #model_version comment line; files from 2022-02-04 carry one'))
    elif columns == 2:
        findings.append(Finding(h + 1, 'header', 'info', 'two-column v1 layout (cve,epss); rank checks skipped'))
    if cr:
        findings.append(Finding(cr[0], 'header', 'warning', 'lines ending in CR LF: %s (first: line %s); EPSS files use LF' % (len(cr), cr[0])))
    if not text.endswith('\n'):
        findings.append(Finding(len(lines), 'header', 'warning', 'file does not end with LF'))
    rows = sum(bool(line) for line in lines[h + 1:])
    scientific = 0
    cves = []  # type: List[str]
    if not header_ok:
        return FileResult(findings, rows, scientific, version, stamp, day, False, cves)
    seen = {}  # type: Dict[str, int]
    rank_rows = []  # type: List[Tuple[int, List[str], Decimal, Decimal]]
    row_error = False
    for line_no, line in enumerate(lines[h + 1:], h + 2):
        if not line:
            findings.append(Finding(line_no, 'rows', 'warning', 'blank line'))
            continue
        fields = line.split(',')
        if len(fields) != columns:
            findings.append(Finding(line_no, 'rows', 'error', 'row has %s; the header has %s' % (plural(len(fields), 'field'), columns)))
            row_error = True
            continue
        cve = fields[0]
        message = None
        if ' ' in cve or '"' in cve:
            message = 'cve %s contains a space or a double quote' % show(cve)
        elif not re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}', cve):
            message = 'cve %s does not match CVE-YYYY-NNNN (four or more digits)' % show(cve)
        elif cve in seen:
            message = '%s appears on lines %s and %s' % (cve, seen[cve], line_no)
        else:
            seen[cve] = line_no
            cves.append(cve)
        if message:
            findings.append(Finding(line_no, 'rows', 'error', message))
            row_error = True
        values = []  # type: List[Decimal]
        for name, cell in zip(('epss', 'percentile'), fields[1:]):
            number = parse_number(cell)
            if ' ' in cell or '"' in cell:
                message = '%s %s contains a space or a double quote' % (name, show(cell))
            elif number is None:
                message = '%s %s is not a plain decimal number' % (name, show(cell))
            elif not 0 <= number.value <= 1:
                message = '%s %s is outside 0 to 1' % (name, cell)
            else:
                message = None
                values.append(number.value)
                scientific += int(number.scientific)
                if number.places > 5:
                    findings.append(Finding(line_no, 'rows', 'warning', '%s %s has %s decimal places (more than 5)' % (name, cell, number.places)))
            if message:
                findings.append(Finding(line_no, 'rows', 'error', message))
                row_error = True
        if columns == 3 and len(values) == 2:
            rank_rows.append ( (line_no, fields, values[0], values[1]) )
    if scientific:
        findings.append(Finding(0, 'rows', 'info', '%s in scientific notation' % plural(scientific, 'number')))
    if columns == 3 and rows:
        if row_error:
            findings.append(Finding(0, 'rank', 'info', 'rank checks skipped: the rows have errors'))
        else:
            scores = sorted(row[2] for row in rank_rows)
            groups = {}  # type: Dict[Decimal, Set[Decimal]]
            for line_no, fields, score, percentile in rank_rows:
                lt, le = bisect.bisect_left(scores, score), bisect.bisect_right(scores, score)
                if percentile < Decimal(lt) / rows - TOL or percentile > Decimal(le) / rows + TOL:
                    findings.append(Finding(line_no, 'rank', 'error', '%s percentile %s is outside lt=%s/%s to le=%s/%s (tolerance 0.00002) for epss %s' % (fields[0], fields[2], lt, rows, le, rows, fields[1])))
                groups.setdefault(score, set()).add(percentile)
            if rows < 100:
                findings.append(Finding(0, 'rank', 'info', 'rank bounds computed on a tiny population (n=%s)' % rows))
            count = sum(len(values) > 1 for values in groups.values())
            findings.append(Finding(0, 'rank', 'info', '%s distinct score%s carr%s more than one percentile (allowed: scores are rounded)' % (count, '' if count == 1 else 's', 'ies' if count == 1 else 'y')))
    return FileResult(findings, rows, scientific, version, stamp, day, True, cves)


def check_series(previous: FileResult, current: FileResult) -> List[Finding]:
    result = []  # type: List[Finding]
    if previous.score_day is None or current.score_day is None:
        result.append(Finding(0, 'series', 'info', 'a score_date is missing or invalid; date order not checked'))
    elif current.score_day <= previous.score_day:
        result.append(Finding(0, 'series', 'error', "score_date %s is not later than the previous file's %s" % (current.score_day, previous.score_day)))
    if previous.model_version and current.model_version and previous.model_version != current.model_version:
        result.append(Finding(0, 'series', 'warning', 'model_version changed (%s to %s): scores shift at a model boundary, so a series across these two files measures the method change' % (previous.model_version, current.model_version)))
    if previous.header_ok and current.header_ok:
        old, new = set(previous.cves), set(current.cves)
        removed = [cve for cve in previous.cves if cve not in new]
        message = 'CVEs added %s, removed %s' % (len(new - old), len(removed))
        if removed:
            message += ' (first removed: %s)' % ' '.join(removed[:5])
        result.append(Finding(0, 'series', 'info', message))
    return result
