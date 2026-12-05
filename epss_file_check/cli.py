import sys
from typing import List, Optional, TextIO

from .checks import FileResult, LoadError, check_file, check_series
from .findings import SEVERITIES

USAGE = 'usage: python3 -B -m epss_file_check [--previous FILE] FILE...'


def main(argv: List[str], stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None) -> int:
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    series = bool(argv and argv[0] == '--previous')
    paths = argv[1:] if series else argv
    if not paths or (series and len(paths) != 2) or any(path.startswith('-') for path in paths):
        print(USAGE, file=stderr)
        return 2
    results = []  # type: List[FileResult]
    for path in paths:
        try:
            with open(path, 'rb') as handle:
                results.append(check_file(handle.read()))
        except OSError:
            print('error: %s: cannot read file' % path, file=stderr)
            return 2
        except LoadError as exc:
            print('error: %s: %s' % (path, exc), file=stderr)
            return 2
    counts = dict.fromkeys(SEVERITIES, 0)
    for i, (path, result) in enumerate(zip(paths, results)):
        findings = list(result.findings)
        if series and i == 1:
            findings.extend(check_series(results[0], result))
        for finding in findings:
            print('%s:%s %s %s: %s' % (path, finding.line, finding.check, finding.severity, finding.message), file=stdout)
            counts[finding.severity] += 1
    for path, result in zip(paths, results):
        print('summary: %s rows=%s scientific=%s model_version=%s score_date=%s' % (path, result.rows, result.scientific, result.model_version or '-', result.score_date or '-'), file=stdout)
    print('total: error=%s warning=%s info=%s' % (counts['error'], counts['warning'], counts['info']), file=stdout)
    return 1 if counts['error'] else 0


def main_cli() -> int:
    sys.stdout.reconfigure(errors='backslashreplace')
    sys.stderr.reconfigure(errors='backslashreplace')
    return main(sys.argv[1:])
