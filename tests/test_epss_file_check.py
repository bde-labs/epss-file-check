"""Closed test list for epss_file_check. Tests build files in memory or read committed samples; they create no files."""

import io
import json
import os
import unittest
from typing import List, Optional, Tuple

from epss_file_check.checks import LoadError, check_file, check_series
from epss_file_check.cli import USAGE, main
from epss_file_check.findings import Finding

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")

COMMENT = "#model_version:v2026.06.15,score_date:2026-07-01T12:00:00Z"
SCORES = ["0.00046", "0.001", "0.001", "0.0025", "0.01", "0.05", "0.2", "0.5", "0.9", "0.99999"]
PERCENTILES = ["0.1", "0.3", "0.3", "0.4", "0.5", "0.6", "0.7", "0.8", "0.9", "1.0"]
TINY = Finding(0, "rank", "info", "rank bounds computed on a tiny population (n=10)")


def multiple(count: int) -> Finding:
    word = "score carries" if count == 1 else "scores carry"
    return Finding(0, "rank", "info", "%d distinct %s more than one percentile (allowed: scores are rounded)" % (count, word))


def clean_rows(changes: Optional[dict] = None) -> List[str]:
    rows = []
    for index, (score, percentile) in enumerate(zip(SCORES, PERCENTILES), start=1):
        if changes and index in changes:
            percentile = changes[index]
        rows.append("CVE-2024-%04d,%s,%s" % (index, score, percentile))
    return rows


def build(lines: List[str], end: str = "\n") -> bytes:
    return (end.join(lines) + end).encode("utf-8")


def findings(lines: List[str]) -> List[Finding]:
    return check_file(build(lines)).findings


def rows_file(rows: List[str]) -> List[str]:
    return [COMMENT, "cve,epss,percentile"] + rows


def header_file(comment: str) -> List[str]:
    return [comment, "cve,epss,percentile"] + clean_rows()


def without_rank(found: List[Finding]) -> List[Finding]:
    return [f for f in found if f.check != "rank"]


class CleanFileTests(unittest.TestCase):
    def test_clean_file_has_only_rank_info(self) -> None:
        self.assertEqual(findings(rows_file(clean_rows())), [TINY, multiple(0)])

    def test_clean_file_summary_fields(self) -> None:
        result = check_file(build(rows_file(clean_rows())))
        self.assertEqual((result.rows, result.scientific, result.model_version, result.score_date),
                         (10, 0, "v2026.06.15", "2026-07-01T12:00:00Z"))

    def test_rows_in_any_order(self) -> None:
        self.assertEqual(findings(rows_file(list(reversed(clean_rows())))), [TINY, multiple(0)])


class RankTests(unittest.TestCase):
    def test_row_seven_below_bounds(self) -> None:
        self.assertEqual(findings(rows_file(clean_rows({7: "0.5"}))), [
            Finding(9, "rank", "error", "CVE-2024-0007 percentile 0.5 is outside lt=6/10 to le=7/10 (tolerance 0.00002) for epss 0.2"),
            TINY, multiple(0)])

    def test_above_le_plus_tolerance(self) -> None:
        self.assertEqual(findings(rows_file(clean_rows({2: "0.30003"})))[0],
                         Finding(4, "rank", "error", "CVE-2024-0002 percentile 0.30003 is outside lt=1/10 to le=3/10 (tolerance 0.00002) for epss 0.001"))

    def test_below_lt_minus_tolerance(self) -> None:
        self.assertEqual(findings(rows_file(clean_rows({2: "0.09997"})))[0],
                         Finding(4, "rank", "error", "CVE-2024-0002 percentile 0.09997 is outside lt=1/10 to le=3/10 (tolerance 0.00002) for epss 0.001"))

    def test_inside_tolerance_above(self) -> None:
        self.assertEqual(findings(rows_file(clean_rows({2: "0.30001"}))), [TINY, multiple(1)])

    def test_inside_tolerance_below(self) -> None:
        self.assertEqual(findings(rows_file(clean_rows({2: "0.09999"}))), [TINY, multiple(1)])

    def test_tie_split_across_bounds(self) -> None:
        self.assertEqual(findings(rows_file(clean_rows({2: "0.1", 3: "0.3"}))), [TINY, multiple(1)])

    def test_exact_tolerance_edge_is_allowed(self) -> None:
        self.assertEqual(findings(rows_file(clean_rows({2: "0.30002", 3: "0.09998"}))), [TINY, multiple(1)])

    def test_equal_values_in_other_notation_are_one_score(self) -> None:
        rows = clean_rows()
        rows[2] = "CVE-2024-0003,1e-3,3e-1"
        found = findings(rows_file(rows))
        self.assertEqual(found, [Finding(0, "rows", "info", "2 numbers in scientific notation"), TINY, multiple(0)])

    def test_rank_error_keeps_written_text(self) -> None:
        found = findings(rows_file(["CVE-2024-0001,0.1,0.33333", "CVE-2024-0002,0.2,0.66667", "CVE-2024-0003,5e-1,4e-05"]))
        self.assertEqual(found[1], Finding(5, "rank", "error", "CVE-2024-0003 percentile 4e-05 is outside lt=2/3 to le=3/3 (tolerance 0.00002) for epss 5e-1"))

    def test_population_of_100_has_no_tiny_info(self) -> None:
        rows = ["CVE-2024-%04d,0.5,1.0" % i for i in range(1, 101)]
        self.assertEqual(findings(rows_file(rows)), [multiple(0)])

    def test_rank_skipped_when_rows_have_errors(self) -> None:
        rows = clean_rows({7: "0.5"})
        rows[0] = "CVE-2024-1,0.00046,0.1"
        self.assertEqual(findings(rows_file(rows))[-1], Finding(0, "rank", "info", "rank checks skipped: the rows have errors"))

    def test_header_only_file_has_no_rank(self) -> None:
        self.assertEqual(findings(rows_file([])), [])


class NumberTests(unittest.TestCase):
    def test_scientific_notation_is_accepted_and_counted(self) -> None:
        found = findings(rows_file(["CVE-2024-0001,4.3e-4,0.33333", "CVE-2024-0002,0.001,0.66667", "CVE-2024-0003,0.5,1.0"]))
        self.assertEqual(found, [Finding(0, "rows", "info", "1 number in scientific notation"),
                                 Finding(0, "rank", "info", "rank bounds computed on a tiny population (n=3)"), multiple(0)])

    def test_score_above_one(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,1.00001,1.0"]))[0],
                         Finding(3, "rows", "error", "epss 1.00001 is outside 0 to 1"))

    def test_percentile_above_one_in_scientific_notation(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,0.5,1e1"]))[0],
                         Finding(3, "rows", "error", "percentile 1e1 is outside 0 to 1"))

    def test_negative_number(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,-0.1,1.0"]))[0],
                         Finding(3, "rows", "error", "epss \"-0.1\" is not a plain decimal number"))

    def test_extra_field(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,0,5,1.0"]))[0],
                         Finding(3, "rows", "error", "row has 4 fields; the header has 3"))

    def test_missing_field(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,0.5"]))[0],
                         Finding(3, "rows", "error", "row has 2 fields; the header has 3"))

    def test_space_in_number(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001, 0.1,1.0"]))[0],
                         Finding(3, "rows", "error", "epss \" 0.1\" contains a space or a double quote"))

    def test_double_quote_in_number(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,\"0.1\",1.0"]))[0],
                         Finding(3, "rows", "error", "epss \"\\\"0.1\\\"\" contains a space or a double quote"))

    def test_six_decimal_places(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,0.123456,1.0"]))[0],
                         Finding(3, "rows", "warning", "epss 0.123456 has 6 decimal places (more than 5)"))

    def test_scientific_places_count_as_written_value(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,1.5e-6,1.0"]))[:2],
                         [Finding(3, "rows", "warning", "epss 1.5e-6 has 7 decimal places (more than 5)"),
                          Finding(0, "rows", "info", "1 number in scientific notation")])

    def test_non_ascii_digits_fail_closed(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,0.\u0665,1.0"]))[0],
                         Finding(3, "rows", "error", "epss \"0.\\u0665\" is not a plain decimal number"))

    def test_other_shapes_fail_closed(self) -> None:
        for text in ("", ".5", "5.", "+0.5", "0x1", "1e", "1e+5", "inf", "NaN", "0.5\t", "0.5\r0"):
            with self.subTest(text=text):
                self.assertEqual(findings(rows_file(["CVE-2024-0001,%s,1.0" % text]))[0],
                                 Finding(3, "rows", "error", "epss %s is not a plain decimal number" % json.dumps(text)))


    def test_decimal_that_cannot_be_built(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,1e-99999999999999999999999999,1.0"]))[0],
                         Finding(3, "rows", "error", "epss \"1e-99999999999999999999999999\" is not a plain decimal number"))

    def test_whole_numbers(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,0,0.5", "CVE-2024-0002,1,1"])),
                         [Finding(0, "rank", "info", "rank bounds computed on a tiny population (n=2)"), multiple(0)])


class RowTests(unittest.TestCase):
    def test_short_cve_number(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-1,0.5,1.0"]))[0],
                         Finding(3, "rows", "error", "cve \"CVE-2024-1\" does not match CVE-YYYY-NNNN (four or more digits)"))

    def test_lowercase_cve(self) -> None:
        self.assertEqual(findings(rows_file(["cve-2024-0001,0.5,1.0"]))[0],
                         Finding(3, "rows", "error", "cve \"cve-2024-0001\" does not match CVE-YYYY-NNNN (four or more digits)"))

    def test_space_in_cve(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001 ,0.5,1.0"]))[0],
                         Finding(3, "rows", "error", "cve \"CVE-2024-0001 \" contains a space or a double quote"))

    def test_duplicate_cve_names_both_lines(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,0.5,1.0", "CVE-2024-0002,0.5,1.0", "CVE-2024-0001,0.5,1.0"]))[0],
                         Finding(5, "rows", "error", "CVE-2024-0001 appears on lines 3 and 5"))

    def test_blank_line(self) -> None:
        self.assertEqual(findings(rows_file(["CVE-2024-0001,0.5,1.0", "", "CVE-2024-0002,0.5,1.0"]))[0],
                         Finding(4, "rows", "warning", "blank line"))

    def test_blank_line_is_not_a_row(self) -> None:
        self.assertEqual(check_file(build(rows_file(["CVE-2024-0001,0.5,1.0", ""]))).rows, 1)


class HeaderTests(unittest.TestCase):
    def test_version_before_its_start(self) -> None:
        self.assertEqual(without_rank(findings(header_file("#model_version:v2026.06.15,score_date:2026-06-14T12:00:00Z"))),
                         [Finding(1, "header", "warning", "score_date 2026-06-14 is before v2026.06.15 started publishing (2026-06-15)")])

    def test_later_version_in_force(self) -> None:
        self.assertEqual(without_rank(findings(header_file("#model_version:v2025.03.14,score_date:2026-06-15T12:00:00Z"))),
                         [Finding(1, "header", "warning", "model_version v2025.03.14 on 2026-06-15: expected v2026.06.15 for score dates from 2026-06-15")])

    def test_last_day_of_old_version(self) -> None:
        self.assertEqual(without_rank(findings(header_file("#model_version:v2025.03.14,score_date:2026-06-14T12:55:00Z"))), [])

    def test_v2022_before_start_with_plus_zero(self) -> None:
        self.assertEqual(without_rank(findings(header_file("#model_version:v2022.01.01,score_date:2022-02-03T00:00:00+0000"))),
                         [Finding(1, "header", "warning", "score_date 2022-02-03 is before v2022.01.01 started publishing (2022-02-04)")])

    def test_plus_zero_and_z_both_accepted(self) -> None:
        for stamp in ("2022-02-04T00:00:00+0000", "2022-02-04T00:00:00Z"):
            with self.subTest(stamp=stamp):
                self.assertEqual(without_rank(findings(header_file("#model_version:v2022.01.01,score_date:" + stamp))), [])

    def test_impossible_month(self) -> None:
        self.assertEqual(without_rank(findings(header_file("#model_version:v2026.06.15,score_date:2026-13-01T00:00:00Z"))),
                         [Finding(1, "header", "warning", "score_date 2026-13-01T00:00:00Z is not a real calendar date and time")])

    def test_impossible_time(self) -> None:
        self.assertEqual(without_rank(findings(header_file("#model_version:v2026.06.15,score_date:2026-07-01T24:00:00Z"))),
                         [Finding(1, "header", "warning", "score_date 2026-07-01T24:00:00Z is not a real calendar date and time")])

    def test_unknown_version(self) -> None:
        self.assertEqual(without_rank(findings(header_file("#model_version:v2030.01.01,score_date:2030-01-02T00:00:00Z"))),
                         [Finding(1, "header", "info", "model_version v2030.01.01 is not in the version list read on 2026-12-01")])

    def test_malformed_comment(self) -> None:
        self.assertEqual(without_rank(findings(header_file("#model_version:v2026.06.15,score_date:2026-07-01T12:00:00+00:00"))),
                         [Finding(1, "header", "warning", "comment line \"#model_version:v2026.06.15,score_date:2026-07-01T12:00:00+00:00\" does not match #model_version:vYYYY.MM.DD,score_date:YYYY-MM-DDTHH:MM:SS(Z or +0000)")])

    def test_second_comment_line(self) -> None:
        self.assertEqual(without_rank(findings([COMMENT, "#extra", "cve,epss,percentile"] + clean_rows())),
                         [Finding(2, "header", "warning", "extra comment line ignored (only one is expected)")])

    def test_three_columns_without_comment(self) -> None:
        self.assertEqual(without_rank(findings(["cve,epss,percentile"] + clean_rows())),
                         [Finding(1, "header", "warning", "no #model_version comment line; files from 2022-02-04 carry one")])

    def test_two_column_layout(self) -> None:
        self.assertEqual(findings(["cve,epss", "CVE-2024-0001,0.5", "CVE-2024-0002,4e-05"]),
                         [Finding(1, "header", "info", "two-column v1 layout (cve,epss); rank checks skipped"),
                          Finding(0, "rows", "info", "1 number in scientific notation")])

    def test_wrong_column_header(self) -> None:
        self.assertEqual(findings([COMMENT, "cve,score,percentile"] + clean_rows()),
                         [Finding(2, "header", "error", "column header \"cve,score,percentile\" is neither \"cve,epss,percentile\" nor \"cve,epss\"")])

    def test_no_final_lf(self) -> None:
        data = build(rows_file(clean_rows()))[:-1]
        self.assertEqual(without_rank(check_file(data).findings), [Finding(12, "header", "warning", "file does not end with LF")])

    def test_crlf_file(self) -> None:
        data = build(rows_file(clean_rows()), end="\r\n")
        self.assertEqual(check_file(data).findings,
                         [Finding(1, "header", "warning", "lines ending in CR LF: 12 (first: line 1); EPSS files use LF"), TINY, multiple(0)])


    def test_one_crlf_line(self) -> None:
        lines = rows_file(clean_rows())
        lines[1] += "\r"
        self.assertEqual(without_rank(findings(lines)),
                         [Finding(2, "header", "warning", "lines ending in CR LF: 1 (first: line 2); EPSS files use LF")])

    def test_unknown_version_with_impossible_date(self) -> None:
        self.assertEqual(without_rank(findings(header_file("#model_version:v2030.01.01,score_date:2030-02-30T00:00:00Z"))),
                         [Finding(1, "header", "warning", "score_date 2030-02-30T00:00:00Z is not a real calendar date and time"),
                          Finding(1, "header", "info", "model_version v2030.01.01 is not in the version list read on 2026-12-01")])

    def test_second_sixty(self) -> None:
        self.assertEqual(without_rank(findings(header_file("#model_version:v2026.06.15,score_date:2026-07-01T12:00:60Z"))),
                         [Finding(1, "header", "warning", "score_date 2026-07-01T12:00:60Z is not a real calendar date and time")])

    def test_blank_column_header(self) -> None:
        self.assertEqual(findings([COMMENT, ""] + clean_rows()),
                         [Finding(2, "header", "error", "column header \"\" is neither \"cve,epss,percentile\" nor \"cve,epss\"")])


class LoadTests(unittest.TestCase):
    def test_empty_file(self) -> None:
        with self.assertRaisesRegex(LoadError, "^file is empty$"):
            check_file(b"")

    def test_comment_only_file(self) -> None:
        with self.assertRaisesRegex(LoadError, "^no column header line$"):
            check_file(COMMENT.encode("ascii") + b"\n")

    def test_not_utf8(self) -> None:
        with self.assertRaisesRegex(LoadError, "^file is not UTF-8$"):
            check_file(b"cve,epss\n\xff\n")


class SeriesTests(unittest.TestCase):
    def result(self, comment: str, rows: List[str]) -> "object":
        return check_file(build([comment, "cve,epss,percentile"] + rows))

    def test_model_change(self) -> None:
        previous = self.result("#model_version:v2025.03.14,score_date:2026-06-14T12:55:00Z", clean_rows())
        current = self.result("#model_version:v2026.06.15,score_date:2026-06-15T12:03:41Z", clean_rows())
        self.assertEqual(check_series(previous, current), [
            Finding(0, "series", "warning", "model_version changed (v2025.03.14 to v2026.06.15): scores shift at a model boundary, so a series across these two files measures the method change"),
            Finding(0, "series", "info", "CVEs added 0, removed 0")])

    def test_not_later(self) -> None:
        previous = self.result("#model_version:v2025.03.14,score_date:2026-06-14T12:55:00Z", clean_rows())
        current = self.result("#model_version:v2025.03.14,score_date:2026-06-14T13:00:00Z", clean_rows())
        self.assertEqual(check_series(previous, current)[0],
                         Finding(0, "series", "error", "score_date 2026-06-14 is not later than the previous file's 2026-06-14"))

    def test_removed_cve(self) -> None:
        previous = self.result("#model_version:v2026.06.15,score_date:2026-07-01T12:00:00Z", clean_rows())
        current = self.result("#model_version:v2026.06.15,score_date:2026-07-02T12:00:00Z", clean_rows()[1:])
        self.assertEqual(check_series(previous, current),
                         [Finding(0, "series", "info", "CVEs added 0, removed 1 (first removed: CVE-2024-0001)")])

    def test_first_removed_lists_five(self) -> None:
        previous = self.result("#model_version:v2026.06.15,score_date:2026-07-01T12:00:00Z", clean_rows())
        current = self.result("#model_version:v2026.06.15,score_date:2026-07-02T12:00:00Z", clean_rows()[7:])
        self.assertEqual(check_series(previous, current), [Finding(0, "series", "info",
                         "CVEs added 0, removed 7 (first removed: CVE-2024-0001 CVE-2024-0002 CVE-2024-0003 CVE-2024-0004 CVE-2024-0005)")])

    def test_wrong_header_skips_cve_counts(self) -> None:
        previous = self.result("#model_version:v2026.06.15,score_date:2026-07-01T12:00:00Z", clean_rows())
        current = check_file(build(["#model_version:v2026.06.15,score_date:2026-07-02T12:00:00Z", "cve,score"] + clean_rows()))
        self.assertEqual(check_series(previous, current), [])

    def test_unknown_date(self) -> None:
        previous = check_file(build(["cve,epss", "CVE-2024-0001,0.5"]))
        current = self.result(COMMENT, clean_rows())
        self.assertEqual(check_series(previous, current),
                         [Finding(0, "series", "info", "a score_date is missing or invalid; date order not checked"),
                          Finding(0, "series", "info", "CVEs added 9, removed 0")])


def run_cli(argv: List[str]) -> Tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, out, err)
    return code, out.getvalue(), err.getvalue()


def sample(name: str) -> str:
    return os.path.join(SAMPLES, name)


def expected(name: str) -> str:
    with open(sample(name), encoding="utf-8") as handle:
        return handle.read().replace("samples/", SAMPLES + os.sep)


class CliTests(unittest.TestCase):
    def test_ok_sample(self) -> None:
        self.assertEqual(run_cli([sample("ok.csv")]), (0, expected("ok.expected"), ""))

    def test_bad_sample(self) -> None:
        self.assertEqual(run_cli([sample("bad.csv")]), (1, expected("bad.expected"), ""))

    def test_rank_sample(self) -> None:
        self.assertEqual(run_cli([sample("rank.csv")]), (1, expected("rank.expected"), ""))

    def test_series_sample(self) -> None:
        self.assertEqual(run_cli(["--previous", sample("previous.csv"), sample("ok.csv")]), (0, expected("series.expected"), ""))

    def test_empty_and_headerless_exit_2(self) -> None:
        self.assertEqual(run_cli([sample("empty.csv")]), (2, "", "error: %s: file is empty\n" % sample("empty.csv")))
        self.assertEqual(run_cli([sample("no-header.csv")]), (2, "", "error: %s: no column header line\n" % sample("no-header.csv")))

    def test_unreadable_file(self) -> None:
        missing = sample("missing.csv")
        self.assertEqual(run_cli([sample("ok.csv"), missing]), (2, "", "error: %s: cannot read file\n" % missing))

    def test_usage(self) -> None:
        for argv in ([], ["--json", sample("ok.csv")], ["--previous", sample("ok.csv")], ["--previous", "-x", sample("ok.csv")],
                     ["--previous", sample("previous.csv"), sample("ok.csv"), sample("ok.csv")]):
            with self.subTest(argv=argv):
                self.assertEqual(run_cli(argv), (2, "", USAGE + "\n"))


if __name__ == "__main__":
    unittest.main()
