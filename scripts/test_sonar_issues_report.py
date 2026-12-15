import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from sonar_issues_report import fetch_issues, main, wait_for_analysis


class SonarReportTests(unittest.TestCase):
    @patch("sonar_issues_report.fetch_issues", return_value=[])
    @patch("sonar_issues_report.wait_for_analysis")
    def test_main_accepts_sonar_token_environment_variable(
        self, wait_for_analysis_mock, _fetch_issues_mock
    ):
        environment = {
            "SONAR_HOST_URL": "https://sonar.example",
            "SONAR_TOKEN": "secret-token",
            "SONAR_PROJECT_KEY": "scan-uuid",
            "SONAR_PROJECT_DIRECTORY": "/workspace/submitted-source",
            "SCAN_TARGET_TYPE": "repository",
            "SCAN_TARGET": "https://github.com/example/repository",
        }
        output = io.StringIO()

        with patch.dict(os.environ, environment, clear=True):
            with redirect_stdout(output):
                main()

        wait_for_analysis_mock.assert_called_once_with(
            "https://sonar.example", "secret-token", "/workspace/submitted-source"
        )
        self.assertEqual(json.loads(output.getvalue())["report"]["issues"], [])

    def test_main_reports_http_policy_failure_without_revealing_token(self):
        environment = {
            "SONAR_HOST_URL": "http://sonar.example",
            "SONAR_TOKEN": "secret-token",
            "SONAR_PROJECT_KEY": "scan-uuid",
            "SONAR_PROJECT_DIRECTORY": "/workspace/submitted-source",
        }

        with patch.dict(os.environ, environment, clear=True):
            with self.assertRaisesRegex(RuntimeError, "SONAR_API_ALLOW_INSECURE=true"):
                main()

    @patch("sonar_issues_report.fetch_issues", return_value=[])
    @patch("sonar_issues_report.wait_for_analysis")
    def test_main_allows_http_when_explicitly_configured(
        self, wait_for_analysis_mock, _fetch_issues_mock
    ):
        environment = {
            "SONAR_HOST_URL": "http://sonar.example",
            "SONAR_TOKEN": "secret-token",
            "SONAR_PROJECT_KEY": "scan-uuid",
            "SONAR_PROJECT_DIRECTORY": "/workspace/submitted-source",
            "SONAR_API_ALLOW_INSECURE": "true",
        }

        with patch.dict(os.environ, environment, clear=True):
            with redirect_stdout(io.StringIO()):
                main()

        wait_for_analysis_mock.assert_called_once_with(
            "http://sonar.example", "secret-token", "/workspace/submitted-source"
        )

    @patch("sonar_issues_report.fetch_issues", return_value=[])
    @patch("sonar_issues_report.wait_for_analysis")
    def test_main_accepts_url_and_project_path_fallbacks(
        self, wait_for_analysis_mock, _fetch_issues_mock
    ):
        environment = {
            "SONAR_URL": "https://sonar.example",
            "SONAR_AUTH_TOKEN": "secret-token",
            "SONAR_PROJECT_KEY": "scan-uuid",
            "SONAR_PROJECT_PATH": "/workspace/submitted-source",
        }
        with patch.dict(os.environ, environment, clear=True):
            with redirect_stdout(io.StringIO()):
                main()

        wait_for_analysis_mock.assert_called_once_with(
            "https://sonar.example", "secret-token", "/workspace/submitted-source"
        )

    @patch("sonar_issues_report.api_get")
    def test_fetch_issues_collects_all_pages(self, api_get):
        api_get.side_effect = [
            {
                "paging": {"total": 2},
                "issues": [{
                    "message": "First",
                    "severity": "CRITICAL",
                    "component": "src/a.py",
                    "rule": "python:S123",
                    "textRange": {"startLine": 7},
                    "unneeded": "omitted",
                }],
            },
            {
                "paging": {"total": 2},
                "issues": [{
                    "message": "Second",
                    "severity": "MAJOR",
                    "component": "src/b.py",
                }],
            },
        ]

        issues = fetch_issues("https://sonar.example", "token", "scan-uuid")

        self.assertEqual(len(issues), 2)
        self.assertEqual(issues[0]["severity"], "CRITICAL")
        self.assertNotIn("unneeded", issues[0])
        self.assertIn("p=1", api_get.call_args_list[0].args[0])
        self.assertIn("p=2", api_get.call_args_list[1].args[0])

    @patch("sonar_issues_report.api_get", return_value={})
    def test_fetch_issues_rejects_invalid_response_instead_of_empty_report(self, _api_get):
        with self.assertRaisesRegex(RuntimeError, "invalid issue-search response"):
            fetch_issues("https://sonar.example", "token", "scan-uuid")

    @patch("sonar_issues_report.api_get", return_value={"task": {"status": "SUCCESS"}})
    def test_wait_for_analysis_requires_scanner_task_file(self, _api_get):
        with tempfile.TemporaryDirectory() as project_directory:
            scanner_work = os.path.join(project_directory, ".scannerwork")
            os.makedirs(scanner_work)
            with open(
                os.path.join(scanner_work, "report-task.txt"),
                "w",
                encoding="utf-8",
            ) as task_file:
                task_file.write("ceTaskId=task-id\n")

            wait_for_analysis("https://sonar.example", "token", project_directory)
