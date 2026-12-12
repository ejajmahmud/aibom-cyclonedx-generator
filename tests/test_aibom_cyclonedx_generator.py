import contextlib
import io
import json
import os
import tempfile
import unittest
from aibom_cyclonedx_generator import (
    AIBOMScanner,
    AIBOMValidationError,
    ComponentType,
    LicenseRisk,
    scan_artifacts_dict,
)
from aibom_cyclonedx_generator.cli import main


class TestAIBOMCycloneDXGenerator(unittest.TestCase):
    def test_scans_models_prompts_datasets_and_mcp_servers(self):
        artifacts = {
            "LICENSE": "MIT License\nPermission is hereby granted, free of charge...",
            "config/app.json": json.dumps(
                {
                    "model": "gpt-4o",
                    "dataset": "data/golden.jsonl",
                    "license": "Apache-2.0",
                }
            ),
            "prompts/system.prompt": "# SPDX-License-Identifier: MIT\nGreet {{user_name}} in {{locale}}.",
            "mcp_config.json": json.dumps(
                {
                    "mcpServers": {
                        "repo-tools": {
                            "command": "python",
                            "args": ["-m", "repo_mcp"],
                            "license": "MIT",
                        }
                    }
                }
            ),
            "requirements.txt": "httpx==0.27.0\n",
        }
        doc = scan_artifacts_dict(artifacts, project_name="demo-ai", project_version="2.0.0")
        cdx = doc.to_cyclonedx_dict()
        self.assertEqual(cdx["bomFormat"], "CycloneDX")
        self.assertEqual(cdx["specVersion"], "1.6")
        refs = {c.bom_ref: c for c in doc.components}
        self.assertIn("model:gpt-4o", refs)
        self.assertIn("dataset:data/golden.jsonl", refs)
        self.assertIn("prompt:prompts/system.prompt", refs)
        self.assertIn("mcp:repo-tools", refs)
        self.assertIn("pkg:pypi/httpx@0.27.0", refs)
        self.assertEqual(refs["model:gpt-4o"].license_risk, LicenseRisk.PROPRIETARY)
        self.assertEqual(
            refs["prompt:prompts/system.prompt"].properties["aibom:templateVars"],
            "locale,user_name",
        )

    def test_sha256_and_serial_number_are_deterministic(self):
        artifacts = {"prompts/a.prompt": "Hello {{name}}"}
        d1 = scan_artifacts_dict(artifacts, project_name="det", project_version="0.1.0")
        d2 = scan_artifacts_dict(artifacts, project_name="det", project_version="0.1.0")
        self.assertEqual(d1.serial_number, d2.serial_number)
        self.assertEqual(d1.components[0].sha256, d2.components[0].sha256)
        self.assertEqual(len(d1.components[0].sha256), 64)

    def test_scan_directory_on_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "prompts"))
            with open(os.path.join(tmp, "prompts", "qa.prompt"), "w", encoding="utf-8") as fh:
                fh.write("# SPDX-License-Identifier: Apache-2.0\nAsk {{topic}} using gemini-2.5-pro.")
            with open(os.path.join(tmp, "evals.jsonl"), "w", encoding="utf-8") as fh:
                fh.write('{"q": "hi"}\n')
            doc = AIBOMScanner().scan_directory(tmp, project_name="disk-proj")
            types = {c.component_type for c in doc.components}
            self.assertIn(ComponentType.PROMPT_TEMPLATE, types)
            self.assertIn(ComponentType.MODEL, types)
            self.assertIn(ComponentType.DATASET, types)

    def test_fail_on_unknown_license_gate(self):
        artifacts = {"prompts/unlicensed.prompt": "Run task {{id}}."}
        with self.assertRaises(AIBOMValidationError):
            scan_artifacts_dict(artifacts, fail_on_unknown_license=True)

    def test_empty_artifacts_and_missing_dir_raise_errors(self):
        with self.assertRaises(AIBOMValidationError):
            scan_artifacts_dict({})
        with self.assertRaises(AIBOMValidationError):
            AIBOMScanner().scan_directory("/nonexistent/path/for/aibom")

    def test_cli_demo_and_summary_mode(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--format", "summary"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertGreaterEqual(out["component_count"], 4)
        self.assertIn("by_license", out["license_inventory"])

    def test_cli_returns_nonzero_on_unknown_license_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "test.prompt"), "w", encoding="utf-8") as fh:
                fh.write("No license header {{x}}")
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = main(["--root", tmp, "--fail-on-unknown-license"])
            self.assertEqual(rc, 1)
            self.assertIn("Unknown license", err.getvalue())
