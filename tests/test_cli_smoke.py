import os
import subprocess
import sys


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE_PCAP = os.path.join(REPO_ROOT, "sample.pcap")


def _run_module(module: str, *args: str, cwd: str = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_ingestion_cli_smoke(tmp_path):
    out_dir = tmp_path / "ingestion_out"
    completed = _run_module(
        "ingestion.cli",
        "--pcap",
        SAMPLE_PCAP,
        "--out-dir",
        str(out_dir),
        "--case-id",
        "TEST-001",
        "--investigator",
        "QA",
    )

    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert os.path.exists(out_dir / "packets.jsonl")
    assert os.path.exists(out_dir / "flows.jsonl")
    assert os.path.exists(out_dir / "evidence_manifest.json")


def test_ingestion_cli_direct_script_smoke(tmp_path):
    out_dir = tmp_path / "ingestion_direct_out"
    env = os.environ.copy()
    env["PYTHONPATH"] = REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    completed = subprocess.run(
        [sys.executable, os.path.join(REPO_ROOT, "ingestion", "cli.py"), "--pcap", SAMPLE_PCAP, "--out-dir", str(out_dir)],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert os.path.exists(out_dir / "packets.jsonl")
    assert os.path.exists(out_dir / "flows.jsonl")
    assert os.path.exists(out_dir / "evidence_manifest.json")


def test_dpi_cli_smoke(tmp_path):
    out_dir = tmp_path / "dpi_out"
    completed = _run_module(
        "dpi.cli",
        "--pcap",
        SAMPLE_PCAP,
        "--out-dir",
        str(out_dir),
    )

    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert os.path.exists(out_dir / "decoded.jsonl")


def test_detection_cli_smoke(tmp_path):
    out_dir = tmp_path / "detection_out"
    completed = _run_module(
        "detection.cli",
        "--pcap",
        SAMPLE_PCAP,
        "--out-dir",
        str(out_dir),
    )

    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert os.path.exists(out_dir / "alerts.jsonl")
