import os
import subprocess
import sys


def test_generate_test_pcap_writes_to_workspace_sample(tmp_path):
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = os.path.join(repo_root, "generate_test_pcap.py")
    output = tmp_path / "sample.pcap"

    env = os.environ.copy()
    env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")
    completed = subprocess.run(
        [sys.executable, script],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert output.exists() is False
    assert os.path.exists(os.path.join(repo_root, "sample.pcap"))
