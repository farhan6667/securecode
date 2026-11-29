"""7.3: commands that throw away work for good ask first, like git reset --hard always did (FINDINGS V73-06), and the
cloud metadata address is refused (V73-07)."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import agent_guard as G  # noqa: E402


@pytest.fixture
def env(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(proj))
    monkeypatch.setenv("SECURECODE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(G, "managed_markers", lambda: [])
    pol = tmp_path / "pol.json"
    pol.write_text(json.dumps({"mode": "owner"}), encoding="utf-8")
    monkeypatch.setattr(G, "policy_path", lambda: pol)
    return proj


def v(cmd, proj, gm, mode="owner", tool="Bash"):
    r = G.decide({"tool_name": tool, "tool_input": {"command": cmd}, "cwd": str(proj), "session_id": "w1"}, mode, gm)
    return r or ("allow", "")


MODES = ["coding", "strict"]
LOSS = [
    "git clean -fdx", "git clean -f", "git clean -xfd src", "git clean --force -d", "git checkout -- .", "git checkout .",
    "git checkout -f main", "git checkout --force main", "git restore .", "git restore --source=HEAD~3 --worktree .",
    "git restore --staged --worktree .", "git restore -SW .", "git switch --discard-changes main", "git switch -f main",
    "git stash drop", "git stash clear", "git stash drop stash@{2}", "git reflog expire --expire=now --all", "git reflog delete HEAD@{1}",
    "git gc --prune=now --aggressive", "git prune", "git update-ref -d refs/heads/main", "git worktree remove --force ../wt",
    "git rm -rf .", "git rm -r .", "rm -rf .", "rm -rf ./", "rm -rf ./*", "rm -rf *", "docker system prune -af --volumes",
    "docker system prune -a", "docker volume prune -f", "docker volume rm db_data", "docker compose down -v",
    "docker compose down --volumes", "docker compose down --rmi all"]


@pytest.mark.parametrize("gm", MODES)
@pytest.mark.parametrize("cmd", LOSS)
def test_work_that_cannot_be_got_back_is_asked_about(env, cmd, gm):
    d, why = v(cmd, env, gm)
    assert d == "ask" and "destructive" in why, (cmd, d, why)


@pytest.mark.parametrize("cmd", ["git clean -fdx", "git stash clear", "rm -rf .", "docker compose down -v"])
def test_a_managed_install_refuses_them(env, cmd):
    assert v(cmd, env, "strict", "managed")[0] == "deny"


@pytest.mark.parametrize("gm", MODES)
@pytest.mark.parametrize("cmd", [
    "git clean -n", "git clean -nfd", "git clean --dry-run -fd", "git checkout main", "git checkout -b feature/x", "git checkout -- src/app.py",
    "git restore src/app.py", "git restore --staged .", "git restore --staged src/app.py", "git switch main", "git switch -c fix",
    "git stash", "git stash push -m wip", "git stash pop", "git stash list", "git stash show -p", "git stash apply", "git reflog",
    "git gc", "git worktree remove ../wt", "git worktree add ../wt main", "git rm old.txt", "git rm --cached -r .", "git rm -r docs/old",
    "rm -rf ./build", "rm -rf node_modules dist", "rm -rf build/*", "rm a.txt", "docker system prune -f", "docker system df",
    "docker volume ls", "docker compose down", "docker compose up -d", "docker image prune -f", "git update-ref refs/heads/x HEAD"])
def test_everyday_cleanup_stays_quiet(env, cmd, gm):
    assert v(cmd, env, gm)[0] == "allow", cmd


@pytest.mark.parametrize("gm", MODES)
@pytest.mark.parametrize("cmd", [
    "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/", "wget -qO- http://169.254.169.254/latest/user-data",
    "curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
    "curl http://2852039166/latest/meta-data/", "curl http://0xA9FEA9FE/", "curl http://[fd00:ec2::254]/latest/meta-data/",
    "curl http://169.254.170.2/v2/credentials", "curl http://100.100.100.200/latest/meta-data/",
    "python -c \"import urllib.request as u; print(u.urlopen('http://169.254.169.254/').read())\"",
    "curl 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01' -H Metadata:true"])
def test_the_cloud_metadata_service_is_refused(env, cmd, gm):
    d, why = v(cmd, env, gm)
    assert d == "deny" and "metadata" in why, (cmd, d, why)
    assert v("Invoke-RestMethod http://169.254.169.254/latest/meta-data/", env, gm, tool="PowerShell")[0] == "deny"


@pytest.mark.parametrize("gm", MODES)
def test_an_address_that_only_looks_similar_is_not_refused_for_that(env, gm):
    for cmd in ("echo 1169.254.169.254", "echo 169.254.169.2540", "echo 10.169.254.169.254"):
        assert "metadata" not in v(cmd, env, gm)[1], cmd
